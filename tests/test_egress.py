"""The outgoing gate, step 1 (vault.py, "the outgoing gate"; agent-outgoing-connections-proposal.md, section 10): the
parts that need no root and no Linux kernel. The kernel's part runs in test_egress_e2e.py and the units under a real
systemd in test_egress_systemd.py, each in a container of its own and only when its variable asks for it.

    python3 -m unittest test_egress

Every name, address and key here is made up: example names, the documentation ranges and 100.64.0.0/10."""
import ast
import contextlib
import hashlib
import inspect
import io
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import hub
import hubsetup
import server
import test_servers
import vault


def client_hello(name):
    """The first bytes of a real TLS client (Python's own) for this server name, with no network."""
    context = ssl.create_default_context()
    out = ssl.MemoryBIO()
    tls = context.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def dns_message(name, kind=1, answers=()):
    """A DNS question for a name, and with answers (address, type) a response whose answer names point back at the
    question's name (compression)."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    head = struct.pack("!HHHHHH", 0x1234, 0x8180 if answers else 0x0100, 1, len(answers), 0, 0)
    body = labels + struct.pack("!HH", kind, 1)
    for address, kind_of in answers:
        raw = socket.inet_pton(socket.AF_INET6 if kind_of == 28 else socket.AF_INET, address)
        body += b"\xc0\x0c" + struct.pack("!HHIH", kind_of, 1, 60, len(raw)) + raw
    return head + body


# What nft 1.0.2 (Ubuntu 22.04) and nft 1.0.6 (Debian 12) gave for the gate's loaded table on a real machine of each, 25
# December 2026. `nft list table` gave the same text on both: here with its first set, without the other sets and the
# chains. Of `nft -j list table`, here is the part to the end of the table's own entry: the comment is not in it. nft
# 1.0.9 (Ubuntu 24.04) and nft 1.1.3 (Debian 13) in a container of each, the same day: their text began in the same way,
# and of their JSON the table's own entry was kept, which has the comment.
NFT_TEXT = ('table inet founderizer_egress {\n\tcomment "founderizer-egress 1"\n\tset agents {\n\t\ttype uid\n'
            "\t\telements = { 2001 }\n\t}\n}\n")
NFT_JSON = {
    "1.0.2": '{"nftables": [{"metainfo": {"version": "1.0.2", "release_name": "Lester Gooch", '
             '"json_schema_version": 1}}, {"table": {"family": "inet", "name": "founderizer_egress", "handle": 24}}]}',
    "1.0.6": '{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", '
             '"json_schema_version": 1}}, {"table": {"family": "inet", "name": "founderizer_egress", "handle": 24}}]}',
    **dict.fromkeys(("1.0.9", "1.1.3"), '{"nftables": [{"table": {"family": "inet", "name": "founderizer_egress", '
                                        '"handle": 2, "comment": "founderizer-egress 1"}}]}')}


def nft_lists(command, version, nft="1.0.2"):
    """The answer of this nft to a listing of the gate's table. version: the table's, or None or 0 when there is no
    table. A look that asks for the list of the tables (whether the table is gone) runs in a real shell, over that list.
    """
    if " list tables" in command:
        tables = "table inet filter\\n" + ("table inet founderizer_egress\\n" if version else "")
        done = subprocess.run(["sh", "-c", command.replace(f"{vault.EGRESS_NFT} list tables", f"printf '{tables}'")],
                              capture_output=True, text=True)
        return done.returncode, done.stdout, done.stderr
    if not version:
        return 1, "", "Error: No such file or directory"
    return 0, NFT_JSON[nft] if " -j " in command else NFT_TEXT.replace("egress 1", f"egress {version}"), ""


class Readers(unittest.TestCase):
    """The first bytes of a connection, and DNS: the gate reads a name, and no byte after it."""

    def test_the_server_name_of_a_real_client_hello_also_in_two_parts(self):
        hello = client_hello("api.example.com")
        self.assertEqual(vault.egress_sni(hello), ("done", "api.example.com"))
        self.assertEqual(vault.egress_sni(hello[:30]), ("more", None))
        self.assertEqual(vault.egress_first(hello), ("done", "api.example.com", "sni"))
        self.assertEqual(vault.egress_first(hello[:7]), ("more", None, None))

    def test_bytes_that_are_no_hello_and_no_request_name_nothing(self):
        for data in (b"SSH-2.0-OpenSSH_9.6\r\n", b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", b"\x00" * 40):
            self.assertEqual(vault.egress_first(data)[0], "done")
            self.assertIsNone(vault.egress_first(data)[1])

    def test_the_host_of_an_http_request_head(self):
        for data, name in ((b"GET / HTTP/1.1\r\nHost: Docs.Example.com:8080\r\n\r\n", "Docs.Example.com"),
                           (b"GET http://files.example.org/a HTTP/1.1\r\nHost: x\r\n\r\n", "files.example.org"),
                           (b"POST /x HTTP/1.0\r\nhost: example.net\r\n\r\n", "example.net"),
                           (b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n", None),
                           (b"GET / HTTP/1.1\r\nHost: 192.0.2.7\r\n\r\n", None)):
            self.assertEqual(vault.egress_http_host(data), ("done", name), data)
        self.assertEqual(vault.egress_http_host(b"GET / HTTP/1.1\r\nHost: exa"), ("more", None))
        self.assertEqual(vault.egress_first(b"GE"), ("more", None, None))

    def test_a_dns_question_and_its_answers_through_compression(self):
        question = dns_message("www.Example.com")
        self.assertEqual(vault.egress_dns_question(question), ("www.Example.com", 1))
        answer = dns_message("www.example.com", 1, [("192.0.2.10", 1), ("2001:db8::10", 28)])
        self.assertEqual(vault.egress_dns_answers(answer), ["192.0.2.10", "2001:db8::10"])
        self.assertIsNone(vault.egress_dns_question(b"\x00" * 5))

    def test_a_name_keeps_its_case_and_its_odd_bytes_come_as_dns_escapes(self):
        labels = b"\x05Ab+/=" + b"\x07Example\x03com\x00"
        msg = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + labels + b"\x00\x01\x00\x01"
        self.assertEqual(vault.egress_dns_question(msg), ("Ab\\043\\047\\061.Example.com", 1))
        self.assertEqual(vault.egress_host("Mixed.Example.COM."), "Mixed.Example.COM")

    def test_a_question_with_no_answer_gets_a_server_failure_with_its_own_id_and_question(self):
        question = dns_message("site.example")
        fail = vault.egress_servfail(question)
        self.assertEqual(fail[:2], question[:2])
        self.assertEqual(struct.unpack("!H", fail[2:4])[0] & 0x800F, 0x8002)
        self.assertEqual(vault.egress_dns_question(fail), ("site.example", 1))
        self.assertIsNone(vault.egress_servfail(b"\x01\x02"))

    def test_the_kinds_of_address_of_the_records(self):
        for address, kind in (("169.254.169.254", "metadata"), ("fd00:ec2::254", "metadata"),
                              ("169.254.3.4", "link-local"), ("fe80::1", "link-local"), ("100.64.0.7", "fleet"),
                              ("10.1.2.3", "private"), ("172.20.0.1", "private"), ("fc00::1", "private"),
                              ("127.0.0.1", "local"), ("::1", "local"), ("::ffff:10.0.0.1", "private"),
                              ("240.0.0.1", "reserved"), ("192.0.2.1", "public"), ("2001:db8::1", "public")):
            self.assertEqual(vault.egress_class(address), kind, address)

    def test_the_readers_check_themselves(self):
        self.assertTrue(vault.egress_selftest())

    def test_the_kernels_table_of_sockets_in_its_own_byte_order(self):
        little = vault.sys.byteorder == "little"
        self.assertEqual(vault.egress_hex("127.0.0.1", 877), ("0100007F" if little else "7F000001") + ":036D")
        self.assertEqual(vault.egress_hex("10.0.0.1", 80, mapped=True)[:24], "0000000000000000" +
                         ("FFFF0000" if little else "0000FFFF"))


class Lookups(unittest.TestCase):
    """How the gate and the swap proxy find the user of a socket: the kernel's own lookup, checked at each start, and
    /proc only where that lookup does not work (the fourth review round)."""

    def setUp(self):
        patcher = patch.dict(vault.EGRESS_LOOKUP, {socket.IPPROTO_TCP: True, socket.IPPROTO_UDP: True})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_start_check_sends_a_lookup_that_finds_nothing_to_proc(self):
        with patch.object(vault, "egress_diag", lambda *a: os.getuid()):
            self.assertEqual(vault.egress_lookup_check(), {"tcp": True, "udp": True})
        with patch.object(vault, "egress_diag", lambda *a: None):       # a kernel with no inet_diag handler
            self.assertEqual(vault.egress_lookup_check(), {"tcp": False, "udp": False})
        self.assertIs(vault.egress_diag(socket.AF_INET, socket.IPPROTO_TCP, ("127.0.0.1", 1), ("127.0.0.1", 2)),
                      False)
        self.assertIs(vault.egress_udp_port(socket.AF_INET, 53), False)

    def test_a_listener_that_does_not_answer_yet_keeps_the_lookup_on(self):
        with socket.socket() as closed:                 # a port that nothing listens on: the gate, starting at boot
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
        with patch.object(vault, "egress_diag", lambda *a: os.getuid()), \
                patch("socket.create_connection", side_effect=ConnectionRefusedError("refused")) as connect:
            self.assertEqual(vault.egress_lookup_check(("127.0.0.1", port))["tcp"], None)
        self.assertEqual(connect.call_args.args[0], ("127.0.0.1", port))    # it went to the listener that it was given
        self.assertTrue(vault.EGRESS_LOOKUP[socket.IPPROTO_TCP])

    def test_the_relay_port_and_the_swap_proxy_ask_the_kernel_first(self):
        conn = types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 40000), getsockname=lambda: ("127.0.0.1", 879))
        asked = []

        def diag(family, protocol, local, remote):
            asked.append((protocol, local, remote))
            return 2001
        with patch.object(vault, "egress_diag", diag):
            self.assertEqual(vault.egress_direct_uid(conn), 2001)
            conn.getsockname = lambda: ("127.0.0.1", 876)
            self.assertEqual(vault.swap_peer(conn), 2001)
        self.assertEqual(asked, [(socket.IPPROTO_TCP, ("127.0.0.1", 40000), ("127.0.0.1", 879)),
                                 (socket.IPPROTO_TCP, ("127.0.0.1", 40000), ("127.0.0.1", 876))])
        folder = tempfile.mkdtemp(prefix="fleet-egress-proc-")
        self.addCleanup(shutil.rmtree, folder, True)
        table = os.path.join(folder, "tcp")
        with open(table, "w", encoding="ascii") as f:
            f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                    f"   0: {vault.egress_hex('127.0.0.1', 40000)} {vault.egress_hex('127.0.0.1', 876)} 01 "
                    "00000000:00000000 00:00000000 00000000  2005        0 12345 1\n")
        with patch.object(vault, "SWAP_TABLES", ((table, False),)):
            with patch.object(vault, "egress_diag", lambda *a: None):
                self.assertIsNone(vault.swap_peer(conn))        # the kernel's own answer: no such socket
            with patch.object(vault, "egress_diag", lambda *a: False):
                self.assertEqual(vault.swap_peer(conn), 2005)   # no lookup on this machine: /proc

    def test_a_question_that_the_exact_lookups_miss_is_placed_by_the_sockets_of_its_port(self):
        four, tables = socket.inet_aton, {}
        with patch.object(vault, "egress_udp_port", lambda family, port: tables.get(family, [])):
            tables = {socket.AF_INET: [(four("0.0.0.0"), 2002), (four("10.0.0.5"), 2001)]}
            self.assertEqual(vault.egress_udp_uid(("10.0.0.5", 40000)), 2001)      # the exact address first
            tables = {socket.AF_INET: [(four("0.0.0.0"), 2002)],
                      socket.AF_INET6: [(bytes(10) + b"\xff\xff" + four("10.0.0.5"), 2003)]}
            self.assertEqual(vault.egress_udp_uid(("10.0.0.5", 40000)), 2003)      # one socket for both IP versions
            tables = {socket.AF_INET: [(four("0.0.0.0"), 2002), (four("0.0.0.0"), 2004)]}
            self.assertIsNone(vault.egress_udp_uid(("10.0.0.5", 40000)))           # two users: no one's
            tables = {socket.AF_INET6: [(bytes(16), 2005)]}
            self.assertEqual(vault.egress_udp_uid(("2001:db8::5", 40000)), 2005)
            tables = {}
            self.assertIsNone(vault.egress_udp_uid(("10.0.0.5", 40000)))
        with patch.object(vault, "egress_udp_port", lambda family, port: None):
            self.assertIsNone(vault.egress_udp_uid(("10.0.0.5", 40000)))           # a port with too many sockets
        with patch.object(vault, "egress_udp_port", lambda family, port: False), \
                patch.object(vault, "egress_udp_proc", lambda peer: 2006):
            self.assertEqual(vault.egress_udp_uid(("10.0.0.5", 40000)), 2006)      # no dump on this machine: /proc


class Rows(unittest.TestCase):
    """What the gate counts: rows, a fold past the limit of names, and the merge of a gate that gave way."""

    def test_rows_add_take_and_merge(self):
        counts = vault.EgressCounts(clock=lambda: 100.0)
        key = counts.add(2001, "api.example.com", 443, "pass", "sni", "public", conns=1)
        with counts.lock:
            counts.add_key(key, {"up": 10, "down": 99})
        counts.add(2001, "api.example.com", 53, "pass", "dns", "", dns=2)
        rows = counts.take()
        self.assertEqual(sorted((r["host"], r["port"], r["conns"], r["dns"], r["up"], r["down"]) for r in rows),
                         [("api.example.com", 53, 0, 2, 0, 0), ("api.example.com", 443, 1, 0, 10, 99)])
        self.assertEqual(counts.take(), [])
        counts.merge(rows + [{"uid": "x"}])
        self.assertEqual(len(counts.take()), 2)

    def test_past_the_limit_a_new_name_counts_under_its_last_two_labels(self):
        counts = vault.EgressCounts()
        with patch.object(vault, "EGRESS_NAMES", 2):
            for name in ("a.example.com", "b.example.com", "x.y.example.org"):
                counts.add(1, name, 443, "pass", "sni", "public", conns=1)
            counts.add(1, "a.example.com", 443, "pass", "sni", "public", conns=1)
        self.assertEqual(sorted((r["host"], r["conns"]) for r in counts.take()),
                         [("a.example.com", 2), ("b.example.com", 1), ("example.org", 1)])

    def test_past_the_limit_of_rows_a_new_row_counts_as_more_hosts(self):
        counts = vault.EgressCounts()
        with patch.object(vault, "EGRESS_ROWS", 2):
            for port in (1, 2, 3, 4):
                counts.add(1, "a.example.com", port, "pass", "sni", "public", conns=1)
        self.assertEqual(sorted((r["host"], r["port"], r["conns"]) for r in counts.take()),
                         [("(more hosts)", 0, 2), ("a.example.com", 1, 1), ("a.example.com", 2, 1)])

    def test_made_up_names_and_addresses_stay_under_a_bound(self):
        counts = vault.EgressCounts()
        with patch.object(vault, "EGRESS_NAMES", 20), patch.object(vault, "EGRESS_FOLDED", 20), \
                patch.object(vault, "EGRESS_ROWS", 60):
            for i in range(3000):
                counts.add(7, f"x{i}.n{i}.example.org", 53, "pass", "dns", "", dns=1)
                counts.add(7, f"192.0.{i // 250}.{i % 250}", 443, "pass", "address", "public", conns=1)
        rows = counts.take()
        self.assertLessEqual(len(rows), 60 + 4)
        self.assertEqual(sum(r["dns"] for r in rows) + sum(r["conns"] for r in rows), 6000)     # nothing is lost

    def test_the_names_that_the_resolver_gave_keep_a_count_limit(self):
        names = vault.EgressNames()
        with patch.object(vault, "EGRESS_ADDRESSES", 2):
            names.learn(1, "a.example.com", ["192.0.2.1", "192.0.2.2"])
            names.learn(1, "b.example.com", ["192.0.2.3"])
        self.assertEqual((names.name(1, "192.0.2.1"), names.name(1, "192.0.2.3"), names.name(2, "192.0.2.3")),
                         (None, "b.example.com", None))


class Dial(unittest.TestCase):
    """The gate's own fallback for a program whose fallback cannot run: the kernel gave it the gate's handshake."""

    def connect_with(self, slow=(), fail=()):
        tried = []

        def connect(address):
            tried.append(address)
            if address in fail:
                raise OSError("no route")
            if address in slow:
                time.sleep(2)
                raise OSError("timed out")
            return types.SimpleNamespace(address=address, setsockopt=lambda *a: None, settimeout=lambda t: None,
                                         close=lambda: None)
        return connect, tried

    def test_the_address_that_the_program_chose_first(self):
        connect, tried = self.connect_with()
        sock = vault.egress_dial(443, first="2001:db8::1", name="api.example.com", resolve=lambda n: ["192.0.2.1"],
                                 connect=connect, fallback=0.05)
        self.assertEqual((sock.address, tried), ("2001:db8::1", ["2001:db8::1"]))

    def test_a_first_address_that_does_not_answer_gives_way_to_the_names_other_address(self):
        connect, tried = self.connect_with(slow=("2001:db8::1",))
        t0 = time.monotonic()
        sock = vault.egress_dial(443, first="2001:db8::1", name="api.example.com",
                                 resolve=lambda n: ["2001:db8::1", "192.0.2.1"], connect=connect, fallback=0.05)
        self.assertEqual(sock.address, "192.0.2.1")
        self.assertLess(time.monotonic() - t0, 1.5)

    def test_a_first_address_that_fails_at_once_and_no_name_is_no_connection(self):
        connect, tried = self.connect_with(fail=("192.0.2.9",))
        self.assertIsNone(vault.egress_dial(22, first="192.0.2.9", connect=connect, fallback=0.05))
        self.assertEqual(tried, ["192.0.2.9"])

    def test_a_refusal_is_the_programs_own_answer_with_no_fallback(self):
        tried = []

        def connect(address):
            tried.append(address)
            if address == "2001:db8::1":
                raise ConnectionRefusedError("refused")
            return types.SimpleNamespace(address=address, setsockopt=lambda *a: None, settimeout=lambda t: None,
                                         close=lambda: None)
        self.assertIsNone(vault.egress_dial(443, first="2001:db8::1", name="api.example.com",
                                            resolve=lambda n: ["192.0.2.1"], connect=connect, fallback=0.05))
        self.assertEqual(tried, ["2001:db8::1"])

    def test_the_fallback_tries_the_other_family_first_then_the_same_one(self):
        connect, tried = self.connect_with(slow=("2001:db8::1", "2001:db8::2"))
        sock = vault.egress_dial(443, first="2001:db8::1", name="api.example.com",
                                 resolve=lambda n: ["2001:db8::1", "2001:db8::2", "192.0.2.1"], connect=connect,
                                 fallback=0.05)
        self.assertEqual((sock.address, tried[:2]), ("192.0.2.1", ["2001:db8::1", "192.0.2.1"]))
        connect, tried = self.connect_with(slow=("192.0.2.1",))
        sock = vault.egress_dial(443, first="192.0.2.1", name="api.example.com",
                                 resolve=lambda n: ["192.0.2.1", "192.0.2.2"], connect=connect, fallback=0.05,
                                 stall=0.3)
        self.assertEqual(sock.address, "192.0.2.2")             # a name with two IPv4 addresses, the first silent

    def test_a_first_address_that_answers_in_time_races_no_address_of_its_family(self):
        tried = []

        def connect(address):
            tried.append(address)
            time.sleep(0.4 if address == "192.0.2.1" else 0)       # slower than the fallback, within the stall
            return types.SimpleNamespace(address=address, setsockopt=lambda *a: None, settimeout=lambda t: None,
                                         close=lambda: None)
        sock = vault.egress_dial(443, first="192.0.2.1", name="api.example.com",
                                 resolve=lambda n: ["192.0.2.1", "192.0.2.2"], connect=connect, fallback=0.05,
                                 stall=2)
        self.assertEqual((sock.address, tried), ("192.0.2.1", ["192.0.2.1"]))

    def test_an_ipv4_address_in_its_ipv6_form_is_of_the_ipv4_family(self):
        addresses = ("192.0.2.1", "::ffff:192.0.2.2", "2001:db8::1", "fe80::1%eth0")
        self.assertEqual([vault.egress_six(a) for a in addresses], [False, False, True, True])
        connect, tried = self.connect_with(slow=("192.0.2.1",))
        t0 = time.monotonic()
        sock = vault.egress_dial(443, first="192.0.2.1", name="api.example.com", resolve=lambda n: ["::ffff:192.0.2.2"],
                                 connect=connect, fallback=0.05, stall=0.4)
        self.assertEqual(sock.address, "::ffff:192.0.2.2")
        self.assertGreaterEqual(time.monotonic() - t0, 0.35)    # after the stall, as its own family: not the fallback

    def test_with_no_first_address_the_names_addresses_in_their_order(self):
        connect, tried = self.connect_with(fail=("192.0.2.1",))
        sock = vault.egress_dial(443, name="api.example.com", resolve=lambda n: ["192.0.2.1", "192.0.2.2"],
                                 connect=connect, fallback=0.05)
        self.assertEqual(sock.address, "192.0.2.2")


class Fallback(unittest.TestCase):
    """The dial's fallback (RFC 8305) takes only the agent's own answer: the addresses of the answer that the gate's
    resolver gave that agent for the name that its destination came from, within that answer's TTL and with no new
    look-up, each of the destination's own kind, and the record names the address that connected (Door's conditions
    for the fallback, 29 November 2026: a name that rebinds between the agent's look-up and the dial led the gate, as
    its own user, to an address that the agent did not choose, and none of its checks met it)."""
    NAME = "api.example.com"

    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="egress-fallback-")
        self.addCleanup(shutil.rmtree, self.state, True)
        self.now = [100.0]
        self.tried = []
        conf = {"user": "founderizer-egress", "service_user": "fleet", "swap_user": "founderizer-swap",
                "group": "fleet-agents"}
        patcher = patch.object(vault, "egress_uid_of", lambda name: {"fleet": 1100}.get(name))
        patcher.start()
        self.addCleanup(patcher.stop)

        def connect(address):
            self.tried.append(address)
            if address in self.dead:
                raise OSError("no route")
            return types.SimpleNamespace(address=address, setsockopt=lambda *a: None, settimeout=lambda t: None,
                                         close=lambda: None, getpeername=lambda: (address + self.scope, 443))
        self.dead, self.scope = set(), ""
        self.gate = vault.Egress(conf, socks={}, program="a" * 64, state=self.state,
                                 dial=lambda port, **kw: vault.egress_dial(port, connect=connect, fallback=0.05,
                                                                           stall=0.1, **kw))
        self.gate.names = vault.EgressNames(clock=lambda: self.now[0])

    def connection(self, uid, dst, port=443):
        """The gate's handler of one agent connection to dst, as the kernel redirects it: (the addresses that the dial
        tried, the gate's rows). getaddrinfo is never asked: a look-up at the dial is the rebinding's way in."""
        self.tried.clear()
        conn = types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 40000), setsockopt=lambda *a: None,
                                     close=lambda: None, getsockopt=lambda *a: 0)        # no mark

        def relay(flow, client, site, port, cls, plain, plain_how, **kw):
            self.gate.name_flow(flow, plain, port, plain_how, cls)

        def lookup(*a, **kw):
            raise AssertionError("the dial looked the name up again")
        with patch.object(vault, "egress_original", lambda conn, six: (dst, port)), \
                patch.object(vault, "egress_tcp_uid", lambda peer, dst: uid), \
                patch.object(self.gate, "is_agent", lambda u: True), patch.object(self.gate, "relay", relay), \
                patch.object(vault.socket, "getaddrinfo", lookup):
            self.gate.outbound(conn, ":" in dst, False)
        return list(self.tried), [(r["host"], r["cls"], r.get("via")) for r in self.gate.counts.take()]

    def test_a_name_that_rebinds_after_the_agents_look_up_gives_the_dial_none_of_its_new_addresses(self):
        self.gate.names.learn(2001, self.NAME, ["192.0.2.1", "192.0.2.2"], 30)
        self.dead = {"192.0.2.1"}
        # the name answers 198.51.100.7 now: the dial asks no one, and takes the agent's own second address
        tried, rows = self.connection(2001, "192.0.2.1")
        self.assertEqual((tried, rows), (["192.0.2.1", "192.0.2.2"], [(self.NAME, "public", "192.0.2.2")]))
        self.dead = set()
        self.assertEqual(self.connection(2001, "192.0.2.1"), (["192.0.2.1"], [(self.NAME, "public", None)]))

    def test_a_fallback_never_takes_an_address_of_another_kind_than_the_destination(self):
        # an address of this machine (also on one of the gate's own ports) and a private one in a public answer
        self.gate.names.learn(2001, self.NAME, ["203.0.113.5", "127.0.0.1", "10.0.0.5", "203.0.113.6"], 30)
        self.assertEqual(self.gate.fallback(2001, self.NAME, "203.0.113.5", 877, "public"), ["203.0.113.6"])
        self.gate.names.learn(2001, self.NAME, ["203.0.113.5", "127.0.0.1", "10.0.0.5"], 30)
        self.dead = {"203.0.113.5"}
        self.assertEqual(self.connection(2001, "203.0.113.5", 877), (["203.0.113.5"], [(self.NAME, "public", None)]))

    def test_the_end_of_the_answers_ttl_ends_the_fallback(self):
        self.gate.names.learn(2001, self.NAME, ["192.0.2.1", "192.0.2.2"], 30)
        self.dead = {"192.0.2.1"}
        self.now[0] += 29
        self.assertEqual(self.gate.fallback(2001, self.NAME, "192.0.2.1", 443, "public"), ["192.0.2.2"])
        self.now[0] += 1
        self.assertEqual(self.connection(2001, "192.0.2.1"), (["192.0.2.1"], [(self.NAME, "public", None)]))
        self.gate.names.learn(2001, self.NAME, ["192.0.2.1", "192.0.2.3"], 0)     # an answer with a TTL of 0
        self.assertEqual(self.gate.fallback(2001, self.NAME, "192.0.2.1", 443, "public"), [])

    def test_another_agents_answer_is_never_taken(self):
        self.gate.names.learn(2002, self.NAME, ["192.0.2.1", "192.0.2.9"], 30)
        self.gate.names.learn(2001, self.NAME, ["192.0.2.1"], 30)
        self.dead = {"192.0.2.1"}
        self.assertEqual(self.connection(2001, "192.0.2.1"), (["192.0.2.1"], [(self.NAME, "public", None)]))
        # and an answer of this agent that does not hold the destination is not the one that it came from
        self.gate.names.learn(2003, self.NAME, ["192.0.2.5", "192.0.2.6"], 30)
        self.assertEqual(self.gate.fallback(2003, self.NAME, "192.0.2.1", 443, "public"), [])

    def test_the_other_family_of_the_agents_own_look_up_still_takes_over(self):
        """A program's look-up asks A and AAAA, two answers of the same name: a destination of one family that does
        not answer gives way to the other family's address, as the program's own fallback would."""
        self.gate.names.learn(2001, self.NAME, ["2001:db8::1"], 30, client=("127.0.0.1", 40001))
        self.gate.names.learn(2001, self.NAME, ["192.0.2.1"], 30, client=("127.0.0.1", 40001))
        self.dead = {"2001:db8::1"}
        self.assertEqual(self.connection(2001, "2001:db8::1"),
                         (["2001:db8::1", "192.0.2.1"], [(self.NAME, "public", "192.0.2.1")]))

    def test_the_other_familys_answer_is_taken_only_within_the_pairing_rule(self):
        """The other family's answer is taken only when the gate got it within EGRESS_PAIR seconds of the answer that
        holds the destination, and, where it knows the client socket of both, at the same socket (glibc sends both
        questions of one look-up from one). A later answer of the other family, which the agent can ask for at any
        time, also on a reused socket, is not taken."""
        names, one, two = self.gate.names, ("127.0.0.1", 40001), ("127.0.0.1", 40002)
        names.learn(2001, self.NAME, ["192.0.2.1"], 300, client=one)
        self.now[0] += 5
        names.learn(2001, self.NAME, ["2001:db8::1"], 300, client=two)          # another socket, within the rule
        self.assertEqual(names.answer(2001, self.NAME, "192.0.2.1"), ["192.0.2.1"])
        names.learn(2001, self.NAME, ["2001:db8::1"], 300, client=one)          # the same socket, within the rule
        self.assertEqual(names.answer(2001, self.NAME, "192.0.2.1"), ["192.0.2.1", "2001:db8::1"])
        self.now[0] += 25
        names.learn(2001, self.NAME, ["2001:db8::2"], 300, client=one)          # the same socket, 30 seconds later
        self.assertEqual(names.answer(2001, self.NAME, "192.0.2.1"), ["192.0.2.1"])
        names.learn(2002, self.NAME, ["192.0.2.1"], 300)                        # TCP: the rule alone
        self.now[0] += 9
        names.learn(2002, self.NAME, ["2001:db8::1"], 300)
        self.assertEqual(names.answer(2002, self.NAME, "2001:db8::1"), ["2001:db8::1", "192.0.2.1"])
        self.now[0] += 11
        names.learn(2002, self.NAME, ["2001:db8::2"], 300)
        self.assertEqual(names.answer(2002, self.NAME, "2001:db8::2"), ["2001:db8::2"])

    def test_an_ipv4_address_in_its_ipv6_form_is_in_neither_answer(self):
        """An AAAA answer that holds ::ffff:a.b.c.d would else take the place of the look-up's A answer."""
        names = self.gate.names
        names.learn(2001, self.NAME, ["192.0.2.1", "192.0.2.2"], 30, client=("127.0.0.1", 40001))
        names.learn(2001, self.NAME, ["::ffff:198.51.100.7"], 30, client=("127.0.0.1", 40001))
        self.assertEqual(names.answer(2001, self.NAME, "192.0.2.1"), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(names.answer(2001, self.NAME, "::ffff:198.51.100.7"), [])

    def test_a_fallback_of_an_address_of_this_machine_never_takes_a_gate_port(self):
        """The class check passes another loopback address for a loopback destination: the gate's own port is what
        refuses it (a loop through the gate)."""
        self.gate.names.learn(2001, self.NAME, ["127.0.0.1", "127.0.0.2"], 30)
        self.assertEqual(self.gate.fallback(2001, self.NAME, "127.0.0.1", 5432, "local"), ["127.0.0.2"])
        self.assertEqual(self.gate.fallback(2001, self.NAME, "127.0.0.1", 877, "local"), [])

    def test_a_link_local_peer_with_its_scope_is_the_destination_itself(self):
        self.gate.names.learn(2001, self.NAME, ["fe80::1", "fe80::2"], 30)
        self.scope = "%eth0"
        self.assertEqual(self.connection(2001, "fe80::1"), (["fe80::1"], [(self.NAME, "link-local", None)]))
        self.dead = {"fe80::1"}
        self.assertEqual(self.connection(2001, "fe80::1"),
                         (["fe80::1", "fe80::2"], [(self.NAME, "link-local", "fe80::2")]))

    def test_an_answers_ttl_is_its_smallest_records(self):
        head = struct.pack("!HHHHHH", 1, 0x8180, 1, 3, 0, 0) + b"\x03api\x07example\x03com\x00" + \
            struct.pack("!HH", 1, 1)
        records = [struct.pack("!HHHIH", 0xC00C, 5, 1, 300, 2) + b"\xc0\x0c",
                   struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([192, 0, 2, 1]),
                   struct.pack("!HHHIH", 0xC00C, 1, 1, 20, 4) + bytes([192, 0, 2, 2])]
        answer = head + b"".join(records)
        self.assertEqual((vault.egress_dns_ttl(answer), vault.egress_dns_answers(answer)), (20, ["192.0.2.1",
                                                                                                "192.0.2.2"]))
        self.assertEqual(vault.egress_dns_ttl(head[:20]), 0)
        # a TTL with its top bit set is 0 (RFC 2181), and none holds past 2 hours
        for ttl, want in ((0x80000010, 0), (86400, 7200), (7199, 7199)):
            one = head[:6] + struct.pack("!H", 1) + head[8:] + struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + \
                bytes([192, 0, 2, 1])
            self.assertEqual(vault.egress_dns_ttl(one), want, ttl)


class LocalRemap(unittest.TestCase):
    """A connection of an agent to its own listener on this machine whose source port the kernel's NAT changed (all
    such connections come to one port of the gate, and a reply that would clash with an older connection of that port
    to another port of this machine gets a new port), so the exact lookup finds no socket (T-10592: 'read 104' in
    sequential runs). It goes through as the one agent user that holds a client's socket from the peer's address to the
    original destination; with none, with two agents, with a caller that may have closed, out of this machine, with no
    table or past its places, it is reset as before."""
    V4, MAPPED = socket.inet_pton(socket.AF_INET, "127.0.0.1"), socket.inet_pton(socket.AF_INET6, "::ffff:127.0.0.1")
    SO_MARK = (socket.SOL_SOCKET, 36)

    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="egress-remap-")
        self.addCleanup(shutil.rmtree, self.state, True)
        conf = {"user": "founderizer-egress", "service_user": "fleet", "swap_user": "founderizer-swap",
                "group": "fleet-agents"}
        patcher = patch.object(vault, "egress_uid_of", lambda name: {"fleet": 1100}.get(name))
        patcher.start()
        self.addCleanup(patcher.stop)
        up = types.SimpleNamespace(setsockopt=lambda *a: None, close=lambda: None,
                                   getpeername=lambda: ("127.0.0.1", 8080))
        self.dialed = []
        self.gate = vault.Egress(conf, socks={}, program="a" * 64, state=self.state,
                                 dial=lambda port, **kw: self.dialed.append((kw.get("first"), port)) or up)
        self.words = os.path.join(self.state, "features")
        patcher = patch.object(vault, "EGRESS_FEATURES", self.words)
        patcher.start()
        self.addCleanup(patcher.stop)

    def connection(self, tables, local=True, exact=None, dst="127.0.0.1", port=8080, state=1, mark=0,
                   words="step_guard\ncaller_mark\n"):
        """(the uid that the relay got, or "reset"; the dumps and state reads asked) for one redirected connection from
        port 40001 whose TCP state is `state` (1 ESTABLISHED, 7 CLOSE, 8 CLOSE_WAIT) and whose mark is `mark`, with the
        words of root's file on the loaded table."""
        asked, got, at = [], [], self.gate.ports["local" if local else "out"]
        Path(self.words).write_text(words)
        conn = types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 40001), setsockopt=lambda *a: None,
                                     getsockname=lambda: ("::1", at, 0, 0) if ":" in dst else ("127.0.0.1", at),
                                     close=lambda: None, getsockopt=lambda level, name, size=0: mark
                                     if (level, name) == self.SO_MARK else asked.append((level, name)) or
                                     bytes([state]) + bytes(size - 1))

        def dump(family, remote, most=vault.EGRESS_PORT_ROWS):
            asked.append((family, remote))
            return tables.get(family, []) if isinstance(tables, dict) else tables
        with patch.object(vault, "egress_original", lambda conn, six: (dst, port)), \
                patch.object(vault, "egress_tcp_uid", lambda peer, dest: exact), \
                patch.object(vault, "egress_tcp_to", dump, create=True), \
                patch.object(vault, "egress_reset", lambda conn: got.append("reset")), \
                patch.object(self.gate, "is_agent", lambda u: u in (2001, 2002)), \
                patch.object(self.gate, "relay", lambda flow, *a, **kw: got.append(flow.uid)):
            self.gate.outbound(conn, False, local)
        return got, asked

    def test_a_connection_whose_port_the_nat_changed_goes_to_its_own_listener_as_its_agent(self):
        got, asked = self.connection({socket.AF_INET: [(self.V4, 2001), (self.V4, 2001)], socket.AF_INET6: []})
        self.assertEqual(got, [2001])
        self.assertEqual(self.dialed, [("127.0.0.1", 8080)])
        self.assertEqual(asked, [(socket.AF_INET, ("127.0.0.1", 8080)), (socket.AF_INET6, ("::ffff:127.0.0.1", 8080)),
                                 (socket.IPPROTO_TCP, socket.TCP_INFO)])     # the state after the dumps
        # a dual-stack client (Java, .NET) holds an IPv6 socket with the mapped address
        self.assertEqual(self.connection({socket.AF_INET6: [(self.MAPPED, 2002)]})[0], [2002])

    def test_sockets_of_users_who_are_no_agent_are_never_the_caller(self):
        # the gate's own dial to that listener (its own user) and a program of the service user: never redirected
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 999), (self.V4, 1100), (self.V4, 2001)]})[0],
                         [2001])
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 999)]})[0], ["reset"])

    def test_the_mark_of_the_table_names_the_caller_and_no_socket_is_asked(self):
        """The table wrote the caller's own number on the connection, so a source port that the NAT changed, an older
        connection of nobody and another agent's socket to the same destination take nothing from it, on this machine
        and on another (B-521: 4 of 100 connections to other machines had a changed port, and each was a reset)."""
        others = {socket.AF_INET: [(self.V4, 0), (self.V4, 2002)], socket.AF_INET6: [(self.MAPPED, 2002)]}
        for local, dst, port in ((True, "127.0.0.1", 8080), (False, "192.0.2.1", 443), (False, "2001:db8::1", 443)):
            for exact in (None, 0, 2002):
                got = self.connection(others, local, exact, dst, port, mark=2001)
                self.assertEqual(got, ([2001], []), (dst, exact))
        self.assertEqual((self.gate.callers, self.gate.resets), ({"mark": 9}, {}))
        # DNS over TCP asks the same way
        users, conn = [], types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 40001), getsockopt=lambda *a: 2002,
                                                getsockname=lambda: ("127.0.0.1", 880), setsockopt=lambda *a: None,
                                                close=lambda: None)
        with patch.object(vault, "egress_original", lambda conn, six: ("9.9.9.9", 53)), \
                patch.object(vault, "egress_tcp_uid", lambda peer, dest: None), \
                patch.object(self.gate, "is_agent", lambda uid: uid in (2001, 2002)), \
                patch.object(self.gate, "begin_flow", lambda uid, socks: users.append(uid)):
            self.gate.stream_dns(conn, False)
        self.assertEqual((users, self.gate.callers, self.gate.resets), ([2002], {"mark": 10}, {"too many": 1}))

    def test_a_mark_that_the_table_did_not_write_for_an_agent_user_names_nobody(self):
        """The look-ups of before then say who called: their one certain user, or a reset."""
        def outside(exact, **more):
            return self.connection({}, False, exact, "192.0.2.1", 443, **more)[0]
        # no mark, another user of this machine, and the marks of other programs (Tailscale's), also beside a number
        for mark in (0, 999, 1100, 0x40000, 0x80000 + 2001, -1):
            self.assertEqual((outside(2002, mark=mark), outside(None, mark=mark)), ([2002], ["reset"]), mark)
        # a loaded table that writes no marks: this one is the program's own (some tools may set one)
        for words in ("step_guard\n", "no_caller_mark\n"):
            self.assertEqual((outside(2002, mark=2001, words=words), outside(None, mark=2001, words=words)),
                             ([2002], ["reset"]), words)
        self.assertEqual((self.gate.callers, self.gate.resets), ({"lookup": 8}, {"no caller": 8}))
        # past 65535 the bits are other programs', so no such number counts, also when an agent user has it
        Path(self.words).write_text("step_guard\ncaller_mark\n")
        self.assertEqual([vault.egress_caller_mark(types.SimpleNamespace(getsockopt=lambda *a, m=mark: m))
                          for mark in (1, 65535, 65536, 0x40000 + 1)], [1, 65535, 0, 0])
        os.unlink(self.words)               # a table that is not loaded, or one that the step loads now
        self.assertEqual(vault.egress_caller_mark(types.SimpleNamespace(getsockopt=lambda *a: 2001)), 0)
        # a program that connects to the gate's own port passed no rule that writes the mark, and the gate dials nothing
        self.dialed.clear()
        for address in ("127.0.0.1", "::1"):
            self.assertEqual(self.connection({}, False, 0, address, 877, mark=2001)[0], ["reset"], address)
        self.assertEqual((self.gate.resets, self.dialed), ({"no caller": 8, "no agent": 2}, []))

    def test_two_agents_with_a_socket_to_that_listener_are_reset(self):
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)], socket.AF_INET6: [(self.MAPPED, 2002)]})[0],
                         ["reset"])
        self.assertEqual(self.dialed, [])

    def test_a_socket_from_another_address_of_this_machine_is_not_the_caller(self):
        other = socket.inet_pton(socket.AF_INET, "127.0.0.2")
        self.assertEqual(self.connection({socket.AF_INET: [(other, 2001)]})[0], ["reset"])
        self.assertEqual(self.connection({socket.AF_INET: [(other, 2002), (self.V4, 2001)]})[0], [2001])

    def test_no_table_or_a_table_too_large_is_the_reset_of_before(self):
        for tables in (False, None):
            self.assertEqual(self.connection(tables)[0], ["reset"], tables)
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)], socket.AF_INET6: None})[0], ["reset"])
        self.assertEqual(self.dialed, [])

    def test_only_a_miss_of_a_connection_to_this_machine_asks_the_table(self):
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)]}, local=False, dst="192.0.2.1"),
                         (["reset"], []))
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2002)]}, exact=2001), ([2001], []))

    def test_the_gates_own_ports_stay_refused(self):
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)]}, port=878)[0], ["reset"])
        self.assertEqual(self.dialed, [])

    def test_a_caller_that_closed_is_never_another_agent(self):
        # a closed client's socket whose FIN still waits (FIN_WAIT1) has uid 0: it can be the caller, so the one other
        # agent is not taken
        for tables in ({socket.AF_INET: [(self.V4, 0), (self.V4, 2002)]},
                       {socket.AF_INET: [(self.V4, 2002)], socket.AF_INET6: [(self.MAPPED, 0)]}):
            self.assertEqual(self.connection(tables)[0], ["reset"], tables)
        self.assertEqual(self.dialed, [])
        other = socket.inet_pton(socket.AF_INET, "127.0.0.2")
        self.assertEqual(self.connection({socket.AF_INET: [(other, 0), (self.V4, 2001)]})[0], [2001])

    def test_a_connection_whose_caller_ended_is_reset(self):
        # CLOSE_WAIT (the caller's FIN) or CLOSE (its reset) after the dumps: the caller may be gone from the table
        for state in (8, 7):
            self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2002)]}, state=state)[0], ["reset"], state)
        with patch.object(vault, "egress_tcp_state", lambda sock: None):
            self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2002)]})[0], ["reset"])
        self.assertEqual(self.dialed, [])

    def test_past_its_places_a_connection_is_reset_without_a_dump(self):
        for _ in range(vault.EGRESS_PLACES):
            self.gate.places.acquire()
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)]}), (["reset"], []))
        self.gate.places.release()
        self.assertEqual(self.connection({socket.AF_INET: [(self.V4, 2001)]})[0], [2001])
        for _ in range(vault.EGRESS_PLACES - 1):
            self.gate.places.release()
        self.assertRaises(ValueError, self.gate.places.release)    # each place came back

    def test_the_kernels_dump_gives_the_client_sockets_of_that_destination_alone(self):
        listener, other, near = socket.socket(), socket.socket(), socket.socket()
        for one in (listener, other, near):
            self.addCleanup(one.close)
        for one in (listener, other):
            one.bind(("127.0.0.1", 0))
            one.listen(8)
        port = listener.getsockname()[1]
        try:
            near.bind(("127.0.0.2", port))      # the same port of another address: not this destination
        except OSError:
            self.skipTest("127.0.0.2:%d is taken" % port)
        near.listen(8)
        clients = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
        clients += [socket.create_connection(other.getsockname()), socket.create_connection(("127.0.0.2", port))]
        for one in clients:
            self.addCleanup(one.close)
        self.assertEqual(vault.egress_tcp_state(clients[0]), vault.EGRESS_ESTABLISHED)
        self.assertIsNone(vault.egress_tcp_state(types.SimpleNamespace()))
        rows = vault.egress_tcp_to(socket.AF_INET, ("127.0.0.1", port))
        if rows is False:
            self.skipTest("no inet_diag dump here")
        # on a machine whose gate runs, this user's connections go through it, and its dial to the listener is a row too
        self.assertEqual([row for row in rows if row[1] == os.getuid()], [(self.V4, os.getuid())] * 2)
        self.assertEqual({address for address, uid in rows}, {self.V4})
        self.assertIsNone(vault.egress_tcp_to(socket.AF_INET, ("127.0.0.1", port), most=1))

    def rows_to(self, port, *want):
        """The users in the kernel's dump of the connections to 127.0.0.1:port, but for the gate's own of a machine
        whose gate runs, once they are one of `want`, or as they are after 5 seconds: a FIN goes through that gate
        too."""
        end = time.monotonic() + 5
        while True:
            rows = vault.egress_tcp_to(socket.AF_INET, ("127.0.0.1", port))
            if rows is False:
                self.skipTest("no inet_diag dump here")
            users = sorted(uid for _, uid in rows if uid in (0, os.getuid()))
            if users in want or time.monotonic() > end:
                return users
            time.sleep(.02)

    def held(self):
        """A listener's port, a client of it, and the listener's side of that connection, which nobody closes."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        client = socket.create_connection(listener.getsockname())
        self.addCleanup(client.close)
        side = listener.accept()[0]
        self.addCleanup(side.close)
        return listener.getsockname()[1], client, side

    @unittest.skipIf(os.getuid() == 0, "root's own sockets have uid 0 too")
    def test_a_client_that_closed_and_whose_server_did_not_is_no_row(self):
        """B-924: its socket stays in FIN_WAIT2 for up to a minute, with uid 0. As a row it made the gate reset each
        caller of that listener whose port the NAT changed. The gate's side has its FIN, so it is no caller."""
        port, client, side = self.held()
        self.assertEqual(self.rows_to(port, [os.getuid()]), [os.getuid()])
        client.sendall(b"held")
        self.assertEqual(side.recv(4), b"held")             # a gate between the two has placed it
        client.close()
        self.assertEqual(side.recv(1), b"")
        self.assertEqual(self.rows_to(port, []), [])
        with socket.create_connection(("127.0.0.1", port)) as caller, \
                patch.object(self.gate, "is_agent", lambda uid: uid == os.getuid()):
            self.assertEqual(self.rows_to(port, [os.getuid()]), [os.getuid()])
            self.assertEqual(self.gate.local_client(caller, ("127.0.0.1", 1), ("127.0.0.1", port)), os.getuid())

    @unittest.skipIf(os.getuid() == 0, "root's own sockets have uid 0 too")
    def test_a_client_that_closed_behind_unread_bytes_stays_a_row(self):
        """Its FIN waits behind the bytes that the other side has not read (FIN_WAIT1), so the gate's side can still be
        ESTABLISHED: it can be the caller. An older kernel gives a closed socket uid 0, so its row names nobody. A
        kernel with "net: remove sock_i_uid()" (upstream c51da3f7a161, also in stable kernels) gives it its last user,
        so its row names the one who called. The machines of CI have both."""
        port, client, side = self.held()
        client.sendall(b"held")
        self.assertEqual(side.recv(4), b"held")
        client.setblocking(False)
        quiet = 0
        while quiet < 10:                                   # until each buffer on the way is full, and stays so
            try:
                client.send(bytes(65536))
                quiet = 0
            except BlockingIOError:
                quiet += 1
                time.sleep(.02)
        client.close()
        self.assertIn(self.rows_to(port, [0], [os.getuid()]), ([0], [os.getuid()]))


class Control(unittest.TestCase):
    """The gate's control socket: the service user's word, its counts and its policy; the gate's own merge."""

    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="egress-state-")
        self.addCleanup(shutil.rmtree, self.state, True)
        conf = {"user": "founderizer-egress", "service_user": "fleet", "swap_user": "founderizer-swap",
                "group": "fleet-agents"}
        ids = {"fleet": 1100, "founderizer-swap": 1200}
        patcher = patch.object(vault, "egress_uid_of", lambda name: ids.get(name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.gate = vault.Egress(conf, socks={}, program="a" * 64, state=self.state)

    def test_the_service_user_reads_the_state_and_takes_the_counts(self):
        self.gate.counts.add(2001, "api.example.com", 443, "pass", "sni", "public", conns=1)
        loaded = os.path.join(self.state, "table")
        with patch.object(vault, "EGRESS_LOADED", loaded):
            status = self.gate.control_answer(1100, {"op": "status"})
            # the table that the kernel has, by root's word, not the rules file: a load that failed, or a flush that
            # nothing loaded again, says so (a review of 17 November 2026)
            Path(loaded).write_text("1\n")
            self.assertEqual(self.gate.control_answer(1100, {"op": "status"})["table"], 1)
            Path(loaded).write_text("one\n")
            self.assertIsNone(self.gate.control_answer(1100, {"op": "status"})["table"])
        for name, line in (("table", "one"), ("none", None)):           # root's line on the marks, or no file
            with patch.object(vault, "EGRESS_CALLER_WHY", os.path.join(self.state, name)):
                self.assertEqual(self.gate.control_answer(1100, {"op": "status"})["caller_mark"], line)
        self.assertEqual((status["ok"], status["mode"], status["knows_table"], status["policy"], status["table"]),
                         (True, "records", vault.EGRESS_TABLE, None, None))
        self.assertEqual(set(status["lookup"]), {"tcp", "udp"})
        self.assertEqual((status["callers"], status["resets"]), ({}, {}))
        self.assertNotIn("open_families", status)           # only root's step can try a family (egress_rules)
        rows = self.gate.control_answer(1100, {"op": "counts"})["rows"]
        self.assertEqual([(r["uid"], r["host"], r["conns"]) for r in rows], [(2001, "api.example.com", 1)])
        self.assertEqual(self.gate.control_answer(1100, {"op": "counts"})["rows"], [])

    def test_the_state_counts_the_callers_by_the_way_that_named_them_and_the_resets_by_their_reason(self):
        """The fleet reads with them how a server's connections got their names, and why the gate reset some. Each
        connection that is counted as reset is reset."""
        ends = types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 40001), setsockopt=lambda *a: None,
                                     getsockname=lambda: ("127.0.0.1", 878), close=lambda: None)
        ended = []

        def connect(mark=0, exact=None, table=None, port=8080, room=True, up=None, original=None, dns=False):
            ends.getsockopt = lambda *a: mark
            with patch.object(vault, "egress_original", original or (lambda conn, six: ("127.0.0.1", port))), \
                    patch.object(vault, "egress_tcp_uid", lambda peer, dest: exact), \
                    patch.object(self.gate, "local_client", lambda conn, peer, dest: table), \
                    patch.object(self.gate, "is_agent", lambda uid: uid == 2001), \
                    patch.object(vault, "EGRESS_PER_USER", 1 if room else 0), \
                    patch.object(self.gate, "dial", lambda port, **kw: up), \
                    patch.object(vault, "egress_reset", ended.append), \
                    patch.object(self.gate, "relay", lambda *a, **kw: None):
                self.gate.stream_dns(ends, False) if dns else self.gate.outbound(ends, False, True)

        def gone(conn, six):
            raise OSError("no such connection")
        site = types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 8080), close=lambda: None)

        class Held(dict):                                             # many handlers count at one moment
            def __setitem__(counts, word, number):
                self.assertTrue(self.gate.lock.locked(), f"{word}: counted without the gate's lock")
                super().__setitem__(word, number)
        self.gate.callers, self.gate.resets = Held(), Held()
        words = os.path.join(self.state, "features")
        Path(words).write_text("caller_mark\n")
        for case in ({"mark": 2001, "up": site}, {"exact": 2001, "up": site}, {"table": 2001, "up": site},
                     {}, {"exact": 1300}, {"mark": 2001, "port": 879}, {"mark": 2001, "room": False}, {"mark": 2001},
                     {"original": gone}, {"dns": True, "table": 2001}, {"dns": True, "original": gone},
                     {"dns": True, "mark": 2001, "room": False}):
            before = sum(self.gate.resets.values()), len(ended)
            with patch.object(vault, "EGRESS_FEATURES", words):
                connect(**case)
            self.assertEqual(sum(self.gate.resets.values()) - before[0], len(ended) - before[1], case)

        # a connection that comes when each of the gate's threads has one
        def one_connection():
            self.gate.ending = bool(taken)
            taken.append(True)
            if self.gate.ending:
                raise socket.timeout
            return ends, None
        taken, ends.settimeout = [], lambda seconds: None
        self.gate.socks["local4"] = types.SimpleNamespace(settimeout=lambda seconds: None, accept=one_connection)
        with patch.object(self.gate, "start_held", lambda target, *args: False), \
                patch.object(vault, "egress_reset", ended.append):
            self.gate.accept("local4", "local", False)
        with patch.object(vault, "EGRESS_LOADED", os.path.join(self.state, "none")):
            status = self.gate.control_answer(1100, {"op": "status"})
        self.assertEqual(status["callers"], {"mark": 5, "lookup": 1, "table": 1})
        self.assertEqual(status["resets"], {"no caller": 2, "no agent": 1, "own port": 1, "too many": 2, "no answer": 1,
                                            "gone": 2, "no room": 1})
        self.assertEqual(ended, [ends] * 10)
        for name in ("callers", "resets"):                            # a copy of each: the handlers go on to count
            self.assertIsNot(status[name], getattr(self.gate, name), name)

    def test_another_user_gets_nothing_and_only_the_gates_own_user_merges(self):
        self.assertEqual(self.gate.control_answer(2001, {"op": "counts"})["ok"], False)
        self.assertEqual(self.gate.control_answer(1100, {"op": "merge", "rows": []})["ok"], False)
        row = {"uid": 2001, "host": "example.org", "port": 80, "verdict": "pass", "how": "host", "cls": "public",
               "dns": 0, "conns": 1, "up": 1, "down": 2, "first": 1.0, "last": 2.0}
        self.assertEqual(self.gate.control_answer(os.getuid(), {"op": "merge", "rows": [row]}), {"ok": True})
        self.assertEqual(len(self.gate.counts.take()), 1)

    def test_one_agent_user_has_its_own_limits_of_connections_and_questions(self):
        with patch.object(vault, "EGRESS_PER_USER", 2):
            flows = [self.gate.begin_flow(2001, []) for _ in range(3)]
            self.assertEqual([f is not None for f in flows], [True, True, False])
            self.assertIsNotNone(self.gate.begin_flow(2002, []))         # another agent user is not held by it
            self.gate.end(flows[0])
            self.assertIsNotNone(self.gate.begin_flow(2001, []))
        question = dns_message("a.example.com")
        with patch.object(vault, "EGRESS_DNS_PER_USER", 2), patch.object(vault, "egress_udp_uid", lambda peer: 2001), \
                patch.object(vault.Egress, "is_agent", lambda self, uid: True):
            took = [self.gate.asked(question, ("127.0.0.1", 5353)) for _ in range(3)]
            self.assertEqual([t is not None for t in took], [True, True, False])
            self.gate.done_asking(2001)
            self.assertIsNotNone(self.gate.asked(question, ("127.0.0.1", 5353)))

    def test_a_gate_that_gives_way_takes_no_merge(self):
        self.gate.ending = True
        self.assertEqual(self.gate.control_answer(os.getuid(), {"op": "merge", "rows": []})["ok"], False)

    def test_a_line_that_does_not_come_whole_in_time_is_none(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(b'{"op": ')                       # and no more, and no end of line
        t0 = time.monotonic()
        self.assertEqual(vault.egress_line(b, 65536, 0.5), "")
        self.assertLess(time.monotonic() - t0, 2)
        a.sendall(b'"status"}\n')
        self.assertEqual(vault.egress_line(b, 65536, 1), '"status"}\n')

    def test_the_policy_of_this_step_and_no_other(self):
        good = {"version": 1, "mode": "records"}
        self.assertEqual(self.gate.control_answer(1100, {"op": "policy", "policy": good}), {"ok": True})
        for bad in ({"version": 2, "mode": "records"}, {"version": 1, "mode": "lists"}, None):
            self.assertFalse(self.gate.control_answer(1100, {"op": "policy", "policy": bad})["ok"])
        self.assertEqual(self.gate.control_answer(1100, {"op": "status"})["policy"], good)
        again = vault.Egress(self.gate.conf, socks={}, state=self.state)
        self.assertEqual(again.policy, good)                # the last policy, kept in the gate's own folder

    def test_the_word_starts_a_new_program_once_and_a_failed_one_waits(self):
        started = []
        self.gate.spawn = lambda program, socks: started.append(program) or "exit 1"
        with patch.object(vault.Egress, "installed_program", lambda self: "b" * 64):
            self.gate.control_answer(1100, {"op": "status"})
            for _ in range(50):
                if not self.gate.trying and started:
                    break
                time.sleep(0.02)
            for _ in range(4):
                self.gate.control_answer(1100, {"op": "status"})
            time.sleep(0.1)
        self.assertEqual(started, ["b" * 64])               # the next try only after 4 words
        self.assertEqual(self.gate.failed[:2], ("b" * 64, 1))
        # a program that took over and then ended three times in the last hour with no stop asked for (the
        # launcher's count, from the unit's ExecStopPost) gets no hand-over then: the safe copy that serves keeps
        # serving, and an hour later the program gets its turn again
        crashes, now = os.path.join(self.state, "crashes"), 50000.0      # seconds since boot
        # c ended three times in the last hour; b three times, two hours ago, which no longer counts
        Path(crashes).write_text("".join(f"{x * 64} {at:.0f}\n" for x, at in (("c", now - 60), ("c", now - 30),
                                                                             ("c", now - 5), ("b", now - 7200),
                                                                             ("b", now - 7100), ("b", now - 7000))))
        self.gate.failed, started[:] = None, []
        with patch.object(vault, "EGRESS_CRASHES", crashes), patch.object(vault, "egress_uptime", lambda: now):
            with patch.object(vault.Egress, "installed_program", lambda self: "c" * 64):
                self.gate.control_answer(1100, {"op": "status"})
            with patch.object(vault.Egress, "installed_program", lambda self: "b" * 64):
                self.gate.control_answer(1100, {"op": "status"})
                for _ in range(50):
                    if not self.gate.trying and started:
                        break
                    time.sleep(0.02)
        self.assertEqual(started, ["b" * 64])


class StoredPolicy(unittest.TestCase):
    """A gate does not serve in the place of a policy that a later program stored: the launcher's fallback to the safe
    copy of an earlier root step would otherwise drop that policy's refusals (a review of 17 November 2026)."""

    def test_a_program_does_not_take_a_later_programs_policy(self):
        state = tempfile.mkdtemp(prefix="egress-policy-")
        self.addCleanup(shutil.rmtree, state, True)
        self.assertTrue(vault.egress_policy_taken(state))                    # none stored yet
        for text, taken in (('{"version": 1, "mode": "records"}', True), ("{not json", True),
                            ('{"version": 2, "mode": "lists"}', False), ('{"version": 1, "mode": "lists"}', False)):
            Path(state, "policy.json").write_text(text)
            self.assertIs(vault.egress_policy_taken(state), taken, text)


class Texts(unittest.TestCase):
    """The root-owned texts: the table, its loads, the units, the launcher, the drop-ins and the D-Bus policy."""
    CONF = {"user": "founderizer-egress", "service_user": "fleet", "swap_user": "founderizer-swap",
            "group": "fleet-agents", "hub": "100.64.0.1", "hub_ports": [8765, 9418]}

    def setUp(self):
        folder = tempfile.mkdtemp(prefix="egress-why-")     # no test here reads this machine's rules or writes its /run
        self.addCleanup(shutil.rmtree, folder, True)
        self.why, self.read_clash = os.path.join(folder, "why"), vault.egress_caller_clash
        for name, value in (("egress_caller_clash", lambda run: None), ("EGRESS_CALLER_WHY", self.why)):
            patcher = patch.object(vault, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_table_names_its_version_and_refuses_what_it_does_not_send_to_the_gate(self):
        text = vault.egress_table()
        self.assertEqual(vault.egress_rules_version(text), vault.EGRESS_TABLE)
        for line in ("meta skuid @agents jump agent_nat", "meta skuid @agents jump agent_out",
                     "meta skuid @relays jump relay_out", "meta l4proto { udp, tcp } th dport 53 redirect to :880",
                     "fib daddr type local meta l4proto tcp redirect to :878", "meta l4proto tcp redirect to :877",
                     "ip daddr 127.0.0.1 tcp dport 879 accept", "ct state established accept",
                     "ct state new meta l4proto tcp update @new_rate { meta skuid limit rate over 200/second burst "
                     "2000 packets } reject with tcp reset",
                     "ct status dnat ip daddr 127.0.0.1 udp dport 880 update @dns_rate { meta skuid limit rate over "
                     "200/second burst 2000 packets } drop",
                     "reject with icmpx admin-prohibited", "type nat hook output priority -101; policy accept;",
                     'comment "founderizer-egress 1"',
                     # an agent's own browser keeps the agent's UID, which the browsers' table reads; another agent's
                     # connection to that port goes through the gate, which records it
                     "set browser { type uid . inet_service; }",
                     "ip daddr 127.0.0.1 meta skuid . tcp dport @browser return",
                     "ip6 daddr ::1 meta skuid . tcp dport @browser return",
                     "ip daddr 127.0.0.1 meta skuid . tcp dport @screen return",
                     "ip daddr 127.0.0.1 meta skuid . tcp dport @browser accept",
                     "ip6 daddr ::1 meta skuid . tcp dport @browser accept",
                     "ip daddr 127.0.0.1 meta skuid . tcp dport @screen accept",
                     # a sub-uid of an agent in a user namespace of its own meets a refusal, not no rule at all
                     "set subagents { type uid; flags interval; }", "meta skuid @subagents jump sub_out"):
            self.assertIn(line, text)
        sub = text[text.index("chain sub_out"):text.index("chain relay_out")].split("\n")
        self.assertEqual(sub[1:5], ["    ct state established accept", "    meta l4proto tcp reject with tcp reset",
                                    "    reject with icmpx admin-prohibited", "  }"])
        # the browser's ports go direct before any redirect of a local connection to the gate
        self.assertLess(text.index("tcp dport @browser return"), text.index("redirect to :878"))
        # A packet that no user's socket makes (the kernel's own) meets no rule of a user: no "!=" test of a set,
        # which would not match it and would send it on to a refusal. The one such test is the step ports' guard,
        # whose own verdict is the drop: a packet whose socket the kernel cannot name does not match it, and passes
        self.assertEqual([line.strip() for line in text.split("\n") if "!= @" in line], [vault.EGRESS_STEP_GUARD])
        # A TCP connection to another Tailscale machine goes direct, because Tailscale's own rule drops each answer of
        # the gate from its IPv4 range (19 November 2026: no agent reached the door): after the redirect of DNS, so
        # that each question still reaches the gate's resolver; only by Tailscale's interface, so that this
        # machine's own address keeps the gate's local port and a cloud's own service in that range keeps the gate;
        # never to tailscaled's own address; and the kernel lets it through. Tailscale has no such rule for its IPv6
        # range, which stays with the gate.
        nat = text[text.index("chain agent_nat"):text.index("chain filter_out")]
        out = text[text.index("chain agent_out"):text.index("chain sub_out")]
        direct = 'ip daddr 100.64.0.0/10 ip daddr != 100.100.100.100 oifname "tailscale0" meta l4proto tcp'
        self.assertIn(f"{direct} return", nat)
        self.assertIn(f"{direct} accept", out)
        self.assertEqual((nat.count("100.64.0.0/10"), out.count("100.64.0.0/10")), (1, 1))
        self.assertLess(nat.index("th dport 53 redirect"), nat.index(direct))
        self.assertLess(nat.index(direct), nat.index("redirect to :877"))
        self.assertLess(out.index(direct), out.index("meta l4proto tcp reject with tcp reset"))
        self.assertNotIn("fd7a:115c:a1e0", text)
        # The kernel itself sends the IGMP report of a group that an agent's program joins (Chrome's mDNS responder
        # did on eth0 in the Door's live proof of the Linux browser), from no socket, so no rule of a user meets it:
        # the drop is the first rule of the output hook's filter chain, before each jump to a user's rules, for IPv4
        # only. MLD stays: IPv6's neighbour discovery announces its groups with it.
        rules = [line.strip() for line in text[text.index("chain filter_out"):text.index("chain agent_out")].split("\n")
                 if line.strip() and not line.strip().startswith("#")]
        self.assertEqual(rules[1:3], ["type filter hook output priority 0; policy accept;",
                                      "meta nfproto ipv4 meta l4proto igmp drop"])
        self.assertEqual(text.count("igmp"), 1)
        self.assertNotIn("icmpv6", text)
        # An agent's own step port goes direct on 127.0.0.1 only, where its proxy listens (never ::1, where another
        # user could listen beside it); and for every user, before each jump, a packet from a step port on the
        # loopback interface whose socket is not that port's agent's is dropped (Door's reading, 29 November 2026: a
        # listener of another user there got the agent's direct connection with no record)
        # the exact text that the browsers' table copies: only the exact ports that an agent reaches direct (the set
        # guarded), so no other local service and no hub's port meets it (the readers of round 3, 29 November 2026)
        self.assertEqual(rules[3:5], ['oifname "lo" tcp sport @guarded meta skuid . tcp sport != @step meta skuid . '
                                      'tcp sport != @browser meta skuid . tcp sport != @screen drop',
                                      'oifname "lo" tcp sport @guarded tcp flags & (syn | ack) == syn | ack jump '
                                      'port_synack'])
        for line in ("set screen { type uid . inet_service; }", "set guarded { type inet_service; }"):
            self.assertIn(line, text)
        self.assertNotIn("9500-9599", text)
        # ... also a SYN-ACK whose socket the kernel cannot name (a SYN cookie of a listener with a backlog of 0), of a
        # step, DevTools or screen port: only the port's agent's goes on, so no other listener opens a connection
        synack = text[text.index("chain port_synack"):text.index("chain agent_out")].split("\n")
        self.assertEqual(synack[1:6], ["    meta skuid . tcp sport @step return",
                                       "    meta skuid . tcp sport @browser return",
                                       "    meta skuid . tcp sport @screen return", "    drop", "  }"])
        import ports                            # the ranges that a new hub's port never takes, named once
        self.assertEqual(vault.EGRESS_PORT_RANGES, ports.BROWSER_PORT_RANGES)
        self.assertIn("set step { type uid . inet_service; }", text)
        self.assertEqual([line.strip() for line in text.split("\n") if "@step" in line and "sport" not in line],
                         ["ip daddr 127.0.0.1 meta skuid . tcp dport @step return",
                          "ip daddr 127.0.0.1 meta skuid . tcp dport @step accept"])
        self.assertLess(nat.index("@step return"), nat.index("redirect to :878"))
        self.assertLess(out.index("@step accept"), out.index("meta l4proto tcp reject with tcp reset"))
        self.assertEqual(vault.egress_features(text), ["step_guard", "caller_mark"])
        # after the jump to agent_out, its `ct state established accept` would take a squatter's SYN-ACK first: the
        # word then says no guard
        late = text.replace(f"    {vault.EGRESS_STEP_SYNACK}\n", "").replace(
            "    meta skuid @agents jump agent_out\n",
            f"    meta skuid @agents jump agent_out\n    {vault.EGRESS_STEP_SYNACK}\n")
        self.assertEqual((late.count(vault.EGRESS_STEP_SYNACK), vault.egress_features(late)), (1, ["caller_mark"]))
        # ... and so would an accept, a return or a goto before them; and two copies of one rule are no two rules
        for before in ("ct state established accept", "tcp dport 22 return", "meta skuid 0 goto agent_out"):
            ended = text.replace(f"    {vault.EGRESS_STEP_GUARD}\n", f"    {before}\n    {vault.EGRESS_STEP_GUARD}\n")
            self.assertEqual(vault.egress_features(ended), ["caller_mark"], before)
        doubled = text.replace(f"    {vault.EGRESS_STEP_SYNACK}\n", f"    {vault.EGRESS_STEP_GUARD}\n")
        self.assertEqual(vault.egress_features(doubled), ["caller_mark"])

    def test_the_table_writes_the_caller_on_each_packet_of_a_connection_to_the_gate(self):
        """First in agent_out: a new connection can pass as an open flow, and the mark of a SYN cookie's connection
        comes from its ACK. Always written, so no mark of a program's own comes through; and no verdict, so the limit of
        new connections and the refusals hold as before (the fleet's security review, 24 December 2026)."""
        text = vault.egress_table()
        lines = [line.strip() for line in text.split("\n")]
        jumps = ["ct status dnat ip daddr 127.0.0.1 tcp dport { 877, 878, 880 } jump agent_mark",
                 "ct status dnat ip6 daddr ::1 tcp dport { 877, 878, 880 } jump agent_mark"]
        at = lines.index("chain agent_out {")
        self.assertEqual(lines[at + 1:at + 3], jumps)
        at = lines.index("chain agent_mark {")
        self.assertEqual(lines[at + 1:at + 4], ["meta mark set 0", "meta mark set meta skuid map @marks", "}"])
        self.assertIn("map marks { type uid : mark; }", lines)
        self.assertEqual((text.count("meta mark set"), text.count("jump agent_mark")), (2, 2))
        # the word that the gate asks for: only a text with all of it, above the open flows
        first = "".join(f"    {line}\n" for line in jumps)
        for other in (text.replace(first, ""), text.replace(jumps[1], ""), text.replace("meta mark set 0\n", "\n"),
                      text.replace("meta skuid map @marks", "meta skuid"), text.replace(first, "").replace(
                          "  chain agent_out {\n", f"  chain agent_out {{\n    ct state established accept\n{first}"),
                      text.replace(" jump agent_mark", " counter comment \"agent_mark\"", 1)):
            self.assertEqual((other == text, vault.egress_features(other)), (False, ["step_guard"]))

    def test_a_load_is_the_whole_table_with_the_elements_of_its_sets(self):
        folder = tempfile.mkdtemp(prefix="egress-elements-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.addCleanup(os.umask, os.umask(0o022))      # root's files are 644: no other user can change them
        ports, subuid = os.path.join(folder, "ports"), os.path.join(folder, "subuid")
        # the browsers' ports: each agent user's own DevTools port; a line of another form, or with no new line
        # yet, is left out, and the others stay
        Path(ports).write_text("fleet-ana 9301 5911\nfleet-vault 9302 5912\nfleet-bo 9303 5913 later\n"
                               "fleet-bo 9304 5914\nfleet-cy 9305")
        Path(subuid).write_text("fleet-ana:100000:65536\n2002:165536:65536\nfleet-cy:231072:65536\n"
                                "fleet-ana:300000:10\nfleet-bo:1000:100\nfleet-ana:0:3\nfleet-bo:4294967000:9999\n")
        uids = {"fleet-ana": 2001, "fleet-bo": 2002, "fleet-vault": 999}
        with patch.object(vault, "EGRESS_BROWSER", ports), patch.object(vault, "EGRESS_SUBUID", subuid), \
                patch.object(vault, "egress_browser_uid", {"fleet-ana": 3001, "fleet-bo": 3002}.get), \
                patch.object(vault, "egress_uid_of", uids.get), patch.object(vault, "EGRESS_OWNER", os.getuid()), \
                patch.object(vault, "EGRESS_KEPT_CONF", os.path.join(folder, "ports.json")), \
                patch.object(vault.pwd, "getpwuid", lambda uid: types.SimpleNamespace(
                    pw_name={2001: "fleet-ana", 2002: "fleet-bo", 3001: "fleet-browser-ana",
                             3002: "fleet-browser-bo"}[uid])), \
                patch.object(vault.pwd, "getpwall", lambda: [types.SimpleNamespace(pw_uid=u) for u in (0, 1050, 2001,
                                                                                                     2002)]):
            elements = vault.egress_elements(dict(self.CONF), agents=[2001, 2002])
            # each agent's range goes whole into @subagents, root's UID 0 alone left out: a range that holds a host
            # daemon's UID (1050) holds the daemon too, so no `newuidmap <pid> 0 1050 1` of the agent gets out; and the
            # offending agent UIDs (2001, 2002) move out of @agents and into @subagents (sub_out blocks them too)
            self.assertEqual(elements["agents"], [])
            self.assertEqual(elements["subagents"], ["1-2", "1000-1099", "2001-2002", "100000-231071",
                                                     "300000-300009", "4294967000-4294967294"])
            held = []                           # ... and the step flags EgressSubuidOverlap fail-closed
            vault.egress_subids([2001, 2002], held=held)
            self.assertEqual(held, ["EgressSubuidOverlap: the sub-uids 1000-1099 of fleet-bo hold the UID of a user "
                                    "of this machine (1050), holding fleet-bo (2002) in sub_out fail-closed",
                                    "EgressSubuidOverlap: the sub-uids 0-2 of fleet-ana hold the UID of a user "
                                    "of this machine (0), holding fleet-ana (2001) in sub_out fail-closed"])
            with self.assertRaises(vault.EgressSubuidOverlap):
                vault.egress_subids([2001, 2002], strict=True)
            # when only fleet-bo (2002) overlaps a host UID, healthy 2001 stays in @agents while 2002 is held in sub_out
            subuid_clash = os.path.join(folder, "subuid-clash")
            Path(subuid_clash).write_text("fleet-ana:100000:65536\nfleet-bo:1000:100\n")
            with patch.object(vault, "EGRESS_SUBUID", subuid_clash):
                clashed = vault.egress_elements(dict(self.CONF), agents=[2001, 2002])
                self.assertEqual(clashed["agents"], ["2001"])               # overlapped 2002 moves into sub_out
                self.assertEqual(clashed["subagents"], ["1000-1099", "2002", "100000-165535"])
            # cross-agent subuid overlap fails closed for both colliding agents
            subuid_sibling = os.path.join(folder, "subuid-sibling")
            Path(subuid_sibling).write_text("fleet-ana:100000:65536\nfleet-bo:150000:65536\n")
            with self.assertRaisesRegex(vault.EgressSubuidOverlap, "overlap 100000-165535 of fleet-ana"):
                vault.egress_subids([2001, 2002], path=subuid_sibling, strict=True)
            subjects = [2001, 2002, 3001, 3002]
            Path(subuid).write_text("fleet-ana:100000:65536\n2002:165536:65536\nfleet-browser-ana:231072:65536\n")
            elements = vault.egress_elements(dict(self.CONF), agents=subjects)
            self.assertEqual(elements["agents"], ["2001", "2002", "3001", "3002"])
            self.assertEqual(elements["browser"], ["3001 . 9301", "3002 . 9304"])
            self.assertEqual(elements["subagents"], ["100000-296607"])
            # the port of an agent's browser step goes into the set step, and a user that is no agent user gets none
            # (egress_step_ports holds the rule of the step lines); each row gives its DevTools port to the set
            # browser and its screen port to the set screen; the guarded ports are exactly those of the three sets
            Path(ports).write_text("fleet-ana 9301 5911\nfleet-bo 9304 5914\nfleet-ana step 9501\nfleet-cy step 9502\n")
            both = {"browser": ["3001 . 9301", "3002 . 9304"], "screen": ["3001 . 5911", "3002 . 5914"],
                    "step": ["2001 . 9501"]}
            self.assertEqual(vault.egress_browser_ports(subjects), both)
            elements = vault.egress_elements(dict(self.CONF), agents=subjects)
            self.assertEqual((elements["step"], elements["screen"], elements["guarded"]),
                             (["2001 . 9501"], ["3001 . 5911", "3002 . 5914"],
                              ["5911", "5914", "9301", "9304", "9501"]))
            # ports.py's ports.json there and refused (no user names): the step's proxy keeps ports.py's defaults, so
            # its lines differ from the gate's by the hub's port 9550 (ana 9550 and bo 9551 for the proxy, ana 9551 for
            # a gate that kept 9550): the gate passes no step port, and the DevTools ports stay
            Path(folder, "ports.json").write_text('{"ports": 1, "hub_port": 9550}')
            Path(ports).write_text("fleet-ana 9301 5911\nfleet-bo 9304 5914\nfleet-ana step 9550\nfleet-ana step 9551\n"
                                   "fleet-bo step 9551\n")
            self.assertEqual(vault.egress_browser_ports(subjects), dict(both, step=[]))
            self.assertEqual(vault.egress_elements(dict(self.CONF), agents=subjects)["guarded"],
                             ["5911", "5914", "9301", "9304"])
            # a hub whose port is in a browsers' range goes on answering its local clients: a port that ports.py keeps
            # is never guarded, and a row on it gives no pair, as a step line on it is void, so no port goes direct
            # with no guard (a hub on 9350 that is down: another agent's listener there would take ana's connection)
            Path(folder, "ports.json").write_text('{"ports": 1, "hub": "fleet", "git": "fleet", "gate": "founderizer-'
                                                  'connect", "hub_port": 9350}')
            os.chmod(folder, 0o755)
            Path(ports).write_text("fleet-ana 9350 5911\nfleet-bo 9304 5914\nfleet-bo step 9551\n")
            elements = vault.egress_elements(dict(self.CONF), agents=subjects)
            self.assertEqual((elements["browser"], elements["screen"], elements["guarded"]),
                             (["3002 . 9304"], ["3002 . 5914"], ["5914", "9304", "9551"]))
            # rows that name one port or one user twice give no pair at all, as lifecycle.browser_ports refuses such a
            # file: bo's pair of ana's DevTools port would pass bo's listener there
            for rows in ("fleet-ana 9301 5911\nfleet-bo 9301 5912\n", "fleet-ana 9301 5911\nfleet-ana 9302 5912\n",
                         "fleet-ana 9301 5911\nfleet-bo 9302 5911\n"):
                Path(ports).write_text(rows + "fleet-bo step 9552\n")
                self.assertEqual(vault.egress_browser_ports(subjects), {"browser": [], "screen": [], "step": []},
                                 rows)
            Path(ports).write_text("fleet-ana 9301 5911\nfleet-bo 9304 5914\nfleet-ana step 9550\nfleet-ana step 9551\n"
                                   "fleet-bo step 9551\n")
            os.unlink(os.path.join(folder, "ports.json"))
            self.assertEqual(vault.egress_browser_ports(subjects)["step"], ["2001 . 9550", "2002 . 9551"])
            # a line that is no UTF-8 is left out alone; the step's proxy reads the file as ASCII, so no step port
            Path(ports).write_bytes(b"fleet-ana 9301 5911\nfleet-\xff 9303 5913\nfleet-bo 9304 5914\n"
                                    b"fleet-ana step 9501\n")
            self.assertEqual(vault.egress_browser_ports(subjects), dict(both, step=[]))
            # only a regular file of root's that no other user can change: another names no port, and a FIFO does not
            # hold the step
            none = {"browser": [], "screen": [], "step": []}
            os.chmod(ports, 0o664)
            self.assertEqual(vault.egress_browser_ports(subjects), none)
            os.chmod(ports, 0o644)
            with patch.object(vault, "EGRESS_OWNER", os.getuid() + 1):
                self.assertEqual(vault.egress_browser_ports(subjects), none)
            os.symlink(ports, ports + ".link")
            os.mkfifo(ports + ".fifo")
            for other in (ports + ".link", ports + ".fifo"):
                self.assertEqual(vault.egress_browser_ports(subjects, path=other), none, other)
            os.unlink(ports)
            self.assertEqual(vault.egress_elements(dict(self.CONF), agents=subjects)["browser"], [])
            with patch.object(vault, "_egress_subid_facts", lambda agents, retired: ([], [], {3001})), \
                    patch.object(vault, "egress_browser_ports", lambda agents, **kw: {}):
                far = vault.egress_elements(dict(self.CONF), agents=[2001, 3001, 65535, 65536, 0x40000 + 1])
            # a number past 65535 could look like another program's mark (Tailscale's): its connections get none; and an
            # agent whose sub-uids are another's is in no rule of its own
            self.assertEqual((far["agents"], far["marks"]), (["2001", "65535", "65536", "262145"],
                                                             ["2001 : 2001", "65535 : 65535"]))
        self.assertEqual(elements["agents"], ["2001", "2002", "3001", "3002"])
        self.assertEqual(elements["direct4"], ["100.64.0.1 . 8765", "100.64.0.1 . 9418"])
        text = vault.egress_load_text("TABLE\n", elements)
        self.assertTrue(text.startswith("TABLE\n"))
        self.assertNotIn("flush set", text)         # the whole table each time: no refresh of an interval set
        self.assertIn("add element inet founderizer_egress agents { 2001, 2002, 3001, 3002 }\n", text)
        self.assertIn("egress marks { 2001 : 2001, 2002 : 2002, 3001 : 3001, 3002 : 3002 }\n", text)
        self.assertNotIn(" relays ", text)          # a set with no element gets no line

    def test_root_s_step_gives_an_agent_whose_sub_uids_hold_a_host_uid_a_range_of_its_own(self):
        """R06: an agent user's sub-uids that hold a host daemon's UID (1050) put that daemon into sub_out with the
        agent (each range goes whole into @subagents). Root's step repairs /etc/subuid and /etc/subgid before its
        table, so the daemon keeps its reach and the agent its own range; a line by UID is its user's, and the lines
        of other users stay, also those after the first MiB of a large file. Where the step cannot (no lock), nothing
        changes and the range stays whole. Believable bugs: a repair from a part of the file cuts every line after
        it, and a file that cannot be read is an empty table."""
        folder = tempfile.mkdtemp(prefix="egress-heal-")
        self.addCleanup(shutil.rmtree, folder, True)
        subuid, subgid, lock, record = (os.path.join(folder, name) for name in ("subuid", "subgid", "lock", "retired"))
        many = "".join(f"other{n}:{5000000 + n * 10}:10\n" for n in range(70000))      # more than 1 MiB of lines
        self.assertGreater(len(many), 1 << 20)
        Path(subuid).write_text("lxd:100000:65536\nfleet-ana:165536:65536\n2002:1000:100\n" + many)
        Path(subgid).write_text("2002:1000:100\nfleet-ana:165536:65536\n")
        people = {u: types.SimpleNamespace(pw_uid=u, pw_gid=u, pw_name=name)
                  for u, name in ((0, "root"), (1050, "daemon"), (2001, "fleet-ana"), (2002, "fleet-bo"))}
        logged = []
        with patch.object(vault.pwd, "getpwuid", lambda uid: people[uid]), \
                patch.object(vault.pwd, "getpwall", lambda: list(people.values())), \
                patch.object(vault, "log", logged.append), \
                patch.object(vault.grp, "getgrall", lambda: [types.SimpleNamespace(gr_gid=1999)]):
            held = []
            self.assertEqual(vault.egress_subids([2001, 2002], path=subuid, held=held),
                             ["1000-1099", "2002", "165536-231071"])
            self.assertEqual(len(held), 1)
            self.assertEqual(vault.egress_subids_heal([2001, 2002], subuid=subuid, subgid=subgid, record=record,
                                                      lock=os.path.join(folder, "none", "lock")), [])
            self.assertIn("2002:1000:100\n", Path(subuid).read_text())
            self.assertEqual(vault.egress_subids_heal([2001, 2002], subuid=subuid, subgid=subgid, lock=lock,
                                                      record=record, proc=os.path.join(folder, "no-proc"),
                                                      run=lambda argv: None, kill=lambda pid, sig: None),
                             [subuid, subgid])
            self.assertEqual(Path(subuid).read_text(),
                             "lxd:100000:65536\nfleet-ana:165536:65536\nfleet-bo:231072:65536\n" + many)
            self.assertEqual(Path(subgid).read_text(), "fleet-bo:100000:65536\nfleet-ana:165536:65536\n")
            self.assertFalse([name for name in os.listdir(folder) if name.endswith((".lock", ".fleet-new"))])
            held = []
            self.assertEqual(vault.egress_subids([2001, 2002], path=subuid, held=held), ["165536-296607"])
            self.assertEqual(held, [])
            self.assertEqual(vault.egress_subids_heal([2001, 2002], subuid=subuid, subgid=subgid, lock=lock,
                                                      record=record, proc=os.path.join(folder, "no-proc")), [])
            # a file that cannot be read whole is never an empty table: the table step keeps the kernel's
            with self.assertRaises(OSError):
                vault._egress_subid_facts([2001, 2002], path=folder)
            # AUD-11b: leading-zero numeric UID owner, non-ASCII digit owner, and non-agent subuid overlap
            sub_edge = os.path.join(folder, "subuid_edge")
            subgid_edge = os.path.join(folder, "subgid_edge")
            rec_edge = os.path.join(folder, "retired_edge")
            lock_edge = os.path.join(folder, "lock_edge")
            Path(sub_edge).write_text("lxd:100000:65536\nfleet-ana:100000:65536\n02002:100000:65536\n²:300000:100\n")
            Path(subgid_edge).write_text("02002:100000:65536\n")
            spans_e, issues_e, ov_e = vault._egress_subid_facts([2001, 2002], path=sub_edge)
            self.assertEqual(ov_e, {2001, 2002})
            self.assertTrue(any("lxd" in msg for msg in issues_e), issues_e)
            self.assertIn("100000-165535", spans_e)
            # End-to-end healing must also recognize and move leading-zero numeric UID owner 02002 and fleet-ana
            self.assertEqual(vault.subid_ranges(Path(sub_edge).read_text().splitlines(), "fleet-bo",
                                                {"2002": "fleet-bo"}), [(100000, 165535)])
            self.assertEqual(vault.egress_subids_heal([2001, 2002], subuid=sub_edge, subgid=subgid_edge,
                                                      lock=lock_edge, record=rec_edge,
                                                      proc=os.path.join(folder, "no-proc"),
                                                      run=lambda argv: None, kill=lambda pid, sig: None),
                             [sub_edge, subgid_edge])
            healed_lines = Path(sub_edge).read_text().splitlines()
            self.assertTrue(any(l.startswith("fleet-ana:") and not l.endswith(":100000:65536") for l in healed_lines),
                            healed_lines)
            self.assertTrue(any(l.startswith("fleet-bo:") and not l.endswith(":100000:65536") for l in healed_lines),
                            healed_lines)
            self.assertFalse(any(l.startswith("02002:") for l in healed_lines), healed_lines)
            _, issues_after, ov_after = vault._egress_subid_facts([2001, 2002], path=sub_edge)
            self.assertEqual((issues_after, ov_after), ([], set()))
            held = []
            self.assertEqual(vault.egress_subids([2001, 2002], path=folder, held=held), [])
            self.assertTrue(held and held[0].startswith("EgressSubuidUnread"), held)
        self.assertEqual(len(logged), 2)
        self.assertIn("the sub-uids of fleet-bo held a UID of this machine", logged[0])
        # hubsetup.py's repair runs the same functions from their source, with the record's path written out there
        self.assertEqual(inspect.signature(vault.subid_files_repaired).parameters["record"].default,
                         vault.EGRESS_SUBID_RETIRED)

    def test_a_move_loads_both_ranges_before_the_files_ends_only_agents_that_lost_one_and_starts_them_again(self):
        """R06: a uid_map cannot change once written, so a user namespace that an agent made before root's step moved
        its sub-uids keeps the UIDs of the old range (1001 here), and one that a file descriptor holds has no process
        that /proc shows. Root's step writes the old and the new range into its record, with the boot's id, and loads
        the table with both before /etc/subuid changes (a load that says no changes no file). It ends the processes
        of each agent that lost a range, and of each namespace of it that maps the old or the new range, and starts
        its user manager again when it lingers, so its helper runs again; an agent whose sub-gids alone moved keeps
        its processes. The table keeps both ranges until the next boot, and the step's log line names each user of
        the server that is no agent and whose UID is in a range that left, which stays refused until then. A start of
        the user manager does not wait (at boot it would wait for the rules unit itself). Believable bugs: the new
        range is in /etc/subuid before the table holds it (filter_out's policy is accept, so a namespace made in
        between sends with no rule), the old range leaves the table when no process shows it, a moved agent stays
        offline, and a host service loses its connections until a reboot with no word of why."""
        folder = tempfile.mkdtemp(prefix="egress-retired-")
        self.addCleanup(shutil.rmtree, folder, True)
        subuid, subgid, lock, record, proc, linger = (os.path.join(folder, name) for name in (
            "subuid", "subgid", "lock", "retired", "proc", "linger"))
        old_subuid = "fleet-ana:100000:65536\nfleet-bo:1000:100\nfleet-cy:130000:65536\n"
        Path(subuid).write_text(old_subuid)
        Path(subgid).write_text("fleet-ana:5000:100\n")
        os.makedirs(os.path.join(proc, "self", "ns"))
        os.symlink("user:[4026531837]", os.path.join(proc, "self", "ns", "user"))
        os.makedirs(os.path.join(proc, "sys", "kernel", "random"))
        boot = os.path.join(proc, "sys", "kernel", "random", "boot_id")
        first_boot = "0b4f3c6e-1d2a-4f5b-8c7d-9e0f1a2b3c4d"
        Path(boot).write_text(first_boot + "\n")
        os.makedirs(linger)
        Path(linger, "fleet-ana").write_text("")
        Path(linger, "fleet-bo").write_text("")         # fleet-cy does not linger

        def process(pid, uid, space, uid_map):
            os.makedirs(os.path.join(proc, str(pid), "ns"))
            Path(proc, str(pid), "status").write_text(f"Name:\tsh\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            Path(proc, str(pid), "uid_map").write_text(uid_map)
            os.symlink(space, os.path.join(proc, str(pid), "ns", "user"))
        process(41, 1001, "user:[4026532001]", "         1       1001         98\n")     # bo's old namespace
        process(42, 1050, "user:[4026531837]", "         0          0 4294967295\n")    # the daemon, at home
        process(43, 2002, "user:[4026531837]", "         0          0 4294967295\n")    # bo's own shell
        process(44, 231072, "user:[4026532002]", "         0     231072      65536\n")  # bo's, of its new range
        process(45, 100000, "user:[4026532003]", "         0     100000      65536\n")  # ana's, which stays
        owners = {"41": 2002, "44": 2002, "45": 2001}
        people = {u: types.SimpleNamespace(pw_uid=u, pw_gid=u, pw_name=name)
                  for u, name in ((0, "root"), (1050, "daemon"), (2001, "fleet-ana"), (2002, "fleet-bo"),
                                  (2003, "fleet-cy"))}
        ran, killed, logged, loads = [], [], [], []

        def load(spans, answer=True):
            loads.append((Path(subuid).read_text(), Path(subgid).read_text(), Path(record).read_text(), spans))
            return answer
        moved = ["fleet-bo:1000:100", "fleet-cy:130000:65536", "fleet-bo:231072:65536", "fleet-cy:165536:65536"]
        with patch.object(vault.pwd, "getpwuid", lambda uid: people[uid]), \
                patch.object(vault.pwd, "getpwall", lambda: list(people.values())), \
                patch.object(vault, "log", logged.append), patch.object(vault, "EGRESS_SUBUID", subuid), \
                patch.object(vault, "EGRESS_SUBID_RETIRED", record), patch.object(vault, "EGRESS_PROC", proc), \
                patch.object(vault, "EGRESS_BROWSER", os.path.join(folder, "ports")), \
                patch.object(vault, "EGRESS_KEPT_CONF", os.path.join(folder, "ports.json")), \
                patch.object(vault, "egress_uid_of", lambda name: None), \
                patch.object(vault.grp, "getgrall", lambda: [types.SimpleNamespace(gr_gid=1999)]):
            def heal(answer=True):
                return vault.egress_subids_heal(
                    [2001, 2002, 2003], subuid=subuid, subgid=subgid, lock=lock, linger=linger, run=ran.append,
                    kill=lambda pid, sig: killed.append((pid, sig)), owner=lambda path: owners.get(path.split("/")[-3]),
                    load=lambda spans: load(spans, answer))
            # a table that does not take the ranges: no file changes, and no process ends
            self.assertEqual(heal(answer=False), [])
            self.assertEqual((Path(subuid).read_text(), Path(subgid).read_text(), ran, killed),
                             (old_subuid, "fleet-ana:5000:100\n", [], []))
            self.assertIn("stay as they are until the next step", logged[-1])
            # the table loads with the old and the new ranges, from the record, before /etc/subuid has the new ones
            self.assertEqual(heal(), [subuid, subgid])
            self.assertEqual(loads[-1], (old_subuid, "fleet-ana:5000:100\n",
                                         "".join(f"{line}:{first_boot}\n" for line in moved),
                                         [(1000, 1099), (130000, 195535), (165536, 231071), (231072, 296607)]))
            self.assertEqual(Path(subuid).read_text(),
                             "fleet-ana:100000:65536\nfleet-bo:231072:65536\nfleet-cy:165536:65536\n")
            self.assertEqual(Path(subgid).read_text(), "fleet-ana:100000:65536\n")
            self.assertEqual(Path(record).read_text(), "".join(f"{line}:{first_boot}\n" for line in moved))
            # bo and cy lost a range: their processes end, and those of bo's namespaces of its old and new range; ana
            # moved in /etc/subgid alone and keeps hers; bo's manager starts again (cy does not linger)
            self.assertEqual(ran, [["loginctl", "terminate-user", "fleet-bo"], ["pkill", "-KILL", "-u", "fleet-bo"],
                                   ["loginctl", "terminate-user", "fleet-cy"], ["pkill", "-KILL", "-u", "fleet-cy"],
                                   ["loginctl", "enable-linger", "fleet-bo"],
                                   ["systemctl", "--no-block", "start", "user@2002.service"]])
            self.assertEqual(killed, [(41, vault.signal.SIGKILL), (44, vault.signal.SIGKILL)])
            self.assertIn("the user manager of fleet-bo started again", logged[-1])
            # the daemon's UID is in bo's old range, which the table keeps in sub_out: the journal names it
            self.assertIn("; daemon (1050), no agent but a user of this machine in a range that left, can open no new "
                          "connection until the next boot", logged[-1])
            elements = vault.egress_elements(dict(self.CONF), agents=[2001, 2002, 2003])
            self.assertEqual((elements["agents"], elements["subagents"]),
                             (["2001", "2002", "2003"], ["1000-1099", "100000-296607"]))
            # no process shows the old range any more (a descriptor can still hold its namespace): it stays until the
            # next boot
            shutil.rmtree(os.path.join(proc, "41"))
            self.assertEqual(heal(), [])
            self.assertEqual(vault.egress_subids_retired(),
                             [(1000, 1099), (130000, 195535), (231072, 296607), (165536, 231071)])
            Path(boot).write_text("5c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f\n")
            self.assertEqual(heal(), [])
            self.assertEqual((Path(record).read_text(), vault.egress_subids_retired()), ("", []))
            self.assertEqual(vault.egress_elements(dict(self.CONF), agents=[2001, 2002, 2003])["subagents"],
                             ["100000-296607"])
            # a boot whose id cannot be read drops no line
            Path(record).write_text(f"fleet-bo:1000:100:{first_boot}\n")
            with patch.object(vault, "EGRESS_PROC", os.path.join(folder, "no-proc")):
                heal()
                self.assertEqual(vault.egress_subids_retired(), [(1000, 1099)])
            # and a record that cannot be read is no table: the step keeps the kernel's
            os.unlink(record)
            os.mkdir(record)
            with self.assertRaises(OSError):
                vault.egress_elements(dict(self.CONF), agents=[2001, 2002, 2003])
            # a range that left with root's UID, the agents' own and the daemon's in it: the line names the daemon
            # alone (root's UID is never in sub_out, and an agent's own UID is in @agents)
            os.rmdir(record)
            Path(subuid).write_text("fleet-ana:100000:65536\nfleet-bo:231072:65536\nfleet-cy:0:65536\n")
            self.assertEqual(heal(), [subuid])
            self.assertIn("; daemon (1050), no agent but a user of this machine in a range that left", logged[-1])
            for name in ("root (0)", "fleet-ana (2001)", "fleet-bo (2002)", "fleet-cy (2003)"):
                self.assertNotIn(name, logged[-1])

    def test_a_new_range_is_none_that_the_record_holds_for_another_agent(self):
        """R06: a namespace of an agent that moved can still map its old range until the next boot, so a new agent's
        range holds none of the record's ranges of another agent, nor of another agent's line that leaves the file;
        a kept range stays where it is (the record moves no agent a second time), and an agent may get its own old
        range again. useradd's own pick for a user that it made in this run (the lowest free gap) is checked as a new
        range is, and moves; an agent that was there before keeps the same line. Believable bugs: the allocator reads
        the file's lines only, or keeps useradd's pick on a range of the record, and two agents share host UIDs; or
        it checks a kept range too, and an agent with running processes moves a second time."""
        self.assertEqual(vault.subid_repaired(["fleet-ana:100000:65536"], {"fleet-ana", "fleet-new"}, {0},
                                              held=[("fleet-old", 165536, 231071)]),
                         ["fleet-ana:100000:65536", "fleet-new:231072:65536"])
        self.assertEqual(vault.subid_repaired(["fleet-ana:100000:65536"], {"fleet-ana", "fleet-new"}, {0},
                                              held=[("fleet-new", 165536, 231071), ("fleet-old", 100000, 100099)]),
                         ["fleet-ana:100000:65536", "fleet-new:165536:65536"])
        self.assertEqual(vault.subid_repaired(["fleet-old:130000:65536"], {"fleet-old", "fleet-new"}, {0}),
                         ["fleet-old:100000:65536", "fleet-new:231072:65536"])
        # the install: useradd picks the lowest free gap, here fleet-x's old 165536, which the record holds for this
        # boot. The line of a user that this run made moves past that span, with no process to end (a stale lingering
        # of the name starts nothing); the same line of an agent that was there before stays; and a record line of an
        # earlier boot holds nothing
        root = os.path.realpath(tempfile.mkdtemp(prefix="egress-new-user-"))     # macOS: /private/var, not /var
        self.addCleanup(shutil.rmtree, root, True)
        etc, proc, linger = (os.path.join(root, *part) for part in (["etc"], ["proc"],
                                                                    ["var", "lib", "systemd", "linger"]))
        for path in (os.path.join(proc, "sys", "kernel", "random"), os.path.join(root, "run"), etc, linger):
            os.makedirs(path)
        subuid, passwd, group = (os.path.join(etc, name) for name in ("subuid", "passwd", "group"))
        Path(passwd).write_text("root:x:0:0::/root:/bin/sh\nfleet-ana:x:2001:2001::/home/fleet-ana:/bin/bash\n"
                                "fleet-x:x:2002:2002::/home/fleet-x:/bin/bash\n"
                                "fleet-new:x:2003:2003::/home/fleet-new:/bin/bash\n")
        Path(group).write_text("fleet-agents:x:1999:fleet-ana,fleet-x,fleet-new\n")
        boot, earlier = "0b4f3c6e-1d2a-4f5b-8c7d-9e0f1a2b3c4d", "5c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
        Path(proc, "sys", "kernel", "random", "boot_id").write_text(boot + "\n")
        Path(linger, "fleet-new").write_text("")
        useradd = "fleet-ana:100000:65536\nfleet-x:231072:65536\nfleet-new:165536:65536\n"
        ran = []
        for written, made, first in ((boot, True, 296608), (boot, False, 165536), (earlier, True, 165536)):
            Path(subuid).write_text(useradd)
            Path(etc, ".fleet-subid-retired").write_text(f"fleet-x:165536:65536:{written}\n")
            changed = hubsetup.repair_subids("fleet-new", subuid_path=subuid, subgid_path=None, passwd_path=passwd,
                                             group_path=group, proc=proc, linger=linger, run=ran.append,
                                             kill=lambda pid, sig: None, load=lambda spans: True, made=made)
            self.assertEqual((changed, Path(subuid).read_text()),
                             ([subuid] if first == 296608 else [], useradd.replace(":165536:", f":{first}:")),
                             (written, made))
        self.assertEqual(ran, [])
        # the program that user_script runs as root hears it from its third argument, which the script gives only
        # when useradd ran (test_agent_users)
        script = hubsetup._SUBID_REPAIR_PY
        for part in ('"/etc/', '"/proc"', '"/run/', '"/var/'):
            script = script.replace(part, '"' + root + part[1:])
            self.assertNotIn(part, script)
        for more, first in ((["made"], 296608), ([], 165536)):
            Path(subuid).write_text(useradd)
            Path(etc, ".fleet-subid-retired").write_text(f"fleet-x:165536:65536:{boot}\n")
            subprocess.run([sys.executable, "-I", "-c", script, "fleet-new", "fleet-agents", *more], check=True,
                           capture_output=True)
            self.assertEqual(Path(subuid).read_text(), useradd.replace(":165536:", f":{first}:"), more)

    def test_the_installs_repair_puts_the_moved_ranges_into_the_table_before_a_file_changes(self):
        """R06: hubsetup.py's repair runs as root under the rules step's lock, outside vault.py's table step, so it
        adds the moved ranges to @subagents itself: only the parts that no element holds (an interval set takes no
        element that overlaps one of its own), and it says yes only when the set then holds each range. With no
        table, a yes only while the gate does not run. Believable bugs: a new range that the set does not hold yet,
        an add of an overlapping element that nft refuses, and a gate with no table taken as a machine with no
        egress."""
        sets = {"elem": [{"range": [1000, 1099]}, 2002, {"elem": {"val": {"range": ["100000", "231071"]}}}]}
        calls = []

        def run(argv, table=True, gate=3, takes=True):
            calls.append(argv)
            if argv[1:3] == ["-j", "list"]:
                return (0, json.dumps({"nftables": [{"metainfo": {}}, {"set": sets}]})) if table else (1, "")
            if argv[1] == "add" and takes:
                sets["elem"].append({"range": [int(x) for x in argv[-1].strip("{ }").split("-")]})
                return 0, ""
            return (gate, "") if argv[0] == "systemctl" else (1, "")
        spans = [(1000, 1099), (165536, 231071), (231072, 296607)]
        self.assertTrue(vault.subid_table_add(spans, run))
        self.assertEqual([argv for argv in calls if argv[1] == "add"],
                         [["/usr/sbin/nft", "add", "element", "inet", "founderizer_egress", "subagents",
                           "{ 231072-296607 }"]])
        calls.clear()
        self.assertTrue(vault.subid_table_add(spans, run))
        self.assertFalse([argv for argv in calls if argv[1] == "add"])
        self.assertFalse(vault.subid_table_add([(296608, 362143)], lambda argv: run(argv, takes=False)))
        self.assertTrue(vault.subid_table_add(spans, lambda argv: run(argv, table=False)))
        self.assertFalse(vault.subid_table_add(spans, lambda argv: run(argv, table=False, gate=0)))
        self.assertFalse(vault.subid_table_add(spans, lambda argv: run(argv, table=False, gate=None)))

    def test_the_gate_passes_direct_the_step_ports_that_the_steps_proxy_listens_on(self):
        """The gate's set step and the step's proxy (lifecycle.browser_step_ports) take the same step lines of
        /etc/fleet-browser/ports: a port that only the proxy took leaves the step with no network, and one that only the
        gate took passes an agent direct to a port where no proxy of its own listens, or to another agent's proxy
        (Linux browser's B5, 29 November 2026). The proxy's half of each case runs only where the proxy's reader is on
        this branch: until both changes are on main, only the gate's half runs."""
        try:
            import lifecycle
            proxy = getattr(lifecycle, "browser_step_ports", None)
        except ImportError:
            proxy = None
        rows = "fleet-ana 9301 5911\nfleet-bo 9304 5914\n"
        kept = {9550, 9418, 8767}                   # a hub on port 9550 of this machine
        # 90 rows, each screen port of 5910 to 5999 once; 100 rows need a screen port twice, so the rule of 99 rows
        # at most never refuses a file alone
        screens = [port for port in range(5910, 6000) if port not in (5911, 5914)]
        many = "".join(f"fleet-a{i} {9310 + i} {screen}\n" for i, screen in enumerate(screens))
        more = "".join(f"fleet-b{i} {port} 5910\n" for i, port in enumerate((9300, 9302, 9303, 9305, 9306, 9307, 9308,
                                                                           9309, 9398, 9399)))
        for steps, want in (
                ("fleet-ana step 9501\nfleet-ana step 9502\n", {"fleet-ana": 9501}),         # a doubled user
                ("fleet-ana step 9501\nfleet-bo step 9501\n", {"fleet-ana": 9501}),          # a doubled port
                # a voided line marks neither its user nor its port (the security reader's example)
                ("fleet-ana step 9500\nfleet-ana step 9501\nfleet-bo step 9501\n",
                 {"fleet-ana": 9500, "fleet-bo": 9501}),
                # outside 9500 to 9599
                ("fleet-ana step 9600\nfleet-ana step 9499\nfleet-ana step 9502\n", {"fleet-ana": 9502}),
                ("fleet-vault step 9503\nfleet-bo step 9503\n", {"fleet-bo": 9503}),         # the broker
                ("ubuntu step 9504\nfleet-Bo step 9505\nfleet-b\u00f6 step 9505\nfleet-bo step 9504\n",
                 {"fleet-bo": 9504}),                                                       # no agent's name
                ("fleet-ana step 9301\nfleet-bo step 5914\n", {}),                          # a row's port
                ("fleet-ana step 9550\nfleet-ana step 9551\n", {"fleet-ana": 9551}),         # a kept port
                ("fleet-ana step\nfleet-ana step 9506 now\nfleet-ana step 9506\n", {"fleet-ana": 9506}),   # three words
                (many + "fleet-ana step 9507\n", {"fleet-ana": 9507}),                       # 90 rows
                # not of the contract: no step port (the rows stay with the gate, as before the step lines)
                ("fleet-ana step 9501\nfleet-cy 93 5913\n", {}), ("fleet-ana step 9501", {}),
                ("fleet-cy 9301 5913\nfleet-ana step 9501\n", {}),                          # a doubled row's port
                ("fleet-ana 9302 5912\nfleet-ana step 9501\n", {}),                         # a doubled row's user
                ("fleet-vault 9302 5912\nfleet-ana step 9501\n", {}),                       # a row of the broker
                (many + more + "fleet-ana step 9507\n", {}),                                 # 100 rows
                ("fleet-ana step 9501\n# caf\u00e9\n", {})):
            self.assertEqual(vault.egress_step_ports(rows + steps, kept), want, steps)
            if proxy:
                self.assertEqual(proxy(rows + steps, kept), want, steps)
        # The ports that ports.py keeps here, as ports.config reads them for the proxy: its defaults with no
        # ports.json, and the hub's own port of one that ports.config takes. A ports.json that is there and that
        # ports.config refuses, or that the proxy, as the agent's user, cannot read, gives the proxy the defaults: the
        # gate then passes no step port (None), never one by another list than the proxy's
        folder = tempfile.mkdtemp(prefix="egress-kept-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.addCleanup(os.umask, os.umask(0o022))
        os.chmod(folder, 0o755)
        conf = os.path.join(folder, "ports.json")
        users = '"hub": "fleet", "git": "fleet", "gate": "founderizer-connect"'
        with patch.object(vault, "EGRESS_OWNER", os.getuid()):
            self.assertEqual(vault.egress_kept_ports(conf), {8765, 9418, 8767})               # no ports.json
            for text, want in (('{"ports": 1, %s, "hub_port": 9550}' % users, {9550, 9418, 8767}),
                               ('{"ports": 1, %s}' % users, {8765, 9418, 8767}),
                               ('{"ports": 1, "hub_port": 9550}', None), ('{"ports": 2, %s}' % users, None),
                               ('{"ports": 1, %s, "hub_port": "9550"}' % users, None),
                               ('{"ports": 1, %s, "hub_port": 9418}' % users, None),
                               ('{"ports": 1, %s, "hub_port": 1024}' % users, None),
                               ('{"ports": 1, %s, "hub_port": true}' % users, None),
                               ('{"ports": 1, "hub": "Fleet", "git": "fleet", "gate": "x"}', None), ("{", None)):
                Path(conf).write_text(text)
                self.assertEqual(vault.egress_kept_ports(conf), want, text)
            Path(conf).write_text('{"ports": 1, %s, "hub_port": 9550}' % users)
            for mode, folder_mode in ((0o664, 0o755), (0o640, 0o755), (0o644, 0o700)):
                os.chmod(conf, mode)
                os.chmod(folder, folder_mode)
                self.assertIsNone(vault.egress_kept_ports(conf), (oct(mode), oct(folder_mode)))
            os.chmod(conf, 0o644)
            os.chmod(folder, 0o755)
            os.symlink(conf, conf + ".link")
            self.assertIsNone(vault.egress_kept_ports(conf + ".link"))
        self.assertIsNone(vault.egress_kept_ports(conf))                     # not root's
        # the ports that the guarded set leaves out: with a refused ports.json, the defaults and its hub_port, which
        # is taken only from a file of root's
        self.assertEqual(vault.egress_kept_reading(conf), (None, {8765, 9418, 8767}))
        with patch.object(vault, "EGRESS_OWNER", os.getuid()):
            Path(conf).write_text('{"ports": 1, "hub_port": 9550}')
            self.assertEqual(vault.egress_kept_reading(conf), (None, {8765, 9418, 8767, 9550}))

    def test_the_units_and_the_launcher(self):
        files = vault.egress_files('{"egress": 1}\n')
        unit = files["/etc/systemd/system/fleet-egress.service"][0]
        step = ("+/usr/bin/python3 -I /usr/local/lib/founderizer-egress/vault.py egress-rules --config "
                "/etc/founderizer-egress/egress.json --table")
        for line in ("User=founderizer-egress", "ExecStart=/usr/local/lib/founderizer-egress/launch",
                     "NotifyAccess=all", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "Restart=always",
                     "StartLimitIntervalSec=0", "Before=systemd-user-sessions.service cron.service"):
            self.assertIn(line, unit)
        # the gate's unit never takes the table away: it stays while the gate does not run, as a gap with no table
        # would let an agent open a connection that it keeps after the gate is back (a review of 17 November 2026);
        # each end of the gate goes through the launcher, which counts one that nobody asked for
        self.assertNotIn("egress-rules", unit)
        self.assertIn("\nExecStopPost=/usr/local/lib/founderizer-egress/launch --stopped\n", unit)
        # and the step every 5 minutes, after a flush that no unit saw
        timer = files["/etc/systemd/system/fleet-egress-rules.timer"][0]
        for line in ("OnUnitInactiveSec=5min", "Unit=fleet-egress-rules.service", "WantedBy=timers.target"):
            self.assertIn(line, timer)
        rules = files["/etc/systemd/system/fleet-egress-rules.service"][0]
        self.assertIn("ExecStart=/usr/bin/python3 -I /usr/local/lib/founderizer-egress/vault.py egress-rules", rules)
        self.assertIn("\nStartLimitIntervalSec=0\n", rules)     # five units start it: no limit stops the path units
        # after systemd-sysctl, so that a file of sysctl.d at boot does not take the step ports out of the reserved
        # ports after the step put them in (egress_reserve)
        self.assertIn("\nAfter=local-fs.target systemd-sysctl.service\n", rules)
        # and before the network, the users' sessions and cron. It waits for nothing else: not for sysinit.target (a
        # default dependency), which waits for the network where cloud-init runs before it (Ubuntu 24.04)
        self.assertIn("\nDefaultDependencies=no\n", rules)
        self.assertIn("\nBefore=network-pre.target shutdown.target systemd-user-sessions.service cron.service\n", rules)
        self.assertEqual(rules.count("After="), 1)
        # one path unit for each file that the step reads: one unit's event of a file that is not there sets all of
        # its watches up again and loses their waiting events (proved under systemd 255, 17 November 2026)
        # ports.py's ports.json too: its hub's port is a port that no step line may name (egress_kept_ports)
        for name, watched in (("fleet-egress-rules", "/etc/group"), ("fleet-egress-subuid", "/etc/subuid"),
                              ("fleet-egress-browser", "/etc/fleet-browser/ports"),
                              ("fleet-egress-ports", "/etc/founderizer-ports/ports.json")):
            text = files[f"/etc/systemd/system/{name}.path"][0]
            self.assertEqual([x for x in text.splitlines() if x.startswith("PathChanged=")],
                             [f"PathChanged={watched}"], name)
            self.assertIn("\nUnit=fleet-egress-rules.service\n", text)
        # each unit that starts the step comes before it by systemd's own order, so none of them waits for
        # sysinit.target either: systemd left out a job of that circle at each boot, by chance the step or its timer
        starters = {name: text for name, (text, _) in files.items() if "\nUnit=fleet-egress-rules.service\n" in text}
        self.assertEqual(len(starters), 5)
        for name, text in starters.items():
            self.assertIn("\nDefaultDependencies=no\nBefore=shutdown.target\nConflicts=shutdown.target\n\n", text, name)
            self.assertNotIn("After=", text, name)
        # nftables.service flushes every table at its start, its reload and its stop: the gate's comes back after each
        nft = files["/etc/systemd/system/nftables.service.d/founderizer-egress.conf"][0]
        for key in ("ExecStartPost", "ExecReload", "ExecStopPost"):
            self.assertIn(f"\n{key}=-{step}\n", nft)
        # and after systemd-sysctl too: a machine that has the marks' setting on from a file of sysctl.d keeps it
        self.assertIn("\n[Unit]\nAfter=systemd-sysctl.service\n", nft)
        launch, mode = files[vault.EGRESS_LAUNCH]
        self.assertEqual(mode, 0o755)
        self.assertLess(launch.index(vault.INSTALLED), launch.index(vault.EGRESS_SAFE))
        # an end that nobody asked for counts against the program that ran; at 3 in the last hour, an earlier program
        self.assertIn('if [ "$SERVICE_RESULT" != "success" ] && [ -f /run/founderizer-egress/running ]', launch)
        self.assertIn('for most in 3 1000000; do\n    for program in "$installed" /usr/local/lib/founderizer-egress/'
                      'vault.py /usr/local/lib/founderizer-egress/before.py; do\n', launch)
        self.assertIn("since=$(($(cut -d. -f1 /proc/uptime) - 3600))", launch)    # since boot: no clock step moves it
        self.assertIn("'$1 == h && $2 > since'", launch)
        self.assertIn("> /run/founderizer-egress/running", launch)
        dropin = files["/etc/systemd/system/systemd-resolved.service.d/founderizer-egress.conf"][0]
        self.assertIn("ExecStartPre=-+/usr/bin/python3 -I /usr/local/lib/founderizer-egress/vault.py egress-close "
                      "--config /etc/founderizer-egress/egress.json resolved", dropin)
        self.assertIn("[Socket]\nExecStartPost=-/usr/bin/python3",
                      files["/etc/systemd/system/snapd.socket.d/founderizer-egress.conf"][0])

    @unittest.skipUnless(os.path.exists("/proc/uptime"), "the launcher is Linux's")
    def test_the_launcher_goes_back_one_program_for_each_that_stops_again_and_again(self):
        """The launcher itself, with three small programs. A bug here starts the same broken gate again and again after
        a release, also when the root step made that program the safe copy: every agent of the server is then cut."""
        folder = Path(tempfile.mkdtemp(prefix="egress-launch-"))
        self.addCleanup(shutil.rmtree, folder, True)
        places = {k: str(folder / k) for k in ("conf", "installed", "safe", "before", "running", "crashes")}
        launch = folder / "launch"
        launch.write_text(vault.EGRESS_LAUNCHER.format(most=3, hour=3600, **places))
        launch.chmod(0o755)

        def serves(stops=0, **programs):
            """The program that the launcher starts, after each of `stops` ends that nobody asked for."""
            (folder / "crashes").unlink(missing_ok=True)
            for name, text in programs.items():
                Path(places[name]).write_text(f"print({text!r})\n" if text != "broken" else "raise SystemExit(1)\n")
            said = []
            for _ in range(stops + 1):
                said.append(subprocess.run([launch], capture_output=True, text=True).stdout.split()[-1:])
                subprocess.run([launch, "--stopped"], env={"SERVICE_RESULT": "exit-code", "PATH": os.environ["PATH"]})
            return said[-1]
        self.assertEqual(serves(installed="new", safe="old", before="older"), ["new"])
        self.assertEqual(serves(installed="broken"), ["old"])                           # it fails its own check
        self.assertEqual(serves(3, installed="new"), ["old"])                           # it stops again and again
        self.assertEqual(serves(3, safe="new"), ["older"])                              # the safe copy is the same one
        self.assertEqual(serves(4, before="new"), ["new"])                              # no other is there: it goes on

    def test_the_kernels_socket_families_are_kept_from_loading_and_a_loaded_one_is_named(self):
        text = vault.egress_files("{}")[vault.EGRESS_MODPROBE][0]
        for module in ("rxrpc", "smc", "rds", "tipc"):
            self.assertIn(f"install {module} /bin/false\n", text)
        modules = tempfile.NamedTemporaryFile("w", delete=False)
        self.addCleanup(os.unlink, modules.name)
        modules.write("rxrpc 438272 0 - Live 0x0\nnf_tables 1 0 - Live 0x0\n")
        modules.close()

        class NoFamily:
            """The socket module of a kernel that makes no socket of these families: the families that the kernel of
            the host opens stay out of this answer (a Linux sandbox of 23 November 2026 named more of them), so the list
            alone names one."""
            def __getattr__(self, name):
                return getattr(socket, name)

            @staticmethod
            def socket(*args):
                raise OSError("the kernel of this test has no such family")
        with patch.object(vault, "socket", NoFamily()):
            self.assertEqual(vault.egress_open_families(modules.name), ["rxrpc"])
        dropin = vault.egress_files("{}")["/etc/systemd/system/docker.socket.d/founderizer-egress.conf"][0]
        self.assertIn("egress-close --config /etc/founderizer-egress/egress.json daemons", dropin)

    def test_the_rules_step_tries_each_family_itself_and_names_an_open_one(self):
        rules = tempfile.NamedTemporaryFile("w", delete=False, suffix=".nft")
        self.addCleanup(os.unlink, rules.name)
        rules.write(vault.egress_table(None))
        rules.close()
        ran = []

        def run(command):
            ran.append(command)
            return 0, "", ""
        modprobe = tempfile.NamedTemporaryFile("w", delete=False, suffix=".conf")
        self.addCleanup(os.unlink, modprobe.name)
        modprobe.write(vault.egress_files("{}")[vault.EGRESS_MODPROBE][0])
        modprobe.close()
        tried = []

        def families():
            tried.append(True)
            return ["tipc"]
        folder = tempfile.mkdtemp(prefix="egress-rules-")
        self.addCleanup(shutil.rmtree, folder, True)
        reserved = os.path.join(folder, "ip_local_reserved_ports")
        Path(reserved).write_text("8000-8010\n")
        accept = os.path.join(folder, "tcp_fwmark_accept")
        Path(accept).write_text("0\n")
        with patch.object(vault, "EGRESS_RULES", rules.name), patch.object(vault, "EGRESS_MODPROBE", modprobe.name), \
                patch.object(vault, "EGRESS_LOCK", os.path.join(folder, "lock")), \
                patch.object(vault, "EGRESS_LOADED", os.path.join(folder, "table")), \
                patch.object(vault, "EGRESS_FEATURES", os.path.join(folder, "features")), \
                patch.object(vault, "EGRESS_CALLER_ACCEPT", accept), \
                patch.object(vault, "EGRESS_CALLER_SET", os.path.join(folder, "mark")), \
                patch.object(vault, "EGRESS_RESERVED", reserved), \
                patch.object(vault, "egress_close", lambda conf: ([], [])), \
                patch.object(vault, "egress_daemons", lambda conf, agents=None: ([], [])), \
                patch.object(vault, "egress_open_families", lambda path="/proc/modules", tries=True:
                             ["tipc"] if tries else ["rxrpc"]):
            answer = vault.egress_rules(self.CONF, run=run, write=lambda *a: False, agents=[])
            self.assertTrue(answer["ok"])
            # a new D-Bus policy: the bus loads it, and the step does not wait: at a boot the bus can wait for it
            self.assertFalse(any("systemctl" in c for c in ran))
            self.assertTrue(vault.egress_rules(self.CONF, run=run, write=lambda *a: True, agents=[])["dbus"])
            self.assertEqual([c.split(" >")[0] for c in ran if "systemctl" in c],
                             ["systemctl --no-block reload dbus.service"])
            self.assertIn("the module rxrpc is out", answer["closed"])
            # the step ports join the reserved ports that are there (egress_reserve)
            self.assertIn("the step ports 9500-9599 are reserved: no connection gets one as its own port",
                          answer["closed"])
            self.assertEqual(Path(reserved).read_text(), "8000-8010,9500-9599\n")
            self.assertEqual(answer["unclosed"], ["the socket family tipc is open to the agents (built into this "
                                                  "kernel, or its module is in use)"])
            self.assertTrue(any(c.startswith("modprobe -r rxrpc") for c in ran))
            os.unlink(accept)                           # a machine that does not let the step put that setting on
            answer = vault.egress_rules(self.CONF, run=run, write=lambda *a: False, agents=[])
            self.assertEqual((answer["ok"], len(answer["unclosed"])), (True, 2))
            self.assertIn("looks for the caller among the sockets", " ".join(answer["unclosed"]))
            Path(accept).write_text("1\n")
            os.unlink(modprobe.name)                    # no file: no try, which would load the module it looks for
            answer = vault.egress_rules(self.CONF, run=run, write=lambda *a: False, agents=[], families=families)
            open(modprobe.name, "w").close()
        self.assertEqual(tried, [])
        self.assertEqual(len(answer["unclosed"]), 1)
        self.assertIn("is missing or changed", answer["unclosed"][0])

    def test_the_step_ports_join_the_reserved_ports_and_none_goes(self):
        """The kernel gives no connection a step port as its own port, also where the range of own ports was made
        wider, so the drop of another user's packet from a step port never meets a program's own connection (Linux
        browser's security reader, 29 November 2026). The kernel and a file of sysctl.d replace the whole list, so the
        step writes the list with the step ports added, and never takes out a range that is there."""
        folder = tempfile.mkdtemp(prefix="egress-reserved-")
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "ip_local_reserved_ports")
        for now, want, written in (("\n", ("added", None), "9500-9599\n"),
                                   ("8000-8010,9550\n", ("added", None), "8000-8010,9500-9599\n"),
                                   ("9400-9499,9600\n", ("added", None), "9400-9600\n"),
                                   ("9000-9700\n", ("there", None), "9000-9700\n"),
                                   ("9500-9549,9550-9599\n", ("there", None), "9500-9549,9550-9599\n")):
            Path(path).write_text(now)
            self.assertEqual((vault.egress_reserve(path), Path(path).read_text()), (want, written), now)
        self.assertEqual(vault.egress_reserve(os.path.join(folder, "none"))[0], "refused")

    def test_the_step_puts_the_setting_for_the_marks_on_after_the_table_and_off_again_with_it(self):
        """The table first: before it, a program's own mark would come to the gate. Then root's file, the setting, and
        only then the word on which the gate takes marks: a step that stops in between leaves a setting that `--egress
        off` puts back. A machine that had the setting on keeps it, a table with no marks and a load that fails leave it
        as it is, and the step says so when the machine does not let it. A clash turns the marks off, the word first."""
        folder = tempfile.mkdtemp(prefix="egress-marks-")
        self.addCleanup(shutil.rmtree, folder, True)
        rules, features, accept, put = (os.path.join(folder, n) for n in ("rules.nft", "features", "accept", "mark"))
        loads, seen, said, kernel = [], [], [], {"fail": False, "stays": None, "clash": None}
        write = vault.egress_write_root

        def word():
            return os.path.exists(features) and "caller_mark" in Path(features).read_text()

        def setting():
            return Path(accept).read_text() if os.path.exists(accept) else None

        def run(command):
            if command.startswith("/usr/sbin/nft -f -"):
                loads.append(command)
                seen.append(("load", setting(), word()))
                return (1, "", "Error") if kernel["fail"] else (0, "", "")
            if "nft" in command:
                return nft_lists(command, kernel["stays"])
            done = subprocess.run(["sh", "-c", command], capture_output=True, text=True)       # the way back, for real
            return done.returncode, done.stdout, done.stderr

        def noted(path, text, mode):
            if path in (put, features):
                seen.append((os.path.basename(path), setting(), word()))
            return write(path, text, mode)

        def step(text, now=None):
            """The step's answer with this rules file (None: no file), the setting after it (before it: `now`), and
            whether root's file says that the step put it on."""
            if now is not None:
                Path(accept).write_text(now)
            Path(rules).unlink(missing_ok=True) if text is None else Path(rules).write_text(text)
            with patch.object(vault, "EGRESS_RULES", rules), patch.object(vault, "EGRESS_FEATURES", features), \
                    patch.object(vault, "EGRESS_LOADED", os.path.join(folder, "table")), \
                    patch.object(vault, "EGRESS_LOCK", os.path.join(folder, "lock")), \
                    patch.object(vault, "EGRESS_CALLER_ACCEPT", accept), \
                    patch.object(vault, "EGRESS_CALLER_SET", put), \
                    patch.object(vault, "egress_write_root", noted), patch.object(vault, "log", said.append), \
                    patch.object(vault, "egress_caller_clash", lambda run: kernel["clash"]), \
                    patch.object(vault, "egress_subids_heal", lambda agents, load: None), \
                    patch.object(vault, "egress_uid_of", lambda name: None):
                answer = vault.egress_rules(self.CONF, run=run, agents=[2001], table_only=True)
            return answer, setting(), os.path.exists(put)
        text, loaded = vault.egress_table(None), {"ok": True, "table": "loaded", "caller_mark": "on"}
        before = text.replace(" jump agent_mark", " counter")          # a table of before the marks
        self.assertEqual(step(before, "0\n"), (dict(loaded, caller_mark="off: the rules file is of before the marks"),
                                               "0\n", False))
        self.assertEqual(sum("founderizer_egress marks {" in load for load in loads), 0)     # it has no such map
        kernel["fail"] = True
        self.assertEqual(step(text)[1:], ("0\n", False))
        kernel["fail"] = False
        seen.clear()
        self.assertEqual(step(text), (loaded, "1\n", True))
        self.assertEqual(seen, [("load", "0\n", False), ("mark", "0\n", False), ("features", "1\n", False)])
        self.assertIn("add element inet founderizer_egress marks { 2001 : 2001 }\n", loads[-1])
        said.clear()
        self.assertEqual(step(text), (loaded, "1\n", True))               # again, as every 5 minutes
        kernel["clash"], off = "routing rules mark 0x7", dict(loaded, caller_mark="off: routing rules mark 0x7")
        seen.clear()
        self.assertEqual((step(text), step(text)), ((off, "0\n", False),) * 2)
        self.assertEqual([*zip(*seen)], [("load", "features") * 2, ("1\n", "0\n", "0\n", "0\n"), (False,) * 4])
        self.assertNotIn("founderizer_egress marks {", loads[-1])
        self.assertEqual(Path(self.why).read_text(), "off: routing rules mark 0x7\n")
        self.assertEqual(step(text, "1\n"), (off, "1\n", False))         # the machine's own setting
        kernel["clash"] = None
        self.assertEqual((step(text, "0\n"), word()), ((loaded, "1\n", True), True))
        self.assertEqual(said, ["egress: the callers' marks are off: routing rules mark 0x7",
                                "egress: the callers' marks are on"])
        kernel["stays"] = 1                 # a table that did not go keeps it
        self.assertEqual(step(None), ({"ok": False, "reason": "the table did not go"}, "1\n", True))
        kernel["stays"] = None
        self.assertEqual(step(None), ({"ok": True, "table": "none"}, "0\n", False))
        self.assertFalse(os.path.exists(self.why))
        self.assertEqual(step(text, "1\n"), (loaded, "1\n", False))       # the machine's own setting
        self.assertEqual(step(None)[1:], ("1\n", False))
        os.unlink(accept)                   # a machine that does not let the step
        answer = step(text)[0]
        self.assertEqual((answer["ok"], len(answer["unclosed"]), answer["caller_mark"]),
                         (True, 1, "off: the kernel does not take the setting"))
        self.assertIn("looks for the caller among the sockets", answer["unclosed"][0])
        # root's `--egress off`: the table, then the setting, and the rules file last
        off = vault.egress_unload()
        self.assertLess(off.index("delete table inet founderizer_egress"), off.index(vault.egress_caller_back()))
        self.assertLess(off.index(vault.egress_caller_back()), off.index(f"rm -f {vault.EGRESS_RULES}"))

    # Tailscale's rules as the versions of nft print them, and as the old iptables does (measured on 24 December 2026)
    TAILSCALE = """table ip mangle {
\tchain PREROUTING {
\t\tct state related,established ct mark and 0xff0000 != 0x0 counter packets 0 meta mark set ct mark and 0xff0000
\t\tiifname "tailscale0" counter packets 0 bytes 0 meta mark set mark and 0xff00ffff xor 0x40000
\t\tmeta mark & 0x00ff0000 == 0x00040000 counter packets 0 bytes 0 xt target "MASQUERADE"
\t\tmark and 0xff0000 == 0x40000 counter packets 0 bytes 0 ct mark set mark and 0xff0000
\t\tct state established,related ct mark & 0x00ff0000 != 0x00000000 meta mark set ct mark & 0x00ff0000
\t\tct state new meta mark & 0x00ff0000 != 0x00000000 ct mark set meta mark & 0x00ff0000 comment "ts-connmark-save"
\t\tiifname "tailscale0" counter packets 0 bytes 0 meta mark set meta mark & 0xff04ffff | 0x00040000
"""
    OLD = "*mangle\n:x-mark - [0:0]\n" + "".join(f"-A x-mark {rule}\n" for rule in (
        "-m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000",
        "-i tailscale0 -j MARK --set-xmark 0x40000/0xff0000", "-m mark --mark 0x40000/0xff0000 -j ACCEPT"))

    def test_a_mark_that_is_not_tailscale_s_or_a_list_that_cannot_be_read_keeps_the_marks_off(self):
        """The lists come from stand-in programs in a folder, through root's real shell."""
        folder = tempfile.mkdtemp(prefix="egress-clash-")
        self.addCleanup(shutil.rmtree, folder, True)
        os.makedirs(os.path.join(folder, "net"))
        os.makedirs(os.path.join(folder, "sys/net/ipv6"))
        rule, asked = "5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n", os.path.join(folder, "asked")

        def clash(uptime="300.01 9.0", names="", most=1 << 20, **lists):
            # each list is a text, or a shell line after a !
            for name, text in (("uptime", uptime), ("net/ip_tables_names", names), ("net/ip6_tables_names", names),
                               ("asked", "")):
                Path(folder, name).write_text(text)
            for name, text in dict({"ip": rule, "ip-6": rule, "nft": self.TAILSCALE, "iptables-legacy-save": self.OLD,
                                    "ip6tables-legacy-save": self.OLD}, **lists).items():
                Path(folder, f"{name}.list").write_text(text)
                Path(folder, name).write_text(f'#!/bin/sh\necho "{name} $*" >>{asked}\n[ "$1" != -6 ] || exec ip-6\n' +
                                              (text[1:] if text[:1] == "!" else f"cat {folder}/{name}.list") + "\n")
                os.chmod(os.path.join(folder, name), 0o755)
            with patch.object(vault, "EGRESS_PROC", folder), patch.object(vault, "EGRESS_NFT", f"{folder}/nft"), \
                    patch.object(vault, "ROOT_PATH", f"{folder}:{vault.ROOT_PATH}"), \
                    patch.object(vault, "EGRESS_LIST_MOST", most), patch.object(vault, "EGRESS_LIST_SECONDS", 1):
                return self.read_clash(vault.root_shell)
        own = "table inet founderizer_egress {\n\tchain agent_mark {\n\t\tmeta mark set 0x00000000\n\t}\n}\n"
        said = '\t\tlog prefix "a mark" xt match "recent" accept comment "mark 0x7"\n'
        self.assertIsNone(clash(nft=own + self.TAILSCALE + said))
        self.assertEqual(Path(asked).read_text().split("\n")[:-1],       # and no old iptables at all
                         ["ip rule show", "nft list ruleset", "ip -6 rule show", "ip-6 "])
        self.assertIsNone(clash(names="mangle\n"))                       # it is asked for no table by name
        self.assertIn("\niptables-legacy-save \nip6tables-legacy-save \n", Path(asked).read_text())
        chain, masq = own + "table ip nat {\n\tchain KUBE-MARK-MASQ {\n\t\t", "nftables ip nat KUBE-MARK-MASQ"
        for want, lists in (
                ("routing rules mark 0xca6c", {"ip": rule + "98:\tnot from all fwmark 0xca6c lookup 51820\n"}),
                ("routing rules of IPv6 mark 0x200", {"ip-6": "99:\tfrom all fwmark 0x200/0xf00 lookup 100\n"}),
                (f"{masq} mark 0x4000", {"nft": chain + "meta mark set mark or 0x4000\n"}),
                (f"{masq} mark 0xff0000", {"nft": chain + "meta mark set ct mark and 0xff0000 or 0x7\n"}),
                (masq, {"nft": chain + "udp dport 53 queue to 3\n"}),
                (masq, {"nft": chain + 'counter xt target "SET"\n'}),
                (f"{masq} mark 0x7", {"nft": chain + 'comment "a"b" ct mark 0x7 comment "c"\n'}),
                (f"{masq} mark 0x7", {"nft": chain + 'comment "a\\"b" ct mark 0x7 comment "c\\"d"\n'}),
                ("nftables ip a" + "b" * 31 + " cd mark 0x7",             # plain characters, and a short name
                 {"nft": f"table ip a{'b' * 40} {{\n\tchain c`$\xe9d {{\n\t\tct mark 0x7\n"}),
                ("old iptables mangle x mark 0x7",
                 {"names": "mangle\n", "iptables-legacy-save": "*mangle\n-A x -j MARK --set-xmark 0x7/0xffffffff\n"}),
                ("nftables cannot be read", {"nft": "!echo 'XT target MARK not found' >&2"}),
                ("nftables cannot be read", {"nft": "!echo 'netlink: Error: unknown expression type' >&2"}),
                ("nftables cannot be read", {"nft": "!sleep 9"}),
                ("old ip6tables cannot be read", {"names": "mangle\n", "ip6tables-legacy-save": "!exit 1"}),
                ("just started, so other programs may still load their rules", {"uptime": "299.99 9.0"}),
                ("the kernel's files cannot be read (IndexError)", {"uptime": ""}),
                ("nftables cannot be read", {"nft": "x" * 99, "most": 99}), (None, {"nft": "x" * 98, "most": 99}),
                (None, {"nft": "!echo '# Warning: XT target MASQUERADE not found' >&2"})):
            with self.subTest(lists=lists):
                self.assertEqual(clash(**lists), want)

    def test_the_table_is_loaded_whole_whenever_root_s_rules_file_is_there(self):
        """Also while the gate does not run: the table stays, and an agent's DNS and TCP fail at once (the proposal's
        section 5.4; a review of 17 November 2026: a gap with no table lets an agent keep a tunnel open after the
        gate is back). The whole table each time; no rules file is no table. Root's file names the version that the
        kernel has, for the gate's state, and root's file of features the words of the text that it has (the step
        ports' guard: a writer of step lines writes one only where the kernel has it, and a table of version 1 with
        the guard is told from one without it only so). A change of what the step reads while it runs makes it run
        again."""
        folder = tempfile.mkdtemp(prefix="egress-table-")
        self.addCleanup(shutil.rmtree, folder, True)
        rules, loaded = os.path.join(folder, "rules.nft"), os.path.join(folder, "table")
        features, accept = os.path.join(folder, "features"), os.path.join(folder, "tcp_fwmark_accept")
        Path(accept).write_text("1\n")
        Path(rules).write_text(vault.egress_table(None))
        kernel = {"table": None, "fail": False}
        loads = []

        def run(command):
            if " list table" in command:
                return nft_lists(command, kernel["table"])
            if command.startswith("/usr/sbin/nft -f -"):
                loads.append(command)
                if kernel["fail"]:
                    return 1, "", "Error: Could not process rule"
                kernel["table"] = 1
            elif "delete table inet founderizer_egress" in command:
                kernel["table"] = None
            return 0, "", ""

        healed = []                         # the agents' sub-ids are repaired before each table (R06)

        def step():
            with patch.object(vault, "EGRESS_RULES", rules), patch.object(vault, "EGRESS_LOADED", loaded), \
                    patch.object(vault, "EGRESS_LOCK", os.path.join(folder, "lock")), \
                    patch.object(vault, "EGRESS_FEATURES", features), \
                    patch.object(vault, "EGRESS_CALLER_ACCEPT", accept), \
                    patch.object(vault, "egress_subids_heal",
                                 lambda agents, load: healed.append((list(agents), len(loads), callable(load)))), \
                    patch.object(vault, "egress_uid_of", lambda name: None):
                return vault.egress_rules(self.CONF, run=run, agents=[2001], table_only=True)
        self.assertEqual(step(), {"ok": True, "table": "loaded", "caller_mark": "on"})
        self.assertEqual(healed, [([2001], 0, True)])
        self.assertIn("table inet founderizer_egress {", loads[-1])
        self.assertEqual((Path(loaded).read_text(), Path(features).read_text()), ("1\n", "step_guard\ncaller_mark\n"))
        Path(rules).write_text(vault.egress_table(None).replace(vault.EGRESS_STEP_GUARD, ""))  # an older text
        step()                              # a text with no guard: a file without its word, the explicit no
        self.assertEqual((Path(loaded).read_text(), Path(features).read_text()), ("1\n", "caller_mark\n"))
        Path(rules).write_text(vault.egress_table(None))
        step()
        self.assertEqual(Path(features).read_text(), "step_guard\ncaller_mark\n")
        # a reload with the same words keeps the file as it is: the same inode, and never removed in between
        inode, gone = os.stat(features).st_ino, []
        unlink = os.unlink
        with patch.object(vault.os, "unlink", lambda path: (gone.append(path), unlink(path))):
            step()
        self.assertEqual((os.stat(features).st_ino, [p for p in gone if p == features]), (inode, []))
        # a text that lost the guard (a release that goes back): the old yes goes before the load, so a write that
        # fails after it leaves no file (cannot say), never the yes of a table that the kernel no longer has
        Path(rules).write_text(vault.egress_table(None).replace(vault.EGRESS_STEP_GUARD, ""))

        def fails(*a):
            raise OSError("no room")
        with patch.object(vault, "egress_write_root", fails):
            self.assertEqual(step(), {"ok": True, "table": "loaded", "caller_mark": "on"})
        self.assertFalse(os.path.exists(features))
        Path(rules).write_text(vault.egress_table(None))
        step()
        self.assertEqual(Path(features).read_text(), "step_guard\ncaller_mark\n")
        self.assertTrue(step()["ok"])       # whole again, with no flush of a set
        self.assertIn("table inet founderizer_egress {", loads[-1])
        kernel["fail"] = True               # a load that fails keeps the table that is there, and root's file
        answer = step()
        self.assertEqual((answer["ok"], kernel["table"], Path(loaded).read_text()), (False, 1, "1\n"))
        self.assertIn("Could not process rule", answer["reason"])
        kernel["table"] = None              # with no table there, root's files go
        self.assertEqual((step()["ok"], os.path.exists(loaded), os.path.exists(features)), (False, False, False))
        kernel["fail"] = False
        changes = iter(["a", "b", "b", "b"])      # what the step reads changed while it ran: once more
        loads.clear()
        with patch.object(vault, "egress_inputs", lambda: next(changes)):
            step()
        self.assertEqual(len(loads), 2)
        self.assertTrue(os.path.exists(features))
        os.unlink(rules)                    # before the root step's gate serves, and after "off"
        self.assertEqual(step(), {"ok": True, "table": "none"})
        self.assertEqual((kernel["table"], os.path.exists(loaded), os.path.exists(features)), (None, False, False))
        # root's off takes the table and both files under the step's lock; the root step reads the words
        self.assertIn(f"rm -f {vault.EGRESS_LOADED} {vault.EGRESS_FEATURES} {self.why}; ", vault.egress_unload())
        self.assertIn("echo efeatures=$(cat /run/founderizer-egress-features 2>/dev/null | paste -sd, -)\n",
                      vault.egress_reading())
        # the program that the gate runs and the installed one: the step follows a release only when both are the same
        self.assertIn("head -c 64 /run/founderizer-egress/running 2>/dev/null | tr -dc 0-9a-f)", vault.egress_reading())
        self.assertIn(vault.INSTALLED, vault.egress_reading().splitlines()[-1])

    def test_the_tables_version_is_read_from_the_real_answers_of_each_nft(self):
        """The bug it catches: on Ubuntu 22.04 and on Debian 12 the loaded table counted as not there, so the root step
        said "The gate's kernel rules are not loaded", and the gate could not be turned on."""
        for nft in NFT_JSON:
            with self.subTest(nft):
                self.assertEqual(vault.egress_loaded(lambda command: nft_lists(command, 1, nft)), 1)
                self.assertIsNone(vault.egress_loaded(lambda command: nft_lists(command, None, nft)))

    def test_the_tables_version_is_read_from_its_own_comment_and_from_no_other_line(self):
        """egress_loaded over what nft can answer. Bugs it catches: nft 1.0.2 and 1.0.6 give a table's comment in their
        text only, so a table read from their JSON counts as not there, and the gate cannot be turned on (Ubuntu 22.04
        and Debian 12); the comment of a set, a chain, a rule or an element, or a longer one, taken for the table's; and
        the part of a text that nft wrote before it failed, taken for the whole."""
        own, other = '\tcomment "founderizer-egress 7"\n', '\tcomment "another table"\n'
        inside = ('\tset agents {\n\t\ttype uid\n\t\tcomment "founderizer-egress 3"\n'
                  '\t\telements = { 2001 comment "founderizer-egress 4" }\n\t}\n\n\tchain out {\n'
                  '\t\tcomment "founderizer-egress 5"\n\t\tmeta skuid 2001 accept comment "founderizer-egress 6"\n\t}\n')
        for what, code, body, version in (
                ("its own comment", 0, own + inside, 7), ("after its flags", 0, "\tflags dormant\n" + own, 7),
                ("no comment of its own", 0, inside, None), ("another one", 0, other + inside, None),
                ("a longer one", 0, own.replace("7", "7 b"), None), ("no number", 0, own.replace("7", "x"), None),
                ("no table", 1, None, None), ("a text with an error", 1, own + inside, None),
                ("a listing that was ended", 124, None, None)):
            asked = []

            def run(command):
                asked.append(command)
                return code, body and f"table inet founderizer_egress {{\n{body}}}\n", ""
            with self.subTest(what):
                self.assertEqual(vault.egress_loaded(run), version)
                self.assertEqual(len(asked), 1)
                self.assertNotIn(" -j", asked[0])
                self.assertNotIn("||", asked[0])            # a shell that hides nft's exit code

    def test_the_dbus_policy_names_the_group_and_each_agent_user(self):
        with patch.object(vault.pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_name=f"fleet-a{uid}")):
            text = vault.egress_dbus(self.CONF, [1, 2])
        self.assertIn('<policy group="fleet-agents"><deny send_destination="org.freedesktop.resolve1"/></policy>',
                      text)
        self.assertIn('<policy user="fleet-a2"><deny send_destination="org.freedesktop.resolve1"/></policy>', text)

    def test_the_configuration_takes_the_hubs_address_and_no_name(self):
        text = vault.egress_conf_text({"hub": "http://100.64.0.1:8765", "worker_group": "fleet-agents"})
        conf = json.loads(text)
        self.assertEqual((conf["hub"], conf["hub_ports"], conf["service_user"]), ("100.64.0.1", [8765, 9418], "fleet"))
        with self.assertRaises(vault.ConfigureStop):
            vault.egress_conf_text({"hub": "http://hub.example.com:8765"})
        read = lambda path: text
        self.assertEqual(vault.egress_config("x", read=read)["hub"], "100.64.0.1")
        with self.assertRaises(vault.Refused):
            vault.egress_config("x", read=lambda path: text.replace('"egress": 1', '"egress": 9'))


class Acl(unittest.TestCase):
    """The closures' ACL entries as the kernel keeps them (acl(5)): the named group decides before others."""

    def test_an_entry_keeps_each_other_entrys_effect_through_the_mask(self):
        base = [(vault.ACL_USER_OBJ, 6, vault.ACL_NO_ID), (vault.ACL_GROUP_OBJ, 6, vault.ACL_NO_ID),
                (vault.ACL_OTHER, 6, vault.ACL_NO_ID)]
        out = sorted(vault.acl_with(base, 1000, 4))
        self.assertIn((vault.ACL_GROUP, 4, 1000), out)
        self.assertIn((vault.ACL_MASK, 6, vault.ACL_NO_ID), out)          # rw- of the socket stays for its group
        raw = vault.acl_bytes(out)
        self.assertEqual(struct.unpack_from("<I", raw)[0], 2)
        self.assertEqual(len(raw), 4 + 8 * len(out))
        tags = [struct.unpack_from("<H", raw, i)[0] for i in range(4, len(raw), 8)]
        self.assertEqual(tags, sorted(tags))


class Machine:
    """The machine of the root step's gate part (vault.configure_egress): it answers its readings and carries out
    the effects that the step reads after."""

    def __init__(self, **state):
        self.ran, self.files, self.loaded, self.gate_stays, self.table_stays = [], {}, None, True, False
        self.nft_refuses = False
        self.state = dict({"euser": "no", "elow": "1024", "enft": "yes", "eactive": "inactive", "eenabled": "",
                           "erestarts": "0", "epath": "inactive", "erules": "", "eswap": "inactive", "eswap_at": "",
                           "eprogram_at": "", "elisten": "0", "eports": ""}, **state)

    def run(self, script, timeout=120):
        if script.startswith(f"{vault.EGRESS_NFT} -c -f -"):            # a check of the rules' text changes nothing
            return (1, "", "Error: syntax error") if self.nft_refuses else (0, "", "")
        self.ran.append(script)
        if "echo eactive=" in script:
            lines = [f"{k}={v}" for k, v in self.state.items()] + \
                    [f"hash {h} {p}" for p, h in self.files.items()]
            return 0, "\n".join(lines), ""
        if " list table" in script and "delete" not in script:      # egress_loaded's reading, or the look
            return nft_lists(script, self.loaded)
        if "useradd --system" in script:
            self.state["euser"] = "yes"
        for line in script.splitlines():
            if line.startswith("install -o root") and not line.startswith("install -d"):
                local, path = line.split()[-2:]
                self.files[path.strip("'")] = hashlib.sha256(Path(local.strip("'")).read_bytes()).hexdigest()
            if line.startswith("if [ -f ") and "; then cp -p " in line:     # the safe copy of before is kept
                old, new = line.split("; then cp -p ")[1].split(";")[0].split()
                if old in self.files:
                    self.files[new.removesuffix(".new")] = self.files[old]
            if line.startswith("mv -f "):           # root's file in place in one step
                old, new = (x.strip("'") for x in line.split()[-2:])
                self.files[new] = self.files.pop(old)
            if line == f"systemctl restart {vault.EGRESS_SERVICE}":
                self.state.update(eactive="active" if self.gate_stays else "activating",
                                  elisten="1" if self.gate_stays else "0")
            if line.startswith("systemctl enable --now fleet-egress-rules.path"):
                self.state.update(epath="active", erules="enabled")
            if "delete table inet founderizer_egress" in line:
                self.loaded = self.loaded if self.table_stays else None
                if self.loaded:
                    return 9, "", ""        # what root's shell says of a table that is still there (GoneForSure)
        return 0, "", ""


class ConfigureEgress(unittest.TestCase):
    """The root step's gate part (`vault.py configure --egress on|off`), in the order of the proposal's section 8."""
    BROKER = {"hub": "http://100.64.0.1:8765", "worker_group": "fleet-agents"}

    def step(self, machine, egress="on", check=False):
        loads = []

        def rules(conf):
            loads.append(conf)
            machine.loaded = vault.EGRESS_TABLE
            return {"ok": True, "groups_removed": ["fleet-dana:docker"], "closed": ["resolved: ..."]}
        with patch.object(vault, "egress_uid_of", lambda name: 1100 if name == "fleet" else None), \
                patch.object(vault, "egress_config", lambda path=None, read=None: {"group": "fleet-agents"}), \
                patch.object(vault, "INSTALLED", self.program):
            return vault.configure_egress(egress, check, machine.run, self.BROKER, 0, rules=rules), loads

    def setUp(self):
        folder = tempfile.mkdtemp(prefix="egress-configure-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.program = os.path.join(folder, "vault.py")
        Path(self.program).write_text("# the installed program\n")

    def test_on_starts_the_gate_first_a_second_run_changes_nothing_and_a_new_text_loads_with_no_restart(self):
        machine = Machine()
        (changes, answer), loads = self.step(machine)
        self.assertEqual(changes, ["the gate's user", "the gate's files", "the gate", "the kernel rules",
                                   "the rules' unit"])
        self.assertEqual((answer["egress"], answer["egress_table"], answer["groups_removed"]),
                         (True, vault.EGRESS_TABLE, ["fleet-dana:docker"]))
        scripts = "\n".join(machine.ran)
        self.assertLess(scripts.index("systemctl restart fleet-egress"),
                        scripts.index("systemctl enable --now fleet-egress-rules.path"))
        # root's files go in place in one step each: a step never finds the rules file missing while it is written
        self.assertIn(f"mv -f {vault.EGRESS_RULES}.new {vault.EGRESS_RULES}\n", scripts)
        self.assertEqual(len(loads), 1)
        self.assertIn(vault.EGRESS_SAFE, machine.files)
        (changes, answer), loads = self.step(machine)
        self.assertEqual((changes, answer["egress_state"], loads), ([], "there", []))
        # A later program's new table text of the same version (19 November 2026: the Tailscale range), on a machine
        # whose gate and swap proxy run: the step finds it by its file's hash and says so, then writes and loads it,
        # and restarts neither the gate nor the swap proxy, whose restart would cut each open tunnel
        machine.files[vault.EGRESS_RULES] = "0" * 64
        machine.state.update(eswap="active", eswap_at="100", eprogram_at="200")
        (changes, answer), loads = self.step(machine, check=True)
        self.assertEqual((changes, answer["egress_state"], loads),
                         (["the gate's files", "the kernel rules"], "would make", []))
        before = len(machine.ran)
        (changes, answer), loads = self.step(machine)
        self.assertEqual((changes, answer["egress_state"], len(loads)),
                         (["the gate's files", "the kernel rules"], "made", 1))
        later = "\n".join(machine.ran[before:])
        self.assertIn(f"mv -f {vault.EGRESS_RULES}.new {vault.EGRESS_RULES}\n", later)
        self.assertNotIn("systemctl restart", later)

    def test_the_gates_kernel_rules_follow_a_release_once_the_gate_runs_it(self):
        """`configure` with egress "keep" (the owner's Mac runs it at each release of vault.py) brings the rules and
        the safe copy to the installed program. It waits until the gate runs that program, so that the safe copy stays
        one that served, and keeps the safe copy of before; it turns no gate on that does not run or that root took
        away; and its fault does not stop the run. A bug here leaves the old kernel rules on every server, or makes a
        broken program the only one that the launcher has."""
        machine = Machine()
        self.step(machine)
        old = machine.files[vault.EGRESS_SAFE]
        machine.files[vault.EGRESS_RULES] = "0" * 64                            # the rules of an older release
        Path(self.program).write_text("# a later program\n")
        new = hashlib.sha256(Path(self.program).read_bytes()).hexdigest()
        machine.files[self.program], machine.state["erunning"] = new, old       # the gate did not take over yet
        (changes, answer), loads = self.step(machine, "keep")
        self.assertEqual((changes, loads, machine.files[vault.EGRESS_SAFE]), ([], [], old))
        machine.state["erunning"] = new
        machine.state["elow"] = "0"                                             # a fault of the step
        (changes, answer), loads = self.step(machine, "keep")
        self.assertEqual((changes, loads, machine.files[vault.EGRESS_SAFE]), ([], [], old))
        self.assertIn("The gate is not switched on", answer["egress_fault"])
        machine.state["elow"], machine.nft_refuses = "1024", True               # rules that this machine's nft refuses
        (changes, answer), loads = self.step(machine, "keep")
        self.assertEqual((changes, loads, machine.files[vault.EGRESS_SAFE], machine.files[vault.EGRESS_RULES]),
                         ([], [], old, "0" * 64))
        machine.nft_refuses = False
        with patch.object(vault.tempfile, "mkdtemp", side_effect=OSError("No space left on device")):
            self.assertIn("No space", self.step(machine, "keep")[0][1]["egress_fault"])
        machine.state["eactive"] = "inactive"                                   # a gate that does not run
        self.assertEqual((self.step(machine, "keep")[0][0], machine.files[vault.EGRESS_SAFE]), ([], old))
        machine.state["eactive"], before = "active", len(machine.ran)
        (changes, answer), loads = self.step(machine, "keep")
        self.assertEqual((changes, len(loads), machine.files[vault.EGRESS_SAFE], machine.files[vault.EGRESS_BEFORE]),
                         (["the gate's files", "the kernel rules"], 1, new, old))
        self.assertNotEqual(machine.files[vault.EGRESS_RULES], "0" * 64)
        self.assertNotIn("systemctl restart", "\n".join(machine.ran[before:]))
        self.assertEqual(self.step(machine, "keep")[0][0], [])
        machine.files[vault.EGRESS_SAFE] = old
        del machine.files[vault.EGRESS_RULES]                                   # root's `--egress off`
        self.assertEqual(self.step(machine, "keep")[0][0], [])

    def test_a_gate_that_does_not_start_leaves_no_table_no_rules_file_and_no_rules_unit(self):
        machine = Machine()
        machine.gate_stays = False
        with self.assertRaises(vault.ConfigureStop) as stop:
            self.step(machine)
        self.assertIn("each agent connects as before", str(stop.exception))
        self.assertIsNone(machine.loaded)
        self.assertNotIn(vault.EGRESS_RULES, machine.files)        # the swap proxy keeps connecting by itself
        self.assertIn("systemctl disable --now fleet-egress-rules.path", "\n".join(machine.ran))

    def test_a_gate_that_does_not_start_again_keeps_the_table_that_was_there(self):
        """A second run that finds a gate that served before and does not start now takes nothing away: the table
        stays while any gate does not run (the proposal's section 5.4), and the server watch tells the manager. Only a
        first install whose gate does not start takes the table back (the test above)."""
        for loaded in (vault.EGRESS_TABLE, None):          # a flush by hand a minute ago leaves the rules file
            machine = Machine(epath="active", erules="enabled")
            machine.files[vault.EGRESS_RULES] = "0" * 64       # the hash of an older text
            machine.loaded, machine.gate_stays = loaded, False
            with self.assertRaises(vault.ConfigureStop) as stop:
                self.step(machine)
            self.assertIn("Its kernel rules stay", str(stop.exception))
            self.assertEqual(machine.loaded, loaded)
            self.assertFalse(any("delete table" in s or "disable --now fleet-egress-rules" in s for s in machine.ran))
            # the new rules file is in place with the new program, so the next step loads the table that it knows
            self.assertNotEqual(machine.files[vault.EGRESS_RULES], "0" * 64)

    def test_the_rules_file_comes_only_after_the_gate_serves(self):
        machine = Machine()
        self.step(machine)
        restart = next(i for i, x in enumerate(machine.ran) if "systemctl restart fleet-egress\n" in x)
        rules = next(i for i, x in enumerate(machine.ran) if "install -o root" in x and vault.EGRESS_RULES in x)
        self.assertLess(restart, rules)

    def test_a_gate_that_runs_is_not_started_again_and_a_taken_port_stops_a_new_one(self):
        machine = Machine(eactive="active", elisten="1")
        self.step(machine)
        self.assertNotIn("systemctl restart fleet-egress\n", "\n".join(machine.ran))
        machine = Machine(eports="878 ")
        with self.assertRaises(vault.ConfigureStop) as stop:
            self.step(machine)
        self.assertIn("Another program listens on the gate's port 878", str(stop.exception))

    def test_it_stops_where_each_user_can_take_a_port_of_the_gate_or_there_is_no_nft(self):
        for state, words in (({"elow": "800"}, "each user can listen on the gate's ports"),
                             ({"enft": "no"}, "has no /usr/sbin/nft")):
            machine = Machine(**state)
            with self.assertRaises(vault.ConfigureStop) as stop:
                self.step(machine)
            self.assertIn(words, str(stop.exception))
            self.assertFalse(any("useradd" in s for s in machine.ran))

    def test_the_swap_proxy_of_an_older_program_starts_again_before_the_table(self):
        machine = Machine(eswap="active", eswap_at="100", eprogram_at="200")
        (changes, _), _ = self.step(machine)
        self.assertIn("the swap proxy", changes)
        scripts = "\n".join(machine.ran)
        self.assertIn("systemctl restart fleet-vault-swap", scripts)

    def test_check_reads_and_changes_nothing_and_off_takes_the_table_first(self):
        machine = Machine()
        (changes, answer), _ = self.step(machine, check=True)
        self.assertEqual((answer["egress_state"], machine.files), ("would make", {}))
        self.step(machine)
        opened, at = [], len(machine.ran)
        with patch.object(vault, "egress_open", opened.append):
            (changes, answer), _ = self.step(machine, egress="off")
        self.assertEqual((changes, answer["egress"]), (["the gate"], False))
        off = "\n".join(machine.ran[at:])
        self.assertLess(off.index("delete table inet founderizer_egress"), off.index("rm -f " + vault.EGRESS_RULES))
        # under the rules' step's lock: no step that read the rules file loads the table after its delete; and root's
        # files go only once the table is gone, so a table that stays keeps the swap proxy and the records as they are
        self.assertLess(off.index(f"flock {vault.EGRESS_LOCK} sh -c "), off.index("delete table"))
        self.assertLess(off.index("delete table"), off.index("nft list tables"))
        self.assertLess(off.index("nft list tables"), off.index("rm -f"))
        self.assertLess(off.index("rm -f " + vault.EGRESS_RULES), off.index("disable --now fleet-egress >"))
        # root's off keeps the gate's configuration: the owner's Mac makes a gate on the hub's own server only where
        # that file is not there (KeySwapRemote.gate), so without it the Mac's next keys step there undoes root's off
        self.assertNotIn("rm -f " + vault.EGRESS_CONF, off)
        # a table that does not go stops the step before the gate stops: the agents still have their gate
        machine = Machine()
        self.step(machine)
        machine.table_stays, at = True, len(machine.ran)
        with patch.object(vault, "egress_open", opened.append), self.assertRaises(vault.ConfigureStop) as stop:
            self.step(machine, egress="off")
        self.assertIn("did not go", str(stop.exception))
        self.assertNotIn("disable --now fleet-egress >", "\n".join(machine.ran[at:]))


@unittest.skipUnless(sys.platform == "linux" and shutil.which("flock"), "root's shell of the gate needs flock")
class GoneForSure(unittest.TestCase):
    """The table counts as gone only when nft gave its list of the tables and the list does not name it. The bug it
    catches: an nft that gave no answer, and a table with another comment, counted as no table, so root's files, the
    setting and the gate went while the kernel still sent the agents to the gate: they lost the network until the next
    step or the next start of the machine (two readers, 25 December 2026).

    Each script runs in root's real shell, on a folder in the place of the machine's own /etc, /run, /proc and /usr,
    with stand-ins of nft and systemctl."""
    OWN, CONF = '\tcomment "founderizer-egress 1"\n', {
        "user": "founderizer-egress", "service_user": "fleet", "swap_user": "founderizer-swap", "group": "fleet-agents",
        "hub": "100.64.0.1", "hub_ports": [8765]}
    # The kernel's table is the file `table`; each line of the file `fails` names a call that gives an error and no
    # answer: load, delete, list (each listing), or `look 1`, `look 2` (the first or the second list of the tables)
    NFT = """#!/bin/sh
cd %s
fails() { ! grep -qxF "$1" fails || { echo "Error: Could not process rule" >&2; exit 1; }; }
case "$*" in
"-f -") cat >/dev/null; fails load; echo >table ;;
"delete table inet founderizer_egress") fails delete; rm table ;;
"list table inet founderizer_egress") fails list; cat table ;;
"list tables") echo >>looks; fails list; fails "look $(($(wc -l <looks)))"
    cat others; [ ! -e table ] || echo "table inet founderizer_egress" ;;
*) exit 1 ;;
esac
"""
    SYSTEMCTL = """#!/bin/sh
cd %s
case "$1" in is-active) cat active ;; is-enabled|show) ;; *) echo "$*" >>systemctl ;; esac
"""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="egress-gone-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.kernel, self.paths = os.path.join(self.root, "kernel"), []
        for name, value in [*vars(vault).items()]:
            if name == "INSTALLED" or name.startswith("EGRESS_") and isinstance(value, str) and value[:1] == "/":
                self.paths.append(value)
                self.swapped(name, self.root + value)
        self.swapped("ROOT_PATH", f"{self.root}/bin:{vault.ROOT_PATH}")
        self.swapped("unchangeable", lambda path, what: None)               # the test's own user owns the files
        self.swapped("egress_uid_of", lambda name: None)
        self.swapped("egress_caller_clash", lambda run: None)
        self.swapped("egress_subids_heal", lambda agents, load: None)

    def swapped(self, name, value):
        change = patch.object(vault, name, value)
        change.start()
        self.addCleanup(change.stop)

    def put(self, path, text, mode=0o644):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)
        os.chmod(path, mode)

    def machine(self, fails=(), table=OWN, nft=True, gate=True, conf=False):
        """A machine whose gate is on. fails: the calls of nft that fail. table: the text in the kernel's table, None:
        none. nft: whether it has the program. gate: False: a machine that never had it. conf: with egress.json."""
        shutil.rmtree(self.root)
        for name, text in (("fails", "".join(f"{call}\n" for call in fails)), ("others", "table inet filter\n"),
                           ("active", "active\n" if gate else "inactive\n"), ("systemctl", ""), ("looks", "")):
            self.put(f"{self.kernel}/{name}", text)
        self.put(f"{self.root}/bin/systemctl", self.SYSTEMCTL % self.kernel, 0o755)
        if nft:
            self.put(vault.EGRESS_NFT, self.NFT % self.kernel, 0o755)
        if table is not None:
            self.put(f"{self.kernel}/table", f"table inet founderizer_egress {{\n{table}}}\n")
        for path in (vault.EGRESS_LOCK, vault.EGRESS_SUBUID, vault.EGRESS_SUBGID):
            self.put(path, "")
        files = {path: text for path, (text, _) in vault.egress_files(json.dumps(dict(self.CONF, egress=1))).items()}
        if gate:
            files.update({vault.EGRESS_LOADED: "1\n", vault.EGRESS_FEATURES: "step_guard\ncaller_mark\n",
                          vault.EGRESS_CALLER_WHY: "on\n", vault.EGRESS_CALLER_SET: "", vault.EGRESS_SAFE: "# safe\n",
                          vault.EGRESS_CALLER_ACCEPT: "1\n", vault.EGRESS_CONTROL: "", vault.EGRESS_DBUS: "<!-- -->"})
        for path, text in files.items() if gate else [(vault.EGRESS_CONF, files[vault.EGRESS_CONF])] if conf else []:
            self.put(path, text)

    def state(self):
        """Each file of the machine with its text, and what systemctl was asked to change."""
        return ({str(p): p.read_text() for p in sorted(Path(self.root).rglob("*"))
                 if p.is_file() and Path(self.kernel) not in p.parents}, Path(self.kernel, "systemctl").read_text())

    def there(self, *paths):
        return [os.path.exists(path) for path in paths]

    def run_here(self, script, timeout=120):
        rest = script.replace(self.root + "/", "")
        self.assertEqual([path for path in self.paths if path != "/proc" and path in rest], [])
        return vault.root_shell(script, timeout)

    def step(self):
        return vault.egress_rules(self.CONF, run=self.run_here, agents=[2001], table_only=True)

    def off(self, check=False):
        """What `--egress off` gives: its changes, or the words of its stop; and the closures that it opened."""
        opened = []
        try:
            done = vault.configure_egress("off", check, self.run_here, self.CONF, 0, close=opened.append)[0]
        except vault.ConfigureStop as stop:
            done = str(stop)
        return done, len(opened)

    # The table's text, the calls of nft that fail, and whether nft then says that the table is there
    STAYS = ((OWN, ["delete"], True), ('\tcomment "another table"\n', ["delete"], True), ("", ["delete"], True),
             (OWN, ["list"], False), (OWN, ["delete", "list"], False), (OWN, ["look 1"], False),
             (OWN, ["delete", "look 1"], False))

    def test_the_step_without_a_rules_file_takes_nothing_away_before_the_table_is_gone(self):
        not_known = "it is not known whether the table went (no list of the tables came from nft)"
        for table, fails, named in self.STAYS:
            with self.subTest(table=table, fails=fails):
                self.machine(fails, table)
                os.unlink(vault.EGRESS_RULES)
                before = self.state()
                self.assertEqual(self.step(), {"ok": False, "reason": "the table did not go" if named else not_known})
                self.assertEqual(self.state(), before)
                self.put(f"{self.kernel}/fails", "")            # nft answers again: the next step ends the work
                self.assertEqual(self.step(), {"ok": True, "table": "none"})
                self.assertEqual(self.there(vault.EGRESS_LOADED, vault.EGRESS_FEATURES, vault.EGRESS_CALLER_WHY,
                                            vault.EGRESS_CALLER_SET, f"{self.kernel}/table"), [False] * 5)
                self.assertEqual(Path(vault.EGRESS_CALLER_ACCEPT).read_text(), "0\n")
        self.machine(nft=False)
        os.unlink(vault.EGRESS_RULES)
        before = self.state()
        self.assertEqual((self.step(), self.state()), ({"ok": False, "reason": not_known}, before))

    def test_only_the_gates_own_table_counts_as_there(self):
        """Another table with a name like it, the same name in another family, and a machine with no table at all."""
        for others in ("table inet founderizer_egress2\ntable ip founderizer_egress\ntable inet founderizer_ports\n",
                       ""):
            self.machine(table=None)
            os.unlink(vault.EGRESS_RULES)
            self.put(f"{self.kernel}/others", others)
            self.assertEqual(self.step(), {"ok": True, "table": "none"})
        self.machine(["delete"])
        os.unlink(vault.EGRESS_RULES)
        self.put(f"{self.kernel}/others", "table ip a\n")
        self.assertFalse(self.step()["ok"])

    def test_off_takes_nothing_away_before_the_table_is_gone(self):
        for table, fails, named in self.STAYS:
            with self.subTest(table=table, fails=fails):
                self.machine(fails, table)
                before = self.state()
                said, opened = self.off()
                self.assertEqual((self.state(), opened), (before, 0))
                why = "The gate's kernel rules did not go" if named else \
                    "It is not known whether the gate's kernel rules went (no list of the tables came from nft)"
                self.assertEqual(said, f"{why}, so nothing else of the gate changed. Run this step again.")
                self.put(f"{self.kernel}/fails", "")
                self.gate_is_off()

    def gate_is_off(self):
        """`--egress off` ends its work: only egress.json, the safe copy and the machine's own files stay."""
        self.assertEqual(self.off(), (["the gate"], 1))
        files, asked = self.state()
        self.assertEqual({path for path in files if "egress" in path[len(self.root):] or "fwmark" in path},
                         {vault.EGRESS_CONF, vault.EGRESS_SAFE, vault.EGRESS_LOCK, vault.EGRESS_CALLER_ACCEPT})
        self.assertEqual(files[vault.EGRESS_CALLER_ACCEPT], "0\n")
        self.assertIn(f"disable --now {vault.EGRESS_SERVICE}\n", asked)
        self.assertFalse(os.path.exists(f"{self.kernel}/table"))

    def test_off_stops_before_the_gate_when_the_second_look_does_not_say_gone(self):
        """The rules file is gone by then, so the stop does not say that nothing else changed."""
        self.machine(["look 2"])
        files, asked = self.state()
        said, opened = self.off()
        gone = [vault.EGRESS_RULES, vault.EGRESS_LOADED, vault.EGRESS_FEATURES, vault.EGRESS_CALLER_WHY,
                vault.EGRESS_CALLER_SET]
        want = {path: text for path, text in files.items() if path not in gone}
        self.assertEqual((self.state(), opened), ((dict(want, **{vault.EGRESS_CALLER_ACCEPT: "0\n"}), asked), 0))
        self.assertEqual(said, "The gate's rules file is gone, but a second look could not confirm that its kernel "
                               "rules are gone, so this step did not stop the gate. Run this step again.")
        self.gate_is_off()

    def test_off_without_the_nft_program(self):
        """A machine that never had the gate has nothing to do, also without nft. One that has a file of the gate stops:
        without the program nobody can say whether the kernel still holds the table."""
        for nft in (True, False):
            self.machine(table=None, nft=nft, gate=False)
            before = self.state()
            self.assertEqual((self.off(), self.state()), (([], 0), before))
        for state in ({}, {"gate": False, "conf": True}):
            for check in (False, True):
                with self.subTest(state=state, check=check):
                    self.machine(nft=False, **state)
                    before = self.state()
                    self.assertEqual((self.off(check), self.state()), ((
                        f"This machine has no {vault.EGRESS_NFT} (the package nftables) any more, so this step cannot "
                        f"see whether the gate's kernel rules are gone. Nothing of the gate changed. Install the "
                        f"package and run this step again.", 0), before))

    def test_a_load_that_fails_clears_roots_files_only_when_the_table_is_gone(self):
        for table, fails, clears in ((self.OWN, [], False), (self.OWN, ["list"], False), ("", [], False),
                                     (self.OWN, ["look 1"], False), (None, ["list"], False), (None, [], True)):
            with self.subTest(table=table, fails=fails):
                self.machine(["load", *fails], table)
                before = self.state()
                answer = self.step()
                self.assertEqual((answer["ok"], answer["reason"][:23]), (False, "the table did not load:"))
                gone = [vault.EGRESS_LOADED, vault.EGRESS_FEATURES] if clears else []
                self.assertEqual(self.state(), ({p: t for p, t in before[0].items() if p not in gone}, before[1]))


class Install(unittest.TestCase):
    """The install's step (hubsetup.egress_install): the installed program's own configure, and its answer."""

    def install(self, answer, check=False):
        ran = []
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            state = hubsetup.egress_install(check=check, run=lambda s, timeout=120: ran.append(s) or answer)
        return state, out.getvalue(), ran

    def test_it_runs_the_installed_programs_own_step_and_says_its_answer(self):
        state, words, ran = self.install((0, json.dumps({"ok": True, "state": "made", "egress": True,
                                                         "groups_removed": ["fleet-dana:docker"]}), ""))
        self.assertEqual(state, "made")
        self.assertEqual(ran, ["python3 -I /usr/local/lib/fleet-vault/vault.py configure --config "
                               "/etc/fleet-vault/vault.json --egress on"])
        self.assertIn("this machine's outgoing gate is on", words)
        self.assertIn("fleet-dana:docker", words)
        state, words, _ = self.install((0, json.dumps({"ok": True, "state": "would make", "egress": False,
                                                       "groups_to_leave": ["fleet-dana:docker"]}), ""), check=True)
        self.assertEqual(state, "would make")
        self.assertIn("would take this agent user out of a container group", words)
        with self.assertRaises(hubsetup.Stop):
            self.install((1, json.dumps({"ok": False, "reason": "no nft"}), ""))
        with self.assertRaises(hubsetup.Stop):
            self.install((2, "usage: vault.py", ""))


class Chain(unittest.TestCase):
    """The key swap through the gate (the proposal's section 5.9): with the root-owned rules file, the swap proxy's
    connection goes to the gate's relay port with the agent user's UID, and to no host of its own."""

    def gate(self, answer=b"HTTP/1.1 200 Connection established\r\n\r\n"):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        heads = []

        def serve():
            conn, _ = listener.accept()
            head, _ = vault.swap_head(conn, 4096)
            heads.append(head)
            conn.sendall(answer)
            conn.recv(1)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname(), heads

    def test_with_the_rules_file_it_asks_the_gate_with_the_agents_uid(self):
        rules = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(os.unlink, rules.name)
        address, heads = self.gate()
        sock = vault.swap_reach("api.example.com", 443, 2001, rules=rules.name, gate=address)
        self.assertIsNotNone(sock)
        sock.close()
        self.assertEqual(heads[0], b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n"
                                   b"X-Founderizer-Agent-Uid: 2001")

    def test_a_refusal_of_the_gate_or_no_uid_is_no_connection(self):
        rules = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(os.unlink, rules.name)
        address, _ = self.gate(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        self.assertIsNone(vault.swap_reach("api.example.com", 443, 2001, rules=rules.name, gate=address))
        self.assertIsNone(vault.swap_reach("api.example.com", 443, None, rules=rules.name, gate=address))

    def test_without_the_rules_file_it_connects_by_itself_as_before(self):
        site = socket.socket()
        site.bind(("127.0.0.1", 0))
        site.listen(1)
        self.addCleanup(site.close)
        sock = vault.swap_reach("127.0.0.1", site.getsockname()[1], 2001, rules="/nonexistent/egress/rules.nft")
        self.assertIsNotNone(sock)
        sock.close()

    def test_relay_port_blocks_metadata_and_gate_own_ports(self):
        # AUD-01: Egress.relay_port must refuse link-local, unspecified, cloud metadata, MagicDNS IP, NAT64,
        # and gate's own listening ports (both literal and DNS-resolved -> 403 + verdict="block").
        gate = vault.Egress.__new__(vault.Egress)
        gate.ports = {"out": 18080, "local": 18081, "relay": 18082}
        for addr, port in (("169.254.169.254", 80), ("169.254.170.2", 80), ("169.254.170.23", 80),
                           ("100.100.100.100", 80), ("100.100.100.200", 80), ("168.63.129.16", 80),
                           ("fd00:ec2::254", 80), ("fe80::a9fe:a9fe", 80), ("fe80::1%lo0", 18082),
                           ("::ffff:169.254.169.254", 80), ("64:ff9b::169.254.169.254", 80),
                           ("64:ff9b:1::1", 443), ("::169.254.169.254", 80),
                           ("0.0.0.0", 18082), ("::", 18082), ("::ffff:0.0.0.0", 443),
                           ("127.0.0.1", 18082), ("::1", 18080)):
            self.assertFalse(gate._relay_allowed(addr, port), (addr, port))
        self.assertTrue(gate._relay_allowed("127.0.0.1", 9999))
        self.assertTrue(gate._relay_allowed("93.184.216.34", 443))
        # End-to-end relay_port test: literal blocked IP and DNS-resolved blocked IP both return 403 and verdict="block"
        for req_target, dns_ips in (("169.254.169.254:80", None),
                                    ("metadata.internal:80", [("169.254.169.254", 80)]),
                                    ("loopback.internal:18082", [("127.0.0.1", 18082)])):
            recorded = []
            eg = vault.Egress.__new__(vault.Egress)
            eg.conf = {"swap_user": "swap"}
            eg.ports = {"out": 18080, "local": 18081, "relay": 18082}
            eg.is_agent = lambda u: u == 2001
            eg.begin_flow = lambda u, socks: types.SimpleNamespace(socks=list(socks), named=threading.Event(), uid=u)
            eg.end = lambda f: None
            eg.name_flow = lambda f, h, p, how, cls, verdict="pass": recorded.append((h, p, how, cls, verdict))
            eg.dial = lambda port, first=None, name=None, resolve=None: (resolve(name), None)[1] if resolve else None
            c1, c2 = socket.socketpair()
            self.addCleanup(c1.close)
            self.addCleanup(c2.close)
            c1.sendall(f"CONNECT {req_target} HTTP/1.1\r\nHost: {req_target}\r\n"
                       f"X-Founderizer-Agent-Uid: 2001\r\n\r\n".encode())
            fake_gai = lambda h, p, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", addr) for addr in dns_ips]
            with patch.object(vault, "egress_direct_uid", return_value=999), \
                 patch.object(vault, "egress_uid_of", return_value=999), \
                 patch.object(socket, "getaddrinfo", side_effect=fake_gai if dns_ips else socket.getaddrinfo):
                eg.relay_port(c2)
            resp = c1.recv(4096)
            self.assertIn(b"403 Forbidden", resp, req_target)
            self.assertEqual(len(recorded), 1, req_target)
            self.assertEqual(recorded[0][4], "block", req_target)


class Domains(unittest.TestCase):
    """The hub folds a name into its registrable domain by the Public Suffix List, both of its sections."""

    def test_registrable_domains(self):
        for host, domain in (("api.example.com", "example.com"), ("a.b.example.co.uk", "example.co.uk"),
                             ("alice.github.io", "alice.github.io"), ("x.alice.github.io", "alice.github.io"),
                             ("co.uk", "co.uk"), ("192.0.2.1", "192.0.2.1"), ("2001:db8::1", "2001:db8::1"),
                             ("localhost", "localhost"), ("deep.name.example", "name.example")):
            self.assertEqual(hub.registrable_domain(host), domain, host)


class Records(test_servers.Servers):
    """The hub's records (POST /server/<name>/egress, GET /ui/hosts): from the server's own service only, each row
    under its registrable domain, for an agent of that server."""

    def setUp(self):
        super().setUp()
        self.joined("mini", kind="linux")
        hub.TEAM["agents"]["vps"]["machine"] = "mini"
        patcher = patch.object(hub, "agents", lambda: hub.TEAM["agents"])
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, rows, gate=None, key=test_servers.KEY, other=0):
        return self.service("/server/mini/egress", {"gate": gate or {"table": 1, "mode": "records"}, "rows": rows,
                                                    "other_users": other}, key=key)

    def row(self, host, agent="vps", port=443, **more):
        return dict({"agent": agent, "host": host, "port": port, "verdict": "pass", "how": "sni", "cls": "public",
                     "dns": 0, "conns": 1, "up": 10, "down": 20, "first": 1000.0, "last": 1001.0}, **more)

    def hosts(self, query=""):
        status, view = self.request("/ui/hosts?db=test-generation" + query.replace("?", "&"),
                                    source=test_servers.OWNER)
        self.assertEqual(status, 200, view)
        return view

    def test_rows_go_under_their_domain_with_names_and_the_answer_is_the_policy(self):
        status, answer = self.post([self.row("a.example.com"), self.row("b.example.com", up=5),
                                    self.row("a.example.com", port=53, how="dns", dns=3, conns=0, cls=""),
                                    self.row("x" * 60 + ".example.org")])
        self.assertEqual((status, answer["kept"], answer["policy"]), (200, 4, {"version": 1, "mode": "records"}))
        view = self.hosts()
        rows = {(h["domain"], h["port"]): h for h in view["agents"][0]["hosts"]}
        self.assertEqual((rows[("example.com", 443)]["conns"], rows[("example.com", 443)]["up"],
                          rows[("example.com", 443)]["names"]), (2, 15, 2))
        self.assertEqual(rows[("example.com", 53)]["dns"], 3)
        self.assertEqual(rows[("example.org", 443)]["longest"], 60)
        self.assertEqual(view["servers"][0]["server"], "mini")
        one = self.hosts("?agent=vps")
        self.assertEqual(sorted(next(h for h in one["agents"][0]["hosts"] if h["port"] == 443 and
                                     h["domain"] == "example.com")["full_names"]), ["a.example.com", "b.example.com"])

    def test_the_address_that_connected_is_kept_beside_its_row(self):
        """A row of a connection that the gate's fallback made to another address of the agent's own answer than its
        destination names that address (`via`): the hub keeps one row for each such address, so that two connections
        of one name to two addresses stay two rows, beside the name's row, which counts both. A `via` that is no IP
        address, or that holds a scope (an IPv6 address takes any text after `%`, a new line too), is left out, and
        its row stays with its counts; a row with none, as each row of before it, has none."""
        status, answer = self.post([self.row("a.example.com", via="192.0.2.2"),
                                    self.row("a.example.com", via="192.0.2.3"),
                                    self.row("a.example.com", via="2001:DB8::7"), self.row("a.example.com"),
                                    self.row("b.example.com", via="a.example.com"), self.row("b.example.com", via=7),
                                    self.row("b.example.com", via="fe80::1%eth0"),
                                    self.row("b.example.com", via="fe80::1%x\nfree text")])
        self.assertEqual((status, answer["kept"]), (200, 8))
        self.assertEqual(hub.q1("SELECT conns FROM egress_hosts WHERE domain='example.com' AND port=443")["conns"], 8)
        self.assertEqual([(r["domain"], r["via"], r["conns"], r["server"]) for r in
                          hub.q("SELECT * FROM egress_vias ORDER BY via")],
                         [("example.com", "192.0.2.2", 1, "mini"), ("example.com", "192.0.2.3", 1, "mini"),
                          ("example.com", "2001:db8::7", 1, "mini")])
        self.post([self.row("a.example.com", via="192.0.2.2", first=900.0, last=1100.0)])
        self.assertEqual(tuple(hub.q1("SELECT conns, first, last FROM egress_vias WHERE via='192.0.2.2'")),
                         (2, 900.0, 1100.0))
        self.assertEqual(hub.q1("SELECT conns FROM egress_hosts WHERE domain='example.com'")["conns"], 9)
        # the bound of one agent's addresses, counted once in each post: past it no new one, and the counts stay
        with patch.object(hub, "EGRESS_AGENT_VIAS", 4):
            self.post([self.row("a.example.com", via="192.0.2.4"), self.row("a.example.com", via="192.0.2.5"),
                       self.row("a.example.com", via="192.0.2.2")])
        self.assertEqual([r["via"] for r in hub.q("SELECT via FROM egress_vias ORDER BY via")],
                         ["192.0.2.2", "192.0.2.3", "192.0.2.4", "2001:db8::7"])
        self.assertEqual(hub.q1("SELECT conns FROM egress_vias WHERE via='192.0.2.2'")["conns"], 3)
        # a row of before it (or of an older hub after a rollback, which writes egress_hosts by its own key) has none
        hub.ins("INSERT INTO egress_hosts(agent,domain,port,verdict,cls,first,last) VALUES('vps','example.org',443,"
                "'pass','public',1.0,2.0)")
        self.assertEqual([tuple(r) for r in hub.q(
            "SELECT h.domain, v.via FROM egress_hosts h LEFT JOIN egress_vias v ON v.agent=h.agent AND "
            "v.domain=h.domain AND v.port=h.port AND v.verdict=h.verdict AND v.cls=h.cls "
            "WHERE h.domain='example.org'")],
            [("example.org", None)])
        # no read shows it yet: GET /ui/hosts names its own columns
        self.assertNotIn("via", self.hosts()["agents"][0]["hosts"][0])

    def test_names_are_counted_for_each_row_and_over_is_a_flag(self):
        self.post([self.row("a.example.com", port=53, how="dns", dns=1, conns=0, cls="")])
        self.post([self.row("b.example.com"), self.row("c.example.com")])        # the 443 row comes after the names
        with patch.object(hub, "EGRESS_NAMES_MOST", 3):
            for _ in range(3):
                self.post([self.row("d.example.com"), self.row("e.example.com")])
        rows = {h["port"]: h for h in self.hosts()["agents"][0]["hosts"]}
        self.assertEqual((rows[53]["names"], rows[443]["names"]), (3, 3))
        self.assertEqual((rows[53]["over"], rows[443]["over"]), (1, 1))

    def test_one_post_of_many_names_keeps_the_bounds(self):
        with patch.object(hub, "EGRESS_NAMES_MOST", 3):
            self.post([self.row(f"n{i}.example.com") for i in range(5)])
        row = self.hosts()["agents"][0]["hosts"][0]
        self.assertEqual((row["domain"], row["names"], row["over"], row["conns"]), ("example.com", 3, 1, 5))
        with patch.object(hub, "EGRESS_AGENT_NAMES", 4):
            self.post([self.row(f"n{i}.example.org") for i in range(3)])
        self.assertEqual(hub.q1("SELECT COUNT(*) AS n FROM egress_names")["n"], 4)

    def test_a_name_with_data_in_its_labels_is_kept_as_it_went_out(self):
        status, answer = self.post([self.row("Ab\\043\\047.Exfil.example.com", how="dns", port=53, dns=1, conns=0,
                                              cls=""), self.row("(more hosts)", port=0)])
        self.assertEqual(answer["kept"], 2)
        names = [r["name"] for r in hub.q("SELECT name FROM egress_names")]
        self.assertEqual(names, ["ab\\043\\047.exfil.example.com"])

    def test_a_login_with_escaped_bytes_in_a_label_is_found(self):
        with patch.object(hub, "secret_hit", lambda *texts: any("sk/ab+cd=" in t for t in texts)):
            self.post([self.row("sk\\047ab\\043cd\\061.attacker.example", how="dns", port=53, dns=1, conns=0, cls="")])
        self.assertEqual([r["domain"] for r in hub.q("SELECT domain FROM egress_hosts")], [hub.EGRESS_HELD])

    def test_an_agents_rows_stay_under_a_bound(self):
        with patch.object(hub, "EGRESS_AGENT_ROWS", 3):
            self.post([self.row(f"h{i}.example{i}.com") for i in range(6)])
        domains = sorted(r["domain"] for r in hub.q("SELECT domain FROM egress_hosts"))
        self.assertEqual(domains, ["(more hosts)", "example0.com", "example1.com", "example2.com"])
        self.assertEqual(hub.q1("SELECT conns FROM egress_hosts WHERE domain='(more hosts)'")["conns"], 3)

    def test_the_check_of_a_logins_value_reads_the_name_as_it_went_out(self):
        seen = []
        with patch.object(hub, "secret_hit", lambda *texts: seen.extend(texts) or "MixedCase" in "".join(texts)):
            self.post([self.row("MixedCaseSecret.example.com")])
        self.assertIn("MixedCaseSecret.example.com", seen)
        self.assertEqual([r["domain"] for r in hub.q("SELECT domain FROM egress_hosts")], [hub.EGRESS_HELD])

    def test_a_row_of_an_agent_of_another_server_is_not_kept(self):
        status, answer = self.post([self.row("a.example.com", agent="studio")])
        self.assertEqual((status, answer["kept"]), (200, 0))
        self.assertEqual(hub.q1("SELECT other_users FROM egress_servers WHERE server='mini'")["other_users"], 1)

    def test_a_name_that_holds_a_logins_value_is_not_kept(self):
        with patch.object(hub, "secret_hit", lambda *texts: any("secretvalue" in t for t in texts)):
            self.post([self.row("secretvalue123.example.com")])
        names = [r["name"] for r in hub.q("SELECT name FROM egress_names")]
        domains = [r["domain"] for r in hub.q("SELECT domain FROM egress_hosts")]
        self.assertNotIn("secretvalue123.example.com", names)
        self.assertEqual(domains, [hub.EGRESS_HELD])

    def test_another_key_and_a_bad_body_are_refused(self):
        self.assertEqual(self.post([self.row("a.example.com")], key="another-key")[0], 403)
        for rows in ("x", [self.row("a.example.com")] * (hub.EGRESS_ROWS_MOST + 1)):
            self.assertEqual(self.post(rows)[0], 400)
        self.assertEqual(self.post([self.row("a.example.com", verdict="maybe")])[1]["kept"], 0)

    def test_a_rename_of_the_agent_takes_its_rows(self):
        self.post([self.row("a.example.com")])
        with hub.transaction():
            hub.rename_rows("vps", "vps2", time.time())
        self.assertEqual(hub.q1("SELECT agent FROM egress_hosts")["agent"], "vps2")
        self.assertEqual(hub.q1("SELECT agent FROM egress_names")["agent"], "vps2")


# Records takes the harness of test_servers.Servers (its hub, a joined server and its key), and none of its tests.
for _name in dir(test_servers.Servers):
    if _name.startswith("test") and _name not in Records.__dict__:
        setattr(Records, _name, None)


class ServiceRound(unittest.TestCase):
    """The service user's part (server.Service.egress_round): the gate's counts to the hub by agent, and the hub's
    policy to the gate."""

    def setUp(self):
        folder = tempfile.mkdtemp(prefix="egress-svc-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.path = os.path.join(folder, "control.sock")
        self.asked, self.policy = [], None
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.path)
        listener.listen(8)
        self.addCleanup(listener.close)

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                request = json.loads(conn.makefile().readline())
                self.asked.append(request["op"])
                answer = {"status": {"ok": True, "table": 1, "mode": "records", "policy": self.policy,
                                     "callers": {"mark": 3}, "resets": {"no caller": 1}, "caller_mark": "on"},
                          "counts": {"ok": True, "rows": [
                              {"uid": 2001, "user": "fleet-vps", "host": "a.example.com", "port": 443,
                               "verdict": "pass", "how": "sni", "cls": "public", "dns": 0, "conns": 1, "up": 1,
                               "down": 2, "first": 1.0, "last": 2.0, "via": "192.0.2.2"},
                              {"uid": 3333, "host": "b.example.com", "port": 443}]},
                          "policy": {"ok": True}}[request["op"]]
                if request["op"] == "policy":
                    self.policy = request["policy"]
                conn.sendall((json.dumps(answer) + "\n").encode())
                conn.close()
        threading.Thread(target=serve, daemon=True).start()
        self.posts, self.hub_status = [], 200

        class Hub:
            def call(inner, method, path, body=None, timeout=30):
                self.posts.append((path, body))
                return self.hub_status, {"ok": True, "policy": {"version": 1, "mode": "records"}}
        self.rules = os.path.join(folder, "rules.nft")
        Path(self.rules).write_text("# founderizer-egress table 1\n")
        self.svc = types.SimpleNamespace(platform="linux", egress=self.path, egress_kept=[], name="mini", hub=Hub(),
                                         egress_lock=threading.Lock(), egress_rules=self.rules, egress_on=True,
                                         agent_users=lambda: {"vps": {"user": "fleet-vps", "uid": 2001}})
        self.svc.egress_once = lambda: server.Service.egress_once(self.svc)
        self.svc.egress_ask = lambda request, timeout=10: server.Service.egress_ask(self.svc, request, timeout)
        self.svc.post_egress = lambda body: server.Service.post_egress(self.svc, body)

    def test_rows_by_agent_to_the_hub_and_the_policy_to_the_gate_once(self):
        server.Service.egress_round(self.svc)
        path, body = self.posts[-1]
        self.assertEqual(path, "/server/mini/egress")
        # with the address that the gate's fallback connected, where it took another one (vault.py Egress.fallback)
        self.assertEqual([(r["agent"], r["host"], r["via"]) for r in body["rows"]], [("vps", "a.example.com",
                                                                                      "192.0.2.2")])
        self.assertEqual(body["other_users"], 1)
        self.assertEqual([body["gate"][k] for k in ("callers", "resets", "caller_mark")],
                         [{"mark": 3}, {"no caller": 1}, "on"])
        self.assertEqual(self.asked, ["status", "counts", "policy"])
        server.Service.egress_round(self.svc)
        self.assertEqual(self.asked[3:], ["status", "counts"])             # the gate has that policy now

    def test_browser_traffic_is_counted_for_its_paired_agent(self):
        with patch.object(server.ports, "browser_uid", return_value=3333):
            server.Service.egress_round(self.svc)
        body = self.posts[-1][1]
        self.assertEqual([(r["agent"], r["host"]) for r in body["rows"]],
                         [("vps", "a.example.com"), ("vps", "b.example.com")])
        self.assertEqual(body["other_users"], 0)

    def test_rows_that_the_hub_did_not_take_wait_for_the_next_round(self):
        self.hub_status = 503
        server.Service.egress_round(self.svc)
        self.assertEqual(len(self.svc.egress_kept), 1)
        self.hub_status = 200
        server.Service.egress_round(self.svc)
        self.assertEqual(len(self.posts[-1][1]["rows"]), 2)
        self.assertEqual(self.svc.egress_kept, [])

    def test_a_part_that_the_hub_took_is_not_posted_again(self):
        calls, parts = [], []

        class Hub:
            def call(inner, method, path, body=None, timeout=30):
                calls.append(len(body["rows"]))
                parts.append(body["part"])
                return (200, {"ok": True}) if len(calls) == 1 else (503, {})
        self.svc.hub = Hub()
        answer, sent = server.Service.post_egress(self.svc, {"gate": None, "rows": [{}] * 2500, "other_users": 0})
        self.assertEqual((answer, sent, calls), (None, 2000, [2000, 500]))
        self.assertEqual(parts, [0, 1])         # numbered: the hub counts the gate's state once for each report

    def test_a_gate_that_never_made_its_socket_is_posted_as_none(self):
        """After a boot where the gate did not start (its socket was never made), the hub hears that the gate does
        not answer, and its server watch tells the manager (a review of 17 November 2026: it heard nothing)."""
        self.svc.egress = self.path + ".none"
        loaded = os.path.join(os.path.dirname(self.rules), "table")
        Path(loaded).write_text("1\n")
        with patch.object(server, "EGRESS_LOADED", loaded):
            server.Service.egress_round(self.svc)
        # a gate that is there and does not answer, with root's word that the kernel has its table: the agents
        # reach the hub and nothing else
        self.assertEqual([(path, body["gate"], body.get("installed", True), body["table"])
                          for path, body in self.posts], [("/server/mini/egress", None, True, 1)])

    def test_a_machine_with_no_gate_says_so_once_until_the_hub_takes_it(self):
        """With no rules file (`--egress off`, or no root step), the hub forgets the gate's state once, and then the
        service asks the gate nothing."""
        os.unlink(self.rules)
        self.hub_status = 0                     # the hub does not answer: it is said again
        server.Service.egress_round(self.svc)
        self.hub_status = 200
        server.Service.egress_round(self.svc)
        server.Service.egress_round(self.svc)
        self.assertEqual([body.get("installed") for _, body in self.posts], [False, False])
        self.assertEqual(self.asked, [])


class GateFeatures(unittest.TestCase):
    """The server service passes the words of root's file of the gate's loaded table to the hub in its features
    (server.py gate_features): a writer of step lines writes one only on a server whose table drops another user's
    packet from a step port (`step_guard`). Only known words, and only from a regular file of root's that no other user
    can change; anything else gives none, never an error."""

    def test_the_service_passes_on_only_the_known_words_of_root_s_file(self):
        folder = tempfile.mkdtemp(prefix="egress-features-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.addCleanup(os.umask, os.umask(0o022))
        path = os.path.join(folder, "features")
        rules = os.path.join(folder, "rules.nft")
        svc = types.SimpleNamespace(GATE_FEATURES=path, GATE_WORDS=server.Service.GATE_WORDS, egress_rules=rules)

        def words(owner=None, at=None):
            return server.Service.gate_features(svc, at, os.getuid() if owner is None else owner)
        # no file and no root's rules file: the gate is off (`--egress off`), so there is no direct pass to guard
        self.assertEqual(words(), ["gate_off"])
        # no file with root's rules file there (any entry at its path): the gate is on and its table is not loaded
        # yet, as after a boot, so it cannot say, and a reader does not take that for a no
        os.symlink(os.path.join(folder, "nowhere"), rules)
        self.assertEqual(words(), ["gate_unsure"])
        os.unlink(rules)
        Path(rules).write_text("# founderizer-egress table 1\n")
        self.assertEqual(words(), ["gate_unsure"])
        Path(path).write_text("")                                       # the gate's explicit no
        self.assertEqual(words(), [])
        Path(path).write_text("gate_unsure\ngate_off\n")               # words that only this code gives
        self.assertEqual(words(), [])
        Path(path).write_text("later_word\nstep_guard\n" + "x" * 5000)
        self.assertEqual(words(), ["step_guard"])
        Path(path).write_text("x" * 5000 + "\nstep_guard\n")          # past the bounded read
        self.assertEqual(words(), [])
        Path(path).write_text("step_guard\n")
        self.assertEqual(words(owner=os.getuid() + 1), [])              # not root's
        os.chmod(path, 0o664)
        self.assertEqual(words(), [])                                   # another user can change it
        os.chmod(path, 0o644)
        os.symlink(path, path + ".link")
        os.mkfifo(path + ".fifo")
        self.assertEqual((words(at=path + ".link"), words(at=path + ".fifo")), ([], []))
        svc.gate_features = lambda: words()
        self.assertEqual(server.Service.with_gate(svc, ["job_heartbeat"]), ["job_heartbeat", "step_guard"])
        called = {n.func.attr for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(server.Service.reading))))
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertIn("with_gate", called)          # the server's reading carries the gate's words


if __name__ == "__main__":
    unittest.main()
