"""The key swap (VAULT.md): an API key that an agent reads stays out of its sessions. The session holds a placeholder,
and the vault's swap proxy puts the real key into the Authorization header of an HTTPS request to the key's own site.

Five parts. The proxy's reading of a request head. A real proxy in this process, with a local HTTPS site, real
certificates that the openssl program makes, and stand-ins for the kernel's table of sockets and for the broker. The
broker's part, with the in-process hub of the vault tests: the placeholder, the question at each use, and the end of a
grant. The hub's rule and routes. The helper's variables and the installer's step. The hub's take-back and delivery
of a value on a machine that swaps keys, with the pieces of the central vault's end-to-end test. Made-up keys and
example hosts only; nothing here touches this computer's own vault, and no test leaves a folder or a server.

What no test here proves is in test_key_swap_e2e.py (the two OS users, the kernel's table, real clients) and on the
first server (the units under systemd)."""
import base64
import contextlib
import errno
import faulthandler
import hashlib
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import socket
import select
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import uuid
from unittest.mock import patch

import fleet
import hub
import hubsetup
import leftovers
from leftovers import scratch_home
import lifecycle
import owner_mcp
import test_central_e2e
import test_grants
import test_vault
import vault

HOST, OTHER_HOST = "api.example.com", "files.example.com"
KEY = "sk-example-only-key-0123456789abcdef"                # made up: the "real" key of these tests
PLACE = "vaultswap_" + "a1" * 20
OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"
POLL = select.poll          # the real one: a test patches select.poll (vault.select is this module) to make it fail


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)
    # A module that still runs after 540 s writes the stack of each thread to stderr, before CI ends it at 600 s
    # with no name of a test (.github/ci_py_shard.py): the trace names the wait.
    faulthandler.dump_traceback_later(540)


def tearDownModule():
    faulthandler.cancel_dump_traceback_later()


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for case in (Reading, Rule, Proxy, Start, Configure, ProgramSource, Installer, Helper, HubSilence):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(Configuration(name) for name in Configuration.__dict__ if name.startswith("test_"))
    suite.addTests(BrokerPart(name) for name in BrokerPart.__dict__ if name.startswith("test_"))
    suite.addTests(HubRoutes(name) for name in HubRoutes.__dict__ if name.startswith("test_"))
    suite.addTests(Delivery(name) for name in Delivery.__dict__ if name.startswith("test_"))
    suite.addTests(Fact(name) for name in Fact.__dict__ if name.startswith("test_"))
    suite.addTests(Wish(name) for name in Wish.__dict__ if name.startswith("test_"))
    suite.addTests(loader.loadTestsFromTestCase(WishPressReset))
    suite.addTests(ChecksWait(name) for name in ChecksWait.__dict__ if name.startswith("test_"))
    suite.addTests(AnswerLines(name) for name in AnswerLines.__dict__ if name.startswith("test_"))
    return suite


def head(*lines):
    return b"\r\n".join(x.encode() for x in lines)


def basic(text):
    return "Basic " + base64.b64encode(text.encode()).decode()


class Reading(unittest.TestCase):
    """The proxy's reading of one request head, with no socket."""

    def test_a_plain_request_head_is_read_and_written_again_from_its_parts(self):
        got = vault.swap_request(head("POST /v1/items?x=1 HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE,
                                      "Content-Type: application/json", "X-Empty:"), HOST, 443)
        self.assertEqual(got, (b"POST", b"/v1/items?x=1", [(b"Host", HOST.encode()),
                                                           (b"Authorization", ("Bearer " + PLACE).encode()),
                                                           (b"Content-Type", b"application/json"), (b"X-Empty", b"")]))
        port = vault.swap_request(head("GET / HTTP/1.1", f"Host: {HOST}:8443"), HOST, 8443)
        self.assertEqual(port[0], b"GET")

    def test_a_head_that_two_readers_can_read_in_two_ways_is_refused(self):
        good = ["GET /a HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE]
        for why, lines in (("a bare line feed", [good[0], good[1], "X-A: 1\nAuthorization: Bearer " + PLACE]),
                           ("a folded line", good[:2] + ["X-A: 1", " Authorization: Bearer " + PLACE]),
                           ("a space before the colon", good[:2] + ["Authorization : Bearer " + PLACE]),
                           ("a NUL", good[:2] + ["X-A: a\0b"]),
                           ("a control character in a value", good[:2] + ["X-A: a\x0bb"]),
                           ("no colon", good[:2] + ["Authorization Bearer"]),
                           ("HTTP/1.0", ["GET /a HTTP/1.0"] + good[1:]),
                           ("a full address", ["GET https://" + OTHER_HOST + "/a HTTP/1.1"] + good[1:]),
                           ("a small-letter method", ["get /a HTTP/1.1"] + good[1:]),
                           ("no Host", [good[0], good[2]]),
                           ("two Hosts", good + ["Host: " + OTHER_HOST]),
                           ("another Host", [good[0], "Host: " + OTHER_HOST, good[2]]),
                           ("the Host of another port", [good[0], f"Host: {HOST}:8443", good[2]])):
            with self.subTest(why):
                self.assertIsInstance(vault.swap_request(head(*lines), HOST, 443), str)
        many = [good[0], good[1]] + [f"X-{i}: 1" for i in range(vault.SWAP_HEADERS)]
        self.assertIsInstance(vault.swap_request(head(*many), HOST, 443), str)

    def found(self, *headers, target=b"/"):
        return vault.swap_found(target, [(n.encode(), v.encode()) for n, v in headers])

    def test_a_key_goes_into_the_authorization_header_only_and_as_the_whole_credential(self):
        for value, form in (("Bearer " + PLACE, "bearer"), ("bearer " + PLACE, "bearer"), ("BEARER " + PLACE, "bearer"),
                            ("token " + PLACE, "token"), ("Token " + PLACE, "token"),
                            ("Key " + PLACE, "key"), ("key " + PLACE, "key"),
                            (basic(PLACE + ":"), "basic-user"), (basic(PLACE + ":x:y"), "basic-user"),
                            (basic("user:" + PLACE), "basic-password"), (basic(":" + PLACE), "basic-password")):
            with self.subTest(value=value):
                self.assertEqual(self.found(("Host", HOST), ("authorization", value)), (PLACE, form, False))
        self.assertEqual(self.found(("Host", HOST), ("Authorization", "Bearer some-other-token")), (None, None, False))
        self.assertEqual(self.found(("Host", HOST)), (None, None, False))

    def test_a_key_goes_as_the_whole_value_of_the_one_header_that_a_header_form_names(self):
        """The form header:<name> (ElevenLabs takes its key in xi-api-key): the whole value of one header whose name
        holds a credential's word, in any case and with the spaces around a value that the head's reader takes off."""
        for name, form in (("xi-api-key", "header:xi-api-key"), ("XI-API-KEY", "header:xi-api-key"),
                           ("X-Api-Key", "header:x-api-key"), ("x-auth-token", "header:x-auth-token")):
            with self.subTest(name=name):
                self.assertEqual(self.found(("Host", HOST), (name, PLACE), ("Accept", "*/*")), (PLACE, form, False))
        read = vault.swap_request(head("GET /v1/models HTTP/1.1", "Host: " + HOST, "xi-api-key: \t " + PLACE + "  "),
                                  HOST, 443)
        self.assertEqual(vault.swap_found(read[1], read[2]), (PLACE, "header:xi-api-key", False))

    def test_a_placeholder_in_each_other_place_or_form_is_no_place_for_a_key(self):
        other = "vaultswap_" + "b2" * 20
        for why, headers, target in (
                ("a header with no word of a credential", [("X-Debug", PLACE)], b"/"),
                ("a header that a site gives back", [("Idempotency-Key", PLACE)], b"/"),
                ("a request's id", [("X-Request-Id", PLACE)], b"/"),
                ("a header of CSRF", [("X-CSRF-Token", PLACE)], b"/"),
                ("a header of XSRF", [("X-XSRF-TOKEN", PLACE)], b"/"),
                ("a header of the browser", [("Sec-Api-Key", PLACE)], b"/"),
                ("a header that names who is signed in", [("X-Authenticated-Key", PLACE)], b"/"),
                ("the proxy's own header", [("Proxy-Authorization", PLACE)], b"/"),
                ("a header name with _", [("xi_api_key", PLACE)], b"/"),
                ("text beside it in a header", [("xi-api-key", PLACE + "x")], b"/"),
                ("a second header of its name", [("xi-api-key", PLACE), ("Xi-Api-Key", "x")], b"/"),
                ("a second header of its name with _", [("xi-api-key", PLACE), ("xi_api_key", "x")], b"/"),
                ("two named headers that each could be a key", [("xi-api-key", PLACE), ("x-api-key", other)], b"/"),
                ("a named header and Authorization", [("xi-api-key", PLACE), ("Authorization", "Bearer " + other)],
                 b"/"),
                ("Key with no space", [("Authorization", "Key" + PLACE)], b"/"),
                ("a header name", [(PLACE, "1")], b"/"),
                ("the request line", [("Authorization", "Bearer x")], ("/?key=" + PLACE).encode()),
                ("text after it", [("Authorization", "Bearer " + PLACE + "x")], b"/"),
                ("text before it", [("Authorization", "Bearer x" + PLACE)], b"/"),
                ("two spaces", [("Authorization", "Bearer  " + PLACE)], b"/"),
                ("no scheme word", [("Authorization", PLACE)], b"/"),
                ("another scheme word", [("Authorization", "Splunk " + PLACE)], b"/"),
                ("two of them", [("Authorization", f"Bearer {PLACE} {other}")], b"/"),
                ("Basic with two of them", [("Authorization", basic(f"{PLACE}:{other}"))], b"/"),
                ("Basic with text beside it", [("Authorization", basic(f"user:x{PLACE}"))], b"/"),
                ("Basic with no colon", [("Authorization", basic(PLACE))], b"/"),
                ("Basic with a colon in the user", [("Authorization", basic(f"a:b:{PLACE}"))], b"/"),
                ("a second Authorization header", [("Authorization", "Bearer " + PLACE), ("Authorization", "Bearer x")], b"/"),
                ("two Authorization headers with one each", [("Authorization", "Bearer " + PLACE),
                                                             ("authorization", "token " + other)], b"/")):
            with self.subTest(why):
                name, form, elsewhere = self.found(("Host", HOST), *headers, target=target)
                self.assertTrue(elsewhere)

    def test_the_value_takes_the_place_of_the_placeholder_in_the_form_that_was_found(self):
        put = lambda value: dict(vault.swap_put([(b"Authorization", value.encode()), (b"X-A", b"1")], PLACE, KEY))
        self.assertEqual(put("Bearer " + PLACE), {b"Authorization": ("Bearer " + KEY).encode(), b"X-A": b"1"})
        self.assertEqual(put("token " + PLACE)[b"Authorization"], ("token " + KEY).encode())
        self.assertEqual(put("Key " + PLACE)[b"Authorization"], ("Key " + KEY).encode())
        self.assertEqual(put(basic(PLACE + ":"))[b"Authorization"], basic(KEY + ":").encode())
        self.assertEqual(put(basic("user:" + PLACE))[b"Authorization"], basic("user:" + KEY).encode())
        # a header form: that one header's whole value, and no other header, Authorization included
        named = vault.swap_put([(b"Authorization", ("Bearer " + PLACE).encode()), (b"Xi-Api-Key", PLACE.encode()),
                                (b"X-A", PLACE.encode())], PLACE, KEY, "header:xi-api-key")
        self.assertEqual(named, [(b"Authorization", ("Bearer " + PLACE).encode()), (b"Xi-Api-Key", KEY.encode()),
                                 (b"X-A", PLACE.encode())])

    def test_a_site_is_an_https_address_with_a_dns_name(self):
        self.assertEqual(vault.swap_site("https://API.Example.com/v1/x"), (HOST, 443))
        self.assertEqual(vault.swap_site("https://api.example.com.:8443"), (HOST, 8443))
        for bad in ("http://api.example.com", "https://203.0.113.7", "https://[2001:db8::1]", "https://user@api.example.com",
                    "https://bücher.example", "https://" + "a" * 250 + ".example", "api.example.com", "", None, 7):
            with self.subTest(bad=bad):
                self.assertIsNone(vault.swap_site(bad))
        self.assertEqual((vault.swap_origin(HOST, 443), vault.swap_origin(HOST, 8443)), (HOST, HOST + ":8443"))
        # one written form for the hub and the vault: what the hub names is what the vault asks back
        self.assertEqual(lifecycle.key_site("https://API.example.com:443/v1"), "https://" + HOST)
        self.assertEqual(lifecycle.key_site("https://api.example.com:8443"), f"https://{HOST}:8443")
        self.assertEqual(vault.swap_site(lifecycle.key_site("https://api.example.com:8443/x")), (HOST, 8443))
        self.assertEqual(lifecycle.KEY_FORMS, vault.SWAP_FORMS)

    def test_the_hub_and_the_vault_take_the_same_forms_by_the_whole_rule_and_by_the_shape(self):
        """One rule in two programs (vault.py stands alone): what the owner's route takes, the broker's read takes, and
        a stored form that a later release refuses keeps its shape, so a team.json and a broker's list still load."""
        whole = ("bearer", "token", "basic-user", "basic-password", "key", "header:xi-api-key", "header:x-api-key",
                 "header:api-key", "header:apikey", "header:x-auth-token", "header:ocp-apim-subscription-key",
                 "header:x-goog-api-key", "header:client-secret", "header:private-token", "header:x-auth")
        # a later release's word of the Authorization header, and a name that a later release refuses: shapes
        shape = ("header:authorization", "header:proxy-authorization", "header:upgrade", "header:idempotency-key",
                 "header:x-csrf-token", "header:x-xsrf-token", "header:sec-api-key", "header:x-authenticated-key",
                 "header:x-request-id", "header:accept", "header:a", "splunk", "header", "a" * 40)
        neither = ("Bearer", "KEY", "header:", "header:Xi-Api-Key", "header:xi_api_key", "header:-key",
                   "header:" + "k" * 65, "header:x key", "headers:x-api-key", "a" * 41, "1key", "bearer token", "",
                   None, 7, ["key"], {"form": "key"})
        for form in whole + shape + neither:
            with self.subTest(form=form):
                self.assertEqual((lifecycle.key_form(form, full=True), lifecycle.key_form(form)),
                                 (form in whole, form in whole + shape))
                self.assertEqual((vault.swap_form(form, full=True), vault.swap_form(form)),
                                 (form in whole, form in whole + shape))
        self.assertEqual((lifecycle.KEY_HEADER_WORDS, lifecycle.KEY_HEADER_NEVER, lifecycle.KEY_HEADER_NEVER_PARTS),
                         (vault.SWAP_HEADER_WORDS, vault.SWAP_HEADER_NEVER, vault.SWAP_HEADER_NEVER_PARTS))
        self.assertEqual(lifecycle.KEY_HEADER_NAME.pattern, vault.SWAP_HEADER_NAME.pattern)
        for name in vault.SWAP_NOT_PASSED:      # a key's header is never one that the proxy does not pass
            self.assertFalse(lifecycle.key_form("header:" + name.decode(), full=True), name)
            self.assertFalse(vault.swap_form("header:" + name.decode(), full=True), name)

    def test_the_user_of_a_connection_is_the_row_with_exactly_its_addresses_and_ports(self):
        """The kernel's table of sockets: only the row of this connection's other end names its user."""
        def four(ip):
            return "%08X" % int.from_bytes(socket.inet_aton(ip), sys.byteorder)

        def row(local, local_port, remote, remote_port, uid, mapped=False):
            lead = "0000000000000000" + ("FFFF0000" if sys.byteorder == "little" else "0000FFFF") if mapped else ""
            return (f"   0: {lead}{four(local)}:{local_port:04X} {lead}{four(remote)}:{remote_port:04X} 01 "
                    f"00000000:00000000 00:00000000 00000000  {uid}        0 12345 1 0000000000000000 20 4 30 10 -1\n")

        class Conn:
            def getpeername(self):
                return ("127.0.0.1", 40000)

            def getsockname(self):
                return ("127.0.0.1", 876)
        folder = Path(tempfile.mkdtemp(prefix="fleet-key-swap-table-"))
        self.addCleanup(shutil.rmtree, folder, True)
        v4, v6 = folder / "tcp", folder / "tcp6"
        top = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        near = (row("127.0.0.1", 40001, "127.0.0.1", 876, 2001) + row("127.0.0.1", 40000, "127.0.0.1", 877, 2002)
                + row("127.0.0.2", 40000, "127.0.0.1", 876, 2003) + row("127.0.0.1", 876, "127.0.0.1", 40000, 990))
        self.assertEqual(vault.SWAP_TABLES, (("/proc/net/tcp", False), ("/proc/net/tcp6", True)))
        with patch.object(vault, "SWAP_TABLES", ((str(v4), False), (str(v6), True))), \
                patch.dict(vault.EGRESS_LOOKUP, {socket.IPPROTO_TCP: False}):      # the table: no kernel lookup here
            v4.write_text(top + near)
            v6.write_text(top)
            self.assertIsNone(vault.swap_peer(Conn()))          # other ports, another address, and the proxy's own end
            v4.write_text(top + near + row("127.0.0.1", 40000, "127.0.0.1", 876, 2004))
            self.assertEqual(vault.swap_peer(Conn()), 2004)
            v4.write_text(top + near)
            v6.write_text(top + row("127.0.0.1", 40001, "127.0.0.1", 876, 2006, mapped=True)
                          + row("127.0.0.1", 40000, "127.0.0.1", 876, 2005, mapped=True))
            self.assertEqual(vault.swap_peer(Conn()), 2005)     # a program with one socket for both IP versions
            v4.unlink()
            v6.unlink()
            self.assertIsNone(vault.swap_peer(Conn()))          # a machine with no such table

    def test_call_api_is_no_second_road_for_a_key_that_swaps(self):
        """On a machine that swaps keys, the broker sends a key that the hub names with a site only as the proxy
        does: to that site, in the Authorization header, in the key's own form."""
        swaps, plain = {"_swap": {}}, {}
        item = {"url": "https://api.example.com/v1", "password": KEY, "username": "AC123"}
        named = {"site": "https://" + HOST, "form": "bearer"}

        def may(conf, confirmed, auth, login=item, headers=None):
            return vault.swap_call(conf, confirmed, {"auth": auth, "headers": headers or {}}, login)
        self.assertTrue(may(swaps, named, "bearer"))
        self.assertTrue(may(swaps, dict(named, form="basic-password"), "basic"))
        voice = dict(named, form="header:xi-api-key")              # call_api's own header auth, of the form's header
        self.assertTrue(may(swaps, voice, "header:xi-api-key"))
        self.assertTrue(may(swaps, voice, "header:Xi-Api-Key", headers={"Accept": "audio/mpeg"}))
        # a header of the agent's that a site reads as the key's own, which it could join to the key
        self.assertFalse(may(swaps, voice, "header:xi-api-key", headers={"xi_api_key": "x"}))
        # a stored form that only its shape lets through (a later release refuses the name): the read and the proxy
        # refuse it, and so does call_api
        self.assertFalse(may(swaps, dict(named, form="header:x-request-id"), "header:X-Request-Id"))
        for why, confirmed, auth, login in (
                ("a header of the agent's choice", named, "header:X-Request-Id", item),
                ("another header for a header form", voice, "header:X-Api-Key", item),
                ("a header with _ for a header form", voice, "header:xi_api_key", item),
                ("bearer for a header form", voice, "bearer", item),
                ("a form that only the proxy sends", dict(named, form="key"), "bearer", item),
                ("basic for a bearer key", named, "basic", item),
                ("bearer for a basic key", dict(named, form="basic-password"), "bearer", item),
                ("a form that only the proxy sends", dict(named, form="token"), "bearer", item),
                ("the key as the user name", dict(named, form="basic-user"), "basic", item),
                ("the saved item's other address", named, "bearer", dict(item, url="https://files.example.com")),
                ("another port", named, "bearer", dict(item, url="https://api.example.com:8443")),
                ("plain HTTP", named, "bearer", dict(item, url="http://api.example.com")),
                ("an item with no address", named, "bearer", {"password": KEY}),
                ("a site that is none", dict(named, site="https://203.0.113.7"), "bearer", item)):
            with self.subTest(why):
                self.assertFalse(may(swaps, confirmed, auth, login))
        self.assertTrue(may(plain, named, "header:X-Request-Id"))          # a machine that does not swap: as before
        self.assertTrue(may(swaps, {}, "header:X-Api-Key"))                # a key with no site: as before

    def test_the_configuration_takes_the_part_swap_in_its_form_and_no_other(self):
        part = {"user": "founderizer-swap", "vault": "fleet-vault", "port": 876, "openssl": "/usr/bin/openssl"}
        self.assertTrue(vault.swap_shape(part))
        for bad in (dict(part, port="876"), dict(part, port=0), dict(part, port=True), dict(part, openssl="openssl"),
                    dict(part, extra=1), {k: v for k, v in part.items() if k != "vault"}, dict(part, user=""), [], None):
            with self.subTest(bad=bad):
                self.assertFalse(vault.swap_shape(bad))

    def test_the_proxys_unit_has_its_own_user_and_a_restart_of_the_broker_does_not_touch_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vault.main(["unit", "--swap", "--config", "/etc/fleet-vault/vault.json"]), 0)
        unit = out.getvalue()
        for line in ("User=founderizer-swap", "Group=founderizer-swap", "After=network-online.target fleet-vault.service",
                     "NotifyAccess=all",        # the process that takes over tells systemd that it is the main one
                     "AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
                     "StateDirectoryMode=0700", "RuntimeDirectoryPreserve=yes", "NoNewPrivileges=yes", "Restart=always",
                     " swap --config /etc/fleet-vault/vault.json"):
            self.assertIn(line, unit)
        for absent in ("ProtectProc", "ProcSubset", "RestrictAddressFamilies", "Group=fleet-agents"):
            self.assertNotIn(absent, unit)             # it reads /proc/net/tcp, and it is no agent user
        for absent in ("PartOf=", "BindsTo=", "Type="):
            self.assertNotIn(absent, unit)             # a restart of the broker would cut each open connection
        for bad in (["--user", "fleet-swap"], ["--group", "fleet-agents"], ["--central"]):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                vault.main(["unit", "--swap", "--config", "/etc/fleet-vault/vault.json"] + bad)


class Configuration(test_vault.BrokerConfiguration):
    """The broker's configuration with the part "swap": load_config checks its form, and the machine's facts are read
    at each start, by the broker and by the proxy."""
    PART = {"user": "founderizer-swap", "vault": "fleet-vault", "port": 876, "openssl": "/usr/bin/openssl"}

    def test_a_configuration_with_the_part_loads_and_one_with_a_wrong_part_stops_the_broker(self):
        self.assertEqual(self.load(swap=self.PART)["swap"], self.PART)
        self.assertNotIn("swap", self.load())                               # and without it, as before
        for bad in (dict(self.PART, port="876"), dict(self.PART, more=1), {"user": "founderizer-swap"}, True, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(SystemExit, "swap must be the key swap of this machine"):
                self.load(swap=bad)
        with self.assertRaisesRegex(SystemExit, "needs exactly"):           # each other key that nobody knows, as before
            self.load(swop=self.PART)

    def test_the_central_vault_takes_no_such_part(self):
        central = {"central": True, "hub_uid": os.getuid() + 1, "fleet": "0123456789abcdef", "owner_keys": [],
                   "age": str(self.dir / "age"), "age_key": "/var/lib/c/age.key", "store": "/var/lib/c/store.age",
                   "store_key": "/var/lib/c/store.key", "socket": "/run/c/vault.sock", "state": "/var/lib/c/state.json",
                   "swap": self.PART}
        path = self.dir / "central.json"
        path.write_text(json.dumps(central))
        path.chmod(0o644)
        with self.assertRaisesRegex(SystemExit, "A central vault's configuration needs exactly"):
            vault.load_config(str(path))

    def facts(self, conf, users, groups):
        def user(name):
            if name not in users:
                raise KeyError(name)
            return type("U", (), {"pw_uid": users[name][0], "pw_gid": users[name][1], "pw_name": name})()

        def group(name):
            if name not in groups:
                raise KeyError(name)
            return type("G", (), {"gr_gid": groups[name][0], "gr_mem": groups[name][1]})()
        with patch.object(vault.pwd, "getpwnam", user), patch.object(vault.grp, "getgrnam", group), \
                patch.object(vault, "unchangeable", lambda path, what: None):
            return vault.swap_part(conf)

    def test_the_machines_facts_of_the_part_are_read_at_each_start(self):
        conf = dict(self.conf, worker_group="fleet-agents", swap=self.PART)
        users = {"founderizer-swap": (990, 990), "fleet-vault": (991, 991)}
        groups = {"fleet-agents": (1500, ["fleet-dev-lead"])}
        part = self.facts(conf, users, groups)
        self.assertEqual((part["uid"], part["vault_uid"], part["group"], part["broker"]),
                         (990, 991, "fleet-agents", "/run/fleet-vault/swap.sock"))
        for why, u, g, c in (("no proxy user", {"fleet-vault": (991, 991)}, groups, conf),
                             ("no vault user", {"founderizer-swap": (990, 990)}, groups, conf),
                             ("no group", users, {}, conf),
                             ("no worker_group", users, groups, {k: v for k, v in conf.items() if k != "worker_group"}),
                             ("root", dict(users, **{"founderizer-swap": (0, 0)}), groups, conf),
                             ("the vault's own user", dict(users, **{"founderizer-swap": (991, 991)}), groups, conf),
                             ("a member of the agents' group", users, {"fleet-agents": (1500, ["founderizer-swap"])}, conf),
                             ("the agents' group as its own", dict(users, **{"founderizer-swap": (990, 1500)}), groups, conf)):
            with self.subTest(why), self.assertRaises(vault.Refused):
                self.facts(c, u, g)
        open_to_all = self.dir / "openssl"                                  # an openssl that an agent can change
        open_to_all.write_text("#!/bin/sh\n")
        open_to_all.chmod(0o777)
        for why, program, words in (("a program that others can write", open_to_all, "The openssl program must be owned by root"),
                                    ("no such program", self.dir / "no-such-openssl", "No such file")):
            with self.subTest(why), \
                    patch.object(vault.pwd, "getpwnam", lambda name: type("U", (), {"pw_uid": users[name][0], "pw_gid": users[name][1], "pw_name": name})()), \
                    patch.object(vault.grp, "getgrnam", lambda name: type("G", (), {"gr_gid": 1500, "gr_mem": []})()), \
                    self.assertRaisesRegex(vault.Refused, words):
                vault.swap_part(dict(conf, swap=dict(self.PART, openssl=str(program))))


class Rule(unittest.TestCase):
    """Which key can swap: the hub's rule, from the owner's settings only."""
    REF = "bws://11111111-2222-4333-8444-555555555551"

    def team(self, **changes):
        team = {"agents": {"dev-lead": {"role": "worker", "runtime": "claude", "machine": "app-1", "can": ["shell"],
                                        "secrets": {self.REF: "read"}}},
                "logins": {self.REF: {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY",
                                      "site": "https://api.example.com/v1"}}}
        for path, value in changes.items():
            where, keys = team, path.split("__")
            for key in keys[:-1]:
                where = where.setdefault(self.REF if key == "REF" else key, {})
            where[self.REF if keys[-1] == "REF" else keys[-1]] = value
        return team

    def test_a_read_key_with_a_site_swaps_for_a_proved_program(self):
        self.assertEqual(lifecycle.key_swap(self.team(), "dev-lead", self.REF), ("https://" + HOST, "bearer"))
        self.assertEqual(lifecycle.key_swap(self.team(logins__REF__form="basic-user"), "dev-lead", self.REF),
                         ("https://" + HOST, "basic-user"))
        self.assertEqual(lifecycle.key_swap(self.team(**{"agents__dev-lead__runtime": "codex"}), "dev-lead", self.REF),
                         ("https://" + HOST, "bearer"))

    def test_each_part_of_the_rule_is_needed(self):
        for why, team in (
                ("a use grant", self.team(**{"agents__dev-lead__secrets": {self.REF: "use"}})),
                ("no grant", self.team(**{"agents__dev-lead__secrets": {}})),
                ("no site", self.team(logins__REF={"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY"})),
                ("an http site", self.team(logins__REF__site="http://api.example.com")),
                ("a site that is an IP address", self.team(logins__REF__site="https://203.0.113.7")),
                ("a login", self.team(logins__REF__kind="login")),
                ("a form that is none", self.team(logins__REF__form="header:")),
                ("a program that nobody proved", self.team(**{"agents__dev-lead__runtime": "grok"})),
                ("a program of the ACP runner", self.team(**{"agents__dev-lead__runtime": "opencode"})),
                ("no program", self.team(**{"agents__dev-lead__runtime": None})),
                ("a site of the program's own provider", self.team(logins__REF__site="https://api.anthropic.com")),
                ("the provider's own name", self.team(logins__REF__site="https://claude.ai")),
                ("the key of a model account", self.team(accounts={"main": {"kind": "key", "provider": "xai",
                                                                            "secret": self.REF}})),
                ("the key of an MCP server", self.team(mcp={"crm": {"title": "CRM", "url": "https://api.example.com/mcp",
                                                                    "auth": "key", "key": "SHOP_API_KEY"}})),
                ("a variable of an MCP program", self.team(mcp={"crm": {"title": "CRM", "command": "crm-mcp",
                                                                        "env": {"CRM_TOKEN": "SHOP_API_KEY"}}}))):
            with self.subTest(why):
                self.assertIsNone(lifecycle.key_swap(team, "dev-lead", self.REF))
        self.assertIsNone(lifecycle.key_swap(self.team(), "another", self.REF))
        self.assertIsNone(lifecycle.key_swap({}, "dev-lead", self.REF))
        self.assertIsNone(lifecycle.key_swap(None, "dev-lead", self.REF))
        # a later release's word, by its shape: the hub names the site, and the broker's read (the whole rule) gives the
        # session nothing, never the key as a value
        self.assertEqual(lifecycle.key_swap(self.team(logins__REF__form="splunk"), "dev-lead", self.REF),
                         ("https://api.example.com", "splunk"))

    def test_a_mint_server_keeps_the_placeholder_of_its_key(self):
        """Door's ruling of 29 November 2026, Q3, a must of the piece "the Manager saves an MCP server with a pool
        key": only the vault reads a mint server's key, outside the session, for the token. Bug: the old rule, in
        which each MCP server that names a key ends its swap, so a mint server, the owner's or the fleet manager's,
        gives each reader of its key the value itself on a machine that swaps keys."""
        minted = {"title": "Cases", "url": "https://api.example.com/mcp", "auth": "mint", "key": "SHOP_API_KEY",
                  "mint": "/tokens"}
        for server in (minted, dict(minted, by="manager")):
            with self.subTest(server=server):
                self.assertEqual(lifecycle.key_swap(self.team(mcp={"cases": server}), "dev-lead", self.REF),
                                 ("https://" + HOST, "bearer"))

    def test_a_site_that_only_looks_like_the_providers_host_swaps(self):
        for site in ("https://api.openai.com", "https://notanthropic.com", "https://anthropic.com.example.com"):
            with self.subTest(site=site):
                self.assertEqual(lifecycle.key_swap(self.team(logins__REF__site=site), "dev-lead", self.REF),
                                 (site, "bearer"))          # a Claude Code agent: its own hosts are Anthropic's

    def test_only_a_proved_program_has_its_own_hosts(self):
        self.assertEqual({name: bool(entry["own_hosts"]) for name, entry in lifecycle.RUNTIMES.items()},
                         {"claude": True, "codex": True, "grok": False, "opencode": False})

    def test_the_variables_keep_the_programs_own_calls_out_of_the_proxy(self):
        env = lifecycle.key_swap_env("http://127.0.0.1:876", "/home/a/.fleet/key-swap-ca.pem",
                                     "/home/a/.fleet/key-swap-sites.pem", ("anthropic.com", "claude.ai"), "100.80.1.2")
        self.assertEqual(env["HTTPS_PROXY"], env["https_proxy"])
        self.assertEqual(env["NO_PROXY"], env["no_proxy"])
        self.assertEqual(env["NO_PROXY"].split(","), ["localhost", "127.0.0.1", "::1", ".localhost", "100.80.1.2",
                                                      "anthropic.com", ".anthropic.com", "claude.ai", ".claude.ai"])
        self.assertEqual({env[k] for k in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO")},
                         {"/home/a/.fleet/key-swap-ca.pem"})
        self.assertEqual((env["NODE_EXTRA_CA_CERTS"], env["NODE_USE_ENV_PROXY"]), ("/home/a/.fleet/key-swap-sites.pem", "1"))
        self.assertNotIn("HTTP_PROXY", env)            # plain HTTP, the hub's own, never goes to the proxy
        self.assertFalse([name for name in env if lifecycle.ENV_RESERVED.fullmatch(name)])


class Site(threading.Thread):
    """A local HTTPS site that keeps what it got: each request's first line and its headers. contexts: the TLS context
    for each host name that a client asks for. only: one context for each client, whatever it asks for. hold: an
    Event that a test sets, and the site then answers a request that it got only after it."""
    def __init__(self, contexts, only=None):
        super().__init__(daemon=True)
        self.contexts, self.only, self.got, self.hold, self.reply = contexts, only, [], None, None
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn):
        try:
            conn.settimeout(10)
            base = self.only
            if base is None:
                base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                base.sni_callback = lambda sock, name, _: setattr(sock, "context", self.contexts[name])
            with base.wrap_socket(conn, server_side=True) as tls:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = tls.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                top, _, rest = data.partition(b"\r\n\r\n")
                lines = top.decode("latin-1").split("\r\n")
                headers = dict(line.split(": ", 1) for line in lines[1:])
                length = int(headers.get("Content-Length", 0))
                while len(rest) < length:
                    rest += tls.recv(65536)
                self.got.append({"line": lines[0], "headers": headers, "lines": lines[1:], "body": rest.decode("latin-1")})
                hold = self.hold
                if hold is not None:
                    hold.wait(20)
                reply = self.reply
                if callable(reply):
                    reply(tls, self.got[-1])
                elif reply is not None:
                    tls.sendall(reply)
                else:
                    body = b"it works\n"
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        except (OSError, ssl.SSLError, KeyError):
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


class Proxy(unittest.TestCase):
    """A real swap proxy in this process. The site's certificates come from a second SwapAuthority, as the "public"
    CAs of this test; the proxy's own come from its own. The broker is `self.said`, and the kernel's table says that
    each connection is this test's own user."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="fleet-key-swap-"))
        leftovers.removed_when_gone(str(cls.dir))                # a test process that is killed removes it too
        for name in ("state", "public", "world", "world-public"):
            (cls.dir / name).mkdir(mode=0o700)
        cls.world = vault.SwapAuthority(str(cls.dir / "world"), str(cls.dir / "world-public"), OPENSSL)
        cls.site = Site({host: cls.world.context(host) for host in (HOST, OTHER_HOST)})
        cls.site.start()
        cls.authority = vault.SwapAuthority(str(cls.dir / "state"), str(cls.dir / "public"), OPENSSL)

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        for authority in (cls.world, cls.authority):
            if authority.held is not None:          # its lock between processes, which a proxy holds to its end
                authority.held.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        self.site.got.clear()
        self.site.reply = None
        self.asked, self.sites, self.answer = [], {(HOST, 443)}, {"ok": True, "value": KEY}
        upstream = ssl.create_default_context(cafile=str(self.dir / "world-public" / (HOST + ".pem")))
        upstream.load_verify_locations(str(self.dir / "world-public" / (OTHER_HOST + ".pem")))
        upstream.verify_flags |= ssl.VERIFY_X509_STRICT
        patched = patch.object(vault.SwapProxy, "agent_user", lambda proxy, uid: uid == os.getuid())
        patched.start()
        self.addCleanup(patched.stop)
        quiet = patch.object(vault, "log", lambda text: self.logged.append(text))
        self.logged = []
        quiet.start()
        self.addCleanup(quiet.stop)
        self.proxy = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=self.ask, site=upstream,
                                     peer=lambda conn: self.uid, reach=self.reach, port=0)
        self.uid = os.getuid()
        threading.Thread(target=self.proxy.serve, daemon=True).start()
        self.addCleanup(self.proxy.close)

    def ask(self, request):
        self.asked.append(request)
        if request["op"] == "site":
            return {"ok": True, "site": (request["host"], request["port"]) in self.sites}
        return self.answer

    def reach(self, host, port, uid=None):
        """Each example host is this test's own local site."""
        if host not in (HOST, OTHER_HOST):
            return None
        return socket.create_connection(("127.0.0.1", self.site.port), timeout=10)

    def connect(self, host=HOST, port=443):
        s = socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10)
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        first = b""
        while b"\r\n\r\n" not in first:
            try:
                chunk = s.recv(4096)
            except OSError:             # the proxy closed the connection with no answer
                break
            if not chunk:
                break
            first += chunk
        return s, first

    def request(self, raw, host=HOST, trust="public"):
        """One request through the proxy as a client that trusts the CA of `host` in the folder `trust`: (the status
        line, the headers, the body)."""
        s, first = self.connect(host)
        self.assertTrue(first.startswith(b"HTTP/1.1 200"), first)
        context = ssl.create_default_context(cafile=str(self.dir / trust / (host + ".pem")))
        context.verify_flags |= ssl.VERIFY_X509_STRICT          # as the default of Python 3.13 and later
        with context.wrap_socket(s, server_hostname=host) as tls:
            tls.sendall(raw)
            data = b""
            while True:
                try:
                    chunk = tls.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                data += chunk
        top, _, body = data.partition(b"\r\n\r\n")
        lines = top.decode("latin-1").split("\r\n")
        return lines[0], dict(line.split(": ", 1) for line in lines[1:] if ": " in line), body.decode("latin-1")

    def wire(self, raw, host=HOST):
        """The answer's bytes as the client reads them from the proxy, whole, for one raw request."""
        s, first = self.connect(host)
        self.assertTrue(first.startswith(b"HTTP/1.1 200"), first)
        context = ssl.create_default_context(cafile=str(self.dir / "public" / (host + ".pem")))
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        data = b""
        with context.wrap_socket(s, server_hostname=host) as tls:
            tls.sendall(raw)
            while True:
                try:
                    chunk = tls.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                data += chunk
        return data

    def get(self, *headers, target="/v1/charges", host=HOST, method="GET", body=""):
        lines = [f"{method} {target} HTTP/1.1", "Host: " + host, *headers]
        if body:
            lines.append(f"Content-Length: {len(body)}")
        return self.request(head(*lines) + b"\r\n\r\n" + body.encode(), host)

    def swaps(self):
        return [r for r in self.asked if r["op"] == "swap"]

    def test_the_key_reaches_its_site_in_the_authorization_header_and_the_client_never_holds_it(self):
        status, headers, body = self.get("Authorization: Bearer " + PLACE, "User-Agent: example/1", method="POST",
                                         body='{"amount": 5}')
        self.assertEqual((status, body), ("HTTP/1.1 200 OK", "it works\n"))
        got = self.site.got[-1]
        self.assertEqual(got["line"], "POST /v1/charges HTTP/1.1")
        self.assertEqual(got["headers"]["Authorization"], "Bearer " + KEY)
        self.assertEqual((got["headers"]["Host"], got["headers"]["User-Agent"], got["body"]), (HOST, "example/1", '{"amount": 5}'))
        self.assertEqual(got["headers"]["Connection"], "close")            # one request for each connection
        self.assertEqual(self.swaps(), [{"op": "swap", "uid": os.getuid(), "host": HOST, "port": 443, "name": PLACE,
                                         "form": "bearer"}])
        self.assertNotIn(KEY, " ".join(self.logged))                       # no value in the proxy's log
        self.assertNotIn(PLACE, " ".join(self.logged))
        self.assertTrue(any("the key of one placeholder" in line for line in self.logged))

    def test_echoed_secret_in_an_upstream_answer_is_scrubbed_and_an_answer_that_cannot_be_is_not_passed(self):
        """R06: an answer of the key's site has any echoed secret (>= 8 bytes, including JSON `\\/`-escaped forms)
        replaced back with its vaultswap_<hex> placeholder in its status line, its headers and its body of any type,
        across Content-Length, chunked boundaries, 1xx hints and gzip, preserving premature-EOF truncation. The proxy
        asks for no coding (`identity`, which it scrubs as it streams) unless the client refuses that, and passes none
        of an answer that it cannot read whole: another coding, or a compressed body that does not decode."""
        import gzip

        def decode_chunked(wire_text):
            buf = wire_text.encode("latin-1")
            out = bytearray()
            while True:
                line, sep, buf = buf.partition(b"\r\n")
                self.assertEqual(sep, b"\r\n")
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size == 0:
                    self.assertEqual(buf, b"\r\n")
                    return out.decode("utf-8")
                self.assertGreaterEqual(len(buf), size + 2)
                out.extend(buf[:size])
                self.assertEqual(buf[size:size + 2], b"\r\n")
                buf = buf[size + 2:]

        for ctype in ("application/json; charset=utf-8", "application/problem+json", "text/plain", "application/xml"):
            raw = f'{{"error":"invalid_api_key: {KEY}"}}'.encode()
            self.site.reply = (f"HTTP/1.1 401 Unauthorized\r\nContent-Type: {ctype}\r\n"
                               f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n").encode() + raw
            status, headers, body = self.get("Authorization: Bearer " + PLACE, "Accept-Encoding: br, zstd, gzip, deflate")
            want = f'{{"error":"invalid_api_key: {PLACE}"}}'
            self.assertEqual((status, body, int(headers["Content-Length"])),
                             ("HTTP/1.1 401 Unauthorized", want, len(want)), ctype)
            self.assertEqual(self.site.got[-1]["headers"].get("Accept-Encoding"), "identity")
            self.assertNotIn(KEY, body)
        # Chunked response splitting the secret right across two HTTP chunks (+ 103 Early Hints before 400)
        mid = len(KEY) // 2
        c1, c2 = (f'{{"detail":"bad {KEY[:mid]}').encode(), (f'{KEY[mid:]}"}}').encode()

        def send_split_chunks(tls, _got):
            tls.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
            tls.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            tls.sendall(f"{len(c1):x}\r\n".encode() + c1 + b"\r\n")
            tls.sendall(f"{len(c2):x}\r\n".encode() + c2 + b"\r\n0\r\n\r\n")
        self.site.reply = send_split_chunks
        s, first = self.connect(HOST)
        self.assertTrue(first.startswith(b"HTTP/1.1 200"))
        ctx = ssl.create_default_context(cafile=str(self.dir / "public" / (HOST + ".pem")))
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        with ctx.wrap_socket(s, server_hostname=HOST) as tls:
            tls.sendall(f"GET /v1/charges HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {PLACE}\r\n\r\n".encode())
            full_wire = b""
            while True:
                try:
                    part = tls.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not part:
                    break
                full_wire += part
        self.assertNotIn(KEY.encode(), full_wire)
        self.assertTrue(full_wire.startswith(b"HTTP/1.1 103 Early Hints\r\n"))
        _, _, after_103 = full_wire.partition(b"\r\n\r\n")
        head_400, _, raw_chunked_b = after_103.partition(b"\r\n\r\n")
        self.assertTrue(head_400.startswith(b"HTTP/1.1 400 Bad Request\r\n"))
        self.assertEqual(decode_chunked(raw_chunked_b.decode("latin-1")), f'{{"detail":"bad {PLACE}"}}')
        # JSON \/-escaped secret variant & premature EOF Content-Length truncation preservation
        slash_key = "sk-live-slash/part/0123456789"
        self.answer = {"ok": True, "value": slash_key}
        slash_raw = b'{"echo":"sk-live-slash\\/part\\/0123456789"}'
        self.site.reply = (b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
                           + f"Content-Length: {len(slash_raw)}\r\nConnection: close\r\n\r\n".encode() + slash_raw)
        status, _hdrs, slash_body = self.get("Authorization: Bearer " + PLACE)
        self.assertEqual(slash_body, f'{{"echo":"{PLACE}"}}')
        trunc_raw = f'{{"echo":"{KEY}'.encode()
        self.answer = {"ok": True, "value": KEY}
        self.site.reply = (b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n"
                           b"Content-Length: 200\r\nConnection: close\r\n\r\n" + trunc_raw)
        status, trunc_hdrs, trunc_body = self.get("Authorization: Bearer " + PLACE)
        self.assertEqual(int(trunc_hdrs["Content-Length"]), 200)
        self.assertLess(len(trunc_body), 200)
        self.assertNotIn(KEY, trunc_body)
        # A coding that the proxy cannot read (br): none of the answer goes on, only the proxy's own 502
        br_blob = b"\x8b\x0f\x80" + KEY.encode() + b"\x03"
        self.site.reply = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\n"
                           + f"Content-Length: {len(br_blob)}\r\nConnection: close\r\n\r\n".encode() + br_blob)
        status, br_headers, br_body = self.get("Authorization: Bearer " + PLACE)
        self.assertEqual((status, json.loads(br_body)), ("HTTP/1.1 502 Bad Gateway", {"error": vault.SWAP_UNSCRUBBED}))
        self.assertIn("X-Founderizer-Vault", br_headers)
        # Gzip-compressed JSON error body
        gz = gzip.compress(f'{{"echo":"{KEY}"}}'.encode())
        self.site.reply = (b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
                           + f"Content-Length: {len(gz)}\r\nConnection: close\r\n\r\n".encode() + gz)
        status, headers, gz_body = self.get("Authorization: Bearer " + PLACE)
        unpacked = gzip.decompress(gz_body.encode("latin-1")).decode("utf-8")
        self.assertEqual(unpacked, f'{{"echo":"{PLACE}"}}')
        # A gzip body that ends before its length cannot be scrubbed: none of its bytes go on
        self.site.reply = (b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
                           + f"Content-Length: {len(gz) + 50}\r\nConnection: close\r\n\r\n".encode() + gz)
        self.assertEqual(self.get("Authorization: Bearer " + PLACE)[2], "")
        # ... nor one that does not decode whole, nor a second member that a reader of the first one alone would miss,
        # nor one that is larger than the proxy reads (its length, or its decoded bytes)
        second = gzip.compress(b'{"ok":true}') + gzip.compress(f'{{"echo":"{KEY}"}}'.encode())
        for blob, length in ((gz[:-9] + b"\x00" * 9, None), (second, None), (gz, vault.SWAP_SCRUB_MAX + 1),
                             (gzip.compress(b" " * (vault.SWAP_SCRUB_MAX + 1) + KEY.encode()), None)):
            self.site.reply = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n"
                               + f"Content-Length: {length or len(blob)}\r\nConnection: close\r\n\r\n".encode() + blob)
            status, _hdrs, got = self.get("Authorization: Bearer " + PLACE)
            if blob is second:
                self.assertEqual(gzip.decompress(got.encode("latin-1")), f'{{"ok":true}}{{"echo":"{PLACE}"}}'.encode())
            else:
                self.assertEqual((status, json.loads(got)),
                                 ("HTTP/1.1 502 Bad Gateway", {"error": vault.SWAP_UNSCRUBBED}))
        # The proxy asks for no coding unless the client refuses that (RFC 9110 12.5.3), and then only for the codings
        # that it reads and the client takes; a client that takes none of those gets no request sent
        for given, asked in ((None, "identity"), ("br, zstd, gzip, deflate", "identity"),
                             ("gzip;q=0, deflate, br", "identity"), ("identity;q=0, gzip;q=0.5, br", "gzip"),
                             ("*;q=0, deflate", "deflate"), ("identity; Q=0.000, gzip;q=0, deflate", "deflate")):
            self.get("Authorization: Bearer " + PLACE, *([f"Accept-Encoding: {given}"] if given else []))
            self.assertEqual(self.site.got[-1]["headers"].get("Accept-Encoding"), asked, given)
        sent = len(self.site.got)
        status, _hdrs, refused = self.get("Authorization: Bearer " + PLACE, "Accept-Encoding: identity;q=0, br")
        self.assertEqual((status, len(self.site.got)), ("HTTP/1.1 406 Not Acceptable", sent))
        # The client's TE does not reach the site (a field of one hop), and an answer in a transfer coding other than
        # chunked alone gets the proxy's own 502, none of its bytes: unchunked and passed as it is, a gzip transfer
        # coding would carry the key past the scrub
        self.site.reply = None
        self.get("Authorization: Bearer " + PLACE, "TE: gzip, trailers")
        self.assertNotIn("TE", self.site.got[-1]["headers"])
        packed = gzip.compress(f'{{"echo":"{KEY}"}}'.encode())
        for coding, sent_body in (("gzip, chunked", f"{len(packed):x}\r\n".encode() + packed + b"\r\n0\r\n\r\n"),
                                  ("gzip", packed)):
            self.site.reply = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: {coding}\r\n"
                               f"Connection: close\r\n\r\n").encode() + sent_body
            status, _hdrs, got = self.get("Authorization: Bearer " + PLACE)
            self.assertEqual((status, json.loads(got)), ("HTTP/1.1 502 Bad Gateway", {"error": vault.SWAP_UNSCRUBBED}),
                             coding)
        # A head with a bare LF or CR, or a folded line, gets the proxy's own 502 too: a lenient client reads the
        # Content-Encoding there that the proxy's split does not, and would get a gzip body that was never scrubbed
        for hidden in (b"X-Note: a\nContent-Encoding: gzip", b"X-Note: a\rContent-Encoding: gzip",
                       b"X-Note: a\r\n Content-Encoding: gzip", b"X-Note: a\r\n\tContent-Encoding: gzip"):
            self.site.reply = (b"HTTP/1.1 200 OK\r\n" + hidden + b"\r\nContent-Type: application/json\r\n"
                               + f"Content-Length: {len(packed)}\r\nConnection: close\r\n\r\n".encode() + packed)
            status, _hdrs, got = self.get("Authorization: Bearer " + PLACE)
            self.assertEqual((status, json.loads(got)), ("HTTP/1.1 502 Bad Gateway", {"error": vault.SWAP_UNSCRUBBED}),
                             hidden)
        # the values of Transfer-Encoding, Content-Length and Content-Encoding are scrubbed too (a HEAD answer's
        # head passes whole)
        self.site.reply = (f"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, {KEY}\r\nContent-Length: {KEY}\r\n"
                           f"Content-Encoding: {KEY}\r\nConnection: close\r\n\r\n").encode()
        wire = self.wire(head("HEAD /v1/charges HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE)
                         + b"\r\n\r\n")
        self.assertIn(f"\r\nTransfer-Encoding: chunked, {PLACE}\r\nContent-Length: {PLACE}\r\n"
                      f"Content-Encoding: {PLACE}\r\n".encode(), wire)
        self.assertNotIn(KEY.encode(), wire)
        # the status line, a header's name and a header line with no colon are scrubbed too
        self.site.reply = (f"HTTP/1.1 401 bad key {KEY}\r\nContent-Type: text/plain\r\nX-Echo {KEY}\r\n"
                           f"X-{KEY}: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno").encode()
        wire = self.wire(head("GET /v1/charges HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE)
                         + b"\r\n\r\n")
        self.assertTrue(wire.startswith(f"HTTP/1.1 401 bad key {PLACE}\r\n".encode()), wire)
        self.assertIn(f"\r\nX-Echo {PLACE}\r\nX-{PLACE}: 1\r\n".encode(), wire)
        self.assertNotIn(KEY.encode(), wire)
        # A Basic credential whose base64 has "/", echoed with JSON's "\/", comes back as the client's own
        self.answer = {"ok": True, "value": "sk-example-basic-key-???"}
        self.site.reply = lambda tls, got: tls.sendall(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
            + json.dumps({"auth": got["headers"]["Authorization"]}).replace("/", "\\/").encode())
        status, _hdrs, basic_body = self.get("Authorization: " + basic("AC123:" + PLACE))
        self.assertIn("/", basic("AC123:sk-example-basic-key-???"))
        self.assertEqual(json.loads(basic_body), {"auth": basic("AC123:" + PLACE)})
        self.answer = {"ok": True, "value": KEY}
        # A body of any type holds no echoed key, also a binary one or one with no type; <8-byte values are not
        # scrubbed
        blob = b"\x89PNG\r\n\x1a\n" + KEY.encode() + b"\x00\xff"
        for ctype in ("Content-Type: application/octet-stream\r\n", ""):
            self.site.reply = (f"HTTP/1.1 200 OK\r\n{ctype}".encode()
                               + f"Content-Length: {len(blob)}\r\nConnection: close\r\n\r\n".encode() + blob)
            status, _headers, got_blob = self.get("Authorization: Bearer " + PLACE)
            self.assertEqual(got_blob.encode("latin-1"), blob.replace(KEY.encode(), PLACE.encode()), ctype)
        self.answer = {"ok": True, "value": "short77"}
        short_raw = b'{"echo":"short77"}'
        self.site.reply = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                           + f"Content-Length: {len(short_raw)}\r\nConnection: close\r\n\r\n".encode() + short_raw)
        self.assertEqual(self.get("Authorization: Bearer " + PLACE)[2], '{"echo":"short77"}')

    def test_a_scrubbed_request_whose_site_never_answers_ends_after_its_idle_time(self):
        """A key's site that takes a request with the key, body and all, and then sends nothing holds no connection of
        the agent for ever: after SWAP_SCRUB_IDLE seconds in which no byte moved, the proxy ends it. The site holds
        its answer for 20 seconds here and then sends it, so a proxy with no such limit passes that answer."""
        hold = self.site.hold = threading.Event()
        self.addCleanup(setattr, self.site, "hold", None)
        self.addCleanup(hold.set)
        with patch.object(vault, "SWAP_SCRUB_IDLE", 1):
            s, first = self.connect(HOST)
            self.assertTrue(first.startswith(b"HTTP/1.1 200"), first)
            s.settimeout(60)
            context = ssl.create_default_context(cafile=str(self.dir / "public" / (HOST + ".pem")))
            with context.wrap_socket(s, server_hostname=HOST) as tls:
                tls.sendall(head("POST /v1/charges HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE,
                                 "Content-Length: 13") + b"\r\n\r\n" + b'{"amount": 5}')
                try:
                    data = tls.recv(65536)
                except (ssl.SSLError, OSError):
                    data = b""
        self.assertEqual(data, b"")
        self.assertEqual((self.site.got[-1]["headers"]["Authorization"], self.site.got[-1]["body"]),
                         ("Bearer " + KEY, '{"amount": 5}'))
        # and the reader of the answer ends with it: no thread of the request stays
        deadline = time.monotonic() + 10
        while any(t.name == "swap-scrub" for t in threading.enumerate()) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual([t for t in threading.enumerate() if t.name == "swap-scrub"], [])

    def test_a_fault_in_the_answers_reader_ends_both_connections_and_its_thread(self):
        """R06: whatever ends a scrubbed request, a fault of the answer's reader too, both connections are shut down
        and the reader's thread is joined before swap_scrub_both returns (a believable bug: a fault skipped the
        shutdown and the join of a thread, and left a thread and two connections open). The reader reads and writes
        no socket itself: the one thread that owns both connections' I/O does, so no TLS state has two threads."""
        client, client_peer = socket.socketpair()
        site, site_peer = socket.socketpair()
        for sock in (client, client_peer, site, site_peer):
            self.addCleanup(sock.close)
        seen = []

        def broken(site_side, client_side, method, pairs):
            seen.append((type(site_side), type(client_side)))
            raise RuntimeError("a fault of the reader")
        with patch.object(vault, "swap_relay_down", broken), patch.object(vault, "log", lambda text: None):
            done = threading.Thread(target=vault.swap_scrub_both, daemon=True,
                                    args=(client, site, b"POST", [(KEY.encode(), PLACE.encode())], b"body"))
            done.start()
            done.join(10)
        self.assertFalse(done.is_alive())
        self.assertEqual(seen, [(vault.SwapPipe, vault.SwapPipe)])
        self.assertEqual([t for t in threading.enumerate() if t.name == "swap-scrub"], [])
        got = b""
        for peer in (client_peer, site_peer):
            peer.settimeout(5)
            while True:
                part = peer.recv(65536)
                if not part:
                    break
                got += part
        self.assertEqual(got, b"body")          # the body that came with the head went up, and both ends were shut

    def test_a_scrubbed_answer_reaches_its_client_on_descriptors_from_1024_on(self):
        """R06: the proxy is every agent's HTTPS_PROXY and can hold more than 1024 open files (LimitNOFILE=65536), so
        the one thread of a scrubbed request waits on connections whose descriptors are 1024 or more, and the answer
        reaches the client, scrubbed. Believable bug: select.select, which raises for such a descriptor after the
        request with the key went to the site, so the client gets no answer and sends the request again."""
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1600:
            self.skipTest(f"this process can open no descriptor from 1024 to 1600 (its limit is {hard})")
        if soft != resource.RLIM_INFINITY and soft < 1600:
            resource.setrlimit(resource.RLIMIT_NOFILE, (1600, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        free = []
        for number in range(1100, 1600):            # descriptors that this process does not use
            try:
                os.fstat(number)
            except OSError:
                free.append(number)
                if len(free) == 2:
                    break
        ends = []
        for number in free:
            low, peer = socket.socketpair()
            high = socket.socket(fileno=os.dup2(low.fileno(), number))
            low.close()
            ends.append((high, peer))
            self.addCleanup(peer.close)
            self.addCleanup(high.close)
        (client, client_peer), (site, site_peer) = ends
        self.assertGreaterEqual(min(client.fileno(), site.fileno()), 1024)
        echoed = f'{{"echo":"{KEY}"}}'.encode()
        site_peer.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: %d\r\n\r\n" % len(echoed) + echoed)
        site_peer.shutdown(socket.SHUT_WR)
        done = threading.Thread(target=vault.swap_scrub_both,
                                args=(client, site, b"GET", [(KEY.encode(), PLACE.encode())], b""), daemon=True)
        done.start()
        done.join(10)
        self.assertFalse(done.is_alive())
        client_peer.settimeout(5)
        got = b""
        while True:
            part = client_peer.recv(65536)
            if not part:
                break
            got += part
        want = f'{{"echo":"{PLACE}"}}'.encode()
        self.assertEqual(got, b"HTTP/1.1 400 Bad Request\r\nContent-Length: %d\r\n\r\n" % len(want) + want)

    def test_each_form_of_a_key_is_named_to_the_broker_and_put_back_in_that_form(self):
        for value, form, wanted in (("token " + PLACE, "token", "token " + KEY), ("Key " + PLACE, "key", "Key " + KEY),
                                    (basic(PLACE + ":"), "basic-user", basic(KEY + ":")),
                                    (basic("AC123:" + PLACE), "basic-password", basic("AC123:" + KEY))):
            with self.subTest(form=form):
                self.asked.clear()
                self.assertEqual(self.get("Authorization: " + value)[0], "HTTP/1.1 200 OK")
                self.assertEqual(self.swaps()[0]["form"], form)
                self.assertEqual(self.site.got[-1]["headers"]["Authorization"], wanted)
        # a header form: the key is that header's whole value, and the request gets no Authorization header
        self.asked.clear()
        self.assertEqual(self.get("Xi-Api-Key: " + PLACE, "Accept: audio/mpeg")[0], "HTTP/1.1 200 OK")
        self.assertEqual(self.swaps()[0]["form"], "header:xi-api-key")
        got = self.site.got[-1]["headers"]
        self.assertEqual((got["Xi-Api-Key"], got["Accept"], "Authorization" in got), (KEY, "audio/mpeg", False))

    def test_without_a_context_of_its_own_the_proxy_checks_the_site_against_the_systems_cas(self):
        """The site of these tests has a certificate that no CA of this machine signed: it gets no key."""
        strict = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=self.ask,
                                 peer=lambda conn: os.getuid(), reach=self.reach, port=0)
        self.addCleanup(strict.close)
        self.assertEqual((strict.site.verify_mode, strict.site.check_hostname), (ssl.CERT_REQUIRED, True))
        threading.Thread(target=strict.serve, daemon=True).start()
        self.proxy = strict
        status, headers, body = self.get("Authorization: Bearer " + PLACE)
        self.assertEqual(status, "HTTP/1.1 502 Bad Gateway")
        self.assertIn("a certificate that is the site's own", json.loads(body)["error"])
        self.assertEqual(self.site.got, [])

    def test_no_upgrade_and_no_header_for_a_proxy_reaches_a_keys_site(self):
        status, _, _ = self.get("Authorization: Bearer " + PLACE, "Upgrade: websocket", "Connection: Upgrade, keep-alive",
                                "Keep-Alive: timeout=5", "Proxy-Authorization: Basic eDp5", "Proxy-Connection: keep-alive")
        self.assertEqual(status, "HTTP/1.1 200 OK")
        got = self.site.got[-1]
        # and the one header of the proxy's own: no coding of the answer, which it scrubs as it streams
        self.assertEqual(sorted(got["lines"]), ["Accept-Encoding: identity", "Authorization: Bearer " + KEY,
                                                "Connection: close", "Host: " + HOST])

    def test_the_proxy_reads_its_own_user_from_a_connection_on_this_machine(self):
        for peer, good in ((lambda conn: os.getuid(), True), (lambda conn: os.getuid() + 1, False), (lambda conn: None, False)):
            with self.subTest(good=good):
                proxy = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=self.ask, peer=peer, port=0)
                self.addCleanup(proxy.close)
                self.assertIs(proxy.reads_users(), good)

    def test_a_request_with_no_placeholder_passes_with_no_question_for_a_key(self):
        """And each of its TLS connections has one thread, as those of a request with a key: two threads in one TLS
        state ended the process of every agent's proxy, and one that ended the connection let the other send the rest of
        the body as clear text (4 December 2026)."""
        threads = {}

        def seen(name):
            call = getattr(ssl.SSLSocket, name)

            def use(sock, *args, **kwargs):
                threads.setdefault(sock, set()).add(threading.get_ident())
                return call(sock, *args, **kwargs)
            return patch.object(ssl.SSLSocket, name, use)
        with seen("recv"), seen("send"), seen("shutdown"):
            status, _, body = self.get("Authorization: Bearer my-own-token", method="POST", body="a body")
        self.assertEqual((status, body), ("HTTP/1.1 200 OK", "it works\n"))
        self.assertEqual((self.site.got[-1]["headers"]["Authorization"], self.site.got[-1]["body"]),
                         ("Bearer my-own-token", "a body"))
        self.assertEqual(self.swaps(), [])
        self.assertEqual({len(used) for used in threads.values()}, {1})
        # a silent site ends it only after its client went away: an event stream stays, and nothing of a killed program
        # does (it held two sockets, and one of the user's places, until the machine started again)
        self.site.reply = lambda tls, got: (time.sleep(1.5), tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                                                         b"Connection: close\r\n\r\nok"))
        self.addCleanup(setattr, self.site, "reply", None)
        with patch.object(vault, "SWAP_SCRUB_IDLE", 0):
            self.assertEqual(self.get("Authorization: Bearer my-own-token")[2], "ok")
            hold = self.site.hold = threading.Event()
            self.addCleanup(setattr, self.site, "hold", None)
            self.addCleanup(hold.set)
            s, _ = self.connect(HOST)
            context = ssl.create_default_context(cafile=str(self.dir / "public" / (HOST + ".pem")))
            with context.wrap_socket(s, server_hostname=HOST) as tls:
                tls.sendall(head("GET /v1/events HTTP/1.1", "Host: " + HOST) + b"\r\n\r\n")
                deadline = time.monotonic() + 10
                while "/v1/events" not in self.site.got[-1]["line"] and time.monotonic() < deadline:
                    time.sleep(0.05)
            self.assertIn("/v1/events", self.site.got[-1]["line"])
            while self.proxy.open and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(self.proxy.open, {})

    def test_another_host_is_a_tunnel_that_the_proxy_does_not_read(self):
        """The client sees the site's own certificate, not one of the proxy's, and the site gets the placeholder."""
        status, _, body = self.request(head("GET /x HTTP/1.1", "Host: " + OTHER_HOST, "Authorization: Bearer " + PLACE,
                                            "X-Odd : folded is the site's own affair") + b"\r\n\r\n",
                                       host=OTHER_HOST, trust="world-public")
        self.assertEqual((status, body), ("HTTP/1.1 200 OK", "it works\n"))
        self.assertEqual(self.site.got[-1]["headers"]["Authorization"], "Bearer " + PLACE)
        self.assertEqual(self.swaps(), [])
        self.assertFalse((self.dir / "public" / (OTHER_HOST + ".pem")).exists())      # no CA for a host that is no site
        self.assertEqual(self.logged, [])                                              # and no line about a tunnel

    def test_a_placeholder_where_no_key_goes_is_refused_and_nothing_is_sent(self):
        for why, headers, target in (("a header with no word of a credential", ["X-Debug: " + PLACE], "/"),
                                     ("a second header of its name", ["Xi-Api-Key: " + PLACE, "xi_api_key: x"], "/"),
                                     ("text beside it", ["Authorization: Bearer " + PLACE + "-x"], "/"),
                                     ("the address", ["Authorization: Bearer x"], "/?key=" + PLACE),
                                     ("two Authorization headers", ["Authorization: Bearer " + PLACE,
                                                                    "Authorization: Bearer x"], "/")):
            with self.subTest(why):
                status, headers, body = self.get(*headers, target=target)
                self.assertEqual(status, "HTTP/1.1 400 Bad Request")
                self.assertEqual(headers["X-Founderizer-Vault"], "key-swap")
                self.assertIn("Nothing was sent", json.loads(body)["error"])
        self.assertEqual((self.site.got, self.swaps()), ([], []))

    def test_no_key_goes_into_a_request_that_a_server_sends_back(self):
        """A server answers TRACE with the request that it got, the Authorization header too."""
        for method in ("TRACE", "TRACK"):
            with self.subTest(method=method):
                status, headers, body = self.get("Authorization: Bearer " + PLACE, method=method)
                self.assertEqual(status, "HTTP/1.1 400 Bad Request")
                self.assertIn(f"sends a {method} request back", json.loads(body)["error"])
        self.assertEqual((self.site.got, self.swaps()), ([], []))
        self.assertEqual(self.get("Authorization: Bearer my-own-token", method="TRACE")[0], "HTTP/1.1 200 OK")
        self.assertEqual(self.site.got[-1]["line"], "TRACE /v1/charges HTTP/1.1")      # with no placeholder: the client's own

    def test_one_user_has_a_few_questions_for_a_key_open_at_one_time(self):
        with patch.object(vault, "SWAP_ASKS", 0):
            status, headers, body = self.get("Authorization: Bearer " + PLACE)
        self.assertEqual(status, "HTTP/1.1 503 Service Unavailable")
        self.assertIn("too many", json.loads(body)["error"])
        self.assertEqual((self.site.got, self.swaps()), ([], []))
        self.assertEqual(self.get("Authorization: Bearer " + PLACE)[0], "HTTP/1.1 200 OK")
        self.assertEqual(self.proxy.asking, {})                             # each question gave its place back
        self.answer = None                                                  # also one that got no answer
        self.assertEqual(self.get("Authorization: Bearer " + PLACE)[0], "HTTP/1.1 503 Service Unavailable")
        self.assertEqual(self.proxy.asking, {})

    def test_a_head_that_is_not_read_strictly_is_refused_and_nothing_is_sent(self):
        status, headers, body = self.request(head("GET / HTTP/1.1", "Host: " + HOST, "X-A: 1",
                                                  " Authorization: Bearer " + PLACE) + b"\r\n\r\n")
        self.assertEqual(status, "HTTP/1.1 400 Bad Request")
        self.assertIn("a header line is not", json.loads(body)["error"])
        status = self.request(head("GET / HTTP/1.1", "Host: " + OTHER_HOST, "Authorization: Bearer " + PLACE) + b"\r\n\r\n")[0]
        self.assertEqual(status, "HTTP/1.1 400 Bad Request")               # the Host of another site
        self.assertEqual((self.site.got, self.swaps()), ([], []))

    def test_the_brokers_no_is_an_answer_of_the_proxy_and_nothing_is_sent(self):
        for answer, status, words in (({"ok": False, "code": "refused"}, "HTTP/1.1 403 Forbidden", "is not a key that this agent holds"),
                                      ({"ok": False, "code": "hub"}, "HTTP/1.1 503 Service Unavailable", "the hub did not confirm"),
                                      (None, "HTTP/1.1 503 Service Unavailable", "no answer from this machine's vault"),
                                      ({"ok": True, "value": "two\r\nlines"}, "HTTP/1.1 503 Service Unavailable", "no answer"),
                                      ({"ok": True, "value": ""}, "HTTP/1.1 503 Service Unavailable", "no answer"),
                                      ({"ok": True}, "HTTP/1.1 503 Service Unavailable", "no answer")):
            with self.subTest(answer=answer):
                self.answer = answer
                got, headers, body = self.get("Authorization: Bearer " + PLACE)
                self.assertEqual(got, status)
                self.assertIn(words, json.loads(body)["error"])
                self.assertEqual(headers["X-Founderizer-Vault"], "key-swap")
        self.assertEqual(self.site.got, [])

    def test_a_broker_that_gives_no_answer_at_the_connect_makes_a_tunnel(self):
        real = self.proxy.ask
        self.proxy.ask = lambda request: None
        self.addCleanup(setattr, self.proxy, "ask", real)
        status, _, _ = self.request(head("GET / HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + PLACE) + b"\r\n\r\n",
                                    trust="world-public")
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(self.site.got[-1]["headers"]["Authorization"], "Bearer " + PLACE)

    def test_only_connect_and_only_an_agent_user_of_this_machine(self):
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as s:
            s.sendall(b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            self.assertIn(b"405", s.recv(4096).split(b"\r\n")[0])
        s, first = self.connect("no-such-host.example")
        s.close()
        self.assertTrue(first.startswith(b"HTTP/1.1 502"), first)
        self.asked.clear()
        self.uid = os.getuid() + 1                                          # the kernel names another user
        s, first = self.connect()
        s.close()
        self.assertEqual(first, b"")
        self.uid = None                                                     # the kernel names none
        s, first = self.connect()
        s.close()
        self.assertEqual(first, b"")
        self.assertEqual(self.asked, [])

    def test_a_connect_with_no_tls_after_it_makes_the_sites_ca_and_asks_for_no_key(self):
        """What a session's start does for each of its sites (fleet.swap_variables)."""
        shown = self.dir / "public" / (HOST + ".pem")
        shown.unlink(missing_ok=True)
        self.authority.made.pop(HOST, None)
        s, first = self.connect()
        s.close()
        self.assertTrue(first.startswith(b"HTTP/1.1 200"))
        self.assertIn("-----BEGIN CERTIFICATE-----", shown.read_text())     # in place before the answer
        self.assertEqual(shown.stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.swaps(), self.logged), ([], []))

    def test_each_users_connections_have_a_limit_and_the_next_one_is_told(self):
        with patch.object(vault, "SWAP_PER_USER", 2):
            held = [self.connect(OTHER_HOST) for _ in range(2)]
            s, first = self.connect(OTHER_HOST)
            s.close()
            self.assertTrue(first.startswith(b"HTTP/1.1 503"), first)
            for sock, _ in held:
                sock.close()

    def held_tunnel(self):
        """One tunnel through self.proxy to the other host, open and not used yet: its TLS socket."""
        s, first = self.connect(OTHER_HOST)
        self.assertTrue(first.startswith(b"HTTP/1.1 200"), first)
        context = ssl.create_default_context(cafile=str(self.dir / "world-public" / (OTHER_HOST + ".pem")))
        return context.wrap_socket(s, server_hostname=OTHER_HOST)

    def serving(self, proxy):
        """The thread of this proxy's serve."""
        thread = threading.Thread(target=proxy.serve, daemon=True)
        thread.start()
        return thread

    def second(self, old, **more):
        """A second proxy on the listener of `old`, as the process that takes over: (it, the questions that it asked)."""
        asked = []
        new = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority,
                              ask=lambda request: asked.append(request) or self.ask(request),
                              site=old.site, peer=lambda conn: self.uid, reach=self.reach,
                              sock=socket.socket(fileno=os.dup(old.sock.fileno())), **more)
        self.addCleanup(new.close)
        self.assertEqual(new.port, old.port)                                # the same listener
        return new, asked

    def fresh(self, **more):
        """A proxy of this test's own, with its serve thread: (the proxy, the thread)."""
        proxy = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=self.ask, site=self.proxy.site,
                                peer=lambda conn: self.uid, reach=self.reach, port=0, **more)
        self.addCleanup(proxy.close)
        return proxy, self.serving(proxy)

    def timed(self, grace=0.6, patience=30):
        for name, value in (("SWAP_GRACE", grace), ("SWAP_PATIENCE", patience)):
            patched = patch.object(vault, name, value)
            patched.start()
            self.addCleanup(patched.stop)

    def test_a_process_that_gave_way_takes_no_new_connection_and_ends_with_its_last_one(self):
        """The hand-over to a new program: two proxies on one listener, as the old process and the new one."""
        self.timed()
        old, served = self.fresh()
        self.proxy = old                                                    # the helpers of this class connect to it
        tunnel = self.held_tunnel()                                         # open in the old process
        self.addCleanup(tunnel.close)
        new, asked = self.second(old)
        self.serving(new)
        old.heir, old.ending = True, True                                   # the new process said that it serves
        for _ in range(60):
            if old.sock.fileno() < 0:
                break
            time.sleep(0.1)
        self.assertLess(old.sock.fileno(), 0)                               # the old one closed its copy of the listener
        self.asked.clear()
        self.assertEqual(self.get("Authorization: Bearer " + PLACE)[0], "HTTP/1.1 200 OK")
        self.assertTrue(asked)                                              # the new process served this one
        time.sleep(1.5)                                                     # longer than the grace
        self.assertTrue(served.is_alive())                                  # the old one lives on for its one connection
        tunnel.sendall(head("GET /held HTTP/1.1", "Host: " + OTHER_HOST) + b"\r\n\r\n")
        self.assertIn(b"it works", tunnel.recv(65536) + tunnel.recv(65536))  # the old tunnel still passes bytes
        tunnel.close()
        served.join(10)
        self.assertFalse(served.is_alive())                                 # its last connection ended: it ends
        self.assertEqual(old.conns, {})

    def test_a_process_with_no_connection_ends_after_the_grace_and_not_before(self):
        self.timed(grace=1.5)
        old, served = self.fresh()
        old.heir, old.ending = True, True
        time.sleep(1.2)                                                     # the accept loop saw it, the grace is not over
        self.assertTrue(served.is_alive())
        served.join(5)
        self.assertFalse(served.is_alive())

    def test_a_connection_that_came_in_the_last_second_is_kept_to_its_end(self):
        """The old process still accepts for one second after the word. Such a connection is its own to the end, also
        when an earlier one ended in between."""
        self.timed(grace=0.3)
        old, served = self.fresh()
        self.proxy = old
        first = self.held_tunnel()
        old.heir, old.ending = True, True
        late = self.held_tunnel()                                           # accepted in that last second
        self.addCleanup(late.close)
        first.close()
        time.sleep(2)
        self.assertTrue(served.is_alive())
        self.assertEqual(len(old.conns), 1)
        late.sendall(head("GET /late HTTP/1.1", "Host: " + OTHER_HOST) + b"\r\n\r\n")
        self.assertIn(b"it works", late.recv(65536) + late.recv(65536))
        late.close()
        served.join(10)
        self.assertFalse(served.is_alive())

    def test_the_old_program_does_no_new_work_for_a_connection_that_only_waits(self):
        """After the hand-over, a connection that did not start to pass bytes is closed, and a tunnel lives on."""
        self.timed(grace=0.3, patience=60)         # each connection's own time limit is long: it does not end by itself
        old, served = self.fresh()
        self.proxy = old
        tunnel = self.held_tunnel()
        self.addCleanup(tunnel.close)
        slow = socket.create_connection(("127.0.0.1", old.port), timeout=10)        # it never sends its CONNECT line
        self.addCleanup(slow.close)
        opened, first = self.connect()                                      # a key's site: the proxy waits for the TLS
        self.assertTrue(first.startswith(b"HTTP/1.1 200"))
        self.addCleanup(opened.close)
        raw, first = self.connect()                                         # a key's site: the TLS is made, no request yet
        context = ssl.create_default_context(cafile=str(self.dir / "public" / (HOST + ".pem")))
        secure = context.wrap_socket(raw, server_hostname=HOST)
        self.addCleanup(secure.close)
        for _ in range(50):
            if len(old.conns) == 4 and len(old.tls) == 2:
                break
            time.sleep(0.1)
        self.assertEqual((sorted(old.conns.values()), len(old.tls)), ([False, False, False, True], 2))
        with patch.object(vault, "SWAP_PATIENCE", 1.5):                     # the hand-over's own limit
            old.heir, old.ending = True, True
            for waiting in (slow, opened, secure):
                waiting.settimeout(8)
                try:
                    self.assertEqual(waiting.recv(16), b"")                 # each was closed by the old process
                except ssl.SSLError:
                    pass                                                    # a TLS connection that was cut says so
            self.assertTrue(served.is_alive())
        tunnel.sendall(head("GET /held HTTP/1.1", "Host: " + OTHER_HOST) + b"\r\n\r\n")
        self.assertIn(b"it works", tunnel.recv(65536) + tunnel.recv(65536))
        tunnel.close()
        served.join(10)
        self.assertFalse(served.is_alive())

    def test_a_request_to_a_keys_site_is_kept_across_the_hand_over_or_gets_no_key_at_all(self):
        """Two requests with a placeholder are in the old process at the hand-over. The site has the first one, and
        its answer comes later: the old process keeps that connection to its end. The second one waits for the
        broker's answer: the old process closes it, and when the answer then comes, nothing goes to the site."""
        self.timed(grace=0.3, patience=60)         # each connection's own time limit is long: it does not end by itself
        late, swaps, real = threading.Event(), [], self.ask

        def ask(request):
            said = real(request)
            if request["op"] == "swap":
                swaps.append(request)
                if len(swaps) == 2:
                    late.wait(20)                                           # the broker's answer to the second request
            return said
        self.ask = ask
        self.addCleanup(late.set)
        reached, reach = [], self.reach

        def counted(host, port, uid=None):
            reached.append(host)
            return reach(host, port, uid)
        self.reach = counted                                                # each connection that the proxy makes to a site
        old, served = self.fresh()
        self.proxy = old
        hold = self.site.hold = threading.Event()                           # the site's answer to the first request
        self.addCleanup(setattr, self.site, "hold", None)
        self.addCleanup(hold.set)
        answers = {}

        def asks(name):
            answers[name] = self.get("Authorization: Bearer " + PLACE, target="/v1/" + name, method="POST", body="{}")

        def until(test):
            # a wait for a state, not a time: under the load of a ship run's parallel modules a thread may take
            # many seconds to reach it, so the bound is only a stop for a fault that never comes
            for _ in range(600):
                if test():
                    return
                time.sleep(0.1)
            self.fail("it did not come")
        kept = threading.Thread(target=asks, args=("kept",), daemon=True)
        kept.start()
        until(lambda: len(self.site.got) == 1)                              # the site has it, and holds its answer
        cut = threading.Thread(target=asks, args=("cut",), daemon=True)
        cut.start()
        until(lambda: len(swaps) == 2)                                      # it waits for the broker
        self.assertEqual(sorted(old.conns.values()), [False, True])
        with patch.object(vault, "SWAP_PATIENCE", 1.5):                     # the hand-over's own limit
            old.heir, old.ending = True, True
            cut.join(10)
            self.assertFalse(cut.is_alive())
            self.assertEqual(answers["cut"], ("", {}, ""))                  # closed by the old process, with no answer
            time.sleep(1.2)                                                 # two more turns of the old process
            self.assertTrue(kept.is_alive())                                # the first one is not closed
            late.set()                                                      # now the broker gives the key
            until(lambda: len(old.conns) == 1)                              # the second connection's thread ended
            time.sleep(0.5)
            self.assertEqual([got["line"] for got in self.site.got], ["POST /v1/kept HTTP/1.1"])    # no request, no key
            self.assertEqual(reached, [HOST])                               # and no connection to the site for it
            self.assertEqual(sum("the key of one placeholder" in line for line in self.logged), 1)
            hold.set()
            kept.join(10)
        self.assertEqual((answers["kept"][0], answers["kept"][2]), ("HTTP/1.1 200 OK", "it works\n"))
        self.assertEqual(self.site.got[0]["headers"]["Authorization"], "Bearer " + KEY)
        served.join(10)
        self.assertFalse(served.is_alive())                                 # its last connection ended: it ends

    def test_when_the_process_that_took_over_ends_with_a_fault_the_old_one_ends_too(self):
        """The new main process is the old one's child, so systemd does not see its end while the old one lives."""
        self.timed(grace=30)

        class Heir:
            code = None

            def poll(self):
                return self.code
        old, served = self.fresh()
        failed = threading.Event()
        old.fails = failed.set
        old.heir, old.ending = Heir(), True
        time.sleep(2)
        self.assertFalse(failed.is_set())                                   # the new process runs: nothing
        old.heir.code = 0                                                   # it gave way itself later, and ended well
        time.sleep(1.2)
        self.assertFalse(failed.is_set())
        old.heir.code = -9                                                  # it was killed
        self.assertTrue(failed.wait(5))
        self.assertTrue(any("ended with a fault (-9)" in line for line in self.logged))

    def test_at_most_one_old_process_the_one_before_ends_at_the_next_hand_over(self):
        killed = []
        with patch.object(vault.os, "kill", lambda pid, sig: killed.append((pid, sig))), \
                patch.object(vault.os, "getppid", lambda: 4321):
            for parent, wanted in ((4321, [(4321, vault.signal.SIGTERM)]), (999, []), (None, []), (1, [])):
                with self.subTest(parent=parent):
                    killed.clear()
                    proxy = self.giving_way(lambda program, sock: True, parent=parent)
                    self.said = {"ok": True, "site": False, "program": "b" * 64}
                    proxy.ask({"op": "site"})
                    self.settled(proxy)
                    self.assertTrue(proxy.ending)
                    self.assertEqual(killed, wanted)        # only the process that it took over from, while it lives

    def giving_way(self, spawn, program="a" * 64, **more):
        """A proxy that knows its own program and how a candidate starts."""
        proxy = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=lambda request: self.said,
                                peer=lambda conn: self.uid, reach=self.reach, port=0, program=program, spawn=spawn, **more)
        self.addCleanup(proxy.close)
        return proxy

    def settled(self, proxy):
        for _ in range(1200):            # a wait for a state, with a bound only for a fault (60 s under a ship run's load)
            if not proxy.trying:
                return
            time.sleep(0.05)
        self.fail("the candidate did not end")

    def test_the_brokers_new_program_gets_its_try_and_a_program_that_failed_gets_later_ones(self):
        tries, answer = [], ["exit 1"]
        proxy = self.giving_way(lambda program, sock: tries.append((program, sock)) or answer[0])
        new, newer = "b" * 64, "c" * 64

        def asks(times=1):
            for _ in range(times):
                proxy.ask({"op": "site"})
                self.settled(proxy)
        for self.said in ({"ok": True, "site": False}, {"ok": True, "site": False, "program": "a" * 64},
                          {"ok": True, "site": False, "program": "not a checksum"}, None):
            asks()                                                          # the broker runs this program, or says none
        self.assertEqual(tries, [])
        self.said = {"ok": True, "site": False, "program": new}
        self.assertEqual(proxy.ask({"op": "site"}), self.said)              # the answer itself is as it came
        self.settled(proxy)
        self.assertEqual(tries, [(new, proxy.sock)])
        self.assertEqual((proxy.failed, proxy.ending), ((new, 1, 4), False))        # it did not start: this process goes on
        self.assertTrue(any("did not start (exit 1)" in line and "goes on" in line for line in self.logged))
        asks(4)
        self.assertEqual(len(tries), 1)                                     # not at each connection
        asks()
        self.assertEqual((len(tries), proxy.failed), (2, (new, 2, 16)))     # and not never: a later try
        asks(16)
        self.assertEqual(len(tries), 2)
        asks()
        self.assertEqual((len(tries), proxy.failed), (3, (new, 3, 64)))
        proxy.failed = (new, 9, 0)
        asks()
        self.assertEqual(proxy.failed, (new, 10, 1024))                     # at the most each 1024 answers
        self.said = {"ok": True, "site": False, "program": newer}           # another program has its own count
        answer[0] = None                                                    # not the time (the installed file is another)
        before = len(tries)
        asks(2)
        self.assertEqual((len(tries), proxy.failed, proxy.ending), (before + 2, (new, 10, 1024), False))
        answer[0] = "exit 3"
        asks()
        self.assertEqual(proxy.failed, (newer, 1, 4))
        proxy.failed = None
        heir = object()
        answer[0] = heir                                                    # and then it serves
        asks()
        self.assertEqual((proxy.ending, proxy.heir), (True, heir))
        before = len(tries)
        self.said = {"ok": True, "site": False, "program": "d" * 64}
        asks()
        self.assertEqual(len(tries), before)                                # a process that ends starts no candidate

    def test_one_candidate_at_a_time_and_none_without_a_way_to_start_one(self):
        started, go = [], threading.Event()
        proxy = self.giving_way(lambda program, sock: started.append(program) or go.wait(10) and "exit 2")
        self.said = {"ok": True, "site": False, "program": "b" * 64}
        proxy.ask({"op": "site"})
        proxy.ask({"op": "site"})
        self.said = {"ok": True, "site": False, "program": "c" * 64}
        proxy.ask({"op": "site"})                                           # while the first one runs
        go.set()
        self.settled(proxy)
        self.assertEqual(started, ["b" * 64])
        alone = self.giving_way(None)                                       # the proxy of a test, or of the first version
        alone.ask({"op": "site"})
        self.assertFalse(alone.trying)
        failing = self.giving_way(lambda program, sock: 1 / 0)              # a fault in the try is a failed try, not a crash
        failing.ask({"op": "site"})
        self.settled(failing)
        self.assertEqual(failing.failed, ("c" * 64, 1, 4))

    def test_the_check_of_the_callers_user_does_not_use_the_proxys_own_listener(self):
        """In a hand-over another process accepts on that listener too."""
        class Shared:
            def getsockname(self):
                return ("127.0.0.1", 876)

            def accept(self):
                raise AssertionError("the shared listener was used")
            settimeout = close = accept
        proxy = vault.SwapProxy({"port": 876, "group": "fleet-agents"}, self.authority, ask=self.ask,
                                peer=lambda conn: os.getuid(), sock=Shared())
        self.assertIs(proxy.reads_users(), True)

    def test_one_process_at_a_time_makes_the_files_of_a_site(self):
        """Two processes of the proxy share the state folder in a hand-over: a lock on a file there."""
        import fcntl
        folder = self.dir / "state"
        with open(folder / "making", "a") as other:                         # as a second process reads there
            fcntl.flock(other, fcntl.LOCK_SH)                               # a shared hold: only an exclusive one waits
            made = []
            thread = threading.Thread(target=lambda: made.append(self.authority.context("locked.example.com")), daemon=True)
            thread.start()
            thread.join(1.5)
            self.assertTrue(thread.is_alive())                              # it waits
            self.assertFalse((folder / "locked.example.com.ca.pem").exists())
            fcntl.flock(other, fcntl.LOCK_UN)
            thread.join(30)
        self.assertEqual(len(made), 1)
        with open(folder / "making", "a") as other:                         # and it gave the lock back
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_the_proxy_goes_on_when_it_has_no_free_file(self):
        calls, real = [], self.proxy.sock

        class Full:
            def fileno(self):
                return real.fileno()

            def accept(self):
                calls.append(1)
                if len(calls) == 1:
                    raise OSError(24, "Too many open files")
                return real.accept()

            def close(self):
                real.close()

            def settimeout(self, seconds):
                real.settimeout(seconds)
        with patch.object(vault.time, "sleep", lambda seconds: None):
            other = vault.SwapProxy({"port": 0, "group": "fleet-agents"}, self.authority, ask=self.ask, peer=lambda c: None,
                                    port=0)
            self.addCleanup(other.close)
            real, other.sock = other.sock, Full()
            threading.Thread(target=other.serve, daemon=True).start()
            with socket.create_connection(("127.0.0.1", real.getsockname()[1]), timeout=10) as s:
                s.settimeout(10)
                self.assertEqual(s.recv(16), b"")           # served after the failed accept: the user is not known, so no answer
        self.assertGreaterEqual(len(calls), 2)

    def test_a_sites_ca_speaks_for_that_one_host_name_and_for_nothing_else(self):
        """The limit is in the CA itself, so it holds also for a certificate that the proxy would never make."""
        state = self.dir / "state"
        self.authority.context(HOST)
        ca, key = state / (HOST + ".ca.pem"), state / (HOST + ".ca.key")
        text = subprocess.run([OPENSSL, "x509", "-in", str(ca), "-noout", "-text"], capture_output=True, text=True).stdout
        self.assertIn("Name Constraints: critical", text)
        self.assertIn("DNS:" + HOST, text)
        self.assertIn("DNS:." + HOST, text)
        self.assertIn("IP:0.0.0.0/0.0.0.0", text)
        self.assertEqual(key.stat().st_mode & 0o077, 0)
        trust = ssl.create_default_context(cafile=str(self.dir / "public" / (HOST + ".pem")))
        for name, san, good in ((HOST, "DNS:" + HOST, True), ("under." + HOST, "DNS:under." + HOST, False),
                                (OTHER_HOST, "DNS:" + OTHER_HOST, False), ("127.0.0.1", "IP:127.0.0.1", False)):
            with self.subTest(name=name):
                ext, csr, leaf = (state / f"forged-{name}.{end}" for end in ("cnf", "csr", "pem"))
                ext.write_text(f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
                for args in (["req", "-new", "-key", str(state / "leaf.key"), "-subj", "/CN=x", "-out", str(csr)],
                             ["x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(key), "-set_serial",
                              "0x1" + "0" * 15, "-days", "2", "-sha256", "-extfile", str(ext), "-out", str(leaf)]):
                    subprocess.run([OPENSSL, *args], capture_output=True, check=True)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(leaf), str(state / "leaf.key"))
                forged = Site({}, only=context)             # a server with a certificate that this CA signed
                forged.start()
                self.addCleanup(forged.close)
                raw = socket.create_connection(("127.0.0.1", forged.port), timeout=10)
                try:
                    if good:
                        trust.wrap_socket(raw, server_hostname=name).close()
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            trust.wrap_socket(raw, server_hostname=name)
                finally:
                    raw.close()


class Start(unittest.TestCase):
    """`vault.py swap`: what the proxy checks before it serves."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="fleet-key-swap-start-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        (self.dir / "state").mkdir(mode=0o700)
        (self.dir / "run").mkdir(mode=0o755)
        self.low = self.dir / "low"
        self.low.write_text("1024\n")
        self.conf = {"swap": {"user": "founderizer-swap", "vault": "fleet-vault", "port": 0, "openssl": OPENSSL}}
        self.part = dict(self.conf["swap"], uid=os.getuid(), vault_uid=os.getuid() + 1, group="fleet-agents",
                         broker=str(self.dir / "swap.sock"))
        self.served, self.reads, self.said, self.proxies = [], True, [], []
        for p in (patch.object(vault, "unchangeable", lambda path, what: None),
                  patch.object(vault, "load_config", lambda path: self.conf),
                  patch.object(vault, "swap_part", lambda conf: dict(self.part)),
                  patch.object(vault, "SWAP_LOW_PORTS", str(self.low)),
                  patch.object(vault.SwapProxy, "serve",
                               lambda proxy: self.served.append(proxy.port) or self.proxies.append(proxy) or proxy.close()),
                  patch.object(vault.SwapProxy, "reads_users", lambda proxy: self.reads or proxy.close() or False),
                  patch.object(vault, "log", self.said.append),
                  patch.dict(os.environ, {"STATE_DIRECTORY": str(self.dir / "state"),
                                          "RUNTIME_DIRECTORY": str(self.dir / "run")})):
            p.start()
            self.addCleanup(p.stop)

    def test_it_serves_when_each_check_passes(self):
        self.assertEqual(vault.swap_main("/etc/fleet-vault/vault.json"), 0)
        self.assertEqual(len(self.served), 1)
        self.assertIn("swap proxy for the agents of this machine", self.said[-1])
        self.low.unlink()                                                   # a machine with no such setting
        self.assertEqual(vault.swap_main("/etc/fleet-vault/vault.json"), 0)

    def notify_socket(self):
        """A stand-in for systemd's notify socket: (its path, the socket)."""
        path = str(self.dir / "notify")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.bind(path)
        sock.settimeout(1.5)
        self.addCleanup(sock.close)
        return path, sock

    def listener(self):
        """The proxy's listener, as the process that serves holds it; the configuration names its port."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        self.addCleanup(listener.close)
        self.part["port"] = listener.getsockname()[1]
        self.low.unlink(missing_ok=True)                    # this test's port is no low port
        return listener

    def taking(self, listener, notify_path, pipe=None):
        """swap_main as the candidate: (what it returned or raised, what the old process reads on the pipe)."""
        mine, theirs = pipe or os.pipe()
        if pipe is None:
            self.addCleanup(os.close, mine)
        try:
            with patch.dict(os.environ, {"NOTIFY_SOCKET": notify_path}):
                out = vault.swap_main("/etc/fleet-vault/vault.json", take=(os.dup(listener.fileno()), theirs))
        except SystemExit as e:
            out = str(e)
            try:
                os.close(theirs)
            except OSError:
                pass
        return out, (self.word(mine) if pipe is None else None)

    def word(self, mine, seconds=30):
        """What the old process reads on the pipe: the candidate's word, or b"" when it closed its end with none. A
        bounded wait: a plain os.read() waits for ever while a copy of the other end stays open anywhere, and then
        the test, and the whole module with it, never ended (CI's 600 s limit), where this fails with its name."""
        look = POLL()
        look.register(mine, select.POLLIN)
        if not look.poll(seconds * 1000):
            self.fail(f"no word and no end on the pipe in {seconds} seconds")
        return os.read(mine, 16)

    def test_a_candidate_takes_the_listener_and_says_that_it_is_the_main_process(self):
        path, notify = self.notify_socket()
        listener = self.listener()
        self.assertEqual(self.taking(listener, path), (0, vault.SWAP_SERVES))       # the word comes after systemd knows
        self.assertEqual(self.served, [listener.getsockname()[1]])          # it serves on the listener that it got
        self.assertEqual(notify.recv(4096).decode(), f"MAINPID={os.getpid()}\nREADY=1")
        self.assertIn("in the place of the process that served before", self.said[-1])
        self.assertEqual(self.proxies[-1].parent, os.getppid())             # the process that it took over from
        # each check of a normal start comes before those two words
        self.reads = False
        out, word = self.taking(listener, path)
        self.assertIn("cannot read the user", out)
        self.assertEqual(word, b"")                                         # no word: the old process goes on
        with self.assertRaises(socket.timeout):
            notify.recv(4096)

    def test_a_candidate_stops_when_systemd_does_not_take_its_word(self):
        listener = self.listener()
        out, word = self.taking(listener, str(self.dir / "no-such-socket"))
        self.assertIn("systemd did not take its word", out)
        self.assertEqual((word, self.served), (b"", []))                    # no word for the old process, and it serves not

    def test_a_candidate_takes_only_the_proxys_own_listener(self):
        path, notify = self.notify_socket()
        listener = self.listener()
        other = socket.socket()                                             # a listener on another port
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        plain = socket.socket()                                             # the right port would not help: it does not listen
        self.addCleanup(other.close)
        self.addCleanup(plain.close)
        for sock in (other, plain):
            out, word = self.taking(sock, path)
            self.assertIn("did not get the proxy's listener", out)
            self.assertEqual(word, b"")
        self.assertEqual(self.served, [])
        self.assertEqual(self.taking(listener, path)[0], 0)

    def test_a_candidate_whose_word_the_old_process_does_not_take_ends(self):
        """The old process gave the try up (it closed the pipe) and still lives: two proxies must not serve."""
        path, notify = self.notify_socket()
        listener = self.listener()
        mine, theirs = os.pipe()
        os.close(mine)
        out, _ = self.taking(listener, path, pipe=(mine, theirs))
        self.assertIn("did not take its word", out)
        self.assertEqual(self.served, [])
        # the old process has ended in between (this process has another parent now): the candidate serves alone
        mine, theirs = os.pipe()
        os.close(mine)
        parents = iter([4321] + [1] * 5)
        with patch.object(vault.os, "getppid", lambda: next(parents)):
            out, _ = self.taking(listener, path, pipe=(mine, theirs))
        self.assertEqual((out, len(self.served)), (0, 1))

    def test_a_candidate_needs_the_unit_that_lets_it_take_over(self):
        with patch.dict(os.environ), self.assertRaisesRegex(SystemExit, "cannot take over under this unit"):
            os.environ.pop("NOTIFY_SOCKET", None)
            vault.swap_main("/etc/fleet-vault/vault.json", take=(0, 1))
        self.assertEqual(self.served, [])
        with self.assertRaisesRegex(SystemExit, "--take is for the swap proxy's own hand-over"):
            vault.main(["swap", "--config", "/etc/fleet-vault/vault.json", "--take", "3"])
        with patch.object(vault, "swap_main", lambda config, take=None: (config, take)):
            self.assertEqual(vault.main(["swap", "--config", "/x/vault.json", "--take", "5,6"]), ("/x/vault.json", (5, 6)))
            self.assertEqual(vault.main(["swap", "--config", "/x/vault.json"]), ("/x/vault.json", None))

    def test_a_normal_start_tells_systemd_that_it_is_ready_and_knows_how_to_give_way(self):
        path, notify = self.notify_socket()
        with patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
            self.assertEqual(vault.swap_main("/etc/fleet-vault/vault.json"), 0)
        self.assertEqual(notify.recv(4096), b"READY=1")
        proxy = self.proxies[-1]
        self.assertEqual((proxy.program, proxy.parent), (vault.swap_program(), None))
        with open(vault.__file__, "rb") as f:
            self.assertEqual(proxy.program, hashlib.sha256(f.read()).hexdigest())
        with patch.object(vault, "swap_candidate", lambda config, program, sock: (config, program, sock)):
            self.assertEqual(proxy.spawn("b" * 64, "the listener"), ("/etc/fleet-vault/vault.json", "b" * 64, "the listener"))
        with patch.dict(os.environ, {"NOTIFY_SOCKET": str(self.dir / "none")}):
            self.assertIs(vault.swap_notify("READY=1"), False)              # no socket there: no word, and no fault
            self.assertEqual(vault.swap_main("/etc/fleet-vault/vault.json"), 0)

    def child(self, script, pipe=None):
        """swap_candidate, with a child of this test in the place of the installed program: (what it returns, the
        command that it started, the children)."""
        real = subprocess.Popen
        made, children = [], []

        def popen(argv, **more):
            take = argv[argv.index("--take") + 1]
            made.append(argv)
            children.append(real([sys.executable, "-c", script, take], **more))
            return children[-1]
        listener = socket.socket()
        self.addCleanup(listener.close)
        with patch.object(vault.subprocess, "Popen", popen), \
                patch.object(vault.os, "pipe", pipe or os.pipe):
            return vault.swap_candidate("/etc/fleet-vault/vault.json", vault.swap_program(), listener), made, children

    SAYS = "import os, sys, time; os.write(int(sys.argv[1].split(',')[1]), b'serves\\n'); time.sleep(30)"

    def test_the_old_process_waits_for_the_candidates_word_and_else_ends_it(self):
        path, notify = self.notify_socket()
        with patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
            taken, made, children = self.child(self.SAYS)
            self.addCleanup(children[0].kill)
            self.assertIs(taken, children[0])                               # the process that serves now
            self.assertIsNone(taken.poll())
            self.assertEqual(made[0][1:5], [os.path.realpath(vault.__file__), "swap", "--config", "/etc/fleet-vault/vault.json"])
            with self.assertRaises(socket.timeout):
                notify.recv(4096)                                           # nothing to put right at systemd
            self.assertEqual(self.child("import sys; sys.exit(7)")[0], "exit 7")
            self.assertEqual(notify.recv(4096).decode(), f"MAINPID={os.getpid()}")      # this process is the main one again
            self.assertEqual(self.child("import os, sys; os.write(int(sys.argv[1].split(',')[1]), b'other\\n')")[0], "exit 0")
            with patch.object(vault, "SWAP_CANDIDATE", 0.3):
                taken, made, children = self.child("import time; time.sleep(30)")
            self.assertEqual(taken, "no word in 0.3 seconds, and it was ended")
            self.assertIsNotNone(children[0].poll())                        # no child that could serve later
            taken, made, children = self.child("import os, sys, time; os.write(int(sys.argv[1].split(',')[1]), b'other\\n'); time.sleep(30)")
            self.assertEqual(taken, "it did not say that it serves, and it was ended")
            self.assertIsNotNone(children[0].poll())
            listener = socket.socket()
            self.addCleanup(listener.close)
            self.assertIsNone(vault.swap_candidate("/etc/fleet-vault/vault.json", "e" * 64, listener))    # not the installed file
        with patch.dict(os.environ):
            os.environ.pop("NOTIFY_SOCKET", None)
            taken, made, children = self.child(self.SAYS)
            self.assertEqual(taken, vault.SWAP_NO_UNIT)
            self.assertEqual(made, [])                                      # nothing was started

    def test_a_process_with_more_than_1024_open_files_still_reads_the_candidates_word(self):
        """The unit lets the proxy have 65536 open files, and select.select fails above 1023."""
        import fcntl
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 1300:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (1300 if hard == resource.RLIM_INFINITY else min(1300, hard), hard))
            except (ValueError, OSError):
                self.skipTest("this machine does not let a process have 1300 open files")
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1300:
            self.skipTest("this machine does not let a process have 1300 open files")

        real = os.pipe

        def high():
            low = real()
            # not inherited, as os.pipe's own ends: Popen takes this pipe too for the word of its exec, and a copy of
            # that end in the child held the parent for the child's 30 seconds (17 November 2026)
            ends = tuple(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 1100) for fd in low)
            for fd in low:
                os.close(fd)
            return ends
        path, notify = self.notify_socket()
        with patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
            taken, made, children = self.child(self.SAYS, pipe=high)
            self.addCleanup(children[0].kill)
            self.assertIs(taken, children[0])
            taken, made, children = self.child("import time; time.sleep(30)", pipe=lambda: 1 / 0)    # a fault before the child
            self.assertEqual((taken, children), ("the try failed (ZeroDivisionError)", []))
            with self.assertRaises(socket.timeout):
                notify.recv(4096)                                           # no child: nothing to put right at systemd
            with patch.object(vault.select, "poll", side_effect=OSError):   # a fault while the child runs
                taken, made, children = self.child(self.SAYS)
            self.assertEqual(taken, "the try failed (OSError), and it was ended")
            self.assertIsNotNone(children[0].poll())                        # no child that could serve beside this process
            self.assertEqual(notify.recv(4096).decode(), f"MAINPID={os.getpid()}")      # the child can have said its own

    def test_it_does_not_start_where_each_user_can_listen_on_its_port(self):
        self.part["port"] = 876
        for low in ("0", "80", "876"):
            self.low.write_text(low + "\n")
            with self.subTest(low=low), self.assertRaisesRegex(SystemExit, "ip_unprivileged_port_start is " + low):
                vault.swap_main("/etc/fleet-vault/vault.json")
        self.assertEqual(self.served, [])

    def test_it_does_not_start_where_it_cannot_read_the_user_of_a_connection(self):
        self.reads = False
        with self.assertRaisesRegex(SystemExit, "cannot read the user of a connection"):
            vault.swap_main("/etc/fleet-vault/vault.json")
        self.assertEqual(self.served, [])

    def test_it_runs_only_as_its_own_user_with_its_own_state_folder_and_with_the_part(self):
        (self.dir / "state").chmod(0o755)
        with self.assertRaisesRegex(SystemExit, "state folder must belong to its user and have mode 700"):
            vault.swap_main("/etc/fleet-vault/vault.json")
        (self.dir / "state").chmod(0o700)
        self.part["uid"] = os.getuid() + 1
        with self.assertRaisesRegex(SystemExit, "runs as founderizer-swap, and as no other user"):
            vault.swap_main("/etc/fleet-vault/vault.json")
        with patch.object(vault, "swap_part", side_effect=vault.Refused("this machine has no user founderizer-swap")), \
                self.assertRaisesRegex(SystemExit, "does not start: this machine has no user founderizer-swap"):
            vault.swap_main("/etc/fleet-vault/vault.json")
        for conf in ({}, {"central": True, "swap": self.conf["swap"]}):
            self.conf = conf
            with self.subTest(conf=conf), self.assertRaisesRegex(SystemExit, "has no part swap"):
                vault.swap_main("/etc/fleet-vault/vault.json")
        self.assertEqual(self.served, [])


class HubSilence(unittest.TestCase):
    """hub() raises HubSilent only when no answer of the hub came. The kept yes of the key swap counts only then
    (swap_asks, swap_value), so each answer, a code or a body that hub() refuses, must not be one."""

    def test_no_answer_is_silence_and_each_answer_is_not(self):
        answers = {"/json": (200, b'{"ok": true}'), "/html": (200, b"<html>not JSON</html>"),
                   "/key": (403, b'{"error": "this is not the agent key of vps", "auth": "key_mismatch"}'),
                   "/gateway": (502, b"<html>Bad Gateway</html>")}

        class Answers(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path == "/nothing":     # the connection closes with no answer, as at the stop of a hub
                    self.close_connection = True
                    return
                code, body = answers[self.path]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answers)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        conf = {"hub": f"http://127.0.0.1:{server.server_address[1]}"}
        try:
            self.assertEqual(vault.hub(conf, "POST", "/json", {}), (200, {"ok": True}))
            self.assertEqual(vault.hub(conf, "POST", "/gateway", {}), (502, {}))        # a code is an answer
            for path in ("/html", "/key"):                  # answers that hub() refuses
                with self.subTest(path), self.assertRaises(vault.Refused) as raised:
                    vault.hub(conf, "POST", path, {})
                self.assertNotIsInstance(raised.exception, vault.HubSilent)
            with self.assertRaises(vault.HubSilent):
                vault.hub(conf, "POST", "/nothing", {})
        finally:
            server.shutdown()
            server.server_close()
        with self.assertRaises(vault.HubSilent) as raised:  # nothing listens on the port: the connection is refused
            vault.hub(conf, "POST", "/json", {})
        self.assertEqual(str(raised.exception), "the vault broker could not reach the hub")    # the text of before
        with patch.object(vault.NO_PROXY, "open", side_effect=TimeoutError("timed out")), \
                self.assertRaises(vault.HubSilent):
            vault.hub(conf, "POST", "/json", {})


def shut_swaps(broker):
    """Shut the listener of a broker's key swap, before its stop closes it: on Linux a close alone leaves the accept()
    of serve_swaps running."""
    if broker.swap_sock:
        with contextlib.suppress(OSError):
            broker.swap_sock.shutdown(socket.SHUT_RDWR)


class BrokerPart(test_vault.VaultBroker):
    """The broker's part, with the in-process hub: the fixture's broker of vps, started again with the part "swap" in
    its configuration. The machine's users are stand-ins: the proxy's user and the vault's user are this test's own."""
    VALUE = "sk-example-only-key-20261112-abcdef"
    PART = {"user": "founderizer-swap", "vault": "fleet-vault", "port": 876, "openssl": "/usr/bin/openssl"}

    def setUp(self):
        super().setUp()
        self.item(test_vault.SECRET_ID, {"username": "", "password": self.VALUE}, key="SHOP_API_KEY")
        hub.TEAM["logins"] = {test_vault.REF: {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY",
                                               "site": "https://api.example.com/v1"}}
        self.addCleanup(hub.TEAM.pop, "logins", None)
        hub.TEAM["agents"]["vps"]["secrets"] = {test_vault.REF: "read"}
        self.addCleanup(hub.TEAM["agents"]["vps"].pop, "secrets", None)
        self.swap_sock = str(self.dir / "swap.sock")
        self.programs = []
        self.part = dict(self.PART, uid=os.getuid(), vault_uid=os.getuid(), group="fleet-agents", broker=self.swap_sock)
        # this test's own user stands in for the OS user of the agent vps, as the hub names it (fleet-<name>)
        real = vault.swap_user
        named = patch.object(vault, "swap_user", lambda uid: "fleet-vps" if uid == os.getuid() else real(uid))
        named.start()
        self.addCleanup(named.stop)

    def stop_broker(self, broker=None):
        shut_swaps(broker or self.broker)
        super().stop_broker(broker)

    def started(self, part=None, fault=None):
        """The fixture's broker, started again: with the part swap (or a part whose machine facts are a fault)."""
        self.stop_broker()

        def facts(conf):
            if fault:
                raise vault.Refused(fault)
            return dict(part or self.part)
        patched = patch.object(vault, "swap_part", facts)
        patched.start()
        self.addCleanup(patched.stop)
        self.conf = dict(self.conf, swap=dict(self.PART))
        self.broker = vault.Broker(self.conf).open()
        threading.Thread(target=self.broker.serve, daemon=True).start()
        self.addCleanup(self.stop_broker, self.broker)
        return self.broker

    def proxy_asks(self, **request):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(self.swap_sock)
            data = b""
            try:
                s.sendall((json.dumps(request) + "\n").encode())
                while not data.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except (ConnectionResetError, BrokenPipeError):     # the broker closed with nothing read: no answer
                return None
        said = json.loads(data) if data else None
        if isinstance(said, dict):
            self.programs.append(said.pop("program", None))     # which program the broker runs: its own test below
        return said

    def swap(self, placeholder, **changes):
        return self.proxy_asks(**dict({"op": "swap", "uid": os.getuid(), "host": HOST, "port": 443, "name": placeholder,
                                       "form": "bearer"}, **changes))

    def test_a_key_of_a_header_form_is_given_for_that_header_only_and_a_refused_name_gives_nothing(self):
        """Design key-swap-two-more-forms.md, version 2: the proxy gets the value of a header form's placeholder only
        for that one header's form, and the broker's read keeps the whole rule, so a stored name that only the shape
        lets through (a later release refuses it) gives the session neither the key nor a placeholder."""
        self.started()
        hub.TEAM["logins"][test_vault.REF]["form"] = "header:xi-api-key"
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertTrue(vault.PLACEHOLDER.fullmatch(name), name)
        self.assertEqual(self.swap(name, form="header:xi-api-key"), {"ok": True, "value": self.VALUE})
        for other in ("bearer", "key", "header:x-api-key", "header:xi_api_key"):
            with self.subTest(other=other):
                self.assertEqual(self.swap(name, form=other), {"ok": False, "code": "refused"})
        hub.TEAM["logins"][test_vault.REF]["form"] = "header:x-request-id"
        raw = fleet.vault_call({"op": "read"})
        self.assertEqual((raw["env"], raw["missing"]), ({}, ["SHOP_API_KEY"]))

    def test_a_broker_without_the_part_gives_the_key_as_before_and_opens_nothing(self):
        raw = fleet.vault_call({"op": "read"})
        self.assertEqual(raw, {"ok": True, "v": 2, "env": {"SHOP_API_KEY": self.VALUE}, "missing": []})
        self.assertNotIn("swaps", fleet.vault_call({"op": "status"}))
        self.assertFalse(os.path.exists(self.swap_sock))
        self.assertEqual(self.dir.stat().st_mode & 0o777, 0o700)           # its folder keeps its mode
        self.assertFalse((self.dir / "state" / vault.SWAPS).exists())

    def test_a_broker_with_the_part_gives_a_placeholder_and_never_the_key(self):
        self.started()
        raw = fleet.vault_call({"op": "read"})
        name = raw["env"]["SHOP_API_KEY"]
        self.assertRegex(name, r"^vaultswap_[0-9a-f]{40}$")
        self.assertEqual(raw, {"ok": True, "v": 2, "env": {"SHOP_API_KEY": name}, "missing": [],
                               "swap": {"proxy": "http://127.0.0.1:876", "ca": vault.SWAP_RUN,
                                        "names": {"SHOP_API_KEY": HOST}}})
        self.assertNotIn(self.VALUE, json.dumps(raw))
        self.assertTrue(hub.secret_hit("echo " + self.VALUE))              # the real key is still masked in texts
        self.assertFalse(hub.secret_hit("echo " + name))                   # the placeholder is no secret
        self.assertEqual(fleet.vault_call({"op": "read", "for": "check"})["env"], {"SHOP_API_KEY": name})   # the same one
        self.assertIs(fleet.vault_call({"op": "status"})["swaps"], True)
        kept = json.loads((self.dir / "state" / vault.SWAPS).read_text())
        self.assertEqual(set(kept), {name})
        self.assertEqual({k: v for k, v in kept[name].items() if k != "token"},
                         {"uid": os.getuid(), "user": "fleet-vps", "agent": "vps",
                          "login": test_vault.REF, "host": HOST, "port": 443, "form": "bearer"})
        self.assertNotIn(self.VALUE, (self.dir / "state" / vault.SWAPS).read_text())
        self.assertEqual((self.dir / "state" / vault.SWAPS).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.dir.stat().st_mode & 0o777, 0o751)           # passable for the proxy's user, not listable
        self.assertEqual(os.stat(self.swap_sock).st_mode & 0o777, 0o666)
        # a key with no site is a value as before, beside the placeholder
        other = "sk-example-other-key-20261112"
        self.item(test_vault.THIRD_ID, {"username": "", "password": other}, key="OTHER_KEY")
        third = "bws://" + test_vault.THIRD_ID
        hub.TEAM["logins"][third] = {"title": "OTHER_KEY", "kind": "api_key", "env": "OTHER_KEY"}
        hub.TEAM["agents"]["vps"]["secrets"][third] = "read"
        both = fleet.vault_call({"op": "read"})
        self.assertEqual(both["env"], {"OTHER_KEY": other, "SHOP_API_KEY": name})
        self.assertEqual(both["swap"]["names"], {"SHOP_API_KEY": HOST})

    def test_a_check_of_an_agent_whose_shell_box_is_off_gets_the_placeholder(self):
        """Patch 1c of Part B, the hub's and the broker's half of proof 2 for an agent like iris on worker-1: its
        Shell box is off, so a session's read gets no key, and its check's read gets the placeholder of a key with a
        site, with the proxy's facts. So such an agent waits for the owner's word too (key_swap_waits)."""
        self.started()
        with patch.dict(hub.TEAM["agents"]["vps"], {"can": ["web"]}):
            self.assertTrue(hub.shell_off("vps"))
            for request in ({"op": "read"}, {"op": "read", "for": "session"}):
                with self.subTest(request), self.assertRaisesRegex(fleet.Refused, "gets no key: its Shell box is off"):
                    fleet.vault_call(request)
            raw = fleet.vault_call({"op": "read", "for": "check"})
        name = raw["env"]["SHOP_API_KEY"]
        self.assertRegex(name, r"^vaultswap_[0-9a-f]{40}$")
        self.assertEqual(raw["swap"]["names"], {"SHOP_API_KEY": HOST})
        self.assertNotIn(self.VALUE, json.dumps(raw))

    def test_the_proxy_gets_the_value_for_this_user_this_host_and_this_form_only(self):
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertEqual(self.proxy_asks(op="site", uid=os.getuid(), host=HOST, port=443), {"ok": True, "site": True})
        for other in (dict(host=OTHER_HOST), dict(port=8443), dict(uid=os.getuid() + 1)):
            with self.subTest(other=other):
                asked = dict(dict(op="site", uid=os.getuid(), host=HOST, port=443), **other)
                self.assertEqual(self.proxy_asks(**asked), {"ok": True, "site": False})
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        for why, changes in (("another user", dict(uid=os.getuid() + 1)), ("another host", dict(host=OTHER_HOST)),
                             ("another port", dict(port=8443)), ("another form", dict(form="basic-user")),
                             ("no form", dict(form=None)), ("another placeholder", dict(name="vaultswap_" + "0" * 40)),
                             ("no placeholder", dict(name="SHOP_API_KEY"))):
            with self.subTest(why):
                self.assertEqual(self.swap(name, **changes), {"ok": False, "code": "refused"})
        # the broker's own check, also when the hub says yes to each question (a hub that is broken into)
        with patch.object(vault, "hub", return_value=(200, {"ok": True, "login": test_vault.REF})):
            self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
            for why, changes in (("another user", dict(uid=os.getuid() + 1)), ("another host", dict(host=OTHER_HOST)),
                                 ("another port", dict(port=8443)), ("another form", dict(form="basic-user"))):
                with self.subTest("a hub that says yes: " + why):
                    self.assertEqual(self.swap(name, **changes), {"ok": False, "code": "refused"})
        for bad in ("two\r\nlines-0123456789", "a-value-with\x00-in-it", "a-value-with\x7f-in-it"):
            with self.subTest(bad=bad), patch.object(vault, "check_value", return_value={"password": bad}):
                self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})    # no header value
        self.assertFalse(self.proxy_asks(op="read")["ok"])                  # no other operation on this socket
        self.assertFalse(self.proxy_asks(op="swap", uid="1", host=HOST, port=443, name=name, form="bearer")["ok"])

    def test_a_value_with_a_login_s_shape_gets_no_placeholder_and_the_proxy_gives_none_of_it(self):
        """C11 on the swap way: a value with a user name gets no placeholder, the read switches off the placeholder
        that an earlier read made, and the proxy's own value path refuses that value too (the second wall)."""
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]        # a key: its placeholder, which works
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        self.item(test_vault.SECRET_ID, {"username": "pilot-b", "password": self.VALUE}, key="SHOP_API_KEY")
        self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})    # the second wall, before any new read
        raw = fleet.vault_call({"op": "read"})
        self.assertEqual(raw, {"ok": True, "v": 2, "env": {}, "missing": ["SHOP_API_KEY"], "logins": ["SHOP_API_KEY"]})
        self.assertIn(name, self.off())                                         # the earlier placeholder is off

    def off(self):
        """The placeholders of the broker's list that are switched off. The list has one form of off, true, and it is
        a list that a broker reads at its start: a vault.py of the first version takes the same form and no other."""
        path = self.dir / "state" / vault.SWAPS
        entries = json.loads(path.read_text())
        self.assertEqual([e["off"] for e in entries.values() if "off" in e and e["off"] is not True], [])
        self.assertEqual(vault.Swaps(str(path)).entries, entries)
        return {name for name, e in entries.items() if e.get("off")}

    def test_the_hubs_no_switches_off_that_one_placeholder_and_no_other(self):
        """Not each placeholder of that key (another agent of the machine still reads it), and not each one of that
        OS user (it still reads its other keys)."""
        broker = self.started()
        other_value = "sk-example-other-key-20261112"
        third = "bws://" + test_vault.THIRD_ID
        self.item(test_vault.THIRD_ID, {"username": "", "password": other_value}, key="OTHER_KEY")
        hub.TEAM["logins"][third] = {"title": "OTHER_KEY", "kind": "api_key", "env": "OTHER_KEY",
                                     "site": "https://" + OTHER_HOST}
        hub.TEAM["agents"]["vps"]["secrets"][third] = "read"
        env = fleet.vault_call({"op": "read"})["env"]
        name, second = env["SHOP_API_KEY"], env["OTHER_KEY"]
        far = broker.conf["_swaps"].place(0, "another", test_vault.REF, HOST, 443, "bearer", "0" * 64)   # another OS user
        self.assertEqual(len({name, second, far}), 3)
        hub.TEAM["agents"]["vps"]["secrets"] = {third: "read"}              # the owner ends the grant of the one key
        self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
        self.assertEqual(self.off(), {name})
        self.assertEqual(self.swap(second, host=OTHER_HOST), {"ok": True, "value": other_value})
        self.assertIs(broker.conf["_swaps"].site(0, HOST, 443), True)

    def test_the_hubs_no_to_a_use_stops_the_request_and_switches_the_placeholder_off_with_no_read(self):
        """An agent with no read grant left makes no read of its keys, so the hub's no itself is what switches its
        placeholder off. The agent's next read that names the key with its site switches it on again."""
        self.started()
        read = lambda: fleet.vault_call({"op": "read"})["env"].get("SHOP_API_KEY")
        open_now = dict(op="site", uid=os.getuid(), host=HOST, port=443)
        name = read()
        agent, entry = hub.TEAM["agents"]["vps"], hub.TEAM["logins"][test_vault.REF]
        for why, where, key, changed in (
                ("the owner ends the grant", agent, "secrets", {}),
                ("or makes it a use grant", agent, "secrets", {test_vault.REF: "use"}),
                ("the key loses its site", entry, "site", None),
                ("or gets another one", entry, "site", "https://files.example.com"),
                ("or another form", entry, "form", "basic-user"),
                ("its name is another OS user's agent now", agent, "user", "fleet-renamed")):
            with self.subTest(why):
                self.assertEqual((self.swap(name)["value"], self.off(), self.proxy_asks(**open_now)["site"]),
                                 (self.VALUE, set(), True))
                before = where.get(key)
                if changed is None:
                    del where[key]
                else:
                    where[key] = changed
                try:
                    self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # the request that asked
                    self.assertEqual(self.off(), {name})                    # and the placeholder is off, with no read
                    self.assertEqual(self.proxy_asks(**open_now), {"ok": True, "site": False})  # the proxy opens it no more
                finally:
                    if before is None:
                        del where[key]
                    else:
                        where[key] = before
                # what was changed is as before, and no read came: an entry that is off gives nothing, and asks nothing
                with patch.object(vault, "hub", side_effect=AssertionError("the hub was asked")):
                    self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
                self.assertEqual(read(), name)                              # the agent's next read: the same placeholder
        self.assertEqual((self.swap(name)["value"], self.off()), (self.VALUE, set()))

    def test_a_hub_that_is_silent_or_gives_another_answer_is_a_refusal_and_switches_nothing_off(self):
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        # the first case is silence with no yes before it (a yes that the hub gave a moment ago counts: KeptYes)
        for said, code in ((vault.HubSilent("the vault broker could not reach the hub"), "hub"),
                           (vault.Refused("the hub did not accept this agent's key"), "hub"),     # an answer
                           (vault.Refused("the vault broker could not reach the hub"), "hub"),    # a body, not JSON
                           ((500, {}), "hub"),
                           ((200, {"ok": True, "login": "bws://" + test_vault.OTHER_ID}), "hub"),    # not an exact yes
                           ((200, {"ok": False, "login": test_vault.REF}), "hub"),
                           ((403, {"error": "127.0.0.9 is not vps's machine"}), "refused"),     # not a word on the grant
                           # a hub that does not know the route says 404 too: it must not switch each used one off
                           ((404, {"error": "unknown agent"}), "refused"),
                           ((400, {"error": "send {login, site, form, swap}"}), "hub")):
            with self.subTest(said=said):
                how = dict(side_effect=said) if isinstance(said, Exception) else dict(return_value=said)
                with patch.object(vault, "hub", **how):
                    self.assertEqual(self.swap(name), {"ok": False, "code": code})
                self.assertEqual(self.off(), set())
                self.assertEqual(self.swap(name)["value"], self.VALUE)
        # the real hub's 404, for an agent that it does not know: refused, and nothing is switched off
        gone = hub.TEAM["agents"].pop("vps")
        try:
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
        finally:
            hub.TEAM["agents"]["vps"] = gone
        self.assertEqual((self.off(), self.swap(name)["value"]), (set(), self.VALUE))
        # a hub from before it named the agent's OS user: a use is as before
        with patch.object(vault, "hub", return_value=(200, {"ok": True, "login": test_vault.REF})):
            self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        # the hub's no for another token than the entry has now (a read gave it a new one while the hub was asked)
        # does not switch the entry of now off
        broker = self.broker
        asked = broker.conf["_swaps"].get(name)
        broker.conf["_swaps"].refused(name, dict(asked, token="0" * 64))
        self.assertEqual(self.off(), set())
        # a list that cannot be written: the request is refused as before, and each use still asks the hub
        hub.TEAM["agents"]["vps"]["secrets"] = {}
        with patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
        self.assertEqual(self.off(), set())

    # ---- the kept yes (the changed key swap, Part A): a hub that restarts for a release is silent for some seconds

    def clock(self):
        """The broker's clock, which the test moves: only time.monotonic() is the test's, the rest is time's (the
        broker's threads use time too)."""
        class Clock:
            now = 1000.0

            def monotonic(self):
                return self.now

            def __getattr__(self, name):
                return getattr(time, name)
        clock = Clock()
        patched = patch.object(vault, "time", clock)
        patched.start()
        self.addCleanup(patched.stop)
        return clock

    def silent(self):
        """The hub does not answer: what hub() raises for a refused connection, a reset or a timeout."""
        return patch.object(vault, "hub", side_effect=vault.HubSilent("the vault broker could not reach the hub"))

    def test_a_yes_of_the_hub_counts_for_five_seconds_while_the_hub_is_silent_and_a_use_does_not_renew_it(self):
        self.assertEqual(vault.SWAP_KEPT, 5)
        clock, said = self.clock(), []
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})     # no yes before it: a refusal
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})    # the hub's yes, asked at 1000
        with self.silent(), patch.object(vault, "log", said.append):
            for at in (1000, 1001.5, 1003, 1004.9):             # each use counts from that yes: none renews it
                clock.now = at
                self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
            for at in (1005, 1006, 5000):
                clock.now = at
                self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})
        self.assertEqual(self.off(), set())                                     # silence switches nothing off
        lines = [line for line in said if line.startswith("swap: the hub did not answer")]
        self.assertEqual(lines, [f"swap: the hub did not answer, so its yes of {age} seconds ago counts for the agent "
                                 f"vps and the key {test_vault.REF}" for age in ("0.0", "1.5", "3.0", "4.9")])
        entry = self.broker.conf["_swaps"].get(name)
        for line in said:                                                       # no value, no token, no placeholder
            for hidden in (self.VALUE, entry["token"], name[10:], "vaultswap_"):
                self.assertNotIn(hidden, line)
        clock.now = 6000                                                        # the hub answers again: a new yes,
        self.assertEqual(self.swap(name)["value"], self.VALUE)                  # which counts from its own question
        with self.silent():
            clock.now = 6004
            self.assertEqual(self.swap(name)["value"], self.VALUE)
            clock.now = 6005
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})

    def test_the_age_of_a_yes_counts_from_the_moment_that_its_question_left(self):
        """A slow answer makes no yes last longer than SWAP_KEPT (5) seconds after the hub decided."""
        clock = self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        real = vault.hub

        def slow(conf, method, path, body=None):
            clock.now += 2                                                      # the answer comes 2 seconds later
            return real(conf, method, path, body)
        with patch.object(vault, "hub", slow):
            self.assertEqual(self.swap(name)["value"], self.VALUE)              # asked at 1000, answered at 1002
        with self.silent():
            clock.now = 1004.5
            self.assertEqual(self.swap(name)["value"], self.VALUE)
            clock.now = 1005                                                    # 3 seconds after the answer came
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})

    def test_multi_host_swap_sites_allow_each_bound_host_and_refuse_others(self):
        """R06: broker swap entries accept comma-separated `site` or a list `sites` so multi-host APIs swap cleanly
        without falling back to plaintext env vars."""
        self.started()
        real_hub = vault.hub
        for raw_field in ({"site": f"https://{HOST}, https://{OTHER_HOST}:8443"},
                          {"sites": [f"https://{HOST}", f"https://{OTHER_HOST}:8443"]}):
            def read_hub(conf, method, path, body=None, _raw=raw_field, **more):
                code, data = real_hub(conf, method, path, body, **more)
                if path.endswith("/read") and isinstance(data, dict) and data.get("secrets"):
                    sec = dict(data["secrets"][0])
                    sec.pop("site", None)
                    sec.update(_raw)
                    data = dict(data, secrets=[sec])
                return code, data
            with patch.object(vault, "hub", read_hub):
                read_ans = fleet.vault_call({"op": "read"})
            name = read_ans["env"]["SHOP_API_KEY"]
            self.assertTrue(name.startswith("vaultswap_"))
            self.assertEqual(read_ans["swap"]["names"]["SHOP_API_KEY"], HOST)
            self.assertEqual(read_ans["swap"]["sites"]["SHOP_API_KEY"], [HOST, f"{OTHER_HOST}:8443"])
            swaps = self.broker.conf["_swaps"]
            self.assertTrue(swaps.site(os.getuid(), HOST, 443))
            self.assertTrue(swaps.site(os.getuid(), OTHER_HOST, 8443))
            self.assertFalse(swaps.site(os.getuid(), "third.example.org", 443))
            asked_sites = []

            def hub_yes(conf, method, path, body=None, **more):
                asked_sites.append(body["site"])
                return 200, {"ok": True, "login": test_vault.REF, "user": "fleet-vps"}
            with patch.object(vault, "hub", hub_yes):
                self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": True, "value": self.VALUE})
                self.assertEqual(self.swap(name, host=OTHER_HOST, port=8443), {"ok": True, "value": self.VALUE})
                self.assertEqual(self.swap(name, host="third.example.org", port=443), {"ok": False, "code": "refused"})
            self.assertEqual(asked_sites, [f"https://{HOST}", f"https://{OTHER_HOST}:8443"])
        for kept in json.loads((self.dir / "state" / vault.SWAPS).read_text()).values():
            self.assertLessEqual(set(kept), vault.Swaps.FIELDS | {"off"})       # rollback-safe primary swaps.json
        self.assertTrue((self.dir / "state" / (vault.SWAPS + ".sites")).is_file())
        self.started()                                                          # survives reload from swaps.json.sites
        self.assertTrue(self.broker.conf["_swaps"].site(os.getuid(), OTHER_HOST, 8443))
        # A yes of the hub for one origin counts while the hub is silent for that origin only: the hub checks each site
        # of the key, so one site's yes is no yes for another
        clock = self.clock()
        with patch.object(vault, "hub", hub_yes):
            self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": True, "value": self.VALUE})
        with self.silent():
            clock.now += 1
            self.assertEqual(self.swap(name, host=OTHER_HOST, port=8443), {"ok": False, "code": "hub"})
            self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": True, "value": self.VALUE})
        # A delivery switches an entry that is off on again only with the hub's yes for each site that it binds
        swaps = self.broker.conf["_swaps"]
        swaps.taken(test_vault.REF)
        for answers, on in (({HOST: 200, OTHER_HOST: 409}, False), ({HOST: 200, OTHER_HOST: 200}, True)):
            asked_sites.clear()

            def hub_per_site(conf, method, path, body=None, _answers=answers, **more):
                asked_sites.append(body["site"])
                code = _answers[vault.origin(body["site"])[1]]
                return code, {"ok": True, "login": test_vault.REF, "user": "fleet-vps"} if code == 200 else {}
            with patch.object(vault, "hub", hub_per_site):
                vault.swap_given(self.broker.conf, test_vault.REF)
            self.assertEqual(asked_sites, [f"https://{HOST}", f"https://{OTHER_HOST}:8443"])
            self.assertEqual(swaps.site(os.getuid(), OTHER_HOST, 8443), on)
        # A sites file whose list names another first site than its entry (a stop between the two writes, a release
        # back and forth): that list binds nothing, and the broker still starts with each placeholder
        sites_file = self.dir / "state" / (vault.SWAPS + ".sites")
        sites_file.write_text(json.dumps({name: [[OTHER_HOST, 8443], [HOST, 443]]}))
        self.started()
        self.assertTrue(self.broker.conf["_swaps"].site(os.getuid(), HOST, 443))
        self.assertFalse(self.broker.conf["_swaps"].site(os.getuid(), OTHER_HOST, 8443))
        # Local Unix-socket op="ungrant" immediately clears cached SWAP_KEPT yes even during HubSilent (<5s)
        clock = self.clock()
        self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": True, "value": self.VALUE})
        with self.silent():
            clock.now += 1
            self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": True, "value": self.VALUE})
            cleared = fleet.vault_call({"op": "ungrant", "login": test_vault.REF})
            self.assertEqual((cleared["ok"], cleared["cleared"]), (True, 1))
            self.assertEqual(self.swap(name, host=HOST, port=443), {"ok": False, "code": "refused"})
            self.assertFalse(self.broker.conf["_swaps"].site(os.getuid(), HOST, 443))

    def test_each_answer_of_the_hub_that_is_not_a_yes_ends_the_kept_yes(self):
        clock = self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        for said, code in ((vault.Refused("the hub did not accept this agent's key"), "hub"),     # a 403 with auth
                           (vault.Refused("the vault broker could not reach the hub"), "hub"),    # a body, not JSON
                           ((500, {}), "hub"), ((502, {}), "hub"), ((503, {}), "hub"), ((400, {}), "hub"),
                           ((403, {"error": "127.0.0.9 is not vps's machine"}), "refused"),
                           ((404, {"error": "unknown agent"}), "refused"),
                           ((200, {"ok": True, "login": "bws://" + test_vault.OTHER_ID}), "hub")):    # not an exact yes
            with self.subTest(said=said):
                clock.now += 1
                self.assertEqual(self.swap(name)["value"], self.VALUE)          # a yes
                with self.silent():
                    self.assertEqual(self.swap(name)["value"], self.VALUE)      # which counts
                how = dict(side_effect=said) if isinstance(said, Exception) else dict(return_value=said)
                with patch.object(vault, "hub", **how):
                    self.assertEqual(self.swap(name), {"ok": False, "code": code})
                with self.silent():
                    self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})    # the yes before it is gone
                self.assertEqual(self.off(), set())

    def test_the_hubs_no_after_a_yes_ends_it_and_switches_the_placeholder_off(self):
        clock = self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        grants = hub.TEAM["agents"]["vps"]["secrets"]
        self.assertEqual(self.swap(name)["value"], self.VALUE)                  # the hub's yes, at 1000
        hub.TEAM["agents"]["vps"]["secrets"] = {}                               # the owner ends the grant
        clock.now = 1001
        self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # the hub's 409
        self.assertEqual(self.off(), {name})
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # off: the hub is not asked
        hub.TEAM["agents"]["vps"]["secrets"] = grants                           # the grant again; the agent's next read
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)     # switches it on
        self.assertEqual(self.off(), set())
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})     # the yes from before the no is gone
        # a list that cannot be written: the hub's no ends the yes all the same, and the placeholder stays on
        clock.now = 1002
        self.assertEqual(self.swap(name)["value"], self.VALUE)                  # a new yes
        with self.silent():
            self.assertEqual(self.swap(name)["value"], self.VALUE)              # which counts
        hub.TEAM["agents"]["vps"]["secrets"] = {}
        with patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
        self.assertEqual(self.off(), set())
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})

    def two_uses(self, clock, name, first, second):
        """Two uses at one time, with a list that cannot be written, so the hub's no leaves the placeholder on. The hub
        gets the first question, then the second one a second later, and its answer to the second one comes back
        first. Gives what each use got."""
        inside, second_done, calls, got = threading.Event(), threading.Event(), [], {}

        def answers(conf, method, path, body=None):
            calls.append(path)
            if len(calls) == 1:                         # the first question: its answer is slow
                inside.set()
                second_done.wait(10)
                return first
            return second
        with patch.object(vault, "hub", answers), \
                patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            older = threading.Thread(target=lambda: got.update(first=self.swap(name)), daemon=True)
            older.start()
            self.assertTrue(inside.wait(10))
            clock.now += 1                                                      # the second question leaves later
            got["second"] = self.swap(name)
            second_done.set()
            older.join(10)
        return got.get("first"), got["second"]

    def test_the_hubs_no_ends_a_kept_yes_whatever_the_order_of_two_uses_at_one_time(self):
        """A slow yes to the older question does not come back after the hub's no to the newer one, and a slow no to
        the older question ends the yes to the newer one."""
        clock = self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        yes = (200, {"ok": True, "login": test_vault.REF, "user": "fleet-vps"})
        no = (409, {"error": "vps does not read this key at this site now"})
        value, refused = {"ok": True, "value": self.VALUE}, {"ok": False, "code": "refused"}
        for first, second, got in ((yes, no, (value, refused)), (no, yes, (refused, value))):
            with self.subTest(first=first[0], second=second[0]):
                clock.now += 1
                self.assertEqual(self.two_uses(clock, name, first, second), got)
                self.assertEqual(self.off(), set())                     # the list could not be written
                with self.silent():
                    self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})     # the no stands
        # the rule itself: each no ends the kept yes, and a yes counts only when its question left after each no's
        swaps, entry = self.broker.conf["_swaps"], self.broker.conf["_swaps"].get(name)
        clock.now = 1012
        for asked, yes_said, counts in ((1010, True, 2.0), (1009, False, None), (1008, True, None), (1011, True, 1.0),
                                        (1010.5, True, 1.0), (1012, True, 0.0), (1005, False, None)):
            swaps.said(name, entry, asked, yes_said)
            self.assertEqual(swaps.kept_yes(name, entry), counts, (asked, yes_said))
        # a change of the entry whose write fails (a full disk) ends the kept yes, and a slow yes from before it too
        clock.now = 2000
        swaps.said(name, entry, 2000, True)
        self.assertEqual(swaps.kept_yes(name, entry), 0.0)
        with patch.object(vault.os, "replace", side_effect=OSError("no space left")), self.assertRaises(vault.Refused):
            swaps.only(os.getuid(), "vps", set())       # a read that names the key with a site no more
        self.assertEqual((swaps.get(name), swaps.kept_yes(name, entry)), (entry, None))    # on, and no yes
        swaps.said(name, entry, 1999.5, True)           # the yes to a question from before the change
        self.assertIsNone(swaps.kept_yes(name, entry))
        clock.now = 2001
        swaps.said(name, entry, 2001, True)             # a yes to a question after it
        self.assertEqual(swaps.kept_yes(name, entry), 0.0)

    def test_a_kept_yes_is_for_its_entry_as_a_whole_and_for_this_broker_process_only(self):
        """Each change of the entry is a no at that moment, so the test's clock moves after it: a yes whose question
        left at the same time as a no is not kept."""
        clock = self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        swaps = self.broker.conf["_swaps"]
        token = swaps.get(name)["token"]
        def counts():                   # the hub is silent, and a kept yes gives the value
            with self.silent():
                return self.swap(name)
        # another token, as a read gives one: the yes for the old one counts no more, and it does not come back
        self.assertEqual(self.swap(name)["value"], self.VALUE)
        self.assertEqual(counts()["value"], self.VALUE)
        for new in ("1" * 64, token):
            with self.subTest(token=new[:4]):
                swaps.place(os.getuid(), "vps", test_vault.REF, HOST, 443, "bearer", new)
                with self.silent():
                    self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})
        # off: a read that names the key with a site no more; then a read that names it again, as it was
        clock.now += 1
        self.assertEqual(self.swap(name)["value"], self.VALUE)
        self.assertEqual(counts()["value"], self.VALUE)
        site = hub.TEAM["logins"][test_vault.REF].pop("site")
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], self.VALUE)  # a value: no site
        self.assertEqual(self.off(), {name})
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # off: the hub is not asked
        hub.TEAM["logins"][test_vault.REF]["site"] = site
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)
        self.assertEqual(swaps.get(name)["token"], token)                       # on again, the same entry
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})
        # another broker process: the list outlives it, and no yes does
        clock.now += 1
        self.assertEqual(self.swap(name)["value"], self.VALUE)
        self.assertEqual(counts()["value"], self.VALUE)
        self.started()
        with self.silent():
            self.assertEqual(self.swap(name), {"ok": False, "code": "hub"})
        self.assertEqual(self.swap(name)["value"], self.VALUE)                  # the hub answers: the same placeholder
        for kept in json.loads((self.dir / "state" / vault.SWAPS).read_text()).values():    # nothing of a yes on disk
            self.assertLessEqual(set(kept), vault.Swaps.FIELDS | {"off"})

    def test_a_kept_yes_skips_no_check_after_the_question(self):
        """The value is read from the store at each use, and its shape and characters are checked, also when a kept
        yes counts. A value that was taken back: Delivery."""
        self.clock()
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertEqual(self.swap(name)["value"], self.VALUE)
        with self.silent():
            self.item(test_vault.SECRET_ID, {"username": "pilot-b", "password": self.VALUE}, key="SHOP_API_KEY")
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # a login's shape (C11)
            self.item(test_vault.SECRET_ID, {"username": "", "password": self.VALUE}, key="SHOP_API_KEY")
            self.assertEqual(self.swap(name)["value"], self.VALUE)
            with patch.object(vault, "check_value", return_value={"password": "two\r\nlines-0123456789"}):
                self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # no header value
            with patch.object(vault.LocalStore, "item", side_effect=vault.Refused("no such item")):
                self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # the store has no value
            for changes in (dict(host=OTHER_HOST), dict(form="basic-user"), dict(uid=os.getuid() + 1)):
                with self.subTest(changes=changes):         # the checks before the question are first, as before
                    self.assertEqual(self.swap(name, **changes), {"ok": False, "code": "refused"})

    def test_the_question_after_a_delivery_is_marked_as_no_use_and_a_use_is_not(self):
        broker = self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        entry, asked = broker.conf["_swaps"].get(name), []
        real = vault.hub

        def hub_call(conf, method, path, body=None, **more):
            asked.append((conf.get("agent"), conf.get("agent_key"), method, path, body))
            return real(conf, method, path, body, **more)
        with patch.object(vault, "hub", hub_call):
            self.assertEqual(vault.swap_asks(broker.conf, entry), (200, True))     # the hub named this entry's OS user
            self.assertEqual(vault.swap_asks(broker.conf, entry, use=False), (200, True))
            self.assertEqual(vault.swap_asks(broker.conf, dict(entry, token="0" * 64), use=False), (409, False))
        question = {"login": test_vault.REF, "site": "https://" + HOST, "form": "bearer", "swap": entry["token"]}
        self.assertEqual(asked, [("vps", None, "POST", "/helper/vault/vps/swap", question),
                                 ("vps", None, "POST", "/helper/vault/vps/swap", dict(question, use=False)),
                                 ("vps", None, "POST", "/helper/vault/vps/swap", dict(question, swap="0" * 64, use=False))])
        # A delivery comes with the fields of the agent that carries it. The question is about the placeholder's
        # own agent, on that agent's route, and with no agent key: the carrier's key is not that agent's.
        del asked[:]
        with patch.object(vault, "hub", hub_call):
            self.assertEqual(vault.swap_asks(dict(broker.conf, agent="studio", agent_key="k" * 43), entry, use=False),
                             (200, True))
            # and the site of the question has the entry's port, when that is not 443
            self.assertEqual(vault.swap_asks(broker.conf, dict(entry, port=8443), use=False), (409, False))
        self.assertEqual(asked, [("vps", None, "POST", "/helper/vault/vps/swap", dict(question, use=False)),
                                 ("vps", None, "POST", "/helper/vault/vps/swap",
                                  dict(question, site="https://" + HOST + ":8443", use=False))])
        with patch.object(vault, "hub", side_effect=vault.HubSilent("the vault broker could not reach the hub")):
            self.assertEqual(vault.swap_asks(broker.conf, entry), (None, False))   # no answer: only this is None
        for answer in ("the hub did not accept this agent's key", "the vault broker could not reach the hub"):
            with self.subTest(answer=answer), patch.object(vault, "hub", side_effect=vault.Refused(answer)):
                self.assertEqual(vault.swap_asks(broker.conf, entry), (0, False))  # a 403 with auth, a body not JSON
        with patch.object(vault, "hub", return_value=(200, {"ok": True, "login": "bws://" + test_vault.OTHER_ID})):
            self.assertEqual(vault.swap_asks(broker.conf, entry), (0, False))
        # the agent's name is one thing and the entry's OS user another: the hub's yes for the name of an agent that
        # is another OS user's now is its no for this entry, and a hub that names no OS user says nothing of it
        for said, wanted in (({"ok": True, "login": test_vault.REF, "user": "fleet-vps"}, (200, True)),
                             ({"ok": True, "login": test_vault.REF}, (200, False)),
                             ({"ok": True, "login": test_vault.REF, "user": None}, (200, False)),
                             ({"ok": True, "login": test_vault.REF, "user": "fleet-other"}, (409, True)),
                             ({"ok": True, "login": test_vault.REF, "user": ""}, (409, True)),
                             ({"ok": True, "login": test_vault.REF, "user": ["fleet-vps"]}, (409, True)),
                             ({"ok": False, "login": test_vault.REF, "user": "fleet-vps"}, (0, False))):
            with self.subTest(said=said), patch.object(vault, "hub", return_value=(200, said)):
                self.assertEqual(vault.swap_asks(broker.conf, entry), wanted)

    def test_a_key_that_the_hub_names_no_more_opens_no_connection_and_keeps_its_placeholder(self):
        """Else the proxy would open that host for this user for ever, with a certificate that its next sessions do
        not trust."""
        self.started()
        open_now = dict(op="site", uid=os.getuid(), host=HOST, port=443)
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertIs(self.proxy_asks(**open_now)["site"], True)
        # a value that the store cannot give now keeps its placeholder on: a session that runs holds it
        with patch.object(vault, "check_value", side_effect=vault.Refused("the item is not a saved value")):
            self.assertEqual(fleet.vault_call({"op": "read"})["missing"], ["SHOP_API_KEY"])
        self.assertEqual((self.off(), self.proxy_asks(**open_now)["site"]), (set(), True))
        site = hub.TEAM["logins"][test_vault.REF].pop("site")               # the key loses its site
        self.assertEqual(fleet.vault_call({"op": "read"})["env"], {"SHOP_API_KEY": self.VALUE})
        self.assertEqual(self.off(), {name})
        self.assertEqual(self.proxy_asks(**open_now), {"ok": True, "site": False})
        hub.TEAM["logins"][test_vault.REF]["site"] = site                   # it gets its site again, and no read yet:
        with patch.object(vault, "hub", return_value=(200, {"ok": True, "login": test_vault.REF})):
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})     # an entry that is off gives nothing
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)     # the same placeholder again
        self.assertEqual((self.off(), self.proxy_asks(**open_now)["site"]), (set(), True))
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        hub.TEAM["agents"]["vps"]["secrets"] = {}                           # and the end of the grant does the same
        self.assertEqual(fleet.vault_call({"op": "read"})["env"], {})
        self.assertEqual((self.off(), self.proxy_asks(**open_now)["site"]), ({name}, False))

    def test_an_entry_is_for_one_os_user_by_number_and_name_and_for_its_one_agent(self):
        broker = self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        open_now = dict(op="site", uid=os.getuid(), host=HOST, port=443)
        # the number of a user that was removed, with a new user's name: the entry opens nothing for it
        with patch.object(vault, "swap_user", lambda uid: "fleet-new-agent"):
            self.assertEqual(self.proxy_asks(**open_now), {"ok": True, "site": False})
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
        with patch.object(vault, "swap_user", lambda uid: None):            # a number with no user
            self.assertEqual(self.proxy_asks(**open_now), {"ok": True, "site": False})
            self.assertEqual(self.swap(name), {"ok": False, "code": "refused"})
            self.assertEqual(fleet.vault_call({"op": "read"})["missing"], ["SHOP_API_KEY"])    # and gets no placeholder
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        # an entry of this OS user from before its agent got a new name is switched off at the agent's next read,
        # and an entry of another OS user, with another agent, stays as it is
        old = broker.conf["_swaps"].place(os.getuid(), "old-name", "bws://" + test_vault.OTHER_ID, OTHER_HOST, 443,
                                          "bearer", "0" * 64)
        far = broker.conf["_swaps"].place(0, "another", "bws://" + test_vault.OTHER_ID, OTHER_HOST, 443, "bearer", "0" * 64)
        other = dict(open_now, host=OTHER_HOST)
        self.assertIs(self.proxy_asks(**other)["site"], True)
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)
        self.assertEqual((self.off(), self.proxy_asks(**other)["site"], self.proxy_asks(**open_now)["site"]),
                         ({old}, False, True))
        self.assertIs(broker.conf["_swaps"].site(0, OTHER_HOST, 443), True)     # the other user's entry is still on
        self.assertEqual(len({name, old, far}), 3)
        # the agent's new name gets a placeholder of its own for that key, not the one of its old name
        renamed = broker.conf["_swaps"].place(os.getuid(), "new-name", "bws://" + test_vault.OTHER_ID, OTHER_HOST, 443,
                                              "bearer", "0" * 64)
        self.assertNotIn(renamed, {name, old, far})
        # an entry of this user number with the name of a user that is gone is removed at the next read
        with patch.object(vault, "swap_user", lambda uid: "fleet-removed"):
            gone = broker.conf["_swaps"].place(os.getuid(), "removed", "bws://" + test_vault.OTHER_ID, OTHER_HOST, 443,
                                               "bearer", "0" * 64)
        listed = lambda: set(json.loads((self.dir / "state" / vault.SWAPS).read_text()))
        self.assertEqual(listed(), {name, old, far, renamed, gone})
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)
        self.assertEqual((listed(), self.off()), ({name, old, far, renamed}, {old, renamed}))
        # and a list with an entry in another form is not read
        kept = self.dir / "state" / vault.SWAPS
        entries = json.loads(kept.read_text())
        for bad in (dict(entries[name], off=False), {k: v for k, v in entries[name].items() if k != "user"},
                    dict(entries[name], user="")):
            with self.subTest(bad=bad):
                kept.write_text(json.dumps({name: bad}))
                with self.assertRaises(vault.Refused):
                    vault.Swaps(str(kept))
        # a stored header form that a later release refuses still loads (its shape only), so the other keys still swap;
        # a form of no shape does not
        kept.write_text(json.dumps({name: dict(entries[name], form="header:x-request-id")}))
        self.assertEqual(vault.Swaps(str(kept)).entries[name]["form"], "header:x-request-id")
        kept.write_text(json.dumps({name: dict(entries[name], form="header:Xi_Key")}))
        with self.assertRaises(vault.Refused):
            vault.Swaps(str(kept))

    def test_a_key_with_a_colon_is_not_the_user_name_of_basic(self):
        value = "id-part:secret-part-0123456789"
        self.item(test_vault.SECRET_ID, {"username": "", "password": value}, key="SHOP_API_KEY")
        hub.TEAM["logins"][test_vault.REF]["form"] = "basic-user"
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertEqual(self.swap(name, form="basic-user"), {"ok": False, "code": "refused"})
        hub.TEAM["logins"][test_vault.REF]["form"] = "basic-password"
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertEqual(self.swap(name, form="basic-password"), {"ok": True, "value": value})

    def test_the_hub_names_site_and_form_when_it_confirms_a_request_with_such_a_key(self):
        """call_api: a broker that swaps keys then sends the key only as its proxy does (vault.swap_call)."""
        attempt = hub.q1("SELECT attempt FROM tasks WHERE id=?", (self.task,))["attempt"]
        job = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,attempt,request_id,method,path,auth,headers) "
                      "VALUES('vps',?,'request',?,'',?,?,?,'GET','/v1/items','bearer','{}')",
                      (self.task, test_vault.REF, hub.now(), attempt, "11111111-2222-4333-8444-555555555559"))
        code, said = self.request("/helper/vault/vps", {"job": job, "kind": "request", "creation": 1},
                                  source=hub.address_of("vps"))
        self.assertEqual((code, said.get("site"), said.get("form")), (200, "https://" + HOST, "bearer"), said)
        # A mint (helper_mint) of the same reader, whose key's form is not bearer: no site and no form, so the broker
        # sends it as it sends a mint of a key at "use". Bug (round 2 of the piece "the Manager saves an MCP server"):
        # a mint server ends no swap now, and its reader's mint met swap_call, so its session did not start.
        hub.TEAM["logins"][test_vault.REF]["form"] = "token"
        job = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,attempt,request_id,method,path,auth,headers) "
                      "VALUES('vps',?,'request',?,'mint:shop',?,?,?,'POST','/tokens','bearer','{}')",
                      (self.task, test_vault.REF, hub.now(), attempt, "11111111-2222-4333-8444-55555555555a"))
        code, said = self.request("/helper/vault/vps", {"job": job, "kind": "request", "creation": 1},
                                  source=hub.address_of("vps"))
        self.assertEqual((code, "site" in said, "form" in said, "mint_site" in said), (200, False, False, False), said)
        del hub.TEAM["logins"][test_vault.REF]["form"]
        del hub.TEAM["logins"][test_vault.REF]["site"]
        job = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,attempt,request_id,method,path,auth,headers) "
                      "VALUES('vps',?,'request',?,'',?,?,?,'GET','/v1/items','bearer','{}')",
                      (self.task, test_vault.REF, hub.now(), attempt, "11111111-2222-4333-8444-555555555558"))
        code, said = self.request("/helper/vault/vps", {"job": job, "kind": "request", "creation": 1},
                                  source=hub.address_of("vps"))
        self.assertEqual((code, "site" in said, "form" in said), (200, False, False), said)

    def test_the_brokers_own_request_with_a_key_that_swaps_goes_only_as_the_proxy_sends_it(self):
        """call_api through a broker that swaps keys (vault.swap_call in send): refused before a request starts when
        the saved item's address is not the key's site, or the auth is not the key's form."""
        curl = shutil.which("curl")
        if not curl:
            self.skipTest("no curl program on this machine")
        key = "vps-agent-key-".ljust(43, "k")
        hub.ins("INSERT OR REPLACE INTO agent_keys(agent,sha256,created,source) VALUES('vps',?,?,'owner')",
                (hashlib.sha256(key.encode()).hexdigest(), hub.now()))
        attempt = hub.q1("SELECT attempt FROM tasks WHERE id=?", (self.task,))["attempt"]
        self.conf = dict(self.conf, curl=os.path.realpath(curl))
        self.started()

        def asked(auth, url, target=""):
            self.item(test_vault.SECRET_ID, {"username": "", "password": self.VALUE, "url": url}, key="SHOP_API_KEY")
            job = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,attempt,request_id,method,path,auth,headers) "
                          "VALUES('vps',?,'request',?,?,?,?,?,'GET','/v1/items',?,'{}')",
                          (self.task, test_vault.REF, target, hub.now(), attempt, str(uuid.uuid4()), auth))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(30)
                s.connect(self.conf["socket"])
                s.sendall((json.dumps({"v": 2, "op": "request", "job": job, "agent": "vps", "agent_key": key}) + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            return json.loads(data)
        with patch.object(vault, "Child", side_effect=AssertionError("a request was started")):
            for why, auth, url in (("a header of the agent's choice", "header:X-Request-Id", "https://" + HOST + "/v1"),
                                   ("the saved item's other address", "bearer", "https://" + OTHER_HOST + "/"),
                                   ("basic for a bearer key", "basic", "https://" + HOST + "/v1")):
                with self.subTest(why):
                    reply = asked(auth, url)
                    self.assertEqual((reply["ok"], reply.get("error")), (False, vault.SWAP_CALL), reply)
            reply = asked("bearer", "https://" + HOST + "/v1")              # the key's own site and form pass this check
            self.assertIn("AssertionError", reply.get("error", ""), reply)
            # A mint of a reader goes as a mint goes for a key at "use", also with a saved item at another address
            # and a key whose form is not bearer (round 2 of the piece "the Manager saves an MCP server").
            minted = {"title": "Shop", "url": "https://" + HOST + "/mcp", "auth": "mint", "key": "SHOP_API_KEY",
                      "mint": "/tokens"}
            hub.TEAM["logins"][test_vault.REF]["form"] = "token"
            with patch.dict(hub.TEAM, {"mcp": {"shop": minted, "cases": dict(minted, by="manager")}}):
                self.assertIn("AssertionError", asked("bearer", "https://" + OTHER_HOST + "/", "mint:shop")["error"])
                # A mint of the fleet manager's server goes only from a saved item at its key's site, so its token is
                # made at the host that it is sent to (vault.mint_fits). Bug: the hub names no mint_site, or the
                # broker does not compare the item's address with it.
                reply = asked("bearer", "https://" + OTHER_HOST + "/", "mint:cases")
                self.assertEqual((reply["ok"], reply.get("error")), (False, vault.MINT_SITE), reply)
                self.assertIn("AssertionError", asked("bearer", "https://" + HOST + "/v1", "mint:cases")["error"])
            del hub.TEAM["logins"][test_vault.REF]["form"]

    def test_the_brokers_answers_for_the_proxy_go_on_when_no_thread_starts(self):
        with patch.object(vault, "SWAP_ROOM", 1):
            broker = self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        real, failed = threading.Thread.start, []

        def start(thread):
            if getattr(thread, "_target", None) == broker.swap_served and not failed:
                failed.append(thread)
                raise RuntimeError("can't start new thread")
            return real(thread)
        with patch.object(threading.Thread, "start", start):
            self.assertIsNone(self.swap(name))                              # this question gets no answer
            self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})    # and its one place is free again
        self.assertEqual(len(failed), 1)

    def test_the_placeholder_and_the_question_outlive_a_restart_of_the_broker(self):
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.started()
        self.assertEqual(self.swap(name), {"ok": True, "value": self.VALUE})
        self.assertEqual(fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"], name)

    def test_a_fault_in_the_swap_parts_leaves_the_key_out_and_the_broker_serves(self):
        self.started(fault="the key swap needs the proxy's own OS user")
        raw = fleet.vault_call({"op": "read"})
        self.assertEqual(raw, {"ok": True, "v": 2, "env": {}, "missing": ["SHOP_API_KEY"]})
        self.assertNotIn("swaps", fleet.vault_call({"op": "status"}))
        self.assertFalse(os.path.exists(self.swap_sock))
        # and so does a site or a token that is not in its form: never the key on a machine that swaps
        self.started()
        for bad in (dict(site="https://203.0.113.7"), dict(swap="short"), dict(form="header"), dict(site=None)):
            with self.subTest(bad=bad), patch.object(hub.Handler, "helper_vault_read", self.answering(**bad)):
                self.assertEqual(fleet.vault_call({"op": "read"})["missing"], ["SHOP_API_KEY"])

    def answering(self, **changes):
        """The hub's read route with one field of its answer changed: a hub that names a key in a wrong form."""
        def route(handler, agent):
            salts = {k: hub.fingerprint_salt(hub.fingerprint_label(test_vault.REF, k)) for k in ("password", "totp")}
            item = dict({"login": test_vault.REF, "env": "SHOP_API_KEY", "fingerprint_salts": salts,
                         "site": "https://" + HOST, "form": "bearer", "swap": "0" * 64}, **changes)
            return handler.json(200, {"ok": True, "secrets": [item]})
        return route

    def test_a_list_that_cannot_be_read_or_another_vault_user_leaves_the_key_out(self):
        (self.dir / "state" / vault.SWAPS).write_text("not a list")
        (self.dir / "state" / vault.SWAPS).chmod(0o600)
        self.started()
        self.assertEqual(fleet.vault_call({"op": "read"}), {"ok": True, "v": 2, "env": {}, "missing": ["SHOP_API_KEY"]})
        (self.dir / "state" / vault.SWAPS).unlink()
        self.started(part=dict(self.part, vault_uid=os.getuid() + 1))      # the part names another vault user
        self.assertEqual(fleet.vault_call({"op": "read"})["missing"], ["SHOP_API_KEY"])
        self.assertFalse(os.path.exists(self.swap_sock))

    def test_only_the_proxys_user_is_answered_on_the_second_socket(self):
        self.started(part=dict(self.part, uid=os.getuid() + 1))            # this test is then not the proxy's user
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        self.assertIsNone(self.swap(name))
        self.assertIsNone(self.proxy_asks(op="site", uid=os.getuid(), host=HOST, port=443))

    def test_the_proxys_side_takes_an_answer_from_the_vaults_user_only(self):
        self.started()
        name = fleet.vault_call({"op": "read"})["env"]["SHOP_API_KEY"]
        question = {"op": "swap", "uid": os.getuid(), "host": HOST, "port": 443, "name": name, "form": "bearer"}
        with open(vault.__file__, "rb") as f:
            program = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(vault.swap_ask(self.part, question), {"ok": True, "value": self.VALUE, "program": program})
        self.swap(self.programs.clear() or "vaultswap_" + "0" * 40)         # each answer names it, a refusal too
        self.proxy_asks(op="site", uid=os.getuid(), host=HOST, port=443)
        self.proxy_asks(op="read")
        self.assertEqual(self.programs, [program] * 3)
        self.assertIsNone(vault.swap_ask(dict(self.part, vault_uid=os.getuid() + 1), question))
        self.assertIsNone(vault.swap_ask(dict(self.part, broker=str(self.dir / "none.sock")), question))

    def test_the_hubs_start_text_says_what_a_placeholder_is(self):
        words = hub.key_words("vps")
        self.assertIn("SHOP_API_KEY is for api.example.com only", words)
        self.assertIn("begins with vaultswap_", words)
        self.assertIn("ask your requester", words)
        self.assertIn("SHOP_API_KEY for api.example.com", hub.key_words("vps", short=True))
        self.assertIn("API keys in this session: SHOP_API_KEY (SHOP_API_KEY is for api.example.com only",
                      "; ".join(hub.holdings_parts("vps")))
        del hub.TEAM["logins"][test_vault.REF]["site"]
        self.assertEqual((hub.key_words("vps"), hub.key_words("vps", short=True)), ("", ""))
        self.assertIn("API keys in this session: SHOP_API_KEY", "; ".join(hub.holdings_parts("vps")))


class HubRoutes(test_grants.Grants):
    """The hub's routes, with the owner API of the grants tests: the key's site and form, the read answer, and the
    question at each use."""
    SITE = "https://api.example.com"

    def label(self, **fields):
        return self.request("/ui/team/logins", dict({"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                     "base_sha256": self.team()["sha256"], "login": test_grants.KEY,
                                                     "title": "OPENAI_API_KEY"}, **fields))

    def asks(self, agent="alpha", source=None, token=None, **body):
        headers = dict({"Content-Type": "application/json"}, **({"Authorization": "Bearer " + token} if token else {}))
        return self.request(f"/helper/vault/{agent}/swap", body, headers=headers, source=source or hub.address_of(agent))

    def test_the_owner_gives_a_key_its_site_and_form_and_takes_them_away(self):
        code, receipt = self.label(site=self.SITE + "/v1", form="basic-user")
        self.assertEqual((code, receipt["changed"], receipt["swap_site"]), (200, True, self.SITE), receipt)
        self.assertEqual(self.committed()["logins"][test_grants.KEY],
                         {"title": "OPENAI_API_KEY", "kind": "api_key", "env": "OPENAI_API_KEY", "site": self.SITE + "/v1",
                          "form": "basic-user"})
        self.assertEqual(self.label()[1]["changed"], False)                 # a title alone keeps both
        self.assertEqual(self.label(form="")[0], 200)                       # an empty one takes it away
        self.assertNotIn("form", self.committed()["logins"][test_grants.KEY])
        self.assertEqual(self.label(site="")[0], 200)
        self.assertEqual(self.committed()["logins"][test_grants.KEY],
                         {"title": "OPENAI_API_KEY", "kind": "api_key", "env": "OPENAI_API_KEY"})
        code, receipt = self.label(site="https://203.0.113.7")              # a site of the catalog that cannot swap
        self.assertEqual((code, receipt["swap_site"]), (200, None), receipt)
        self.assertEqual(self.label(site="")[0], 200)
        for good in ("key", "header:xi-api-key"):                           # the forms of FAL and ElevenLabs
            with self.subTest(good=good):
                self.assertEqual(self.label(site=self.SITE, form=good)[0], 200)
                self.assertEqual(self.committed()["logins"][test_grants.KEY]["form"], good)
        self.assertEqual(self.label(site="", form="")[0], 200)
        team = self.committed()             # a stored form that a later release refuses: team.json loads, by its shape
        team["logins"][test_grants.KEY].update(site=self.SITE, form="header:x-request-id")
        hub.validate_team(team)
        team["logins"][test_grants.KEY]["form"] = "header:Xi-Api-Key"
        with self.assertRaises(ValueError):
            hub.validate_team(team)
        for bad in (dict(form="header"), dict(form="Bearer"), dict(site="http://api.example.com"), dict(site="api.example.com"),
                    dict(form="header:x-request-id"), dict(form="header:Xi-Api-Key"), dict(form="header:xi_api_key"),
                    dict(form="header:x-csrf-token")):
            with self.subTest(bad=bad):
                self.assertEqual(self.label(**bad)[0], 400)
        code, answer = self.request("/ui/team/logins", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                            base_sha256=self.team()["sha256"], login=test_grants.LOGIN,
                                                            title="shop.test · admin", form="bearer"))
        self.assertEqual(code, 400, answer)                                 # only an API key has a form

    def test_a_secret_that_is_saved_again_keeps_its_site_and_form(self):
        self.assertEqual(self.label(site=self.SITE, form="token")[0], 200)
        code, receipt = self.add(login=test_grants.KEY, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                 fingerprints=self.prints(test_grants.KEY))
        self.assertEqual(code, 200, receipt)
        self.assertEqual(self.committed()["logins"][test_grants.KEY],
                         {"title": "OPENAI_API_KEY", "kind": "api_key", "env": "OPENAI_API_KEY", "site": self.SITE,
                          "form": "token"})

    def test_the_read_answer_names_site_form_and_token_and_the_question_is_answered_from_the_team_now(self):
        self.assertEqual(self.grant(test_grants.KEY, "alpha", "read")[0], 200)
        code, answer = self.vault_call("alpha", "read", {})
        self.assertEqual(set(answer["secrets"][0]), {"login", "env", "fingerprint_salts"})     # no site: as before
        self.assertEqual(self.label(site=self.SITE + "/v1")[0], 200)
        code, answer = self.vault_call("alpha", "read", {})
        key = answer["secrets"][0]
        self.assertEqual((key["site"], key["form"]), (self.SITE, "bearer"))
        self.assertRegex(key["swap"], r"^[0-9a-f]{64}$")
        self.assertEqual(self.vault_call("alpha", "read", {})[1]["secrets"][0]["swap"], key["swap"])   # the same each time
        asked = dict(login=test_grants.KEY, site=self.SITE, form="bearer", swap=key["swap"])
        self.assertEqual(self.asks(**asked), (200, {"ok": True, "login": test_grants.KEY, "user": "fleet-alpha"}))
        with patch.dict(hub.agents()["alpha"], {"user": "fleet-first-name"}):     # the user that it kept after a rename
            self.assertEqual(self.asks(**asked)[1]["user"], "fleet-first-name")
        for role in ("lead", "manager"):                    # each agent of a server has its OS user by the same rule
            with self.subTest(role=role), patch.dict(hub.agents()["alpha"], {"role": role}):
                self.assertEqual(self.asks(**asked), (200, {"ok": True, "login": test_grants.KEY, "user": "fleet-alpha"}))
        for why, changes in (("another token", dict(swap="0" * 64)), ("another site", dict(site="https://files.example.com")),
                             ("another form", dict(form="token")), ("another key", dict(login=test_grants.NEW))):
            with self.subTest(why):
                self.assertEqual(self.asks(**dict(asked, **changes))[0], 409)
        self.assertEqual(self.asks(**{k: v for k, v in asked.items() if k != "swap"})[0], 400)
        self.assertEqual(self.asks(source="127.0.0.9", **asked)[0], 403)    # not the agent's machine
        self.assertEqual(self.asks(agent="beta", **asked)[0], 409)          # another agent of the same machine: not its token
        self.assertEqual(self.asks(agent="nobody", **asked)[0], 404)
        with patch.dict(hub.agents()["alpha"], {"vault": "none"}):          # an agent with no credential access
            self.assertEqual(self.asks(**asked)[0], 409)
        self.assertEqual(self.grant(test_grants.KEY, "beta", "read")[0], 200)       # beta reads the key too:
        self.assertEqual(self.asks(agent="beta", **asked)[0], 409)          # a token is of one agent
        mine = hub.swap_token("beta", test_grants.KEY)
        self.assertNotEqual(mine, key["swap"])
        self.assertEqual(self.asks(agent="beta", **dict(asked, swap=mine))[0], 200)
        self.assertEqual(self.grant(test_grants.KEY, "beta", None)[0], 200)
        self.assertEqual(self.asks(token="alpha", **asked)[0], 200)        # the route asks for no key; the right one passes
        code, said = self.asks(token="beta", **asked)                       # and a wrong one is refused, never taken as none
        self.assertEqual((code, said.get("auth")), (403, "key_mismatch"))
        before = self.commits()
        self.assertEqual(self.grant(test_grants.KEY, "alpha", None)[0], 200)        # the owner ends the grant
        self.assertEqual(self.asks(**asked)[0], 409)
        self.assertEqual(self.grant(test_grants.KEY, "alpha", "read")[0], 200)
        self.assertEqual(self.asks(**asked)[0], 200)
        self.assertEqual(self.label(site="")[0], 200)                       # or takes the site away
        self.assertEqual(self.asks(**asked)[0], 409)
        self.assertEqual(self.commits(), before + 3)                        # the questions wrote nothing

    def test_a_refused_use_gets_a_line_in_the_hubs_log_and_a_question_after_a_delivery_gets_none(self):
        self.assertEqual(self.grant(test_grants.KEY, "alpha", "read")[0], 200)
        self.assertEqual(self.label(site=self.SITE)[0], 200)
        asked = dict(login=test_grants.KEY, site=self.SITE, form="bearer", swap=hub.swap_token("alpha", test_grants.KEY))
        self.assertEqual(self.asks(use=False, **asked)[0], 200)             # the answer is the same one
        self.assertEqual(self.grant(test_grants.KEY, "alpha", None)[0], 200)
        lines, real = [], hub.log

        def log(who, text, *more, **named):
            lines.append((who, text))
            return real(who, text, *more, **named)
        with patch.object(hub, "log", log):
            self.assertEqual(self.asks(use=False, **asked)[0], 409)
            self.assertEqual([text for _, text in lines if "key swap" in text], [])
            for use in ({}, {"use": True}, {"use": None}, {"use": 0}, {"use": "false"}):    # only false itself
                lines.clear()
                self.assertEqual(self.asks(**dict(asked, **use))[0], 409)
                self.assertEqual([who for who, text in lines if text.startswith("REFUSED a key swap: alpha")], ["alpha"], use)


class Fact(test_grants.Grants):
    """The word that the vault of a server swaps keys: `"key_swap": true` in the server's entry of team.json, the route
    of the Mac app's own reading that writes it (Part B of the changed key swap), and the three readers that say what
    is so by it. The agent alpha is on the Linux server box. It reads two keys, one with a site and one with none, and
    it has a shell and the web."""
    SITE = "https://" + HOST
    KEY, BARE = test_grants.KEY, test_grants.NEW            # OPENAI_API_KEY with a site, SHOP_API_KEY with none
    CAN = ("shell", "web")                                  # alpha's Tools boxes

    def setUp(self):
        team = json.loads(json.dumps(test_grants.TEAM))
        team["servers"] = {"box": {"kind": "linux", "user": "fleet"}, "lone": {"kind": "mac", "user": "fleet"}}
        team["logins"][self.KEY]["site"] = self.SITE
        team["logins"][self.BARE] = {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY"}
        team["agents"]["alpha"].update(can=list(self.CAN), title="Developer",
                                       secrets={self.KEY: "read", self.BARE: "read"})
        with patch.object(test_grants, "TEAM", team):
            super().setUp()

    def says(self, server, on, **more):
        """The Mac app's reading of the server's vault, as root: it swaps keys (on) or not."""
        body = dict({"request_id": str(uuid.uuid4()), "db": "test-generation", "base_sha256": self.team()["sha256"],
                     "swaps": on, "reason": None}, **more)
        return self.request(f"/ui/servers/{server}/key-swap-reading", body)

    def test_the_apps_reading_writes_the_word_and_takes_it_back(self):
        before = self.commits()
        code, receipt = self.says("box", True)
        self.assertEqual((code, receipt.get("server"), receipt.get("key_swap"), receipt.get("changed")),
                         (200, "box", True, True), receipt)
        self.assertEqual(self.committed()["servers"]["box"], {"kind": "linux", "user": "fleet", "key_swap": True})
        self.assertEqual((receipt["sha256"], self.commits()), (self.team()["sha256"], before + 1))
        code, receipt = self.says("box", True)                              # the same word again: nothing is written
        self.assertEqual((code, receipt["key_swap"], receipt["changed"], self.commits()), (200, True, False, before + 1))
        code, receipt = self.says("box", False)                             # and it takes the word back
        self.assertEqual((code, receipt["key_swap"], receipt["changed"]), (200, False, True), receipt)
        self.assertEqual(self.committed()["servers"]["box"], {"kind": "linux", "user": "fleet"})
        self.assertEqual((self.says("box", False)[1]["changed"], self.commits()), (False, before + 2))
        # a field in another form, in a team.json that the hub started with: the take-back removes it too
        team = self.committed()
        team["servers"]["box"]["key_swap"] = "yes"
        written = []
        commit = lambda path, data, why: written.append(json.loads(data)) or "c" * 40
        with patch.object(hub, "team_view", lambda rev: (team, "a" * 64, None)), \
                patch.object(hub, "commit_kit_file", commit), patch.object(hub, "apply_team", lambda new: None):
            receipt = hub.server_key_swap_reading("box", {"swaps": False, "reason": None, "base_sha256": "a" * 64})
        self.assertEqual((receipt["changed"], receipt["key_swap"]), (True, False))
        self.assertEqual(written[0]["servers"]["box"], {"kind": "linux", "user": "fleet"})

    def test_the_word_is_for_a_linux_server_of_the_fleet_and_only_the_owners_app_gives_it(self):
        before = self.commits()
        code, said = self.says("lone", True)
        self.assertEqual((code, said["error"]), (409, "The key swap is for a Linux server."))
        for server in ("files", "hub", "nowhere", "owner"):                 # machines that are no joined server
            with self.subTest(server):
                self.assertEqual(self.says(server, True)[0], 404)
        for bad in ("yes", 1, 0, None, [True]):
            with self.subTest(swaps=bad):
                self.assertEqual(self.says("box", bad)[0], 400)
        self.assertEqual(self.says("box", True, base_sha256="0" * 64)[0], 409)      # another team.json than he read
        self.assertEqual(self.says("box", True, base_sha256="short")[0], 400)
        # no report and no request of a machine writes it: the route is the owner's
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation", "base_sha256": self.team()["sha256"],
                "swaps": True, "reason": None}
        code, _ = self.request("/ui/servers/box/key-swap-reading", body, source=hub.address_of("alpha"))
        self.assertEqual(code, 403)
        self.assertEqual(self.commits(), before)
        self.assertNotIn("key_swap", self.committed()["servers"]["box"])
        # team.json takes the field only as true, and only for a Linux server
        team = self.committed()
        for server, value in (("box", False), ("box", "yes"), ("box", 1), ("box", None), ("lone", True)):
            with self.subTest(server=server, value=value):
                changed = json.loads(json.dumps(team))
                changed["servers"][server]["key_swap"] = value
                with self.assertRaisesRegex(ValueError, "key_swap"):
                    hub.validate_team(changed)
        team["servers"]["box"]["key_swap"] = True
        hub.validate_team(team)

    def test_a_key_that_swaps_there_is_no_key_in_the_agents_sessions(self):
        """hub.session_keys, the one answer to "do this agent's sessions hold the value of a key"."""
        self.assertEqual(hub.session_keys("alpha"), ["OPENAI_API_KEY", "SHOP_API_KEY"])
        self.assertIsNone(hub.key_swaps("alpha", self.KEY))                 # the rule holds, the owner's word is not there
        self.assertEqual(hub.key_swap("alpha", self.KEY), (self.SITE, "bearer"))
        before = self.vault_call("alpha", "read", {})
        self.assertEqual(self.says("box", True)[0], 200)
        self.assertEqual(hub.key_swaps("alpha", self.KEY), (self.SITE, "bearer"))
        self.assertIsNone(hub.key_swaps("alpha", self.BARE))                # a key with no site is a value there too
        self.assertEqual(hub.session_keys("alpha"), ["SHOP_API_KEY"])
        # the session still gets both variables by name (one holds a placeholder), and what the hub tells a vault
        # is the same with the word and without it: each vault decides by its own configuration
        after = self.vault_call("alpha", "read", {})
        self.assertEqual(after, before)
        self.assertEqual([x["env"] for x in after[1]["secrets"]], ["OPENAI_API_KEY", "SHOP_API_KEY"])
        asked = dict(login=self.KEY, site=self.SITE, form="bearer", swap=hub.swap_token("alpha", self.KEY))
        self.assertEqual(self.request("/helper/vault/alpha/swap", asked, source=hub.address_of("alpha"),
                                      headers={"Content-Type": "application/json"})[0], 200)
        # each part of the rule is still needed: a use grant, another runtime, an agent of another server
        with patch.dict(hub.agents()["alpha"], {"secrets": {self.KEY: "use", self.BARE: "read"}}):
            self.assertEqual((hub.key_swaps("alpha", self.KEY), hub.session_keys("alpha")), (None, ["SHOP_API_KEY"]))
        with patch.dict(hub.agents()["alpha"], {"runtime": "opencode"}):
            self.assertEqual(hub.session_keys("alpha"), ["OPENAI_API_KEY", "SHOP_API_KEY"])
        with patch.dict(hub.agents()["alpha"], {"machine": "files"}):
            self.assertEqual(hub.session_keys("alpha"), ["OPENAI_API_KEY", "SHOP_API_KEY"])
        self.assertIsNone(hub.key_swaps("nobody", self.KEY))
        self.assertEqual(self.says("box", False)[0], 200)
        self.assertEqual(hub.session_keys("alpha"), ["OPENAI_API_KEY", "SHOP_API_KEY"])

    def findings(self):
        return [dict(r) for r in hub.q("SELECT id, text, decided, note FROM reports WHERE from_agent='hub' ORDER BY id")]

    def test_the_settings_check_counts_only_the_keys_that_are_values_and_says_which_are_placeholders(self):
        hub.settings_check()
        (first,) = self.findings()
        self.assertTrue(first["text"].startswith(
            "Alpha reads 2 API keys in its sessions (OPENAI_API_KEY, SHOP_API_KEY), and it has a shell and the web "
            "(Tools: Shell, Web). A text from outside, a web page for example, can then make it send a key"), first["text"])
        self.assertNotIn("placeholder", first["text"])
        self.assertEqual(self.says("box", True)[0], 200)                    # the hub checks the settings at each change
        old, new = self.findings()
        self.assertEqual((old["id"], old["note"]), (first["id"], f"The settings changed. UP-{new['id']} replaces this finding."))
        self.assertTrue(new["text"].startswith(
            "Alpha reads 1 API key in its sessions (SHOP_API_KEY), and it has a shell and the web (Tools: Shell, "
            "Web). 1 more key is not in its sessions: the vault of its server swaps it, so a session holds a "
            "placeholder (OPENAI_API_KEY). A text from outside, a web page for example, can then make it send a key "
            "to another place."), new["text"])
        self.assertIsNone(new["decided"])
        self.assertEqual(json.loads(hub.kv_get("settings_finding:alpha"))["keys"], ["SHOP_API_KEY"])
        # each key swaps: the three are no longer together, and the open finding ends
        with patch.dict(hub.logins()[self.BARE], {"site": "https://" + OTHER_HOST}):
            self.assertEqual((hub.session_keys("alpha"), hub.settings_junction("alpha")), ([], None))
            hub.settings_check()
            self.assertEqual([f["note"] for f in self.findings()][-1],
                             "The settings changed: what this finding says is no longer there.")
            self.assertIsNone(hub.kv_get("settings_finding:alpha"))

    def test_the_finding_names_two_placeholders_and_counts_the_rest_and_stays_inside_one_report(self):
        self.assertEqual(self.says("box", True)[0], 200)
        catalog, grants = hub.logins(), hub.agents()["alpha"]["secrets"]
        with patch.dict(hub.agents()["alpha"], {"title": "Alpha " + "R" * 54}):     # a role that holds the name is
            for n in range(40):                             # the label (F16); the longest names that team.json takes
                ref = f"bws://11111111-2222-4333-8444-5555555555{n:02d}"
                catalog[ref] = {"title": f"K{n:02d}", "kind": "api_key", "env": f"K{n:02d}_" + "A" * 56}
                if n >= 36:
                    catalog[ref]["site"] = f"https://s{n}.example.com"
                grants[ref] = "read"
            keys, boxes = hub.settings_junction("alpha")
            text = hub.settings_words("alpha", keys, boxes)
            self.assertEqual(len(keys), 37)                                 # 36 of these and SHOP_API_KEY are values
            # With the longest role and key names, two names of the placeholders still fit into one report, since
            # the finding gives only the options that fit its keys (13 November 2026). The form with their number
            # alone is for a longer finding: test_settings_check.Finding holds it.
            placed = sorted(f"K{n:02d}_" + "A" * 56 for n in range(36, 40)) + ["OPENAI_API_KEY"]
            self.assertIn(f" 5 more keys are not in its sessions: the vault of its server swaps them, so a session "
                          f"holds a placeholder ({placed[0]}, {placed[1]} and 3 more). A text from outside", text)
            self.assertLessEqual(len(text), hub.REPORT_TEXT_MAX)
            self.assertEqual(text, " ".join(text.split()))
        with patch.dict(hub.agents()["alpha"], {"title": "Developer"}):     # with a shorter role they fit: two names
            keys, boxes = hub.settings_junction("alpha")
            text = hub.settings_words("alpha", keys, boxes)
            placed = sorted(f"K{n:02d}_" + "A" * 56 for n in range(36, 40)) + ["OPENAI_API_KEY"]
            self.assertIn(f" 5 more keys are not in its sessions: the vault of its server swaps them, so a session "
                          f"holds a placeholder ({placed[0]}, {placed[1]} and 3 more). A text from outside", text)
            self.assertLessEqual(len(text), hub.REPORT_TEXT_MAX)

    def test_a_start_text_says_that_the_variable_holds_a_placeholder_on_such_a_server(self):
        words = (hub.key_words("alpha"), hub.key_words("alpha", short=True))
        # with no owner's word, the words of before, with the key's form beside its host (Part D, the manager's point 6)
        self.assertEqual(words[0], " (OPENAI_API_KEY is for api.example.com only, as Bearer: when its value begins "
                                   "with vaultswap_, it is a placeholder, and this machine's vault puts the key into "
                                   "an HTTPS request to that host, in that form, and nowhere else; a "
                                   "program that needs the key itself does not work with a placeholder, so ask your "
                                   "requester then, and do not look for the key)")
        self.assertEqual(words[1], " (a placeholder when its value begins with vaultswap_: OPENAI_API_KEY for "
                                   "api.example.com as Bearer)")
        self.assertEqual(self.says("box", True)[0], 200)
        # with the owner's word, the words of Part D (C41): the key's form beside its host, the clause on files and
        # on what to do, and the clause of a site that the owner set (test_key_table.Catalog holds the other cases)
        self.assertEqual(hub.key_words("alpha"),
                         " (OPENAI_API_KEY is for api.example.com only, as Bearer: the variable holds a placeholder, "
                         "which begins with vaultswap_, and not the key, and this machine's vault puts the key in its "
                         "place only in an HTTPS request to that host, in that form, and "
                         "nowhere else; a request with the placeholder in another form or another place gets a "
                         "refusal; never write a placeholder into a file or into an application's configuration, on a "
                         "server or in a repository: it works only in this session's own requests; when a program "
                         "needs the key itself, sends it in another form, or the work must put a key into a "
                         "configuration, ask your requester, say which key, which program and what it answered, and do "
                         "not look for the key; OPENAI_API_KEY has the owner's own site, which only the owner changes)")
        self.assertEqual(hub.key_words("alpha", short=True),
                         " (a placeholder, which begins with vaultswap_, and not the key: OPENAI_API_KEY for "
                         "api.example.com as Bearer; never in a file or a configuration; when a program cannot use it, "
                         "ask your requester)")
        self.assertIn("API keys in this session: OPENAI_API_KEY, SHOP_API_KEY (OPENAI_API_KEY is for api.example.com "
                      "only, as Bearer: the variable holds a placeholder, which begins with vaultswap_, and not the key,",
                      " ".join(hub.holdings_parts("alpha")))
        with patch.dict(hub.agents()["alpha"], {"secrets": {self.BARE: "read"}}):   # no key of it has a site
            self.assertEqual(hub.key_words("alpha"), "")
        # an agent whose sessions get no variable (no vault access, or its Shell box is off) reads no sentence that
        # says what the variable holds: the words of before, which say "when"
        for changed in ({"vault": "none"}, {"can": ["web"]}):
            with self.subTest(changed=changed), patch.dict(hub.agents()["alpha"], changed):
                self.assertEqual((hub.key_words("alpha"), hub.key_words("alpha", short=True)), words)
        self.assertEqual(self.says("box", False)[0], 200)
        self.assertEqual((hub.key_words("alpha"), hub.key_words("alpha", short=True)), words)

    def test_the_owners_tool_sends_the_owners_wish_to_the_route(self):
        found = {t["name"]: t for t in owner_mcp.tools()}["server_key_swap"]
        self.assertEqual((found["inputSchema"]["required"], sorted(found["inputSchema"]["properties"])),
                         (["server", "wish"], ["request_id", "server", "wish"]))
        self.assertEqual(found["inputSchema"]["properties"]["wish"]["enum"], ["on", "off", "rule"])
        self.assertIn("The owner's yes or off", found["description"])
        self.assertIn("gets no key until its next start", found["description"])        # the cost of off
        sent = []
        with patch.object(owner_mcp, "team", lambda: {"sha256": "a" * 64}), \
                patch.object(owner_mcp, "command", lambda route, body, what, rid=None: sent.append((route, body))):
            for wish in ("on", "off", "rule"):          # "rule" and not null: the tool's programs drop a null field
                found["run"]({"server": "box", "wish": wish})
        self.assertEqual(sent, [("/ui/servers/box/key-swap", {"wish": wish, "base_sha256": "a" * 64})
                                for wish in ("on", "off", "rule")])


class Wish(Fact):
    """Part B of the changed key swap (the manager's choice C43): the owner's own wish for a server, apart from the
    app's reading; the key swap fields of GET /ui/servers; the hub's ask to the manager for a server that waits for
    the owner's word; and the item whose answer is that wish."""

    def wish(self, server, wish, **more):
        body = dict({"request_id": str(uuid.uuid4()), "db": "test-generation", "base_sha256": self.team()["sha256"],
                     "wish": wish}, **more)
        return self.request(f"/ui/servers/{server}/key-swap", body)

    def asks(self):
        return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND text LIKE ? ORDER BY id",
                                          ("[hub] %waits for the owner's word on the key swap%",))]

    def raise_item(self, server="box", **more):
        args = dict({"title": hub.KEY_SWAP_CARD_TITLE.format(server=server),
                     "why": "An agent there reads a key with a site.", "what_to_do": "Press one of the two answers.",
                     "key_swap_server": server}, **more)
        return hub.call_tool("manager", "raise_needs_you", args)

    def press(self, nid, **body):
        return self.request(f"/ui/needs/{nid}", dict({"request_id": str(uuid.uuid4()), "db": "test-generation"}, **body))

    @contextlib.contextmanager
    def named_reset(self, press):
        """A request that fails with an OSError (a reset while the answer is read, or urllib's URLError for a reset while
        the request is sent) fails as an AssertionError that names the press, chained to the error. The queue excuses a
        failure that main has with the same last exception line, and such an error has one line at every request of a
        test, so a failure at one press could be excused by a failure at another (I-274)."""
        try:
            yield
        except OSError as e:
            raise AssertionError(f"the request failed at the press of {press}") from e

    def row(self, name="box"):
        return next(r for r in hub.servers_view()["servers"] if r["name"] == name)

    def test_the_owners_wish_is_a_record_of_its_own_and_an_old_tool_writes_no_word(self):
        before = self.commits()
        code, receipt = self.wish("box", "on")
        self.assertEqual((code, receipt.get("key_swap_wish"), receipt.get("changed")), (200, "on", True), receipt)
        self.assertEqual(self.committed()["servers"]["box"], {"kind": "linux", "user": "fleet", "key_swap_wish": "on"})
        self.assertEqual((self.wish("box", "on")[1]["changed"], self.commits()), (False, before + 1))
        self.assertIsNone(hub.key_swaps("alpha", self.KEY))                # a wish is no word: the texts stay
        self.assertEqual(self.wish("box", "off")[1]["key_swap_wish"], "off")
        for neither in ("rule", None):                                      # the tool's word, and the app's null
            with self.subTest(wish=neither):
                self.wish("box", "on")
                code, receipt = self.wish("box", neither)
                self.assertEqual((code, receipt["key_swap_wish"]), (200, None))
                self.assertEqual(self.committed()["servers"]["box"], {"kind": "linux", "user": "fleet"})
        # the tool of before Part B said that root had switched the server: refused with what to update
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation", "base_sha256": self.team()["sha256"],
                "on": True}
        code, said = self.request("/ui/servers/box/key-swap", body)
        self.assertEqual(code, 409)
        self.assertIn("takes the owner's wish for the key swap now", said["error"])
        self.assertIn("Update Founderizer (the app, whose program has the owner's tools, or the owner's MCP server)",
                      said["error"])
        self.assertNotIn("key_swap", self.committed()["servers"]["box"])
        for bad in ("yes", True, 1, ["on"]):
            with self.subTest(wish=bad):
                self.assertEqual(self.wish("box", bad)[0], 400)
        self.assertEqual(self.wish("lone", "on")[0], 409)                   # a Mac
        self.assertEqual(self.wish("nowhere", "on")[0], 404)
        team = self.committed()
        for server, value in (("box", "rule"), ("box", True), ("box", None), ("lone", "on")):
            with self.subTest(server=server, value=value):
                changed = json.loads(json.dumps(team))
                changed["servers"][server]["key_swap_wish"] = value
                with self.assertRaisesRegex(ValueError, "key_swap_wish"):
                    hub.validate_team(changed)

    def test_the_reading_keeps_its_reason_and_time_and_commits_only_a_new_word(self):
        before = self.commits()
        code, receipt = self.says("box", False, reason="The vault broker of this machine did not stay up.")
        self.assertEqual((code, receipt["changed"], self.commits()), (200, False, before))     # no word to take back
        read = hub.key_swap_read("box")
        self.assertEqual((read["swaps"], read["reason"]), (False, "The vault broker of this machine did not stay up."))
        self.assertLessEqual(abs(read["at"] - hub.now()), 5)
        self.assertEqual((self.says("box", True)[1]["changed"], self.commits()), (True, before + 1))
        self.assertIsNone(hub.key_swap_read("box")["reason"])
        # the new word on a server whose agent reads a key with a site: the manager has that agent's checks run once
        told = [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND text LIKE ?",
                                         ("[hub] The vault of box swaps keys now%",))]
        self.assertEqual(len(told), 1)
        self.assertIn("(alpha (Developer): OPENAI_API_KEY). Have each check of these agents run once now", told[0])
        self.says("box", True)                                              # the same word again: no second line
        self.assertEqual(len(hub.q("SELECT id FROM events WHERE agent='manager' AND text LIKE ?",
                                   ("[hub] The vault of box swaps keys now%",))), 1)
        for bad in ("two\nlines", "x" * (hub.KEY_SWAP_REASON + 1), "", " ", 3):
            with self.subTest(reason=bad):
                self.assertEqual(self.says("box", True, reason=bad)[0], 400)

    def test_the_servers_page_gives_the_word_the_wish_the_waits_and_the_reading(self):
        self.assertIn("key_swap_reading", hub.UI_FEATURES)
        names = ("key_swap", "key_swap_wish", "key_swap_waits", "key_swap_reason", "key_swap_read_at")
        self.assertEqual({k: self.row()[k] for k in names},
                         {"key_swap": False, "key_swap_wish": None,
                          "key_swap_waits": [{"agent": "alpha", "keys": ["OPENAI_API_KEY"]}],
                          "key_swap_reason": None, "key_swap_read_at": None})
        self.assertEqual(self.row("lone")["key_swap_waits"], [])            # a Mac holds no switch
        self.says("box", True)
        self.wish("box", "on")
        row = self.row()
        self.assertEqual((row["key_swap"], row["key_swap_wish"], row["key_swap_reason"]), (True, "on", None))
        self.assertIsNotNone(row["key_swap_read_at"])
        with patch.dict(hub.agents()["alpha"], {"secrets": {self.BARE: "read"}}):   # no key of it has a site
            self.assertEqual(self.row()["key_swap_waits"], [])

    def test_a_server_that_waits_asks_the_manager_and_again_after_a_turn_that_failed(self):
        self.assertFalse(hub.key_swap_ask("box"))           # no reading of the app yet: an app from before Part B
        self.assertEqual(self.asks(), [])
        self.says("box", False)                             # the app's first reading: the server waits
        asks = self.asks()
        self.assertEqual(len(asks), 1)
        self.assertIn('key_swap_server "box"', asks[0])
        self.assertIn('the title "Switch on the key swap on box?" word for word', asks[0])
        self.assertIn("alpha (Developer): OPENAI_API_KEY", asks[0])
        for _ in range(5):                                  # no item came: each event asks again, a few times
            hub.key_swap_checked()
        self.assertEqual(len(self.asks()), hub.KEY_SWAP_ASKS)
        with patch.dict(hub.agents()["beta"], {"vault": "broker", "secrets": {self.KEY: "read"}}):   # a new state
            hub.key_swap_checked()
        self.assertEqual(len(self.asks()), hub.KEY_SWAP_ASKS + 1)
        hub.kv_set(hub.KEY_SWAP_ASKED + "box", None)
        said, error = self.raise_item()
        self.assertFalse(error, said)
        hub.key_swap_checked()                              # an open item: no ask
        self.assertEqual(len(self.asks()), hub.KEY_SWAP_ASKS + 1)
        self.wish("box", "off")                             # the owner's wish set another way: the item closes
        need = hub.q1("SELECT * FROM needs WHERE key_swap_server='box'")
        self.assertEqual((need["answered_by"], need["answer"]),
                         ("hub", "Closed by the hub: the owner's wish for this server is set"))
        self.assertIsNone(hub.kv_get(hub.KEY_SWAP_ASKED + "box"))
        self.assertFalse(hub.key_swap_ask("box"))

    def test_the_item_has_the_hubs_title_answers_and_details_and_a_press_is_the_owners_wish(self):
        self.says("box", False)
        for more, words in (({"title": "Switch on the key swap?"}, "word for word"),
                            ({"options": ["Yes", "No"]}, "leave options"), ({"details": "More."}, "leave options"),
                            # a long why (P7 section 5): never "in details", which this card refuses
                            ({"why": "w " * 70 + "w"}, "at most 140 characters, one or two plain sentences: what the "
                                                       "owner decides and why it matters now. Say it in fewer words: "
                                                       "this card takes no details. This one has 141."),
                            ({"key_swap_server": "nowhere", "title": "Switch on the key swap on nowhere?"},
                             "a server of this fleet"),
                            ({"key_swap_server": "lone", "title": "Switch on the key swap on lone?"},
                             "waits for no word")):
            with self.subTest(more=more):
                said, error = self.raise_item(**more)
                self.assertTrue(error, said)
                self.assertIn(words, said)
        said, error = self.raise_item()
        self.assertFalse(error, said)
        self.assertIn("When the owner presses Switch it on, the hub sets the owner's wish for box", said)
        need = hub.q1("SELECT * FROM needs WHERE key_swap_server='box' AND answer IS NULL")
        self.assertEqual(json.loads(need["options"]), list(hub.KEY_SWAP_CARD_ANSWERS))
        self.assertEqual(need["details"], hub.key_swap_card_details("box"))
        self.assertIn("The keys with a site on box:\n- Alpha: OPENAI_API_KEY\n", need["details"])
        said, error = self.raise_item()
        self.assertTrue(error)
        self.assertIn("is open already", said)
        real_move, failed = hub.kit_ref_move, []

        def push(bare, branch, commit, old):    # the first move of the ref fails: a short fault (kit_ref_move, R15)
            if not failed:
                failed.append(commit)
                raise hub.KitFault(502, "the write failed: fatal: unable to access the repository")
            return real_move(bare, branch, commit, old)
        with patch.object(hub, "kit_ref_move", push):
            with self.named_reset("Switch it on"):
                code, receipt = self.press(need["id"], choice=0)           # the owner presses Switch it on
            self.assertEqual(code, 200, f"Switch it on: {receipt}")
            self.assertEqual((len(failed), self.committed()["servers"]["box"].get("key_swap_wish")), (1, None))
            self.assertIsNotNone(hub.kv_get(hub.KEY_SWAP_ANSWERED + "box"))   # the fault keeps his press
            self.assertFalse(hub.key_swap_ask("box"))                      # and no second card asks him again
            hub.key_swap_answered()                                        # the hub's next start writes it
        self.assertEqual(self.committed()["servers"]["box"].get("key_swap_wish"), "on")
        self.assertIsNone(hub.kv_get(hub.KEY_SWAP_ANSWERED + "box"))
        hub.kv_set(hub.KEY_SWAP_ANSWERED + "nowhere", json.dumps({"wish": "on", "need": need["id"], "at": 1}))
        hub.key_swap_answered()                                            # a server that left the fleet: it goes
        self.assertIsNone(hub.kv_get(hub.KEY_SWAP_ANSWERED + "nowhere"))
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (need["id"],))["answer"], "Switch it on")
        self.wish("box", "rule")
        for answer, wish, name in (({"answer": "Ask me again next week"}, None, "the answer in words"),
                                   ({"choice": 1}, "off", "Leave it off")):
            pressed = False
            with self.subTest(answer=answer):
                hub.kv_set(hub.KEY_SWAP_ASKED + "box", None)
                said, error = self.raise_item()
                self.assertFalse(error, said)
                nid = hub.q1("SELECT MAX(id) n FROM needs")["n"]
                with self.named_reset(name):
                    self.assertEqual(self.press(nid, **answer)[0], 200, name)
                pressed = True
                self.assertEqual(self.committed()["servers"]["box"].get("key_swap_wish"), wish)   # words set none
            if not pressed:     # the subTest holds the failure before or at the press, and each step below needs it
                return
        hub.kv_set(hub.KEY_SWAP_ANSWERED + "box", json.dumps({"wish": "on", "need": nid, "at": 1}))   # a kept press
        failed.clear()
        with patch.object(hub, "kit_ref_move", push):                      # his newer word, another way, fails too
            self.assertEqual(self.wish("box", "rule")[0], 502)
        hub.key_swap_answered()
        self.assertEqual(self.committed()["servers"]["box"].get("key_swap_wish"), "off")   # the older press stays out

    def test_no_connected_app_answers_it_and_a_rename_moves_its_records(self):
        self.assertIn("key_swap_server", hub.CAPP_NEED_OWN_ROUTE)
        self.says("box", False)
        said, error = self.raise_item()
        self.assertFalse(error, said)
        for prefix in hub.KEY_SWAP_KV:
            hub.kv_set(prefix + "box", '{"at": 1}')
        with hub.LOCK, hub.transaction():
            hub.rename_machine_rows("box", "box-two")
        self.assertEqual([hub.kv_get(prefix + "box") for prefix in hub.KEY_SWAP_KV], [None] * 3)
        self.assertEqual([hub.kv_get(prefix + "box-two") for prefix in hub.KEY_SWAP_KV], ['{"at": 1}'] * 3)
        self.assertEqual([r["key_swap_server"] for r in hub.q("SELECT key_swap_server FROM needs")], ["box-two"])


class WishPressReset(unittest.TestCase):
    """A press of Wish's test of the item whose connection resets (ConnectionResetError, as in the queue's runs 1101,
    1105 and 1109 of 14 December 2026): that test ends at the press and runs on to no later step that needs it (the
    200 != 502 of run 1109, where the press of "off" never came). It fails with an AssertionError that names the
    press, chained to the reset, so that the last exception line of a reset differs for each press. A reset while the
    request is sent (urllib's URLError) and a press that answers 500 are named the same way."""
    NAME = "test_the_item_has_the_hubs_title_answers_and_details_and_a_press_is_the_owners_wish"
    PRESSES = (("Switch it on", lambda body: body.get("choice") == 0, False),
               ("the answer in words", lambda body: "answer" in body, True),
               ("Leave it off", lambda body: body.get("choice") == 1, True))
    BODIES = {"Switch it on": {"choice": 0}, "the answer in words": {"answer": "Ask me again next week"},
              "Leave it off": {"choice": 1}}                                    # the bodies of Wish's presses
    TRIES = 3       # runs of Wish's test for one press, when a reset stops each before that press
    RESETS = (f"ConnectionResetError: [Errno {errno.ECONNRESET}] Connection reset by peer",
              f"urllib.error.URLError: <urlopen error [Errno {errno.ECONNRESET}] Connection reset by peer>")

    class Kept(unittest.TestResult):
        """A result that keeps each problem's exception itself (raised), and each OSError that a request of the test
        raised before the press of reset, when the test's server accepted no connection from that request's start to
        the run's end (resets, which run_once fills)."""
        def __init__(self):
            super().__init__()
            self.raised, self.resets = [], []

        def addError(self, test, err):
            super().addError(test, err)
            self.raised.append(err[1])

        def addFailure(self, test, err):
            super().addFailure(test, err)
            self.raised.append(err[1])

        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err is not None:
                self.raised.append(err[1])

    class StandIn(Wish):
        """Wish's test with no hub, no files and no connection: its body is steps(case), with Wish's own press and
        named_reset. Its request reaches nothing: only run_once's reads answers it. Its server is a Desk, or None when
        what it accepts is not known (known=False)."""
        setUp = tearDown = lambda case: None

        def __init__(self, steps, known=True):
            super().__init__("test_stand_in")
            self.steps, self.server = steps, WishPressReset.Desk() if known else None

        def request(self, *args, **kwargs):
            raise AssertionError("the stand-in reaches no hub")

        def test_stand_in(self):
            self.steps(self)

    class Tee(io.StringIO):
        """A stderr that keeps what it is given, and gives it on to the stream that was the stderr before (on)."""
        def __init__(self, on):
            super().__init__()
            self.on = on

        def write(self, text):
            if self.on is not None:
                self.on.write(text)
                self.on.flush()
            return super().write(text)

    def run_reset(self, reset, fault=None, reads=None):
        """run_once, made again only when a reset of the host stopped Wish's test before it came to the press of reset
        (T-10202: at its first reading of the server) and the test's server accepted no connection after that request
        began, at whatever point of the request the reset came (I-289). Each such run's trace is printed, and after
        TRIES of them this test fails. A run that came to that press, or whose server accepted a connection or cannot
        tell, is never made again, so such a reset still fails (T-10337)."""
        for run in range(1, self.TRIES + 1):
            result, presses = self.run_once(reset, fault, reads)
            trace = self.reset_before_press(reset, result, presses)
            if trace is None:
                return result, presses
            print(f"\nWishPressReset: run {run} of {self.TRIES} of Wish's test reset before the press:\n{trace}",
                  file=sys.stderr)
        self.fail(f"each of {self.TRIES} runs of Wish's test reset before the press; the last:\n{trace}")

    @staticmethod
    def is_reset(error):
        """A reset of the connection: ConnectionResetError, or urllib's URLError for one while the request is sent."""
        return isinstance(error, ConnectionResetError) or (
            isinstance(error, urllib.error.URLError) and isinstance(error.reason, ConnectionResetError))

    def reset_before_press(self, reset, result, presses):
        """The trace of a run that made no press of reset and failed once, with the very reset that a request of the
        test raised before that press and the server never took (result.resets), as it was raised; otherwise None. No
        words of a trace are read: a failure chained to a reset, a reset that no request raised, or one of a request
        that the server may have taken, is no reset before the press, and fails."""
        problems = result.errors + result.failures
        if any(reset(body) for body in presses) or len(problems) != 1 or len(result.raised) != 1:
            return None
        error = result.raised[0]
        if not self.is_reset(error) or not any(error is kept for kept in result.resets):
            return None
        return problems[0][1]

    def case(self):
        """The test that run_once runs: Wish's test of the item."""
        return Wish(self.NAME)

    def run_once(self, reset, fault=None, reads=None):
        """The test of case(), run whole, with each press for which reset(body) is true given to fault(real press, case,
        nid, body) (by default: reset before it reaches the hub), and each request before that press given to
        reads(real request, case, *args), when reads is given. Each OSError that such a request raised is kept, as it
        was raised, in the result's resets only when the case's server (its get_request, the accept of socketserver)
        accepted no connection from that request's start to the run's end, when the server is shut down: one that it
        accepted, or a case whose server's accepts cannot be seen, may have had its request taken, and is not kept
        (T-10337, I-289). Gives its result and the bodies of every press that it made."""
        case = self.case()
        kind, presses, result = type(case), [], self.Kept()
        real_press, real_request = kind.press, kind.request
        taken, sent, hooked, hooks = [], [], [], contextlib.ExitStack()

        def seen(server):
            """True when server's accepts are noted in taken from now on: its get_request is wrapped, once."""
            accept = getattr(server, "get_request", None)
            if not callable(accept):
                return False
            if not any(server is one for one in hooked):
                def get_request(*args, **kwargs):
                    got = accept(*args, **kwargs)
                    taken.append(got)                   # only an accept that returned: the server has the connection
                    return got
                hooked.append(server)
                hooks.enter_context(patch.object(server, "get_request", get_request))
            return True

        def press(case, nid, **body):
            presses.append(body)
            if reset(body):
                if fault:
                    return fault(real_press, case, nid, body)
                raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
            return real_press(case, nid, **body)

        def request(case, *args, **kwargs):
            before = not any(reset(body) for body in presses)
            mark = len(taken) if seen(getattr(case, "server", None)) else None     # None: not known
            try:
                if reads and before:
                    return reads(real_request, case, *args, **kwargs)
                return real_request(case, *args, **kwargs)
            except OSError as e:
                if before:
                    sent.append((e, mark))
                raise
        with hooks, patch.object(kind, "press", press), patch.object(kind, "request", request):
            case.run(result)                            # its tearDown shuts the server down: it accepts no more
        result.resets.extend(e for e, mark in sent if mark is not None and len(taken) == mark)
        return result, presses

    def check_ends(self, reset, looped, result, presses):
        """The run failed once, at the press of reset, and made no press after it. Gives that failure's trace. A check
        here that fails gives the run's traces whole (I-274), also for a failure outside the loop, whose case is the
        test itself and has no params."""
        traces = "\n".join(f"{case}:\n{trace}" for case, trace in result.errors + result.failures)
        self.assertEqual(result.errors, [], traces)     # no step after the press errs in its place
        self.assertEqual(len(result.failures), 1, traces)
        case, trace = result.failures[0]
        if looped:                                                  # the failure is that press's subTest
            self.assertIn("answer", getattr(case, "params", {}), f"{case}:\n{trace}")
            self.assertTrue(reset(case.params["answer"]), f"{case}:\n{trace}")
        else:
            self.assertIsInstance(case, Wish, trace)                # the press before the loop: the test's
        self.assertTrue(presses and reset(presses[-1]), f"{presses}\n{trace}")    # and no press came after it
        return trace

    def test_a_press_that_resets_ends_the_test_with_a_failure_that_names_the_press(self):
        for name, reset, looped in self.PRESSES:
            with self.subTest(press=name):
                trace = self.check_ends(reset, looped, *self.run_reset(reset))
                self.assertIn(f"ConnectionResetError: [Errno {errno.ECONNRESET}] Connection reset by peer", trace)
                self.assertIn("The above exception was the direct cause of the following exception:", trace)
                self.assertEqual(trace.rstrip("\n").splitlines()[-1],
                                 f"AssertionError: the request failed at the press of {name}")

    def test_a_press_whose_request_resets_while_it_is_sent_fails_with_the_name_of_the_press(self):
        """The real request of the press, whose first send() on its socket resets: urllib wraps that reset in a
        URLError, which is no ConnectionResetError."""
        def sent_reset(real, case, nid, body):
            caller, send = threading.get_ident(), http.client.HTTPConnection.send

            def reset_send(conn, data):
                if threading.get_ident() == caller:     # the press's own request, not one that the hub makes
                    raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
                return send(conn, data)
            with patch.object(http.client.HTTPConnection, "send", reset_send):
                return real(case, nid, **body)
        for name, reset, looped in self.PRESSES:
            with self.subTest(press=name):
                trace = self.check_ends(reset, looped, *self.run_reset(reset, sent_reset))
                self.assertIn(f"urllib.error.URLError: <urlopen error [Errno {errno.ECONNRESET}] Connection reset by "
                              "peer>", trace)
                self.assertIn("The above exception was the direct cause of the following exception:", trace)
                self.assertEqual(trace.rstrip("\n").splitlines()[-1],
                                 f"AssertionError: the request failed at the press of {name}")

    def test_a_press_that_answers_500_fails_with_a_line_of_its_own(self):
        lines = {}
        for name, reset, looped in self.PRESSES:
            with self.subTest(press=name):
                trace = self.check_ends(reset, looped, *self.run_reset(reset, lambda *_: (500, {"error": "x"})))
                lines[name] = trace.rstrip("\n").splitlines()[-1]
                self.assertTrue(lines[name].startswith(f"AssertionError: 500 != 200 : {name}"), lines[name])
                if looped:
                    self.assertEqual(lines[name], f"AssertionError: 500 != 200 : {name}")
        self.assertEqual(len(set(lines.values())), len(self.PRESSES), lines)    # no press shares another's line

    def runs(self, reads, reset, fault=None, tee=True):
        """run_reset with each request before the press of reset given to reads(real request, case, number of its
        call, *args), its stderr kept: gives what it gave (or the AssertionError that it raised), what each of its runs
        gave, and the stderr. With tee, the stderr goes on to the test's own stderr too, so that the trace of a real
        reset that was made again is never lost; a stand-in (tee=False) keeps its made-up traces to itself."""
        calls, made, once = [], [], self.run_once

        def counted(real, case, *args, **kwargs):
            calls.append(None)
            return reads(real, case, len(calls), *args, **kwargs)

        def run_once(*args):
            made.append(once(*args))
            return made[-1]
        err = self.Tee(sys.stderr if tee else None)
        with patch.object(self, "run_once", run_once), contextlib.redirect_stderr(err):
            try:
                gave = self.run_reset(reset, fault, counted)
            except AssertionError as e:
                gave = e
        return gave, made, err.getvalue()

    def made_again_only_after_a_reset_before_the_press(self, reset, made, err):
        """Each run but the last failed once, with a reset that its own request raised before the press of reset, and
        was printed. (The host can reset a connection of any run by itself, so the number of runs is not fixed.)"""
        self.assertLessEqual(len(made), self.TRIES)
        for result, presses in made[:-1]:
            problems = result.errors + result.failures
            self.assertEqual([body for body in presses if reset(body)], [], presses)
            self.assertEqual((len(problems), len(result.raised)), (1, 1), problems)
            self.assertTrue(self.is_reset(result.raised[0]), problems)
            self.assertTrue(any(result.raised[0] is kept for kept in result.resets), problems)
        self.assertEqual(err.count("of Wish's test reset before the press:"), len(made) - 1, err)

    def made_once(self, gave, made, err):
        """One run, not made again and not printed: gives its result."""
        self.assertNotIsInstance(gave, AssertionError, err)
        self.assertEqual((len(made), err.count("of Wish's test reset before the press")), (1, 0), err)
        return gave[0]

    def test_a_reset_before_the_press_makes_the_run_again_and_is_printed(self):
        """Wish's test is a stand-in here, with no hub and no connection, so no reset of the host can use up the tries
        (T-10276: three real resets and this one used up 4). Its first run resets at its first reading of the server,
        in run_once's request; its second makes the press, which resets through Wish's own press and named_reset, as
        the real test's press does. Its made-up traces stay out of the test's own stderr."""
        def first_resets(real, case, n, *args, **kwargs):
            self.assertEqual(n, 1, "the stand-in reads the server once")
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

        for name, reset, looped in self.PRESSES:
            body, made_cases = self.BODIES[name], []

            def steps(case):
                made_cases.append(case)
                if len(made_cases) == 1:
                    case.request("/ui/servers/box/key-swap-reading", {})      # first_resets resets it
                with case.subTest(answer=body) if looped else contextlib.nullcontext():
                    with case.named_reset(name):
                        case.press(1, **body)                                 # run_once's press resets it
            outer = io.StringIO()
            with self.subTest(press=name), patch.object(self, "case", lambda: self.StandIn(steps)), \
                    contextlib.redirect_stderr(outer):
                gave, made, err = self.runs(first_resets, reset, tee=False)
                self.assertNotIsInstance(gave, AssertionError, err)          # it came to the press
                self.assertEqual(len(made), 2, err)
                self.made_again_only_after_a_reset_before_the_press(reset, made, err)
                self.assertIn("in first_resets", (made[0][0].errors + made[0][0].failures)[0][1])
                self.assertIn(f"run 1 of {self.TRIES} of Wish's test reset before the press", err)
                self.assertIn("in first_resets", err)                         # printed with its trace
                self.assertEqual(outer.getvalue(), "")                       # and only to its own stderr
                trace = self.check_ends(reset, looped, *gave)
                self.assertEqual(trace.rstrip("\n").splitlines()[-1],
                                 f"AssertionError: the request failed at the press of {name}")

    class Desk:
        """A stand-in's server, with no socket: get_request is its accept, as socketserver's, which a step calls when
        the server takes a connection. It takes none by itself."""
        def get_request(self):
            return None, ("127.0.0.1", 0)

    class Wire(io.RawIOBase):
        """A stand-in socket with no peer: it takes the whole request (took), gives the answer's first bytes (head),
        and then resets; with no head (None), it resets while the request is sent."""
        def __init__(self, head):
            super().__init__()
            self.took, self.head = [], head

        def sendall(self, data):
            if self.head is None:
                raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
            self.took.append(bytes(data))

        def makefile(self, mode):
            return io.BufferedReader(self)

        def close(self):        # as a real socket's close, which leaves the reader of its makefile open
            pass

        def readable(self):
            return True

        def readinto(self, buffer):
            if not self.head:
                raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
            n = min(len(buffer), len(self.head))
            buffer[:n], self.head = self.head[:n], self.head[n:]
            return n

    ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n"
    POINTS = {"the request": None, "the status line": b"", "the body": ANSWER}  # where the client sees the reset

    def wired(self, head, wires, takes):
        """A first reading of the server through a real http.client connection on a Wire(head), kept in wires, after
        the server accepts its connection (takes) or not. A second run's reading answers at once."""
        def read(real, case, n, path="/ui/state", body=None, *args, **kwargs):
            if n > 1:
                return 200, {}                                      # a second run reads it whole
            if takes:
                case.server.get_request()                           # the server has the connection
            wires.append(self.Wire(head))
            conn = http.client.HTTPConnection("stand-in.invalid")
            conn.sock = wires[-1]
            try:
                conn.request("POST", path, json.dumps(body).encode(), {"Content-Type": "application/json"})
                with conn.getresponse() as response:
                    return response.status, json.load(response)
            finally:
                conn.close()
        return read

    @staticmethod
    def first_read_then_press(case):
        case.request("/ui/servers/box/key-swap-reading", {"swaps": False})
        with case.named_reset("Switch it on"):
            case.press(1, choice=0)

    def failed_at_once(self, at, wires, gave, made, err):
        """One run, not made again: it failed with the reset of its one Wire at at, itself and with its trace."""
        result, presses = self.made_once(gave, made, err), gave[1]
        self.assertEqual(len(wires), 1, err)
        if at != "the request":
            self.assertTrue(wires[0].took[0].startswith(b"POST /ui/servers/box/key-swap-reading "), wires[0].took)
            self.assertIn(b'{"swaps": false}', b"".join(wires[0].took))             # sent whole
        self.assertEqual((len(result.errors), len(result.failures), presses, result.resets), (1, 0, [], []))
        self.assertIsInstance(result.raised[0], ConnectionResetError)
        self.assertIn("in sendall" if at == "the request" else "in readinto", result.errors[0][1])
        self.assertEqual(result.errors[0][1].rstrip("\n").splitlines()[-1], self.RESETS[0])

    def test_a_reset_of_a_request_that_the_server_accepted_is_not_made_again(self):
        """Ezra's case (T-10337): the server accepted the connection, so the hub may have taken the request and done
        it (a write). Wherever the reset comes, while the request is sent or while the answer is read, that run fails
        at once, with that reset, though a second run would come to the press."""
        for at, head in self.POINTS.items():
            wires = []
            with self.subTest(reset_at=at), \
                    patch.object(self, "case", lambda: self.StandIn(self.first_read_then_press)):
                gave, made, err = self.runs(self.wired(head, wires, True), self.PRESSES[0][1], tee=False)
                self.failed_at_once(at, wires, gave, made, err)

    def test_a_reset_while_the_answer_is_read_of_a_request_that_the_server_never_accepted_is_made_again(self):
        """Milo's finding (T-10345): on an agent host the egress gate sits between the client and the server, so a
        connection that the server never accepted resets while the answer is read. That run is made again, and its
        second run comes to the press."""
        name, reset, looped = self.PRESSES[0]
        for at in ("the status line", "the body"):
            wires = []
            with self.subTest(reset_at=at), \
                    patch.object(self, "case", lambda: self.StandIn(self.first_read_then_press)):
                gave, made, err = self.runs(self.wired(self.POINTS[at], wires, False), reset, tee=False)
                self.assertNotIsInstance(gave, AssertionError, err)
                self.assertEqual((len(made), len(wires)), (2, 1), err)
                self.made_again_only_after_a_reset_before_the_press(reset, made, err)
                self.assertIn("in readinto", (made[0][0].errors + made[0][0].failures)[0][1])
                self.assertIn("in readinto", err)                               # printed with its trace
                trace = self.check_ends(reset, looped, *gave)
                self.assertEqual(trace.rstrip("\n").splitlines()[-1],
                                 f"AssertionError: the request failed at the press of {name}")

    def test_a_reset_of_a_request_whose_acceptance_is_not_known_is_not_made_again(self):
        """A case whose server's accepts cannot be seen (no get_request): the server may have taken the request, so,
        wherever the reset comes, that run fails at once, with that reset."""
        for at, head in self.POINTS.items():
            wires = []
            with self.subTest(reset_at=at), \
                    patch.object(self, "case", lambda: self.StandIn(self.first_read_then_press, known=False)):
                gave, made, err = self.runs(self.wired(head, wires, False), self.PRESSES[0][1], tee=False)
                self.failed_at_once(at, wires, gave, made, err)

    def test_a_reset_before_the_press_in_every_run_fails_and_each_trace_reaches_the_tests_stderr(self):
        def resets(real, case, n, *args, **kwargs):
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
        outer = io.StringIO()
        with contextlib.redirect_stderr(outer):
            gave, made, err = self.runs(resets, self.PRESSES[0][1])
        self.assertIsInstance(gave, AssertionError)
        self.assertIn(f"each of {self.TRIES} runs of Wish's test reset before the press", str(gave))
        self.assertIn(self.RESETS[0], str(gave))
        self.assertEqual((len(made), err.count("of Wish's test reset before the press:")), (self.TRIES, self.TRIES))
        self.assertEqual(outer.getvalue(), err)                              # the real retries, teed
        self.assertEqual(outer.getvalue().count(f"\n{self.RESETS[0]}\n"), self.TRIES, outer.getvalue())

    def test_a_named_failure_at_an_earlier_press_that_reset_is_not_made_again(self):
        """Ezra's case (T-10298): for the press of Leave it off, the earlier press of Switch it on resets. That is the
        AssertionError of named_reset, chained to the reset, whose trace holds the words of a reset: it fails, at once."""
        def switch_resets(real, case, n, path="/ui/state", body=None, *args, **kwargs):
            if path.startswith("/ui/needs/") and (body or {}).get("choice") == 0:
                raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
            return real(case, path, body, *args, **kwargs)
        name, reset, looped = self.PRESSES[2]
        gave, made, err = self.runs(switch_resets, reset)
        self.assertNotIsInstance(gave, AssertionError, err)
        self.made_again_only_after_a_reset_before_the_press(reset, made, err)    # a host reset before it may, by itself
        result, presses = gave
        self.assertEqual((len(result.errors), len(result.failures), presses), (0, 1, [{"choice": 0}]), err)
        trace = result.failures[0][1]
        self.assertIn(self.RESETS[0], trace)                                 # the words that were read before
        self.assertEqual(trace.rstrip("\n").splitlines()[-1],
                         "AssertionError: the request failed at the press of Switch it on")
        self.assertTrue(any(result.raised[0].__cause__ is kept for kept in result.resets))   # kept, and still no run

    def test_a_kept_reset_chained_to_another_assertion_is_not_made_again(self):
        """A reset that the request raised and kept, and an assertion of the test raised while it is handled, by
        "from" or by an except: the run fails at once, with that assertion."""
        def resets(real, case, n, *args, **kwargs):
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

        def caused(case):
            try:
                case.request("/ui/servers/box/key-swap-reading", {})
            except OSError as e:
                raise AssertionError("another check failed") from e

        def handled(case):
            try:
                case.request("/ui/servers/box/key-swap-reading", {})
            except OSError:
                case.fail("another check failed")
        for steps in (caused, handled):
            with self.subTest(chained=steps.__name__), patch.object(self, "case", lambda: self.StandIn(steps)):
                result = self.made_once(*self.runs(resets, self.PRESSES[0][1], tee=False))
                self.assertEqual((len(result.errors), len(result.failures), len(result.resets)), (0, 1, 1))
                trace = result.failures[0][1]
                self.assertIn(self.RESETS[0], trace)
                self.assertEqual(trace.rstrip("\n").splitlines()[-1], "AssertionError: another check failed")

    def test_a_reset_that_no_request_raised_before_the_press_is_not_made_again(self):
        """A reset raised by the test itself, not by its request, also after a request reset and was kept: it fails at
        once. Only the very exception that a request raised makes a run again."""
        def resets(real, case, n, *args, **kwargs):
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

        def raised(case):
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

        def after_a_kept_one(case):
            try:
                case.request("/ui/servers/box/key-swap-reading", {})
            except OSError:
                pass
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
        for steps, kept in ((raised, 0), (after_a_kept_one, 1)):
            with self.subTest(steps=steps.__name__), patch.object(self, "case", lambda: self.StandIn(steps)):
                result = self.made_once(*self.runs(resets, self.PRESSES[0][1], tee=False))
                self.assertEqual((len(result.errors), len(result.failures), len(result.resets)), (1, 0, kept))
                self.assertEqual(result.errors[0][1].rstrip("\n").splitlines()[-1], self.RESETS[0])

    def test_a_reset_at_the_press_or_another_failure_before_it_is_not_made_again(self):
        def plain(real, case, n, *args, **kwargs):
            return real(case, *args, **kwargs)

        def fails(real, case, n, *args, **kwargs):
            raise AssertionError("the first reading failed")
        for name, reset, looped in self.PRESSES:
            with self.subTest(press=name, before="nothing"):          # the press resets: no run after it
                gave, made, err = self.runs(plain, reset)
                self.made_again_only_after_a_reset_before_the_press(reset, made, err)
                self.check_ends(reset, looped, *gave)                  # the last run made the press, and failed there
            with self.subTest(press=name, before="no reset"):         # a failure before it, no reset: no run after
                gave, made, err = self.runs(fails, reset)
                self.made_again_only_after_a_reset_before_the_press(reset, made, err)
                result, presses = gave
                self.assertEqual((len(result.errors), len(result.failures), presses), (0, 1, []))
                self.assertIn("AssertionError: the first reading failed", result.failures[0][1])

    def test_a_failure_where_check_ends_expects_none_fails_it_with_that_trace(self):
        """Milo's case (T-10306): Wish's test fails outside its loop, so its case is the test itself, with no params.
        check_ends fails with that trace whole, as it does for a failure in a subTest before the loop, a failure before
        any press, and an error: never with an error of its own that hides the trace (I-274)."""
        def outside(case):
            case.fail("a failure outside the loop")

        def in_a_subtest(case):
            with case.subTest(answer=self.BODIES["Switch it on"]):
                case.fail("a failure in a subTest")

        def errs(case):
            raise RuntimeError("an error before the press")
        for steps, (name, reset, looped) in ((outside, self.PRESSES[2]), (in_a_subtest, self.PRESSES[0]),
                                             (outside, self.PRESSES[0]), (errs, self.PRESSES[1])):
            with self.subTest(steps=steps.__name__, press=name), \
                    patch.object(self, "case", lambda: self.StandIn(steps)):
                result, presses = self.run_once(reset)
                (trace,) = [trace for _, trace in result.errors + result.failures]
                self.assertEqual(presses, [])
                with self.assertRaises(AssertionError) as caught:
                    self.check_ends(reset, looped, result, presses)
                self.assertIn(trace, str(caught.exception))


class ChecksWait(Wish):
    """Patch 1c of Part B: an agent whose Shell box is off waits too. Its sessions get no key, but its checks read its
    keys (helper_vault_read), and on a server that swaps they get the placeholder. Here alpha has the web and no
    shell, as iris on worker-1 has (the manager's finding of 16 November 2026), so the app must not switch box by
    itself: the state, the ask, the card's details and the hub's message after the switch all name alpha."""
    CAN = ("web",)

    def told(self):
        return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND text LIKE ? ORDER BY id",
                                          ("[hub] The vault of box swaps keys now%",))]

    def test_an_agent_whose_shell_box_is_off_waits_by_its_checks(self):
        self.assertTrue(hub.shell_off("alpha"))
        self.assertEqual(hub.session_variables("alpha"), [])                # its sessions get no key
        self.assertEqual([env for _ref, env in hub.read_secrets("alpha")], ["OPENAI_API_KEY", "SHOP_API_KEY"])
        self.assertEqual(self.row()["key_swap_waits"], [{"agent": "alpha", "keys": ["OPENAI_API_KEY"]}])
        self.assertIsNone(hub.key_swap_state("box", hub.TEAM))             # no reading of the app yet
        self.says("box", False)                                             # the app's first reading: box waits
        self.assertIsNotNone(hub.key_swap_state("box", hub.TEAM))
        asks = self.asks()
        self.assertEqual(len(asks), 1)
        self.assertIn('key_swap_server "box"', asks[0])
        self.assertIn("alpha (Developer): OPENAI_API_KEY", asks[0])
        said, error = self.raise_item()
        self.assertFalse(error, said)
        need = hub.q1("SELECT * FROM needs WHERE key_swap_server='box' AND answer IS NULL")
        self.assertEqual(need["details"], hub.key_swap_card_details("box"))
        self.assertIn("The keys with a site on box:\n- Alpha: OPENAI_API_KEY\n", need["details"])
        self.assertEqual(self.press(need["id"], choice=0)[0], 200)          # the owner presses Switch it on
        self.assertEqual(self.committed()["servers"]["box"].get("key_swap_wish"), "on")
        self.says("box", True)                                              # the app switched it: the new word
        told = self.told()
        self.assertEqual(len(told), 1)
        self.assertIn("the sessions and the checks there hold a placeholder of these keys (alpha (Developer): "
                      "OPENAI_API_KEY). Have each check of these agents run once now", told[0])     # as the team list

    def test_no_broker_or_only_a_use_grant_makes_no_wait(self):
        with patch.dict(hub.agents()["alpha"], {"vault": "none"}):         # its vault does not read its keys
            self.assertEqual(self.row()["key_swap_waits"], [])
        # A key that alpha only uses (call_api): the rule takes a read grant only, so the hub's confirmation of a
        # request names no site for it, and a vault that swaps sends it as before.
        with patch.dict(hub.agents()["alpha"], {"secrets": {self.KEY: "use"}}):
            self.assertEqual(self.row()["key_swap_waits"], [])
            self.assertIsNone(hub.key_swap("alpha", self.KEY))
        self.assertTrue(vault.swap_call({"_swap": {}}, {"login": self.KEY}, {"auth": "header"},
                                        {"url": "https://other.example.com"}))
        self.assertFalse(vault.swap_call({"_swap": {}}, {"login": self.KEY, "site": self.SITE, "form": "bearer"},
                                         {"auth": "header"}, {"url": "https://other.example.com"}))


def proxy_asks(path, **request):
    """One question of the proxy on a broker's second socket: the answer, without the broker's program."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(path)
        s.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    said = json.loads(data)
    said.pop("program", None)
    return said


@unittest.skipUnless(test_central_e2e.AGE and test_central_e2e.KEYGEN, "the real age program is not installed")
class Delivery(test_central_e2e.EndToEnd):
    """The hub's take-back and delivery of a key's value on a machine that swaps keys, with the pieces of the central
    vault's end-to-end test: the hub's reconciler and routes, the real age program and fleet.py's own helper code.
    The broker of vps has the part "swap". No agent reads its keys between the take-back and the delivery."""
    SITE = "https://" + HOST

    def setUp(self):
        def facts(conf):                # the machine's users are stand-ins, as in BrokerPart
            return dict(conf[vault.SWAP_KEY], uid=os.getuid(), vault_uid=os.getuid(), group="fleet-agents",
                        broker=os.path.join(os.path.dirname(conf["socket"]), "vps-" + vault.SWAP_SOCKET))
        # this test's own user stands in for the OS user of the agent vps, as the hub names it; two more users of
        # this computer stand in for the OS user of studio, and for a user that had the name vps before a rename
        users, real = {os.getuid(): "fleet-vps", 0: "fleet-studio", 1: "fleet-first-vps"}, vault.swap_user
        for patched in (patch.object(vault, "swap_part", facts), patch.object(vault, "log", lambda text: None),
                        patch.object(vault, "swap_user", lambda uid: users.get(uid) or real(uid))):
            patched.start()
            self.addCleanup(patched.stop)
        super().setUp()
        self.server.machines = True     # each request comes from the machine that its route names
        self.swaps = self.brokers["vps"].conf["_swaps"]
        self.add_and_give("vps")
        self.give("vps", "read")
        code, said = self.request("/ui/team/logins", self.cmd(base_sha256=self.request("/ui/team?db=test-generation")[1]["sha256"],
                                                             login=test_central_e2e.KEY_REF, title="SHOP_API_KEY",
                                                             site=self.SITE))
        self.assertEqual((code, said.get("swap_site")), (200, self.SITE), said)
        self.pass_once()
        self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.VALUE}, self.said())
        self.name = self.read()["env"]["SHOP_API_KEY"]
        self.assertRegex(self.name, r"^vaultswap_[0-9a-f]{40}$")

    def stop_broker(self, broker):
        shut_swaps(broker)
        super().stop_broker(broker)

    def broker(self, machine):
        public = super().broker(machine)
        if machine == "vps":            # the same broker again, with the part "swap"
            conf = dict(self.brokers[machine].conf, swap=dict(BrokerPart.PART))
            self.stop_broker(self.brokers[machine])
            self.brokers[machine] = self.serve(conf)
        return public

    def read(self):
        """The agent's read of its keys, as the helper makes it at the start of a session."""
        with patch.object(fleet, "vault_socket", lambda: self.brokers["vps"].conf["socket"]):
            return fleet.broker_job_request("vps", {"op": "read", "for": "session"})

    def asks(self, **request):
        return proxy_asks(self.brokers["vps"].conf["_swap"]["broker"], **request)

    def opens(self):
        return self.asks(op="site", uid=os.getuid(), host=HOST, port=443)["site"]

    def use(self):
        return self.asks(op="swap", uid=os.getuid(), host=HOST, port=443, name=self.name, form="bearer")

    def off(self):
        """The placeholders that are off. One form of off, and a list that a broker reads at its start (BrokerPart)."""
        entries = self.swaps.entries
        self.assertEqual([e["off"] for e in entries.values() if "off" in e and e["off"] is not True], [])
        self.assertEqual(vault.Swaps(self.swaps.path).entries, entries)
        return {name for name, e in entries.items() if e.get("off")}

    def token(self, token):
        """Give this agent's entry another token, as a read of its keys does."""
        self.swaps.keep(dict(self.swaps.entries, **{self.name: dict(self.swaps.entries[self.name], token=token)}))

    def ended(self, table):
        """How the hub's newest delivery or withdrawal ended: 1 when the broker's step ended well."""
        return hub.q1(f"SELECT ok FROM {table} ORDER BY id DESC LIMIT 1")["ok"]

    def said(self):
        """The newest delivery's and take-back's whole result text, for the message of a failed check of what a
        machine holds: a delivery that the broker refused leaves the store as it was, and without this text the
        check says only that the store differs."""
        rows = [hub.q1(f"SELECT id, ok, result FROM {table} ORDER BY id DESC LIMIT 1") for table in
                ("deposits", "withdrawals")]
        return "; ".join(f"newest {kind} {row['id']}: ok={row['ok']} {str(row['result'] or '')[:160]!r}"
                         for kind, row in zip(("delivery", "take-back"), rows) if row) or "no delivery yet"

    def test_a_failed_check_of_the_store_says_the_newest_delivery_and_its_result(self):
        """A delivery that the broker refused leaves the store empty, and the check that fails says the delivery's
        whole result text, not only that the store differs (submission 1079, 13 December 2026)."""
        self.give("vps", None)
        self.pass_once()                                                    # the hub takes the value back
        self.give("vps", "read")
        refused = fleet.Refused("the vault broker refused: an example refusal")
        with patch.object(fleet, "broker_job_request", side_effect=refused):
            self.pass_once()                                                # the broker refuses the delivery
        with self.assertRaises(AssertionError) as caught:
            self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.VALUE}, self.said())
        self.assertIn("ok=0 'the vault broker refused: an example refusal'", str(caught.exception))
        self.assertIn("take-back", str(caught.exception))

    def test_a_take_back_switches_each_placeholder_of_the_key_off_and_a_delivery_switches_a_live_one_on(self):
        value = test_central_e2e.VALUE["password"]
        # a placeholder of another OS user and agent for the same key, from a grant that it has no more
        other = self.swaps.place(0, "studio", test_central_e2e.KEY_REF, HOST, 443, "bearer",
                                 hub.swap_token("studio", test_central_e2e.KEY_REF))
        # and a placeholder of another key, which the hub does not take back
        kept = self.swaps.place(os.getuid(), "vps", "bws://" + test_vault.THIRD_ID, OTHER_HOST, 443, "bearer", "3" * 64)
        self.assertEqual((self.opens(), self.use(), self.off()), (True, {"ok": True, "value": value}, set()))
        self.assertIs(self.swaps.site(0, HOST, 443), True)
        self.give("vps", None)                                              # the owner ends the grant
        self.pass_once()                                                    # the hub takes the value back
        self.assertEqual(self.held("vps"), {}, self.said())
        self.assertEqual(self.off(), {self.name, other})                    # off for each user, with no read and no use
        self.assertEqual((self.opens(), self.swaps.site(0, HOST, 443)), (False, False))
        self.assertIs(self.swaps.site(os.getuid(), OTHER_HOST, 443), True)  # the other key's placeholder is as it was
        self.assertNotIn(kept, self.off())
        with patch.object(vault, "hub", side_effect=AssertionError("the hub was asked")):
            self.assertEqual(self.use(), {"ok": False, "code": "refused"})
        self.give("vps", "read")                                            # the owner gives it again
        lines, real = [], hub.log

        def log(who, text, *more, **named):
            lines.append(text)
            return real(who, text, *more, **named)
        with patch.object(hub, "log", log):
            self.pass_once()                                                # the hub delivers the value
        self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.VALUE}, self.said())
        self.assertEqual(self.off(), {other})                               # on again: the hub calls it live. The other
        self.assertEqual((self.opens(), self.swaps.site(0, HOST, 443)), (True, False))     # agent holds no grant
        self.assertEqual(self.use(), {"ok": True, "value": value})          # a session that still runs has its key again
        self.assertEqual([text for text in lines if "REFUSED a key swap" in text], [])     # no line of a refused use
        self.assertEqual(self.read()["env"]["SHOP_API_KEY"], self.name)     # and its next read gives the same one

    def test_a_replaced_value_keeps_its_placeholder_and_the_next_request_carries_the_new_value(self):
        """The owner replaces the value of the key in Add secret (owner feature secret_replace). The list of
        placeholders is not touched: a session that runs keeps its placeholder, and the proxy's next question for it
        gets the new value, because the broker reads its store at each use."""
        old, new = test_central_e2e.VALUE["password"], test_central_e2e.NEW["password"]
        self.assertEqual(self.use(), {"ok": True, "value": old})
        entries = json.dumps(self.swaps.entries, sort_keys=True)
        code, body = self.replace()
        self.assertEqual((code, body["saved"]), (200, "replaced"), body)
        self.assertEqual(hub.logins()[test_central_e2e.KEY_REF]["site"], self.SITE)     # the key's site stays
        self.assertEqual(self.use(), {"ok": True, "value": old})            # until the delivery lands: the old value
        self.pass_once()                                                    # the hub delivers the new value
        self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.NEW}, self.said())
        self.assertEqual(self.ended("deposits"), 1)
        self.assertEqual(self.off(), set())                                 # no placeholder went off in between
        self.assertEqual(json.dumps(self.swaps.entries, sort_keys=True), entries)
        self.assertEqual((self.opens(), self.use()), (True, {"ok": True, "value": new}))   # the next request
        self.assertEqual(self.read()["env"]["SHOP_API_KEY"], self.name)     # and the next read: the same placeholder
        self.assertNotIn(old, self.stores())

    def test_a_name_that_changed_hands_opens_nothing_for_the_os_user_that_had_it_before(self):
        """The owner renames an agent, which keeps its OS user, and gives its old name to another agent of the same
        server. The hub's yes is for the name; the list's entry is for an OS user. The first holder's placeholder
        gets no key at a use, and no delivery switches it on."""
        token = hub.swap_token("vps", test_central_e2e.KEY_REF)
        first = self.swaps.place(1, "vps", test_central_e2e.KEY_REF, HOST, 443, "bearer", token)   # from before the rename
        asked = dict(op="swap", uid=1, host=HOST, port=443, name=first, form="bearer")
        self.assertEqual(self.swaps.get(first)["user"], "fleet-first-vps")
        self.assertIs(self.swaps.site(1, HOST, 443), True)                  # still on: its user made no read since
        said = []
        with patch.object(vault, "log", said.append):
            self.assertEqual(self.asks(**asked), {"ok": False, "code": "refused"})  # the hub says yes for the name vps
        self.assertEqual(self.off(), {first})                               # and that is a no for this OS user
        self.assertEqual([line for line in said if "another OS user" in line],     # the broker's log says why
                         ["swap: the hub names another OS user for the agent vps than fleet-first-vps, whose "
                          "placeholder this is: the name is another agent's now"])
        self.assertEqual(self.use(), {"ok": True, "value": test_central_e2e.VALUE["password"]})    # the holder of now
        self.give("vps", None)
        self.pass_once()
        self.give("vps", "read")
        self.pass_once()                                                    # a take-back and a delivery
        self.assertEqual(self.off(), {first})                               # its own entry is on again, this one is not
        self.assertEqual((self.opens(), self.swaps.site(1, HOST, 443)), (True, False))
        self.assertEqual(self.asks(**asked), {"ok": False, "code": "refused"})

    def test_a_delivery_switches_nothing_on_when_the_hub_does_not_call_it_live_or_does_not_answer(self):
        self.give("vps", None)
        self.pass_once()
        self.assertEqual(self.off(), {self.name})
        self.give("vps", "read")
        real = vault.swap_asks
        for said in ((409, False), (409, True), (404, False), (403, False), (500, False), (0, False), (None, False),
                     (200, False)):                     # the last one: a hub from before it named the agent's OS user
            with self.subTest(said=said):
                with patch.object(vault, "swap_asks", lambda conf, entry, use=True, **site: said):
                    vault.swap_given(self.brokers["vps"].conf, test_central_e2e.KEY_REF)
                self.assertEqual(self.off(), {self.name})
        # a hub that does not answer is asked one time, whatever the number of entries: the broker holds its lock
        more = self.swaps.place(0, "studio", test_central_e2e.KEY_REF, HOST, 443, "bearer", "2" * 64)
        self.swaps.taken(test_central_e2e.KEY_REF)
        silent = []
        with patch.object(vault, "swap_asks",
                          lambda conf, entry, use=True, **site: silent.append(entry["agent"]) or (None, False)):
            vault.swap_given(self.brokers["vps"].conf, test_central_e2e.KEY_REF)
        self.assertEqual((len(silent), self.off()), (1, {self.name, more}))
        # a fault of this part is no fault of the delivery
        with patch.object(vault, "swap_asks", side_effect=ZeroDivisionError):
            vault.swap_given(self.brokers["vps"].conf, test_central_e2e.KEY_REF)
        self.assertEqual(self.off(), {self.name, more})
        self.swaps.keep({name: e for name, e in self.swaps.entries.items() if name != more})
        asked = []

        def asks(conf, entry, use=True, **site):
            asked.append((entry["agent"], use))
            return real(conf, entry, use, **site)
        # the entry changed while the hub was asked (the agent's read gave it another token): not switched on here
        def changed(conf, entry, use=True, **site):
            self.token("1" * 64)
            return 200, True
        with patch.object(vault, "swap_asks", changed):
            vault.swap_given(self.brokers["vps"].conf, test_central_e2e.KEY_REF)
        self.assertEqual(self.off(), {self.name})
        self.token(hub.swap_token("vps", test_central_e2e.KEY_REF))
        vault.swap_given(self.brokers["vps"].conf, "bws://" + "0" * 8 + "-0000-4000-8000-" + "0" * 12)     # another key
        self.assertEqual(self.off(), {self.name})
        with patch.object(vault, "swap_asks", asks):
            self.pass_once()                                                # the real delivery
        self.assertEqual((asked, self.off()), ([("vps", False)], set()))    # one question, marked as no use
        with patch.object(vault, "swap_asks", asks):
            vault.swap_given(self.brokers["vps"].conf, test_central_e2e.KEY_REF)
        self.assertEqual(len(asked), 1)                                     # nothing is off: no question

    def test_a_kept_yes_gives_no_value_that_was_taken_back_and_switches_nothing_on_at_a_delivery(self):
        """The hub's yes to a use, then a take-back of the value whose list cannot be written, so the placeholder
        stays on: while the hub is silent, the yes counts and the store has no value. Then the take-back as it is,
        and a delivery whose question the hub does not answer: the placeholder stays off (swap_given uses no yes)."""
        value, real = test_central_e2e.VALUE["password"], vault.hub

        def swap_silent(conf, method, path, body=None):     # the hub does not answer a key swap question
            if path.endswith("/swap"):
                raise vault.HubSilent("the vault broker could not reach the hub")
            return real(conf, method, path, body)
        self.assertEqual(self.use(), {"ok": True, "value": value})          # the hub's yes
        with patch.object(vault, "hub", swap_silent):
            self.assertEqual(self.use(), {"ok": True, "value": value})      # it counts
        self.give("vps", None)
        with patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            self.pass_once()                                                # the hub takes the value back
        self.assertEqual((self.held("vps"), self.off()), ({}, set()), self.said())
        with patch.object(vault, "hub", swap_silent):
            self.assertEqual(self.use(), {"ok": False, "code": "refused"})  # the yes counts; the store has no value
        self.give("vps", "read")
        self.pass_once()
        self.assertEqual(self.use(), {"ok": True, "value": value})          # the value again, and a new yes
        self.give("vps", None)
        self.pass_once()                                                    # the take-back as it is
        self.assertEqual(self.off(), {self.name})
        self.give("vps", "read")
        with patch.object(vault, "hub", swap_silent):
            self.pass_once()                                                # a delivery; its question gets no answer
            self.assertEqual(self.use(), {"ok": False, "code": "refused"})
        self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.VALUE}, self.said())
        self.assertEqual(self.off(), {self.name})
        self.assertEqual(self.read()["env"]["SHOP_API_KEY"], self.name)     # the agent's next read switches it on
        self.assertEqual(self.use(), {"ok": True, "value": value})

    def test_a_list_that_cannot_be_written_stops_no_take_back_and_no_delivery(self):
        self.give("vps", None)
        with patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            self.pass_once()
        self.assertEqual((self.held("vps"), self.off()), ({}, set()), self.said())   # the value left; the entry is as it was
        self.assertEqual(self.ended("withdrawals"), 1)                      # and the hub heard that the step ended well
        self.assertEqual(self.use(), {"ok": False, "code": "refused"})      # and a use gets the hub's no, which
        self.assertEqual(self.off(), {self.name})                           # switches it off
        self.give("vps", "read")
        with patch.object(vault.Swaps, "keep", side_effect=vault.Refused("the vault could not keep its list")):
            self.pass_once()
        self.assertEqual(self.held("vps"), {test_central_e2e.KEY_REF: test_central_e2e.VALUE}, self.said())
        self.assertEqual(self.ended("deposits"), 1)
        self.assertEqual(self.off(), {self.name})                           # still off: the agent's next read
        self.assertEqual(self.read()["env"]["SHOP_API_KEY"], self.name)
        self.assertEqual((self.off(), self.use().get("value")), (set(), test_central_e2e.VALUE["password"]))

    def test_end_to_end_multi_host_swap_switch_block_and_ungrant_push(self):
        """R06: real end-to-end multi-host HTTPS swap (`sites: list[str]`, without mocking `vault.hub`), `switch_key_site`
        refusal while an agent holds `read`, and `save_grant` -> `swap_ungrant` push invalidation during `HubSilent`."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-e2e-multihost-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for sub in ("state", "public", "world", "world-public", "home"):
            (tmp / sub).mkdir(mode=0o700)
        world = vault.SwapAuthority(str(tmp / "world"), str(tmp / "world-public"), OPENSSL)
        site_srv = Site({h: world.context(h) for h in (HOST, OTHER_HOST)})
        site_srv.start()
        self.addCleanup(site_srv.close)
        (tmp / "system.pem").write_text((tmp / "world-public" / (HOST + ".pem")).read_text())
        authority = vault.SwapAuthority(str(tmp / "state"), str(tmp / "public"), OPENSSL)
        self.addCleanup(lambda: [made.held.close() for made in (world, authority) if made.held is not None])
        upstream = ssl.create_default_context(cafile=str(tmp / "world-public" / (HOST + ".pem")))
        upstream.load_verify_locations(str(tmp / "world-public" / (OTHER_HOST + ".pem")))
        upstream.verify_flags |= ssl.VERIFY_X509_STRICT
        swap_part = self.brokers["vps"].conf["_swap"]
        with patch.object(vault.SwapProxy, "agent_user", lambda _p, uid: uid == os.getuid()):
            proxy = vault.SwapProxy(
                {"port": 0, "group": "fleet-agents"}, authority,
                ask=lambda req: {k: v for k, v in (vault.swap_ask(swap_part, req) or {}).items() if k != "program"} or None,
                site=upstream, peer=lambda _c: os.getuid(),
                reach=lambda h, _p, uid=None: socket.create_connection(("127.0.0.1", site_srv.port), timeout=10)
                if h in (HOST, OTHER_HOST) else None,
                port=0)
            threading.Thread(target=proxy.serve, daemon=True).start()
            self.addCleanup(proxy.close)
            # Configure multi-host sites + table mark on the real hub catalog
            rev = hub.kit_revision(fresh=True)
            team, _sha, _ = hub.team_view(rev)
            team["logins"][test_central_e2e.KEY_REF].update(
                site="https://" + HOST, sites=["https://" + HOST, "https://" + OTHER_HOST],
                form="key", table={"row": "fal", "on": True})
            hub.validate_team(team)
            hub.commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(), "Set multi-host swap sites")
            hub.apply_team(team)
            # Manager cannot switch_key_site("off") while vps holds a read grant
            with self.assertRaisesRegex(hub.Refusal, "holds it"):
                hub.switch_key_site("manager", "SHOP_API_KEY", "off", "attempt silent plaintext downgrade")
            # Real broker read against real hub (vault.hub unmocked!) returns both sites
            read_ans = self.read()
            place = read_ans["env"]["SHOP_API_KEY"]
            self.assertEqual(read_ans["swap"]["sites"]["SHOP_API_KEY"], [HOST, OTHER_HOST])
            swap_info = dict(read_ans["swap"], proxy=f"http://127.0.0.1:{proxy.port}", ca=str(tmp / "public"))
            with patch.object(fleet, "HOME", str(tmp / "home")), \
                    patch.object(fleet, "SWAP_CA_LIST", str(tmp / "system.pem")), \
                    patch.object(fleet, "HUB", self.brokers["vps"].conf["hub"]):
                env = fleet.swap_variables({"runtime": "claude"}, swap_info, ["SHOP_API_KEY"])
            # Real HTTPS requests to BOTH primary and secondary hosts succeed using the bundled SSL_CERT_FILE
            bundle_ctx = ssl.create_default_context(cafile=env["SSL_CERT_FILE"])
            bundle_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            for target_host in (HOST, OTHER_HOST):
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as raw_sock:
                    raw_sock.sendall(f"CONNECT {target_host}:443 HTTP/1.1\r\nHost: {target_host}:443\r\n\r\n".encode())
                    est = b""
                    while b"\r\n\r\n" not in est:
                        est += raw_sock.recv(4096)
                    self.assertTrue(est.startswith(b"HTTP/1.1 200"), est)
                    with bundle_ctx.wrap_socket(raw_sock, server_hostname=target_host) as tls_sock:
                        tls_sock.sendall(f"GET /run HTTP/1.1\r\nHost: {target_host}\r\n"
                                         f"Authorization: Key {place}\r\n\r\n".encode())
                        resp = tls_sock.recv(65536)
                self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"), resp)
                self.assertEqual(site_srv.got[-1]["headers"]["Authorization"],
                                 "Key " + test_central_e2e.VALUE["password"])
            # Revoking vps's read grant while studio on the same machine still reads keeps the value on disk (no withdraw),
            # yet emits swap_ungrant which immediately invalidates vps's cached SWAP_KEPT window during HubSilent!
            self.give("studio", "read")
            self.give("vps", None)
            ev = hub.q1("SELECT extra FROM events WHERE agent='vps' AND kind='swap_ungrant' ORDER BY id DESC LIMIT 1")
            self.assertIsNotNone(ev)
            import types
            helper_obj = types.SimpleNamespace(agent="vps", say=lambda _m: None)
            with patch.object(fleet, "vault_socket", lambda: self.brokers["vps"].conf["socket"]), \
                    patch.object(fleet, "vault_mode", lambda _a: "broker"):
                fleet.Helper.swap_ungrant(helper_obj, json.loads(ev["extra"]))
            with patch.object(vault, "hub", side_effect=vault.HubSilent("hub silent")):
                self.assertEqual(self.asks(op="swap", uid=os.getuid(), host=HOST, port=443, name=place, form="key"),
                                 {"ok": False, "code": "refused"})


class Machine:
    """The machine that the vault's own root step works on (vault.configure): it answers the step's reading, records
    each script, and carries out the few effects that the step then reads. The broker makes its socket for the proxy
    only when it starts with the part and the proxy's user is there, as Broker.open_swaps does, and systemd takes the
    socket away at each stop of the broker."""

    def __init__(self, conf, **state):
        self.conf, self.ran, self.proxy_stays, self.broker_stays, self.socket_comes = conf, [], True, True, True
        self.state = dict({"user": "no", "low": "1024", "unit": "", "broker": "active", "broker_restarts": "0",
                           "active": "inactive", "restarts": "0", "enabled": "", "socket": ""}, **state)

    def read(self, path):
        if path != vault.VAULT_CONF_PATH or self.conf is None:
            raise OSError(path)
        return json.dumps(self.conf)

    def broker_starts(self):
        stays = self.broker_stays or "swap" not in self.conf
        self.state.update(broker="active" if stays else "activating", broker_restarts="0" if stays else "3",
                          socket="fleet-vault" if stays and "swap" in self.conf and self.state["user"] == "yes"
                          and self.socket_comes else "")

    def run(self, script, timeout=120):
        self.ran.append(script)
        if "echo active=" in script:
            return 0, "\n".join(f"{k}={v}" for k, v in self.state.items()), ""
        if "useradd --system" in script:
            self.state["user"] = "yes"
        for line in script.splitlines():
            if line.startswith("install ") and line.endswith(vault.VAULT_CONF_PATH):
                self.conf = json.loads(Path(line.split()[-2]).read_text())
            if line == "systemctl restart fleet-vault":
                self.broker_starts()
            if line.startswith("install ") and line.endswith(vault.SWAP_UNIT_PATH):
                self.state["unit"] = hashlib.sha256(Path(line.split()[-2]).read_bytes()).hexdigest()
            if line == f"systemctl enable {vault.SWAP_SERVICE} >/dev/null 2>&1":
                self.state["enabled"] = "enabled"
            if line == "systemctl restart " + vault.SWAP_SERVICE:
                self.state.update(active="active" if self.proxy_stays else "activating",
                                  restarts="0" if self.proxy_stays else "4")
            if line.startswith("systemctl disable --now " + vault.SWAP_SERVICE):
                self.state.update(active="inactive", enabled="disabled")
        return 0, "", ""

    def changes(self):
        return [s for s in self.ran if "echo active=" not in s]


class Configure(unittest.TestCase):
    """The vault's own root step (vault.configure; Part B of the changed key swap, the manager's choice C43 of
    15 November 2026): the owner's keys only added, the fleet's ID, and the key swap on, off or as it is, run only as
    root and only as the installed program."""
    BROKER = {"hub": "http://100.80.1.2:8765", "store": "/var/lib/fleet-vault/store.age",
              "store_key": "/var/lib/fleet-vault/store.key", "age_key": "/var/lib/fleet-vault/age.key",
              "socket": "/run/fleet-vault/vault.sock", "age": "/usr/bin/age", "curl": "/usr/bin/curl",
              "worker_group": "fleet-agents"}
    PART = {"user": "founderizer-swap", "vault": "fleet-vault", "port": 876, "openssl": "/usr/bin/openssl"}
    KEYS = [test_vault.owner_key(d) for d in (2, 3, 5)]
    FLEET = "0123456789abcdef"
    UNIT_HASH = hashlib.sha256(vault.SWAP_UNIT.format(user=vault.SWAP_USER, config=vault.VAULT_CONF_PATH,
                                                      script=vault.INSTALLED).encode()).hexdigest()

    def step(self, machine, **kw):
        kw.setdefault("lock", None)
        return vault.configure(vault.VAULT_CONF_PATH, run=machine.run, read=machine.read, settle=0, **kw)

    def swapping(self):
        machine = Machine(dict(self.BROKER))
        self.step(machine, swap="on")
        machine.ran.clear()
        return machine

    def test_on_makes_the_user_the_part_and_the_service_in_that_order(self):
        machine = Machine(dict(self.BROKER))
        answer = self.step(machine, swap="on")
        self.assertEqual((answer["ok"], answer["state"], answer["swaps"], answer["swaps_from"]),
                         (True, "made", True, vault.SWAPS_FROM))
        self.assertEqual(answer["changed"], ["the proxy's user", "the configuration", "the proxy"])
        self.assertEqual(machine.conf, dict(self.BROKER, swap=self.PART))
        made = machine.changes()
        self.assertIn("useradd --system --user-group", made[0])
        self.assertIn("founderizer-swap", made[0])
        self.assertIn("install -o root -g root -m 644", made[1])
        self.assertIn("systemctl restart fleet-vault\n", made[1])          # the broker reads its configuration again
        self.assertIn("systemctl enable fleet-vault-swap", made[2])
        self.assertIn("systemctl restart fleet-vault-swap", made[2])
        self.assertEqual(machine.state["unit"], self.UNIT_HASH)            # the installed program's path, not a checkout
        for pinned in (hubsetup.HELPER, hubsetup.VAULT_UPDATE, hubsetup.SUDOERS):
            self.assertFalse([s for s in machine.ran if pinned in s])       # the root helpers and the sudoers file stay
        self.assertNotIn("founderizer-swap", hubsetup.RESERVED_USERS)       # a name there changes fleet-agent-user
        self.assertNotIn("founderizer-swap", hubsetup.helper_script())

    def test_a_second_run_changes_nothing_and_restarts_nothing(self):
        machine = self.swapping()
        for swap in ("on", "keep"):
            with self.subTest(swap=swap):
                answer = self.step(machine, swap=swap)
                self.assertEqual((answer["state"], answer["swaps"], answer["changed"], machine.changes()),
                                 ("there", True, [], []))

    def test_a_proxy_that_is_down_starts_again_and_the_broker_does_not(self):
        machine = self.swapping()
        machine.state["active"] = "failed"
        answer = self.step(machine)                     # keep repairs what on would have made
        self.assertEqual((answer["state"], answer["changed"]), ("made", ["the proxy"]))
        self.assertTrue([s for s in machine.changes() if "systemctl restart fleet-vault-swap" in s])
        self.assertFalse([s for s in machine.changes() if "systemctl restart fleet-vault\n" in s])    # not the broker
        self.assertEqual((machine.state["active"], machine.conf), ("active", dict(self.BROKER, swap=self.PART)))

    def test_another_unit_is_installed_and_only_the_proxy_starts_again(self):
        """A server that got the key swap from a program before: its unit is another one."""
        machine = self.swapping()
        machine.state["unit"] = "0" * 64
        self.assertEqual(self.step(machine, swap="on")["state"], "made")
        self.assertEqual(machine.state["unit"], self.UNIT_HASH)
        self.assertTrue([s for s in machine.changes() if "systemctl restart fleet-vault-swap" in s])
        self.assertFalse([s for s in machine.changes() if "systemctl restart fleet-vault\n" in s])    # not the broker
        machine.ran.clear()
        self.assertEqual((self.step(machine, swap="on")["state"], machine.changes()), ("there", []))

    def test_a_broker_that_runs_without_its_socket_for_the_proxy_starts_again(self):
        """A broker that started while the part could not be read gives no key that has a site: no file changes."""
        machine = Machine(dict(self.BROKER, swap=self.PART), user="yes", active="active", enabled="enabled",
                          unit=self.UNIT_HASH, socket="")
        answer = self.step(machine)
        self.assertEqual((answer["state"], answer["swaps"], answer["changed"]), ("made", True, ["the broker"]))
        self.assertEqual([s for s in machine.changes() if "install " in s], [])

    def test_a_check_run_reads_and_changes_nothing(self):
        machine = Machine(dict(self.BROKER))
        answer = self.step(machine, swap="on", check=True)
        self.assertEqual((answer["state"], answer["swaps"], machine.changes(), machine.conf),
                         ("would make", False, [], self.BROKER))

    def test_a_machine_that_lets_each_user_listen_on_the_port_is_not_switched_on(self):
        for low in ("0", "80", "876"):
            with self.subTest(low=low):
                machine = Machine(dict(self.BROKER), low=low)
                with self.assertRaisesRegex(vault.ConfigureStop, "ip_unprivileged_port_start"):
                    self.step(machine, swap="on")
                self.assertEqual((machine.changes(), machine.conf), ([], self.BROKER))
                self.assertEqual(self.step(machine)["state"], "there")             # keep and off are no switch on
                self.assertEqual(self.step(machine, swap="off")["state"], "there")
        self.assertEqual(self.step(Machine(dict(self.BROKER), low="877"), swap="on")["state"], "made")

    def test_a_machine_with_no_broker_of_its_own_is_refused(self):
        for conf in (None, {k: v for k, v in self.BROKER.items() if k != "worker_group"},
                     dict(self.BROKER, central=True)):
            with self.subTest(conf=conf), self.assertRaisesRegex(vault.ConfigureStop, "no vault broker of its own"):
                self.step(Machine(conf), swap="on")

    def test_a_broker_that_does_not_stay_up_gets_its_configuration_back(self):
        machine = Machine(dict(self.BROKER))
        machine.broker_stays = False
        with self.assertRaisesRegex(vault.ConfigureStop, "the configuration is as it was") as said:
            self.step(machine, swap="on")
        self.assertTrue(said.exception.undone)                              # put back: its JSON line says so
        self.assertEqual((machine.conf, machine.state["broker"]), (self.BROKER, "active"))
        self.assertFalse([s for s in machine.changes() if vault.SWAP_UNIT_PATH in s])   # the proxy was not installed

    def test_a_switch_to_on_that_fails_late_puts_everything_back(self):
        """Rules 1 and 4 of the brief: this run put the part in, and the proxy or the broker's socket for it did not
        come. Nothing that worked may stop, so the old configuration goes back, the broker starts on it again, and
        the proxy stops: each key reaches a session as a value, as before."""
        for broken in ("proxy", "socket"):
            with self.subTest(broken=broken):
                machine = Machine(dict(self.BROKER))
                if broken == "proxy":
                    machine.proxy_stays = False
                else:
                    machine.socket_comes = False
                with self.assertRaisesRegex(vault.ConfigureStop,
                                            "put the configuration back as it was and stopped the proxy") as said:
                    self.step(machine, swap="on")
                self.assertTrue(said.exception.undone)
                self.assertEqual(machine.conf, self.BROKER)
                self.assertEqual((machine.state["broker"], machine.state["socket"], machine.state["active"],
                                  machine.state["enabled"]), ("active", "", "inactive", "disabled"))

    def test_a_late_fault_where_the_part_was_there_before_changes_nothing_more(self):
        machine = self.swapping()
        machine.state["unit"] = "0" * 64                    # another unit: the proxy starts again, and stays down
        machine.proxy_stays = False
        with self.assertRaisesRegex(vault.ConfigureStop, "journalctl -u fleet-vault-swap.*keeps the part, which it "
                                                         "had before this step") as said:
            self.step(machine, swap="on")
        self.assertFalse(said.exception.undone)                             # nothing was put back
        self.assertEqual(machine.conf, dict(self.BROKER, swap=self.PART))
        self.assertFalse([s for s in machine.changes() if "disable --now" in s or s.startswith("install") and
                          s.splitlines()[0].endswith(vault.VAULT_CONF_PATH)])

    def test_the_owner_keys_are_only_added_and_a_second_mac_keeps_its_own(self):
        a, b, c = self.KEYS
        machine = Machine(dict(self.BROKER, owner_keys=[a], fleet=self.FLEET))
        answer = self.step(machine, owner_keys=[b], fleet=self.FLEET)
        self.assertEqual((machine.conf["owner_keys"], answer["owner_keys"], answer["state"]), ([a, b], 2, "made"))
        self.assertTrue([s for s in machine.changes() if "systemctl restart fleet-vault\n" in s])  # it reads them
        machine.ran.clear()
        self.assertEqual(self.step(machine, owner_keys=[b, a], fleet=self.FLEET)["state"], "there")
        self.assertEqual(machine.changes(), [])                         # nothing taken away, nothing restarted
        self.step(machine, owner_keys=[a, c], fleet=self.FLEET)         # the list of another Mac, in its order
        self.assertEqual(machine.conf["owner_keys"], [a, b, c])
        self.assertNotIn("swap", machine.conf)                          # keep: the swap is as it was

    def test_the_remove_form_takes_a_key_out_and_starts_the_broker_again(self):
        """The remove form (F8, piece E1), for a Mac that the owner removed: --remove-owner-key takes a key out, and
        the broker starts again, because a running broker reads its keys only at its start. The believable bug: the
        file changes and the running broker still hands a login over on a pin that the removed Mac's key signed. The
        configuration that it wrote refuses the removed key's statement and takes each other key's. A key that is not
        there changes no key and still starts the broker again (the second believable bug: a lost connection cuts a
        remove after its write and before the restart, and the same remove again answers "there" while the running
        broker still takes the removed key); the last key is never taken out, a run adds or removes, and each is
        refused before anything is written; a broker that does not stay up gets the keys of before back, as for each
        new configuration."""
        a, b, c = self.KEYS
        machine = Machine(dict(self.BROKER, owner_keys=[a, b, c], fleet=self.FLEET))
        answer = self.step(machine, remove_owner_keys=[b])
        self.assertEqual((machine.conf["owner_keys"], answer["owner_keys"], answer["state"], answer["changed"]),
                         ([a, c], 2, "made", ["the configuration"]))
        self.assertTrue([s for s in machine.changes() if "systemctl restart fleet-vault\n" in s])
        pin = json.dumps({"v": 1, "kind": "pin", "fleet": self.FLEET, "machine": "vps", "recipient": "age1" + "m" * 58,
                          "at": 1761300000}, sort_keys=True, separators=(",", ":"))
        self.assertEqual([vault.owner_signed(machine.conf, pin, test_vault.owner_sign(d, pin)) for d in (2, 3, 5)],
                         [True, False, True])                           # KEYS are the keys of 2, 3 and 5
        machine.ran.clear()
        again = self.step(machine, remove_owner_keys=[b])               # the file has the new list already
        self.assertEqual((again["state"], again["changed"], machine.conf["owner_keys"]), ("made", ["the broker"], [a, c]))
        self.assertEqual([("systemctl restart fleet-vault\n" in s, vault.VAULT_CONF_PATH in s)
                          for s in machine.changes()], [(True, False)])         # one restart, and no write
        machine.ran.clear()
        for kw, words in (({"remove_owner_keys": [a, c]}, "at least one owner key"),
                          ({"remove_owner_keys": [a], "owner_keys": [b]}, "adds owner keys or removes them")):
            with self.subTest(kw=kw), self.assertRaisesRegex(vault.ConfigureStop, words):
                self.step(machine, **kw)
        self.assertEqual((machine.conf["owner_keys"], machine.changes()), ([a, c], []))
        # A key that is no owner key, which a hand put there, keeps the broker from its start: its removal is the
        # repair, so it is not refused for its form (the believable bug: the remove form checks the key's form).
        hand = Machine(dict(self.BROKER, owner_keys=[a, "bm90IGEga2V5"], fleet=self.FLEET))
        self.assertEqual(self.step(hand, remove_owner_keys=["bm90IGEga2V5"])["state"], "made")
        self.assertEqual(hand.conf["owner_keys"], [a])
        down = self.swapping()
        down.conf.update(owner_keys=[a, b], fleet=self.FLEET)
        down.broker_stays = False
        with self.assertRaisesRegex(vault.ConfigureStop, "the configuration is as it was") as said:
            self.step(down, remove_owner_keys=[b])
        self.assertTrue(said.exception.undone)
        self.assertEqual(down.conf["owner_keys"], [a, b])

    def test_the_fleet_is_set_where_the_vault_has_none_and_another_fleet_is_refused(self):
        a, b, _ = self.KEYS
        machine = Machine(dict(self.BROKER))                            # a vault of the app's Add server: no key
        answer = self.step(machine, owner_keys=[a], fleet=self.FLEET)
        self.assertEqual((machine.conf["owner_keys"], machine.conf["fleet"], answer["fleet"]), ([a], self.FLEET, True))
        machine.ran.clear()
        with self.assertRaisesRegex(vault.ConfigureStop, "of another fleet"):
            self.step(machine, owner_keys=[b], fleet="fedcba9876543210")
        self.assertEqual((machine.conf["owner_keys"], machine.changes()), ([a], []))

    def test_keys_and_a_fleet_go_together_and_each_is_checked(self):
        a = self.KEYS[0]
        machine = Machine(dict(self.BROKER))
        for kw, words in (({"owner_keys": [a]}, "give --fleet"), ({"fleet": self.FLEET}, "give --add-owner-key"),
                          ({"owner_keys": ["bm90IGEga2V5"], "fleet": self.FLEET}, "P-256"),
                          ({"owner_keys": [a], "fleet": "ABCDEF0123456789"}, "16 lowercase hex")):
            with self.subTest(kw=kw), self.assertRaisesRegex(vault.ConfigureStop, words):
                self.step(machine, **kw)
        full = [test_vault.owner_key(d) for d in range(7, 7 + vault.OWNER_KEYS)]
        with self.assertRaisesRegex(vault.ConfigureStop, f"at most {vault.OWNER_KEYS} owner keys"):
            self.step(Machine(dict(self.BROKER, owner_keys=full, fleet=self.FLEET)), owner_keys=[a])
        self.assertEqual((machine.changes(), machine.conf), ([], self.BROKER))

    def test_off_takes_the_part_away_and_stops_the_proxy(self):
        machine = self.swapping()
        answer = self.step(machine, swap="off")
        self.assertEqual((answer["state"], answer["swaps"], answer["changed"]),
                         ("made", False, ["the configuration", "the proxy"]))
        self.assertEqual(machine.conf, self.BROKER)
        self.assertTrue([s for s in machine.changes() if "systemctl restart fleet-vault\n" in s])
        self.assertTrue([s for s in machine.changes() if "systemctl disable --now fleet-vault-swap" in s])
        self.assertEqual((machine.state["active"], machine.state["socket"]), ("inactive", ""))
        machine.ran.clear()
        self.assertEqual((self.step(machine, swap="off")["state"], machine.changes()), ("there", []))

    def test_swaps_is_read_from_the_broker_that_runs_now_and_not_from_the_file(self):
        reading = {"broker": "active", "socket": "fleet-vault", "active": "active"}
        self.assertTrue(vault.configure_swaps(reading))
        for wrong in ({"socket": ""}, {"socket": "fleet-agent-a"}, {"broker": "activating"}, {"active": "failed"}):
            with self.subTest(wrong=wrong):
                self.assertFalse(vault.configure_swaps(dict(reading, **wrong)))
        self.assertIn("test -S /run/fleet-vault/swap.sock && stat -c %U /run/fleet-vault/swap.sock",
                      vault.configure_reading(self.BROKER))
        # The broker's runtime folder goes at each stop of the broker, so its socket there is the running broker's.
        self.assertIn("RuntimeDirectory=fleet-vault\n", vault.UNIT)
        self.assertNotIn("RuntimeDirectoryPreserve", vault.UNIT)
        self.assertEqual(os.path.join(os.path.dirname(self.BROKER["socket"]), vault.SWAP_SOCKET),
                         "/run/fleet-vault/swap.sock")

    def test_one_step_at_a_time(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "configure.lock")
            held = vault.configure_lock(path)
            try:
                machine = Machine(dict(self.BROKER))
                with self.assertRaisesRegex(vault.ConfigureStop, "Another step changes this machine's vault now"):
                    vault.configure(vault.VAULT_CONF_PATH, swap="on", run=machine.run, read=machine.read, settle=0,
                                    lock=path)
                self.assertEqual(machine.ran, [])                      # it read nothing and changed nothing
                self.assertEqual(vault.configure(vault.VAULT_CONF_PATH, swap="on", check=True, run=machine.run,
                                                 read=machine.read, lock=path)["state"], "would make")
            finally:
                os.close(held)
            os.close(vault.configure_lock(path))                        # free again

    def test_it_runs_only_as_root_and_only_as_the_installed_program(self):
        args = argparse_args(config=vault.VAULT_CONF_PATH, add_owner_key=[], fleet=None, swap="on", check=False)

        def said(**kw):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = vault.configure_main(args, **kw)
            return code, json.loads(out.getvalue().strip().splitlines()[-1])
        with patch.object(vault, "configure", return_value={"ok": True, "state": "there"}) as step:
            code, answer = said(euid=1000, program=vault.INSTALLED)
            self.assertEqual((code, answer["ok"]), (1, False))
            self.assertIn("Run configure as root", answer["reason"])
            code, answer = said(euid=0, program=os.path.abspath(vault.__file__))      # a checkout's copy
            self.assertEqual((code, answer["ok"]), (1, False))
            self.assertIn("only as the installed program", answer["reason"])
            args.config = "/tmp/another.json"                                   # a root step needs no other file
            code, answer = said(euid=0, program=vault.INSTALLED)
            self.assertEqual((code, answer["ok"]), (1, False))
            self.assertIn("only this machine's own configuration, /etc/fleet-vault/vault.json", answer["reason"])
            args.config = vault.VAULT_CONF_PATH
            self.assertEqual(step.call_count, 0)
            if os.path.realpath(vault.INSTALLED) == vault.INSTALLED:
                with patch.object(vault, "unchangeable",
                                  side_effect=SystemExit("The vault broker program must be owned by root")):
                    code, answer = said(euid=0, program=vault.INSTALLED)
                self.assertIn("must be owned by root", answer["reason"])
                with patch.object(vault, "unchangeable"):
                    self.assertEqual(said(euid=0, program=vault.INSTALLED), (0, {"ok": True, "state": "there"}))
                self.assertEqual(step.call_args.args, (vault.VAULT_CONF_PATH, [], None, "on", False))
                self.assertEqual(step.call_args.kwargs["remove_owner_keys"], [])
                # The remove form reaches the step: a flag that is read and not passed on would leave the key there.
                args.remove_owner_key = [self.KEYS[1]]
                with patch.object(vault, "unchangeable"):
                    said(euid=0, program=vault.INSTALLED)
                self.assertEqual(step.call_args.kwargs["remove_owner_keys"], [self.KEYS[1]])
                del args.remove_owner_key
                for stop, line in ((vault.ConfigureStop("Put back.", undone=True),
                                    {"ok": False, "reason": "Put back.", "undone": True}),
                                   (vault.ConfigureStop("No broker."), {"ok": False, "reason": "No broker."})):
                    with patch.object(vault, "unchangeable"), patch.object(vault, "configure", side_effect=stop):
                        self.assertEqual(said(euid=0, program=vault.INSTALLED), (1, line))
        with patch.object(vault, "configure_main", return_value=0) as main:
            vault.main(["configure", "--swap", "off", "--add-owner-key", "x", "--fleet", self.FLEET])
        parsed = main.call_args.args[0]
        self.assertEqual((parsed.swap, parsed.add_owner_key, parsed.fleet, parsed.config, parsed.check,
                          parsed.remove_owner_key), ("off", ["x"], self.FLEET, vault.VAULT_CONF_PATH, False, []))
        with patch.object(vault, "configure_main", return_value=0) as main:
            vault.main(["configure", "--remove-owner-key", "y", "--remove-owner-key", "z"])
        self.assertEqual(main.call_args.args[0].remove_owner_key, ["y", "z"])

    def test_no_rule_of_the_sudoers_file_reaches_the_vault_program(self):
        """The service user's root rights are two other programs: fleet-agent-user, which takes one agent user name
        and checks it itself, and fleet-vault-program, which takes no argument at all. Its third right is to run a
        command as an agent user, which configure refuses (it runs only as root), and its fourth (R05) a browser
        user's fixed port proof. Of the vault's folder they name only root's own copies of the browsers' port program
        and of the verified release with its source, never the vault program."""
        rules = [line for line in hubsetup.sudoers_text("fleet").splitlines() if line and not line.startswith("#")]
        proof = f"/usr/bin/python3 -I {hubsetup.VAULT_LIB}/browser-ports.py browser-proof"
        self.assertEqual(rules, [f"fleet ALL=(root) NOPASSWD: {hubsetup.HELPER}",
                                 f'fleet ALL=(root) NOPASSWD: {hubsetup.VAULT_UPDATE} ""',
                                 f"fleet ALL=(%{hubsetup.AGENT_GROUP}) NOPASSWD: ALL",
                                 f"fleet ALL=(%fleet-browsers) NOSETENV: NOPASSWD: {proof}, {proof} screen"])
        for text in ("\n".join(rules), hubsetup.helper_script()):
            self.assertNotIn("vault.py", text)
            self.assertLessEqual(set(re.findall(re.escape(hubsetup.VAULT_LIB) + r"/[^\s\"';)]*", text)),
                                 {f"{hubsetup.VAULT_LIB}/{name}" for name in ("browser-ports.py", "release-floor",
                                                                             "source.git")})
        program = hubsetup.vault_program_script("git://100.80.1.2/fleet")
        self.assertIn('test "$#" = 0 ||', program)                      # it takes no argument
        self.assertNotIn("configure", program)                          # and runs no configure

    def test_its_names_are_the_installers(self):
        self.assertEqual((vault.INSTALLED, vault.VAULT_CONF_PATH, vault.VAULT_USER, vault.SWAP_SERVICE,
                          vault.SWAP_UNIT_PATH, vault.SWAP_PORT, vault.SWAP_USER, vault.SWAP_STATE, vault.ROOT_PATH,
                          vault.CONFIGURE_SETTLE, vault.SWAP_LOW_PORTS),
                         (hubsetup.VAULT_LIB + "/vault.py", hubsetup.VAULT_CONF, hubsetup.VAULT_USER,
                          hubsetup.SWAP_SERVICE, hubsetup.SWAP_UNIT, hubsetup.SWAP_PORT, hubsetup.SWAP_USER,
                          hubsetup.SWAP_STATE, hubsetup.ROOT_PATH, hubsetup.VAULT_SETTLE, hubsetup.SWAP_LOW_PORTS))


def argparse_args(**kw):
    import argparse
    return argparse.Namespace(**kw)


APP_ANSWERS = os.path.join(leftovers.ROOT, "app", "Tests", "FleetCoreTests",
                           "key-swap-answers.json")


@unittest.skipUnless(os.path.exists(APP_ANSWERS) or os.environ.get("FOUNDERIZER_KEY_SWAP_ANSWERS_OUT"),
                     "the apps' tests are not in this tree")
@unittest.skipUnless(os.path.realpath(vault.INSTALLED) == vault.INSTALLED, "the installed program's path is a link here")
class AnswerLines(Configure):
    """The lines of `vault.py configure` that the owner's app reads (Part B, app patch 2), in one file for both
    languages, as provider-sites.json is: this test makes each line with the real configure on the stand-in machine
    and holds the file to them (with FOUNDERIZER_KEY_SWAP_ANSWERS_OUT set it writes the file), and KeySwapPlanTests
    reads each line with the app's own reader. The words of the lock and of the kept part, which the app finds by their
    start, are in it too."""

    def line(self, step):
        """The JSON line that configure_main prints for one run of configure on the stand-in: the real step runs first,
        and configure_main prints its answer or its stop."""
        try:
            answer = step()

            def effect(*_args, **_kw):
                return answer
        except vault.ConfigureStop as stop:
            def effect(*_args, _stop=stop, **_kw):
                raise _stop
        args = argparse_args(config=vault.VAULT_CONF_PATH, add_owner_key=[], fleet=None, swap="keep", check=False)
        out = io.StringIO()
        with patch.object(vault, "configure", side_effect=effect), patch.object(vault, "unchangeable"), \
                contextlib.redirect_stdout(out):
            vault.configure_main(args, euid=0, program=vault.INSTALLED)
        return out.getvalue().strip().splitlines()[-1]

    def lines(self):
        a, b = self.KEYS[0], self.KEYS[1]
        made = Machine(dict(self.BROKER))
        answers = {"made": self.line(lambda: self.step(made, owner_keys=[a], fleet=self.FLEET, swap="on")),
                   "there": self.line(lambda: self.step(made, owner_keys=[a], fleet=self.FLEET, swap="on"))}
        other = Machine(dict(self.BROKER, owner_keys=[b], fleet="fedcba9876543210"))
        answers["refused"] = self.line(lambda: self.step(other, owner_keys=[a], fleet=self.FLEET, swap="keep"))
        back = Machine(dict(self.BROKER))
        back.proxy_stays = False
        answers["put back"] = self.line(lambda: self.step(back, swap="on"))
        kept = self.swapping()
        kept.state["unit"] = "0" * 64
        kept.proxy_stays = False
        answers["kept part"] = self.line(lambda: self.step(kept, swap="on"))
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "configure.lock")
            held = vault.configure_lock(path)
            try:
                answers["lock"] = self.line(lambda: self.step(Machine(dict(self.BROKER)), swap="on", lock=path))
            finally:
                os.close(held)
        return answers

    def test_the_apps_file_holds_the_lines_that_configure_prints(self):
        answers = self.lines()
        self.assertEqual(json.loads(answers["made"])["fleet"], True)          # a boolean, never the fleet's ID
        self.assertEqual(json.loads(answers["put back"]).get("undone"), True)
        self.assertNotIn("undone", json.loads(answers["kept part"]))
        if os.environ.get("FOUNDERIZER_KEY_SWAP_ANSWERS_OUT"):
            with open(APP_ANSWERS, "w", encoding="utf-8") as f:
                json.dump({"about": "The lines of vault.py configure that the owner's app reads (Part B, app patch 2), "
                                    "as configure_main prints them: test_key_swap.AnswerLines makes and holds them, and "
                                    "KeySwapPlanTests reads each one with KeySwapAnswer.read.",
                           "answers": answers}, f, indent=2, sort_keys=True)
                f.write("\n")
        with open(APP_ANSWERS, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["answers"], answers)


class ProgramSource(unittest.TestCase):
    """The vault program's source (vault.configure_source, `vault.py configure --source`; the keyed configuration ref,
    Door's decision of 28 November 2026): the root step that rewrites /usr/local/sbin/fleet-vault-program once the hub
    serves git:// no more, from this machine's own files and from none of the hub's. Real files in a folder of this
    test take the places of the machine's."""

    KEY = "k3y-of-this-server_0123456789abcdefghijk"
    CONF = {"hub": "http://100.80.1.2:8765", "worker_group": "fleet-agents"}
    GIT = vault.program_text({"kind": "git", "repo": "git://100.80.1.2/fleet.git"})
    PLACES = (vault.PROGRAM_PATH, vault.PROGRAM_SUDOERS)          # before setUp moves them into this test's folder

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-program-source-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.program, self.sudoers = self.tmp / "fleet-vault-program", self.tmp / "sudoers"
        (self.tmp / "etc").mkdir()
        self.copy, self.home = self.tmp / "etc" / "server.key", self.tmp / "home"
        (self.home / ".fleet").mkdir(parents=True)
        self.program.write_text(self.GIT)
        self.program.chmod(0o755)
        self.sudoers.write_text(f"fleet ALL=(root) NOPASSWD: /usr/local/sbin/fleet-agent-user\n"
                                f'fleet ALL=(root) NOPASSWD: {self.program} ""\n'
                                f"fleet ALL=(%fleet-agents) NOPASSWD: ALL\n")
        self.key = self.home / ".fleet" / "server.key"
        self.key.write_text(self.KEY + "\n")
        self.key.chmod(0o600)
        self.alarm = self.tmp / "access-drift" / "trust-anchors.tsv"    # no such folder, as on a customer's server
        for name, value in (("PROGRAM_PATH", str(self.program)), ("PROGRAM_SUDOERS", str(self.sudoers)),
                            ("PROGRAM_KEY", str(self.copy)), ("PROGRAM_ALARM", str(self.alarm))):
            patcher = patch.object(vault, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        homes = {"fleet": (str(self.home), os.getuid(), os.getgid())}
        patcher = patch.object(vault, "service_home", homes.get)
        patcher.start()
        self.addCleanup(patcher.stop)

    def source(self, kind, conf=None, check=False):
        self.ran = []
        return vault.configure_source(kind, dict(self.CONF) if conf is None else conf, check,
                                      lambda path: Path(path).read_text(),
                                      lambda script, timeout=120: (self.ran.append(script), (0, "", ""))[1])

    def test_a_joined_server_fetches_the_hubs_code_with_a_copy_of_its_key_that_only_root_reads(self):
        """keyed: the address is vault.json's hub with /code/ and the name of the repository that the installed program
        names; the key goes to a file of mode 600 with the program's owner, and into no line of the program; the
        program keeps its mode. A second run writes nothing. A bug here writes the key into the program (which each
        user can read), takes an address from elsewhere, or rewrites the root files at each run of the Mac's round."""
        self.assertEqual(self.source("keyed"), (["the vault program's key", "the vault program's source"],
                                                {"source": "keyed", "fetched": True}))
        self.assertEqual(self.ran, [str(self.program)])     # run once at once: the hub sees the new source
        text = self.program.read_text()
        self.assertEqual(text, vault.program_text({"kind": "keyed", "url": "http://100.80.1.2:8765/code/fleet.git"},
                                                  key=str(self.copy)))
        self.assertNotIn(self.KEY, text)
        self.assertEqual((self.copy.read_text(), stat.S_IMODE(self.copy.stat().st_mode)), (self.KEY + "\n", 0o600))
        self.assertEqual(stat.S_IMODE(self.program.stat().st_mode), 0o755)
        before = (self.program.stat().st_mtime_ns, self.copy.stat().st_mtime_ns, sorted(os.listdir(self.tmp)))
        self.assertEqual(self.source("keyed"), ([], {"source": "keyed"}))
        self.assertEqual(self.ran, [])                      # a second run changes nothing and runs nothing
        self.assertEqual((self.program.stat().st_mtime_ns, self.copy.stat().st_mtime_ns, sorted(os.listdir(self.tmp))),
                         before)
        self.key.write_text("k3y-that-came-with-a-new-join_0123456789\n")        # a server that joined again
        self.assertEqual(self.source("keyed")[0], ["the vault program's key"])
        self.assertEqual(self.copy.read_text(), "k3y-that-came-with-a-new-join_0123456789\n")
        # the same machine as the hub's own later: no copy of a key stays (Vault's N6)
        (self.home / "fleet.git").mkdir()
        (self.home / "fleet.git" / "HEAD").write_text("ref: refs/heads/main\n")
        self.source("local")
        self.assertFalse(self.copy.exists())

    def test_the_servers_own_file_alarm_learns_the_hash_of_the_program_that_the_step_leaves(self):
        """A server with a list of watched root files: the program's line gets the hash of the program on the disk, in
        the run that writes the program and in a later run that finds an old hash, and no other byte changes. --check
        writes nothing. A list that another user can change, or a link, stays as it is, and the answer says why. A bug
        here lets the owner's alarm ring at each release, lets root follow a link, or stops the source step for the
        list's sake."""
        def listed(pin):
            return (f"# path\towner\tgroup\tmode\tsha256\n/etc/sudoers\troot\troot\t440\t{'a' * 64}\n"
                    f"{self.program}\troot\troot\t755\t{pin}\n{self.program}-2\troot\troot\t755\t-\n")

        def pin():
            return hashlib.sha256(self.program.read_bytes()).hexdigest()
        named = "the alarm's hash of the vault program"
        self.alarm.parent.mkdir(mode=0o755)
        self.alarm.write_text(listed(pin()))
        self.alarm.chmod(0o644)
        before = self.alarm.read_text()
        self.assertIn(named, self.source("keyed", check=True)[0])
        self.assertEqual(self.alarm.read_text(), before)
        self.assertIn(named, self.source("keyed")[0])
        self.assertEqual((self.alarm.read_text(), stat.S_IMODE(self.alarm.stat().st_mode)), (listed(pin()), 0o644))
        self.alarm.write_text(before)                       # the program is current, and its hash in the list is old
        self.assertEqual(self.source("keyed"), ([named], {"source": "keyed"}))
        self.assertEqual((self.alarm.read_text(), self.ran), (listed(pin()), []))
        self.assertEqual(self.source("keyed"), ([], {"source": "keyed"}))
        self.program.write_text(self.GIT)                   # a list that cannot be read: the step goes on to its end
        with patch.object(vault, "PROGRAM_ALARM", str(self.alarm) + "x" * 300):
            changes, part = self.source("keyed")
        self.assertEqual((changes, part["fetched"]), (["the vault program's source"], True))
        self.assertIn("could not be changed", part["alarm"])
        self.alarm.write_text(before)
        self.alarm.chmod(0o664)                             # its group can change it
        kept = self.tmp / "kept"
        for change in (lambda: None, lambda: (self.alarm.rename(kept), kept.chmod(0o644), self.alarm.symlink_to(kept)),
                       lambda: (self.alarm.unlink(), kept.rename(self.alarm), self.alarm.parent.chmod(0o775))):
            change()
            changes, part = self.source("keyed")
            self.assertEqual((changes, self.alarm.read_text()), ([], before))
            self.assertIn("not root's alone", part["alarm"])

    def test_the_hubs_machine_fetches_the_real_path_of_the_served_repository_as_the_hubs_user(self):
        """local: repo= is the real path of the repository in the hub user's home (a link there is resolved), and
        git-upload-pack runs through runuser as that user; no key is copied. A bug here keeps the link, whose target the
        hub's user can change, or runs upload-pack as root in that user's repository."""
        (self.tmp / "repos" / "fleet.git").mkdir(parents=True)
        (self.tmp / "repos" / "fleet.git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.home / "fleet.git").symlink_to(self.tmp / "repos" / "fleet.git")
        self.assertEqual(self.source("local"), (["the vault program's source"],
                                                {"source": "local", "fetched": True}))
        real = os.path.realpath(self.tmp / "repos" / "fleet.git")
        self.assertEqual(self.program.read_text(), vault.program_text({"kind": "local", "repo": real, "user": "fleet"},
                                                                      key=str(self.copy)))
        self.assertIn("--upload-pack 'setsid -w runuser -u fleet -- git-upload-pack' \"file://$repo\"",
                      self.program.read_text())
        self.assertFalse(self.copy.exists())
        self.assertEqual(self.source("local"), ([], {"source": "local"}))

    def test_the_local_form_names_the_served_repository_in_one_quoted_line(self):
        """The hub's own machine: exactly one `repo=` line, "repo=" + shlex.quote(the real path), also for a path with a
        space (a served folder that is a link to /srv/fleet data/fleet.git), which the shell reads back as that one
        path,
        and the source comes from local_source, the one function that the hub's check calls too (Hub core's reader of
        28 November 2026). A bug here makes the shell run `data/x.git` as a command, or makes every Linux hub with a
        broker wait for ever at the keyed configuration ref's last step, because the hub compares the exact bytes."""
        spaced = self.tmp / "srv" / "fleet data" / "fleet.git"     # the served name, in a folder with a space
        spaced.mkdir(parents=True)
        (spaced / "HEAD").write_text("ref: refs/heads/main\n")
        (self.home / "fleet.git").symlink_to(spaced)
        self.assertEqual(self.source("local")[0], ["the vault program's source"])
        real = os.path.realpath(spaced)
        text = self.program.read_text()
        self.assertEqual(text, vault.program_text(vault.local_source(str(self.home / "fleet.git"), "fleet"),
                                                  key=str(self.copy)))
        self.assertEqual([line for line in text.splitlines() if "repo=" in line], ["repo=" + shlex.quote(real)])
        self.assertEqual(text.count("repo="), 1)        # the hub's check takes no second one, also not in a comment
        line = "repo=" + shlex.quote(real)
        said = subprocess.run(["sh", "-c", f'{line}\nprintf %s "$repo"'], capture_output=True, text=True)
        self.assertEqual((said.returncode, said.stdout), (0, real))

    def test_each_value_comes_from_the_machine_and_a_missing_one_changes_nothing(self):
        """The step refuses, and changes nothing, when a value is missing or not of its form: a key file that is a
        link (whatever it points at), of another form or missing; a hub address with a path, of https or none; a
        sudoers file that names no user or two; a program with no source of the served repository. A bug here reads a
        file that a link names as root and sends it as the key, or writes a program that fetches from nowhere."""
        other = self.tmp / "elsewhere"
        other.write_text(self.KEY + "\n")
        cases = {
            "a key file that is a link": lambda: (self.key.unlink(), self.key.symlink_to(other)),
            "a key of another form": lambda: self.key.write_text("not a key!\n"),
            "no key file": lambda: self.key.unlink(),
            "a hub with a path": lambda: None, "a hub over https": lambda: None, "no hub": lambda: None,
            "a sudoers file with no user": lambda: self.sudoers.write_text("# nothing\n"),
            "a sudoers file with two users": lambda: self.sudoers.write_text(
                f'fleet ALL=(root) NOPASSWD: {self.program} ""\nother ALL=(root) NOPASSWD: {self.program} ""\n'),
            "a program with no source": lambda: self.program.write_text(self.GIT.replace("repo=", "nothing=")),
        }
        hubs = {"a hub with a path": "http://100.80.1.2:8765/x", "a hub over https": "https://100.80.1.2:8765",
                "no hub": ""}
        for words, change in cases.items():
            with self.subTest(words):
                self.setUp()
                change()
                program = self.program.read_bytes()
                with self.assertRaises(vault.ConfigureStop) as stopped:
                    self.source("keyed", dict(self.CONF, hub=hubs[words]) if words in hubs else None)
                self.assertIn("The vault program and its key did not change", str(stopped.exception))
                self.assertNotIn(self.KEY, str(stopped.exception))
                self.assertEqual((self.program.read_bytes(), self.copy.exists()), (program, False))
        with self.assertRaises(vault.ConfigureStop):          # the hub's machine with no served repository in the home
            self.source("local")
        # a key file of another user's (the owner check), and a pipe at its place, which a read would wait on
        self.setUp()
        with patch.object(vault, "service_home", lambda user: (str(self.home), os.getuid() + 1, os.getgid())), \
                self.assertRaises(vault.ConfigureStop):
            self.source("keyed")
        self.setUp()
        self.key.unlink()
        os.mkfifo(self.key)
        with self.assertRaises(vault.ConfigureStop) as stopped:
            self.source("keyed")
        self.assertIn("no server key of the fleet's form", str(stopped.exception))
        self.assertFalse(self.copy.exists())
        # a served folder that is a link to a folder of another name: the next run would read that name back
        self.setUp()
        (self.tmp / "srv" / "other.git").mkdir(parents=True)
        (self.tmp / "srv" / "other.git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.home / "fleet.git").symlink_to(self.tmp / "srv" / "other.git")
        with self.assertRaises(vault.ConfigureStop) as stopped:
            self.source("local")
        self.assertIn("a link to a folder of another name", str(stopped.exception))
        # a served path with a %: git decodes %xx in a file:// address and would fetch another path (Vault's nit e)
        self.setUp()
        (self.tmp / "srv" / "a%2fb" / "fleet.git").mkdir(parents=True)
        (self.tmp / "srv" / "a%2fb" / "fleet.git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.home / "fleet.git").symlink_to(self.tmp / "srv" / "a%2fb" / "fleet.git")
        program = self.program.read_bytes()
        with self.assertRaises(vault.ConfigureStop) as stopped:
            self.source("local")
        self.assertIn("holds a %", str(stopped.exception))
        self.assertEqual(self.program.read_bytes(), program)

    def test_the_step_runs_inside_configure_and_a_check_writes_nothing(self):
        """`vault.py configure --source`: the answer says the source and what changed, after the rest of the step,
        and --check reads and writes nothing. Its git settings hold each of lifecycle.HARDENED_CONFIG, and its places
        are hubsetup's, so the install and the root step write one program."""
        machine = Machine(dict(Configure.BROKER))
        read = lambda path: machine.read(path) if path == vault.VAULT_CONF_PATH else Path(path).read_text()
        answer = vault.configure(vault.VAULT_CONF_PATH, run=machine.run, read=read, settle=0, lock=None,
                                 source="keyed", check=True)
        self.assertEqual((answer["state"], answer["source"], self.program.read_text(), self.copy.exists()),
                         ("would make", "keyed", self.GIT, False))
        answer = vault.configure(vault.VAULT_CONF_PATH, run=machine.run, read=read, settle=0, lock=None, source="keyed")
        self.assertEqual((answer["ok"], answer["state"], answer["changed"]),
                         (True, "made", ["the vault program's key", "the vault program's source"]))
        # lifecycle.HARDENED_CONFIG comes with the keyed fetch's piece (A), which may land before or after this one
        self.assertLessEqual(set(getattr(lifecycle, "HARDENED_CONFIG", ())),
                             set(vault.PROGRAM_SETTINGS) | set(vault.PROGRAM_TRANSPORTS["keyed"]))
        self.assertEqual((vault.PROGRAM_SOURCE, vault.PROGRAM_FLOOR, vault.PROGRAM_BRANCH,
                          os.path.dirname(vault.INSTALLED), vault.CONFIGURE_SETTLE, vault.PROGRAM_CHECK),
                         (hubsetup.VAULT_SOURCE, hubsetup.VAULT_FLOOR, lifecycle.CONFIG_BRANCH, hubsetup.VAULT_LIB,
                          hubsetup.VAULT_SETTLE, hubsetup.VAULT_CHECK))
        self.assertEqual(self.PLACES, (hubsetup.VAULT_UPDATE, hubsetup.SUDOERS))


class Installer(unittest.TestCase):
    """The install's swap step (hubsetup.swap_install): the installed program's own configure, and its answer."""
    BROKER, PART = Configure.BROKER, Configure.PART

    def install(self, answer, check=False):
        ran = []

        def run(script, timeout=120):
            ran.append(script)
            return answer
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            state = hubsetup.swap_install(check=check, run=run)
        return state, out.getvalue(), ran

    def test_it_runs_the_installed_programs_own_step_and_says_its_answer(self):
        for answer, words in (({"ok": True, "state": "made"}, "this machine's key swap is on"),
                              ({"ok": True, "state": "there"}, "in place already"),
                              ({"ok": True, "state": "would make"}, "would switch this machine's key swap on")):
            with self.subTest(answer=answer):
                state, said, ran = self.install((0, "a line\n" + json.dumps(answer) + "\n", ""),
                                                check=answer["state"] == "would make")
                self.assertEqual(state, answer["state"])
                self.assertIn(words, said)
                self.assertEqual(ran[0].split()[:4], ["python3", "-I", hubsetup.VAULT_LIB + "/vault.py", "configure"])
                self.assertIn(f"--config {hubsetup.VAULT_CONF} --swap on", ran[0])
                self.assertEqual("--check" in ran[0], answer["state"] == "would make")

    def test_a_refusal_is_a_stop_with_the_programs_reason(self):
        reason = "On this machine each user can listen on port 876 (net.ipv4.ip_unprivileged_port_start is 0)."
        with self.assertRaisesRegex(hubsetup.Stop, "ip_unprivileged_port_start is 0"):
            self.install((1, json.dumps({"ok": False, "reason": reason}) + "\n", ""))

    def test_a_program_that_does_not_know_the_step_changes_nothing(self):
        with self.assertRaisesRegex(hubsetup.Stop, "does not know this step, so nothing changed"):
            self.install((2, "", "vault.py: error: argument cmd: invalid choice: 'configure'"))
        state, said, _ = self.install((2, "", "python3: can't open file"), check=True)
        self.assertEqual(state, "would make")                   # a check before the broker's program is in place
        self.assertIn("after its vault broker is in place", said)

    def test_key_swap_runs_the_step_alone_and_only_on_linux(self):
        with patch.object(hubsetup, "swap_install") as swap, \
                patch.object(hubsetup.platform, "system", return_value="Linux"):
            hubsetup.main(["key-swap"])
            self.assertEqual(swap.call_args.kwargs, {"check": False})
            hubsetup.main(["key-swap", "--check"])
            self.assertEqual(swap.call_args.kwargs, {"check": True})
        out = io.StringIO()
        with patch.object(hubsetup, "swap_install") as swap, \
                patch.object(hubsetup.platform, "system", return_value="Darwin"), contextlib.redirect_stdout(out):
            hubsetup.main(["key-swap"])
        self.assertEqual(swap.call_count, 0)
        self.assertIn("the key swap is for a Linux server", out.getvalue())

    def test_both_installers_switch_it_on_after_the_vault_and_go_on_when_it_stops(self):
        """The key swap and the vault program's source (keyed on a joined server, local on the hub's machine) come
        right after the vault, and an install goes on when either stops."""
        join, hub_sh = (Path(hubsetup.KIT, name).read_text() for name in ("join.sh", "hub.sh"))
        self.assertIn('    vault_broker "$ROOT_KIT"\n    vault_source "$ROOT_KIT"\n    key_swap "$ROOT_KIT"\n', join)
        for text, source in ((join, "keyed"), (hub_sh, "local")):
            self.assertIn('hubsetup.py" key-swap </dev/null \\\n        || say "the install goes on, and this', text)
            self.assertIn(f'hubsetup.py" vault-source --source {source} </dev/null \\\n        || say "the install '
                          f'goes on, and this', text)

    def test_a_key_swap_that_stops_says_so_and_is_no_stop_of_the_install(self):
        """key-swap's own line, and exit 1 for the installer's ||: never "install stopped", because it goes on."""
        reason = "On this machine each user can listen on port 876 (net.ipv4.ip_unprivileged_port_start is 0)."
        out = io.StringIO()
        with patch.object(hubsetup, "swap_install", side_effect=hubsetup.Stop(reason)), \
                patch.object(hubsetup.platform, "system", return_value="Linux"), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out), self.assertRaises(SystemExit) as stopped:
            hubsetup.main(["key-swap"])
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn("the key swap is not switched on: " + reason, out.getvalue())
        self.assertNotIn("install stopped", out.getvalue())

    def test_the_source_step_also_gives_a_new_fleets_server_the_code_of_its_browsers(self):
        """Also when the source step stops: with no first floor, no agent there gets a browser before a release."""
        with patch.object(hubsetup, "vault_source_install", side_effect=[hubsetup.Stop("no key"), "there"]), \
                patch.object(hubsetup, "say"), patch.object(hubsetup, "first_floor") as floor, \
                patch.object(hubsetup.platform, "system", return_value="Linux"):
            self.assertRaises(SystemExit, hubsetup.main, ["vault-source", "--source", "keyed"])
            hubsetup.main(["vault-source", "--source", "keyed", "--check"])
        floor.assert_called_once_with(hubsetup.KIT)

    def test_the_vault_step_without_the_option_is_as_it_was_and_keeps_the_part(self):
        self.assertEqual(hubsetup.vault_config("http://100.80.1.2:8765", before=dict(self.BROKER, swap=self.PART))["swap"],
                         self.PART)
        with patch.object(hubsetup, "vault_install") as broker, patch.object(hubsetup, "swap_install") as swap, \
                patch.object(hubsetup.platform, "system", return_value="Linux"):
            hubsetup.main(["vault", "--hub", "http://100.80.1.2:8765"])
            self.assertEqual((broker.call_count, swap.call_count), (1, 0))
            hubsetup.main(["vault", "--hub", "http://100.80.1.2:8765", "--swap", "--check"])
            self.assertEqual((broker.call_count, swap.call_count), (2, 1))
            self.assertEqual(swap.call_args.kwargs, {"check": True})
        out = io.StringIO()
        with patch.object(hubsetup, "vault_install"), patch.object(hubsetup, "swap_install") as swap, \
                patch.object(hubsetup.platform, "system", return_value="Darwin"), contextlib.redirect_stdout(out):
            hubsetup.main(["vault", "--hub", "http://100.80.1.2:8765", "--swap"])
        self.assertEqual(swap.call_count, 0)
        self.assertIn("the key swap is for a Linux server", out.getvalue())      # and it says so


class Helper(unittest.TestCase):
    """The helper's step at the start of a session that holds a placeholder (fleet.swap_variables, fleet.read_env)."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="fleet-key-swap-helper-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        (self.dir / "ca").mkdir()
        (self.dir / "ca" / (HOST + ".pem")).write_text("-----BEGIN CERTIFICATE-----\nsite\n-----END CERTIFICATE-----\n")
        (self.dir / "system.pem").write_text("-----BEGIN CERTIFICATE-----\nsystem\n-----END CERTIFICATE-----")
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.addCleanup(self.listener.close)
        self.connects, self.answer = [], b"HTTP/1.1 200 Connection established\r\n\r\n"
        threading.Thread(target=self.serve, daemon=True).start()
        self.swap = {"proxy": f"http://127.0.0.1:{self.listener.getsockname()[1]}", "ca": str(self.dir / "ca"),
                     "names": {"SHOP_API_KEY": HOST}}
        for p in (patch.object(fleet, "HOME", str(self.dir / "home")), patch.object(fleet, "SWAP_CA_LIST", str(self.dir / "system.pem")),
                  patch.object(fleet, "HUB", "http://100.80.1.2:8765")):
            p.start()
            self.addCleanup(p.stop)

    def serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with conn:
                self.connects.append(conn.recv(4096).split(b"\r\n")[0].decode())
                conn.sendall(self.answer)

    def proxy_ends(self):
        """The stand-in proxy goes away. On Linux a close alone does not end an accept that waits, and the port
        would still take a connection: a shutdown ends it. On macOS a shutdown of a listener is an error, and the
        close is enough."""
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()

    def test_the_variables_name_the_proxy_and_the_ca_files_of_this_agents_sites(self):
        env = fleet.swap_variables({"runtime": "claude"}, self.swap, ["SHOP_API_KEY"])
        bundle, sites = (str(self.dir / "home" / name) for name in fleet.SWAP_CA_FILES)
        self.assertEqual((env["HTTPS_PROXY"], env["SSL_CERT_FILE"], env["NODE_EXTRA_CA_CERTS"]), (self.swap["proxy"], bundle, sites))
        self.assertEqual(self.connects, [f"CONNECT {HOST}:443 HTTP/1.1"])   # the proxy makes the site's CA at this
        self.assertEqual(Path(sites).read_text(), "-----BEGIN CERTIFICATE-----\nsite\n-----END CERTIFICATE-----\n")
        self.assertEqual(Path(bundle).read_text(), "-----BEGIN CERTIFICATE-----\nsystem\n-----END CERTIFICATE-----\n"
                                                   "-----BEGIN CERTIFICATE-----\nsite\n-----END CERTIFICATE-----\n")
        for host in ("anthropic.com", ".anthropic.com", "claude.ai", "100.80.1.2", "localhost"):
            self.assertIn(host, env["NO_PROXY"].split(","))
        self.assertNotIn("openai.com", env["NO_PROXY"])
        self.assertEqual(fleet.swap_variables(None, self.swap, ["SHOP_API_KEY"])["HTTPS_PROXY"], self.swap["proxy"])   # a check
        self.assertEqual(sorted(p.name for p in (self.dir / "home").iterdir()), sorted(fleet.SWAP_CA_FILES))     # no file left over
        # Multi-host key (`sites`): warms and bundles CAs for every secondary host too
        (self.dir / "ca" / (OTHER_HOST + ".pem")).write_text("-----BEGIN CERTIFICATE-----\nother\n-----END CERTIFICATE-----\n")
        self.connects.clear()
        multi_swap = dict(self.swap, sites={"SHOP_API_KEY": [HOST, OTHER_HOST]})
        fleet.swap_variables({"runtime": "claude"}, multi_swap, ["SHOP_API_KEY"])
        self.assertEqual(self.connects, sorted([f"CONNECT {HOST}:443 HTTP/1.1", f"CONNECT {OTHER_HOST}:443 HTTP/1.1"]))
        self.assertIn("other", Path(sites).read_text())
        self.assertIn("other", Path(bundle).read_text())

    def test_a_proxy_or_an_answer_that_is_not_ready_is_refused(self):
        held = ["SHOP_API_KEY"]
        here = self.swap["proxy"]
        for why, swap in (("no part", None), ("no proxy", dict(self.swap, proxy="http://203.0.113.7:876")),
                          ("another address with the proxy's port", dict(self.swap, proxy=here.replace("127.0.0.1", "127.0.0.2"))),
                          ("a name for the address", dict(self.swap, proxy=here.replace("127.0.0.1", "localhost"))),
                          ("an https proxy", dict(self.swap, proxy=here.replace("http://", "https://"))),
                          ("a path after the port", dict(self.swap, proxy=here + "/x")),
                          ("another list of names", dict(self.swap, names={"OTHER_KEY": HOST})),
                          ("a host that is no host", dict(self.swap, names={"SHOP_API_KEY": "../etc"})),
                          ("no CA of the site", dict(self.swap, ca=str(self.dir / "empty"))),
                          ("a folder that is no path", dict(self.swap, ca="ca"))):
            with self.subTest(why), self.assertRaises(fleet.Refused):
                fleet.swap_variables({"runtime": "claude"}, swap, held)
        self.answer = b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
        with self.assertRaises(fleet.Refused):
            fleet.swap_variables({"runtime": "claude"}, self.swap, held)
        self.answer = b"HTTP/1.1 200 Connection established\r\n\r\n"         # a good answer again, and then no proxy
        self.assertEqual(fleet.swap_variables({"runtime": "claude"}, self.swap, held)["HTTPS_PROXY"], self.swap["proxy"])
        self.proxy_ends()
        with self.assertRaises(fleet.Refused):
            fleet.swap_variables({"runtime": "claude"}, self.swap, held)

    def read(self, done):
        team = {"agents": {"dev-lead": {"secrets": {"bws://11111111-2222-4333-8444-555555555551": "read"}}}}
        out = io.StringIO()
        with patch.object(fleet, "TEAM", team), patch.object(fleet, "KIT", str(self.dir / "no-kit")), \
                patch.object(fleet, "vault_mode", return_value="broker"), \
                patch.object(fleet, "broker_job_request", return_value=done), contextlib.redirect_stdout(out):
            return fleet.read_env("dev-lead", {"runtime": "codex"}, "task"), out.getvalue()

    def test_an_owner_chat_and_a_check_get_the_placeholder_by_the_same_read(self):
        """Each kind of session (fleet.session_env) and the agent's checks (Helper.check_keys) read the keys by
        read_env, so on a machine that swaps none of them holds the key."""
        done = {"ok": True, "env": {"SHOP_API_KEY": PLACE}, "missing": [], "swap": self.swap}
        team = {"agents": {"dev-lead": {"secrets": {"bws://11111111-2222-4333-8444-555555555551": "read"}}}}
        asked = []

        def broker(agent, request, timeout=60):
            asked.append(request)
            return done
        with patch.object(fleet, "TEAM", team), patch.object(fleet, "KIT", str(self.dir / "no-kit")), \
                patch.object(fleet, "vault_mode", return_value="broker"), patch.object(fleet, "broker_job_request", broker):
            chat = fleet.session_env("dev-lead", {"runtime": "codex"}, "chat")
            manager = fleet.session_env("dev-lead", {"runtime": "claude"}, "manager")
            check = fleet.read_env("dev-lead", None, "check")               # as Helper.check_keys reads them
        for env in (chat, manager, check):
            self.assertEqual((env["SHOP_API_KEY"], env["HTTPS_PROXY"]), (PLACE, self.swap["proxy"]))
        self.assertEqual([r["for"] for r in asked], ["session", "session", "check"])
        self.assertIn("openai.com", chat["NO_PROXY"])
        self.assertNotIn("openai.com", check["NO_PROXY"])                   # a check is not the agent's program

    def test_a_session_gets_the_placeholder_with_the_variables_or_neither(self):
        done = {"ok": True, "env": {"SHOP_API_KEY": PLACE, "OTHER_KEY": "sk-example-plain-value"}, "missing": [],
                "swap": self.swap}
        env, said = self.read(done)
        self.assertEqual((env["SHOP_API_KEY"], env["OTHER_KEY"], env["HTTPS_PROXY"]), (PLACE, "sk-example-plain-value", self.swap["proxy"]))
        self.assertIn("openai.com", env["NO_PROXY"])
        self.assertEqual(said, "")
        self.proxy_ends()                                                   # the proxy does not answer
        env, said = self.read(done)
        self.assertEqual(env, {"OTHER_KEY": "sk-example-plain-value"})      # no placeholder and no proxy variable
        self.assertIn("the vault's proxy is not ready for SHOP_API_KEY", said)
        env, said = self.read({"ok": True, "env": {"SHOP_API_KEY": PLACE}, "missing": []})      # an answer with no part
        self.assertEqual(env, {})
        env, said = self.read({"ok": True, "env": {"OTHER_KEY": "sk-example-plain-value"}, "missing": []})
        self.assertEqual((env, said), ({"OTHER_KEY": "sk-example-plain-value"}, ""))            # as before
