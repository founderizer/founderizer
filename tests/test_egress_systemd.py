"""The outgoing gate's root step and units under a real systemd (vault.py, "the outgoing gate";
agent-outgoing-connections-proposal.md, section 10). It runs only when the variable FLEET_EGRESS_SYSTEMD=1 asks for it:
it builds an image and starts a privileged container whose first process is systemd, as key-swap-probes/systemd/ did.

    FLEET_EGRESS_SYSTEMD=1 python3 -m unittest test_egress_systemd

Inside: Ubuntu 24.04 with systemd 255, systemd-resolved, D-Bus and nftables; an installed vault program and a broker's
configuration (no broker runs: the gate does not need one); the service user fleet and an agent user. The real root
step, `vault.py configure --egress on`, then:

  the gate's unit runs the installed program through its launcher, and the kernel rules are loaded with the agent;
  the path unit fills the agents' set again for a new agent user, and takes an agent user out of the group docker;
  the closures: no agent user connects to systemd-resolved's Varlink socket or asks its D-Bus name, another user
  does, and the same after a restart of systemd-resolved (its drop-in);
  an agent's connection to another user's local service goes through the gate;
  a new program takes over with no restart (MAINPID); a program that does not start at a cold start gives way to
  the safe copy, and so does one that ends three times with no stop asked for (the unit's ExecStopPost counts);
  the table stays while the gate does not run, after a stop and while a start fails because another program holds
  its port: the agent's connection fails at once, and works again once the gate serves;
  a path unit for each file: a new agent user, a change of the group docker, the browsers' ports and a sub-uid range
  each reach the table;
  a restart and a stop of nftables.service, which flush every table, are followed by the gate's table again;
  a second run changes nothing, and --egress off takes the table, the units, the drop-ins and the closures away.

The class Boots starts such servers again and again (each start a stop and a start of the container), with the system's
own cloud-init, systemd-networkd and ufw: 20 starts of four servers, whose units put the network before sysinit.target
and a firewall before the network, and 5 of one server whose cloud-init is off. FLEET_EGRESS_SYSTEM names the image that
they are made from: ubuntu:24.04 when it is not set, or ubuntu:22.04, ubuntu:26.04, debian:12.

  no start loses a job to an ordering circle, whichever unit it is of (the console and the journal of each start);
  the rules' step ends well in each start, and the four path units and the timer that start it are active;
  the table is in the kernel before the first process of an agent user: its user manager, cron and, with cloud-init, a
  unit of root's that runs as it;
  a start that must write a new D-Bus policy, or give an agent new sub-uids, does not wait for the bus; with cloud-init
  the bus comes after the step, so it has the policy from its first moment;
  after each start an agent gets no answer from systemd-resolved, on its own socket or on the bus;
  after a start each watched file starts the step again, also one whose folder came later;
  the five units stop at each shutdown;
  a step that fails holds no start: the network comes and SSH answers;
  after --egress off with two files that cannot be removed, the rules file and the drop-in of one service, the next
  start has each service that it had before.

Every name and address is made up. The images and the containers are removed at the end."""
import concurrent.futures
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from leftovers import ROOT, TEST_DIR

KIT = ROOT
# this file as the container sees it: KIT is /kit there, and this file is in tests/ of a published copy
INSIDE = os.path.normpath(os.path.join("/kit", os.path.relpath(TEST_DIR, ROOT), "test_egress_systemd.py"))
IMAGE = "founderizer-egress-systemd-test"
DOCKERFILE = """FROM ubuntu:24.04
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd \\
    systemd-sysv systemd-resolved dbus python3 nftables curl iproute2 procps acl ca-certificates >/dev/null && \\
    rm -rf /var/lib/apt/lists/* && systemctl mask getty@tty1.service >/dev/null 2>&1 || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
"""
RULES_STEP = "fleet-egress-rules.service"
STARTERS = ("fleet-egress-rules.path", "fleet-egress-subuid.path", "fleet-egress-browser.path",
            "fleet-egress-ports.path", "fleet-egress-rules.timer")
BUS_POLICY = "/etc/dbus-1/system.d/founderizer-egress.conf"
RULES_FILE = "/etc/founderizer-egress/rules.nft"
BOOT_IMAGE = "founderizer-egress-boot-test"
BOOT_SYSTEM = os.environ.get("FLEET_EGRESS_SYSTEM") or "ubuntu:24.04"
BOOT_AT_ONCE = 6    # with 13 at once, on a machine with 4 processors, a path unit failed in some of them
# cloud-init, networkd, ufw and their units are the system's own. cloud-init finds its data in the image, never on a disk
# (fs_label: null): a privileged container sees the disks of the machine, whose own cloud data can be on one. It runs none
# of its modules: only its place in the order counts, as ufw's, which has no rules. Its data names a command for the
# start, or cloud-init would not wait for the network on Ubuntu 26.04. networkd gives eth0 an address, so that the wait
# for the network ends. udev stays off, because a container's udev acts on the machine's devices: known-links says in its
# place that each link is ready, and netplan does not ask it.
# The journal is the start's own, and the console names each unit that starts and stops.
BOOT_DOCKERFILE = """ARG SYSTEM
FROM $SYSTEM
RUN . /etc/os-release; [ "$VERSION_ID" = 22.04 ] || own=systemd-resolved; \\
    apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd $own \\
    systemd-sysv libpam-systemd dbus python3 nftables cron at iproute2 procps acl e2fsprogs ca-certificates \\
    cloud-init ufw openssh-server >/dev/null && rm -rf /var/lib/apt/lists/*
RUN set -e; put() { mkdir -p "$(dirname "$1")"; f="$1"; shift; printf '%s\\n' "$@" > "$f"; }; \\
    put /etc/cloud/ds-identify.cfg 'policy: enabled'; \\
    put /etc/cloud/cloud.cfg.d/99-test.cfg 'datasource_list: [NoCloud]' 'network: {config: disabled}' \\
        'datasource: {NoCloud: {fs_label: null}}' 'cloud_init_modules: []' 'cloud_config_modules: []' \\
        'cloud_final_modules: []'; \\
    put /var/lib/cloud/seed/nocloud/meta-data 'instance-id: test'; \\
    put /var/lib/cloud/seed/nocloud/user-data '#cloud-config' 'bootcmd: ["true"]'; \\
    put /etc/systemd/network/10-eth0.network '[Match]' 'Name=eth0' '[Network]' 'Address=10.99.0.2/24' \\
        'LinkLocalAddressing=no' 'IPv6AcceptRA=no'; \\
    put /usr/local/sbin/known-links '#!/bin/sh' 'mkdir -p /run/udev/data' 'for link in /sys/class/net/*/ifindex; do' \\
        'echo I:1 > "/run/udev/data/n$(cat "$link")"; done'; chmod 755 /usr/local/sbin/known-links; \\
    put /etc/systemd/system/systemd-networkd.service.d/test.conf '[Service]' \\
        'ExecStartPre=+/usr/local/sbin/known-links'; \\
    put /etc/systemd/system/netplan-configure.service.d/test.conf '[Service]' 'ExecStartPost='; \\
    put /etc/systemd/journald.conf.d/test.conf '[Journal]' 'Storage=volatile' 'ReadKMsg=no'; \\
    put /etc/systemd/system.conf.d/test.conf '[Manager]' 'ShowStatus=yes' 'StatusUnitFormat=name'; \\
    systemctl disable ssh.service; \\
    systemctl enable systemd-networkd.service systemd-resolved.service ufw.service ssh.socket; \\
    systemctl mask getty@tty1.service console-getty.service systemd-udevd.service systemd-udevd-control.socket \\
        systemd-udevd-kernel.socket systemd-udev-trigger.service systemd-udev-settle.service apt-daily.timer \\
        apt-daily-upgrade.timer
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
"""
# The users, the installed vault program and a broker's configuration (no broker runs)
SERVER_SETUP = """set -e
groupadd -f fleet-agents
useradd -m -u 1100 fleet
useradd -m -u 2001 -G fleet-agents fleet-alpha
useradd -m -u 2500 other
install -d -o root -g root -m 755 /usr/local/lib/fleet-vault /etc/fleet-vault
install -o root -g root -m 644 /kit/vault.py /usr/local/lib/fleet-vault/vault.py
sed -i 's/^EGRESS_CALLER_EARLY = 300 /EGRESS_CALLER_EARLY = 0 /' /usr/local/lib/*/vault.py  # a young machine
printf '%s\\n' '{"hub": "http://198.51.100.9:8765", "worker_group": "fleet-agents", "socket": "/run/fleet-vault/vault.sock", "store": "/var/lib/fleet-vault/store.age", "store_key": "/var/lib/fleet-vault/store.key", "age_key": "/var/lib/fleet-vault/age.key", "age": "/usr/bin/age"}' > /etc/fleet-vault/vault.json
chmod 644 /etc/fleet-vault/vault.json
"""


def docker():
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(os.environ.get("FLEET_EGRESS_SYSTEMD") == "1", "set FLEET_EGRESS_SYSTEMD=1 to run it: it builds "
                     "an image and starts a privileged container")
class Systemd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not docker():
            raise unittest.SkipTest("Docker does not answer on this machine")
        built = subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-"], input=DOCKERFILE, capture_output=True,
                               text=True, timeout=900)
        if built.returncode != 0:
            raise AssertionError("the image did not build:\n" + built.stderr[-3000:])
        name = f"egress-systemd-{os.getpid()}"
        started = subprocess.run(["docker", "run", "-d", "--name", name, "--privileged", "--cgroupns=host",
                                  "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", f"{KIT}:/kit:ro",
                                  "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", IMAGE],
                                 capture_output=True, text=True, timeout=120)
        if started.returncode != 0:
            raise AssertionError("the container did not start:\n" + started.stderr[-3000:])
        try:
            done = subprocess.run(["docker", "exec", name, "python3", INSIDE, "--inside"],
                                  capture_output=True, text=True, timeout=1200)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=120)
            subprocess.run(["docker", "rmi", IMAGE], capture_output=True, timeout=120)
        cls.log = done.stdout[-8000:] + done.stderr[-8000:]
        lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
        if not lines:
            raise AssertionError("the container's run did not end with its result:\n" + cls.log)
        cls.got = json.loads(lines[-1][7:])

    def test_the_root_step_starts_the_gate_and_loads_the_table(self):
        self.assertEqual((self.got["configure ok"], self.got["configure egress"], self.got["configure table"]),
                         (True, True, 1), self.log)
        self.assertEqual(self.got["gate active"], "active")
        self.assertIn("/usr/local/lib/fleet-vault/vault.py egress", self.got["gate runs"])
        self.assertIn("2001", self.got["agents set"])
        self.assertEqual(self.got["path unit"], "active\nactive\nactive\nactive")

    def test_the_setting_for_the_callers_marks_comes_with_the_table_and_goes_with_it(self):
        self.assertEqual(self.got["mark setting"], ["0", "1", "0"], self.log)
        self.assertEqual(self.got["ways to a caller"], ["mark"], self.log)

    def test_the_path_unit_follows_the_groups(self):
        self.assertIn("2002", self.got["agents set after a new agent user"], self.log)
        self.assertNotIn("docker", self.got["alpha's groups after docker"])
        self.assertIn("2001 . 9301", self.got["browser set after the ports"])
        self.assertIn("700000-700009", self.got["subagents after usermod"])

    def test_no_unit_that_starts_the_rules_step_waits_for_sysinit(self):
        """Nor the step itself. It comes after each of them and before the network. Where sysinit.target waits for the
        network (Ubuntu 24.04 with cloud-init), one of them that waits for that target makes a circle, and each boot
        leaves out a job of it."""
        self.assertIn("-.mount", self.got["what they wait for"], self.log)
        self.assertNotIn("sysinit.target", self.got["what they wait for"])

    def test_the_closures_hold_also_after_a_restart_of_resolved(self):
        if self.got["acl support"] != "yes":
            # A kernel whose tmpfs keeps no ACL (Docker Desktop's): the step says which closure it could not make,
            # and the rest of the gate goes on. A real server's closures are proved on it (A1, A2, and the live proof)
            self.assertTrue(any("resolved" in u for u in self.got["configure answer"].get("unclosed", [])), self.log)
            self.skipTest("this kernel's /run keeps no ACL")
        for when in ("", " after a restart"):
            self.assertIn("Permission denied", self.got["alpha varlink" + when], self.log)
            self.assertNotIn("Permission denied", self.got["other varlink" + when])
        self.assertIn("Access denied", self.got["alpha dbus"])
        self.assertIn("group:fleet-agents:r--", self.got["socket acl"])

    def test_an_agents_connection_goes_through_the_gate(self):
        self.assertEqual(self.got["alpha reaches a local service"], "the page of other", self.log)
        self.assertIn(["127.0.0.1", 9000], self.got["rows"])

    def test_a_new_program_takes_over_and_the_safe_copy_serves_a_cold_start(self):
        self.assertNotEqual(self.got["mainpid before"], self.got["mainpid after"], self.log)
        self.assertEqual(self.got["crashes"].split(), ["3", self.got["crashes"].split()[1]])
        self.assertIn("/usr/local/lib/founderizer-egress/vault.py egress", self.got["gate runs after three crashes"])
        self.assertEqual(self.got["restarts after the hand-over"], "0")
        self.assertIn("/usr/local/lib/founderizer-egress/vault.py egress", self.got["gate runs after a cold start"])
        self.assertEqual(self.got["page after a cold start"], "the page of other")

    def test_the_table_stays_while_the_gate_does_not_run(self):
        self.assertEqual(self.got["loaded file"], "1", self.log)
        for when in ("after a stop", "with its port taken", "after the port is free"):
            self.assertIn("table inet founderizer_egress", self.got[f"tables {when}"], when)
            self.assertTrue(self.got[f"tables {when}"].endswith("\n1"), when)
        self.assertNotEqual(self.got["gate with its port taken"], "active")
        self.assertEqual((self.got["alpha after a stop"], self.got["alpha with no gate"]), ("000", "000"))
        self.assertEqual(self.got["gate after the port is free"], "active")
        self.assertEqual(self.got["alpha after the port is free"], "the page of other")

    def test_the_table_comes_back_after_nftables_flushes_the_kernels_rules(self):
        self.assertEqual(self.got["nftables drop-in"], "3", self.log)
        for when in ("a restart", "a stop"):
            self.assertIn("table inet founderizer_egress", self.got[f"tables after {when} of nftables"], when)

    def test_a_second_run_changes_nothing_and_off_takes_everything_away(self):
        self.assertEqual((self.got["again state"], self.got["again changed"]), ("there", []), self.log)
        self.assertEqual(self.got["off ok"], True)
        self.assertEqual(self.got["table after off"], "")
        if self.got["acl support"] == "yes":
            self.assertNotIn("fleet-agents", self.got["socket acl after off"])
        self.assertIn(self.got["gate after off"], ("inactive", "unknown", ""))


def ran(command, timeout, what):
    """The output of one docker command. A command that fails says which."""
    done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise AssertionError(f"{what}:\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    return done.stdout


def boot_image():
    done = subprocess.run(["docker", "build", "-q", "-t", BOOT_IMAGE, "--build-arg", f"SYSTEM={BOOT_SYSTEM}", "-"],
                          input=BOOT_DOCKERFILE, capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise AssertionError("the image did not build:\n" + done.stderr[-3000:])


# The units whose drop-ins boot_locked takes. (): each one of the gate's but that of nftables.service, which loads a rules
# file that stayed, with no gate behind it: a fault of its own
LOCKED = ()


class Server:
    """One container whose first process is systemd."""
    def __init__(self, number):
        self.name = f"egress-boot-{os.getpid()}-{number}"

    def __enter__(self):
        try:
            ran(["docker", "run", "-d", "-t", "--name", self.name, "--privileged", "--cgroupns=private", "-v",
                 f"{KIT}:/kit:ro", "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", BOOT_IMAGE], 120,
                f"{self.name} did not start")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_why):
        subprocess.run(["docker", "rm", "-f", "-v", self.name], capture_output=True, timeout=120)

    def inside(self, *words):
        text = ran(["docker", "exec", self.name, "python3", INSIDE, *words], 400, f"{self.name} {words[0]}")
        return json.loads([line for line in text.splitlines() if line.startswith("RESULT ")][-1][7:])

    def start(self):
        """A start, and its own moment for console()."""
        ran(["docker", "start", self.name], 120, f"{self.name} did not start again")
        return self.asked("{{.State.StartedAt}}")

    def stop(self):
        began = time.monotonic()
        ran(["docker", "stop", "-t", "100", self.name], 200, f"{self.name} did not stop")
        return round(time.monotonic() - began, 1)

    def asked(self, what):
        return ran(["docker", "inspect", "-f", what, self.name], 60, self.name).strip()

    def console(self, since):
        return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\r", "",
                      ran(["docker", "logs", "--since", since, self.name], 60, self.name))

    def broken_subids(self):
        """While the server is off: its agent's sub-uids hold a UID of the machine, so the next step gives it others,
        ends what runs as it and starts its user manager again (egress_subids_heal)."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "subuid")
            ran(["docker", "cp", f"{self.name}:/etc/subuid", path], 60, self.name)
            with open(path, encoding="utf-8") as f:
                rows = [row for row in f.read().splitlines() if not row.startswith("fleet-alpha:")]
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join([*rows, "fleet-alpha:1:1", ""]))
            os.chmod(path, 0o644)
            ran(["docker", "cp", path, f"{self.name}:/etc/subuid"], 60, self.name)


def boot_server(number, starts, cloud=True, step=""):
    """One server: its set-up with the gate on, then `starts` real starts, each read from inside and stopped again.
    {"cloud", "step", "setup", "after": [boot_after in the first start, and in the last one], "starts": [boot_read's
    answer, with the console's text of that start and its stop]}. The step has something to repair ("repairs") in the
    last start, which finds no D-Bus policy of the gate, and with cloud-init in the one before, which finds an agent
    with sub-uids that are not its own. step: the command that the rules' step runs instead of its own; such a server
    has one start and no stop."""
    out = {"cloud": cloud, "step": step, "starts": [], "after": []}
    with Server(number) as server:
        out["setup"] = server.inside("--boot-setup", "cloud" if cloud else "no-cloud", step)
        server.stop()
        for start in range(1, starts + 1):
            repairs = {starts: "the policy", starts - 1: "the sub-uids" if cloud else ""}.get(start, "")
            if repairs == "the sub-uids":
                server.broken_subids()
            since = server.start()
            got = server.inside("--boot-read", "60")
            got.update(server=number, start=start, cloud=cloud, repairs=repairs)
            out["starts"].append(got)
            if step:
                got["console"] = server.console(since)
                break
            if start in (1, starts):
                out["after"].append(server.inside("--boot-after", "first" if start == 1 else "last")
                                    if got["took"] is not None else {})
            if start == starts - 1:
                ran(["docker", "exec", server.name, "rm", BUS_POLICY], 60, f"{server.name} has no policy to remove")
            got["stop_seconds"] = server.stop()
            got["stop_code"] = server.asked("{{.State.ExitCode}}")
            got["console"] = server.console(since)
    return out


def boot_locked(number, part, parts):
    """One server without cloud-init, for each drop-in of the gate that is this part's: neither it nor the rules file
    can be removed, --egress off, the next start, and the gate on again. {"locked": [{"unit", "stayed", "start":
    boot_read's answer}]}"""
    out = {"locked": []}
    with Server(number) as server:
        drop_ins = server.inside("--boot-setup", "no-cloud", "")["drop-ins"]
        for unit in sorted(LOCKED or set(drop_ins) - {"nftables.service"})[part::parts]:
            got = {"unit": unit, **server.inside("--boot-lock", unit)}
            server.stop()
            since = server.start()
            got["start"] = dict(server.inside("--boot-read", "60"), server=number, start=unit, cloud=False)
            got["start"]["console"] = server.console(since)
            got["freed"] = server.inside("--boot-free", unit)
            out["locked"].append(got)
    return out


CIRCLE_WORDS = "ordering cycle|Found dependency on|deleted to break"       # systemd's own


def dropped(start):
    """The units whose job systemd left out to open an ordering circle, in the console or the journal of one start."""
    return re.findall(r"Job (\S+)/\w+ deleted to break ordering cycle", start["console"] + "\n" + start["journal"])


def circle_lines(start):
    """Each line in which systemd speaks of an ordering circle, or of a job that it left out for one, in one start."""
    return [row.strip() for row in (start["console"] + "\n" + start["journal"]).splitlines()
            if re.search(CIRCLE_WORDS, row, re.IGNORECASE)]


@unittest.skipUnless(os.environ.get("FLEET_EGRESS_SYSTEMD") == "1", "set FLEET_EGRESS_SYSTEMD=1 to run it: it builds "
                     "an image and starts a privileged container")
class Boots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not docker():
            raise unittest.SkipTest("Docker does not answer on this machine")
        boot_image()
        try:
            cls.read(boot_servers())
        finally:
            subprocess.run(["docker", "rmi", BOOT_IMAGE], capture_output=True, timeout=120)

    @classmethod
    def read(cls, servers):
        cls.locked = [pair for server in servers for pair in server.get("locked", ())]
        servers = [server for server in servers if "locked" not in server]
        cls.servers = [server for server in servers if not server["step"]]
        cls.starts = [start for server in cls.servers for start in server["starts"]]
        cls.failing = [server for server in servers if server["step"] == "/bin/false"]

    def at(self, start):
        return self.subTest(server=start["server"], start=start["start"], cloud_init=start["cloud"])

    def test_the_starts_have_the_order_of_cloud_init(self):
        """What makes the circle possible, or a start with no circle would prove nothing: sysinit.target waits for
        cloud-init, that for the network, and that for the rules' step. On Ubuntu 26.04 systemd knows only a part of it:
        cloud-init asks for the wait for the network itself, while it runs. A circle there drops no job, and the start
        never ends."""
        found = [start for start in self.starts if start["cloud"]]
        self.assertTrue(found)
        for start in found:
            with self.at(start):
                order, cloud = start["after"], start["cloud unit"]
                self.assertIn(cloud, order["sysinit.target"])
                if cloud == "cloud-init.service":
                    self.assertIn("systemd-networkd-wait-online.service", order[cloud])
                else:
                    self.assertFalse(start["cloud-init skips the wait"])
                    online = start["units"]["systemd-networkd-wait-online.service"]["ActiveEnterTimestampMonotonic"]
                    self.assertTrue(0 < online < start["units"][cloud]["ExecMainExitTimestampMonotonic"], online)
                self.assertIn("systemd-networkd.service", order["systemd-networkd-wait-online.service"])
                self.assertIn("network-pre.target", order["systemd-networkd.service"])
                self.assertIn(RULES_STEP, order["network-pre.target"])
                self.assertIn("ufw.service", order["network-pre.target"])
                for name in STARTERS:
                    self.assertIn(name, order[RULES_STEP])

    def test_the_step_waits_for_nothing_that_waits_for_the_network(self):
        """Read from systemd itself, for each unit that the step comes after, one behind the other."""
        for start in self.starts:
            with self.at(start):
                before = set(start["comes before the step"])
                self.assertLess({"local-fs.target", "systemd-sysctl.service", *STARTERS}, before)
                self.assertEqual(before & {RULES_STEP, "sysinit.target", "basic.target", "network-pre.target",
                                           "systemd-networkd.service", "network.target", "network-online.target",
                                           "dbus.service"}, set())
                self.assertEqual([name for name in before if name.startswith("cloud-")], [])

    def test_no_start_loses_a_job_to_an_ordering_circle(self):
        for start in self.starts:
            with self.at(start):
                self.assertEqual((dropped(start), circle_lines(start)), ([], []))
                self.assertEqual(start["units"]["systemd-networkd.service"]["ActiveState"], "active")
                self.assertEqual(start["units"]["network-pre.target"]["ActiveState"], "active")
                if start["cloud"]:
                    self.assertEqual(start["units"][start["cloud unit"]]["ActiveState"], "active")

    def test_each_start_runs_the_step_and_has_the_five_units_that_start_it(self):
        for start in self.starts:
            with self.at(start):
                step = start["units"][RULES_STEP]
                self.assertGreater(step["ExecMainExitTimestampMonotonic"], 0, "the step did not run")
                self.assertEqual((step["Result"], step["ExecMainStatus"]), ("success", "0"))
                self.assertEqual({name: start["units"][name]["ActiveState"] for name in STARTERS},
                                 dict.fromkeys(STARTERS, "active"))
                self.assertIn("2001", start["agents set"])

    def test_the_table_is_there_before_an_agents_first_process(self):
        """An agent's processes come from its user manager, from cron, or from a unit of root's that runs as it. Each
        saw the table loaded, and the first of each began after the step's end. That is systemd's own order: the first
        two come after the step by its own line, and with cloud-init each of them comes after sysinit.target too. A unit
        of root's on a server without cloud-init has no such order: it can begin before the step's end. New sub-uids
        start the step a second time (a path unit), so its last end is no measure in that start."""
        for start in self.starts:
            with self.at(start):
                order = start["after"]
                self.assertIn(RULES_STEP, order["cron.service"])
                self.assertIn(RULES_STEP, order["systemd-user-sessions.service"])
                self.assertIn("systemd-user-sessions.service", order["user@2001.service"])
                end = start["units"][RULES_STEP]["ExecMainExitTimestampMonotonic"]
                self.assertGreater(end, 0, "the step did not run")
                for kind, name in AGENT_STARTS.items():
                    if start["cloud"] or kind != "a unit":
                        self.assertEqual(start["agent saw"][kind], "1", kind)
                        if start["repairs"] != "the sub-uids":
                            self.assertGreater(start["units"][name]["ExecMainStartTimestampMonotonic"], end, name)

    def test_a_repair_in_the_step_does_not_hold_a_start(self):
        """The step asks the bus for two things: to load a new policy, and, when it gave an agent new sub-uids, to end
        what runs as it and to start its user manager again (through logind). With cloud-init the bus comes after the
        step, so the step waits for neither answer, and the bus has the policy from its first moment."""
        self.assertEqual(sorted(start["repairs"] for start in self.starts if start["repairs"]),
                         ["the policy"] * len(self.servers)
                         + ["the sub-uids"] * sum(server["cloud"] for server in self.servers))
        for start in self.starts:
            with self.at(start):
                step = start["units"][RULES_STEP]
                took = step["ExecMainExitTimestampMonotonic"] - step["ExecMainStartTimestampMonotonic"]
                self.assertTrue(0 < took < 30_000_000, f"the step took {took} microseconds")
                self.assertLess(start["took"], 45)          # one command that waits for its answer has 60 seconds
                if start["cloud"] and start["repairs"] != "the sub-uids":
                    self.assertGreater(start["units"]["dbus.service"]["ExecMainStartTimestampMonotonic"],
                                       step["ExecMainExitTimestampMonotonic"])
                self.assertEqual("has a range of its own now" in start["step says"],
                                 start["repairs"] == "the sub-uids")
                self.assertRegex(start["subuid"], r"(?m)^fleet-alpha:[1-9][0-9]{5,}:65536$")

    def test_no_agent_asks_resolved_after_a_start(self):
        if not all(server["setup"]["acl support"] for server in self.servers):
            self.skipTest("this kernel's /run keeps no ACL")
        for start in self.starts:
            with self.at(start):
                self.assertEqual(start["asks resolved"], {"fleet-alpha": "PermissionError", "third": "an answer"})
                self.assertIn("Access denied", start["agent asks the bus"])

    def test_each_watched_file_starts_the_step_again_after_a_start(self):
        """Also the two whose folder was not there when the machine started: in the first start it is made then, and in
        the last one it was there before the start."""
        for number, server in enumerate(self.servers):
            for turn, after in zip(("first", "last"), server["after"], strict=True):
                files = after.get("files", {})
                self.assertEqual([path for path, got in files.items() if not got["folder was there"]],
                                 ["/etc/fleet-browser/ports", "/etc/founderizer-ports/ports.json"]
                                 if turn == "first" else [])
                self.assertEqual(len(files), 4)
                for path, got in files.items():
                    with self.subTest(server=number, start=turn, file=path):
                        self.assertGreater(got["runs"], 0)
                        self.assertIn(got["wanted"], got["set"])

    def test_the_bus_of_a_running_machine_takes_the_policy_soon_after_the_step(self):
        """There the step asks for the reload and does not wait for it: the bus refuses the agent 2 seconds later at
        the latest."""
        for number, after in ((number, after) for number, server in enumerate(self.servers)
                              for after in server["after"]):
            with self.subTest(server=number):
                bus = after["bus"]
                self.assertTrue(bus["open without the policy"])
                self.assertTrue(bus["the policy is back"])
                self.assertLess(bus["refused after the step's end, in ms"], 2000)

    def test_the_five_units_stop_at_each_shutdown(self):
        for start in self.starts:
            with self.at(start):
                # 130: the kernel's end of a process space whose first process halts. 137 would be Docker's kill
                self.assertIn(start["stop_code"], ("0", "130"))
                self.assertLess(start["stop_seconds"], 60)
                for name in STARTERS:
                    self.assertIn(f"Stopped {name}", start["console"])
                self.assertNotRegex(start["console"], r"(?i)(failed|timed out)[^\n]*fleet-egress")

    def test_a_step_that_fails_holds_no_start(self):
        """With cloud-init the step now stands before the whole start, so its end counts, and not how it went."""
        self.assertTrue(self.failing)
        for start in (start for server in self.failing for start in server["starts"]):
            with self.at(start):
                self.assertEqual((circle_lines(start), start["state"]), ([], "degraded"))
                self.assertEqual(start["failed"].split()[:1], [RULES_STEP])
                self.assertLess(start["took"], 30)
                for name in ("network-pre.target", "systemd-networkd.service", "ssh.socket", "multi-user.target",
                             *STARTERS):
                    self.assertEqual(start["units"][name]["ActiveState"], "active", name)
                self.assertTrue(start["ssh"].startswith("SSH-2.0"), start["ssh"])

    def test_off_with_two_files_that_stay_keeps_no_service_from_the_next_start(self):
        """The rules file and the drop-in of one service cannot be removed (chattr +i). The next start has no table, and
        each service and each of the agent's own ways to begin, as on a server that never had the gate."""
        self.assertTrue(self.locked)
        for pair in self.locked:
            start = pair["start"]
            with self.subTest(locked=pair["unit"]):
                self.assertEqual(pair["stayed"], [True, True])
                self.assertEqual((start["state"], start["failed"], circle_lines(start)), ("running", "", []))
                self.assertEqual({name: start["units"][name]["ActiveState"] for name in KEPT_STARTS},
                                 dict.fromkeys(KEPT_STARTS, "active"))
                self.assertEqual(start["agent saw"], dict.fromkeys(AGENT_STARTS, "none"))
                self.assertEqual(start["tables"], "")

    def test_no_unit_requires_the_step(self):
        for start in self.starts:
            with self.at(start):
                self.assertEqual(start["needs"], "RequiredBy=\nRequisiteOf=\nBoundBy=")


def boot_jobs():
    """What each server is for, the longest work first."""
    return [(boot_locked, 6, 0, 2), (boot_locked, 7, 1, 2), *((boot_server, number, 5) for number in range(4)),
            (boot_server, 4, 5, False), (boot_server, 5, 1, True, "/bin/false")]


def boot_servers():
    """Each server of boot_jobs, a few at once."""
    with concurrent.futures.ThreadPoolExecutor(BOOT_AT_ONCE) as pool:
        return list(pool.map(lambda job: job[0](*job[1:]), boot_jobs()))


def sh(script, timeout=120):
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=timeout)
    return (done.stdout + done.stderr).strip()


def as_user(user, script):
    return sh(f"setpriv --reuid={user} --regid={user} --init-groups -- bash -c {json.dumps(script)}")


def configure(*words):
    text = sh(f"python3 -I /usr/local/lib/fleet-vault/vault.py configure {' '.join(words)}", timeout=600)
    for line in reversed(text.splitlines()):            # its one JSON line; the log's lines are beside it
        try:
            answer = json.loads(line)
        except ValueError:
            continue
        if isinstance(answer, dict):
            return answer
    return {"ok": False, "raw": text[-1500:]}


def inside():
    got = {}
    sh("for i in $(seq 1 60); do systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; "
       "sleep 1; done")
    sh(SERVER_SETUP + """systemctl enable --now systemd-resolved >/dev/null 2>&1 || true
mkdir -p /srv/o && echo 'the page of other' > /srv/o/index.html
""")
    sh("systemd-run --uid=2500 --unit=other-site python3 -m http.server 9000 --bind 127.0.0.1 --directory /srv/o")
    got["acl support"] = sh("touch /run/acl-probe && setfacl -m g:fleet-agents:r /run/acl-probe 2>/dev/null && echo yes "
                            "|| echo no; rm -f /run/acl-probe")
    accept = "cat /proc/sys/net/ipv4/tcp_fwmark_accept"
    got["mark setting"] = [sh(accept)]
    answer = configure("--egress", "on")
    got["mark setting"].append(sh(accept))
    got["configure ok"], got["configure egress"] = answer.get("ok"), answer.get("egress")
    got["configure table"], got["configure answer"] = answer.get("egress_table"), answer
    got["gate active"] = sh("systemctl is-active fleet-egress")
    pid = sh("systemctl show -p MainPID --value fleet-egress")
    got["gate runs"] = sh(f"ps -o args= -p {pid}")
    got["agents set"] = sh("nft list set inet founderizer_egress agents")
    got["path unit"] = sh("systemctl is-active fleet-egress-rules.path fleet-egress-subuid.path "
                          "fleet-egress-browser.path fleet-egress-rules.timer")
    got["what they wait for"] = sh(f"systemctl show -p After --value {' '.join(STARTERS)} {RULES_STEP}")
    got["loaded file"] = sh("cat /run/founderizer-egress-table")
    sh("useradd -m -u 2002 -G fleet-agents fleet-beta; sleep 3")
    got["agents set after a new agent user"] = sh("nft list set inet founderizer_egress agents")
    sh("groupadd docker; usermod -aG docker fleet-alpha; sleep 4")
    got["alpha's groups after docker"] = sh("id -nG fleet-alpha")
    sh("mkdir -p /etc/fleet-browser && printf 'fleet-alpha 9301 5911\\n' > /etc/fleet-browser/ports; sleep 3")
    got["browser set after the ports"] = sh("nft list set inet founderizer_egress browser")
    sh("usermod --add-subuids 700000-700009 fleet-alpha; sleep 3")
    got["subagents after usermod"] = sh("nft list set inet founderizer_egress subagents")
    varlink = "varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname " \
              "'{\"name\":\"localhost\"}'"
    got["alpha varlink"], got["other varlink"] = as_user("fleet-alpha", varlink), as_user("other", varlink)
    got["alpha dbus"] = as_user("fleet-alpha", "busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 "
                                               "org.freedesktop.resolve1.Manager ResolveHostname isit 0 localhost 0 0")
    got["socket acl"] = sh("getfacl -p /run/systemd/resolve/io.systemd.Resolve")
    sh("systemctl restart systemd-resolved; sleep 2")
    got["alpha varlink after a restart"] = as_user("fleet-alpha", varlink)
    got["other varlink after a restart"] = as_user("other", varlink)
    got["alpha reaches a local service"] = as_user("fleet-alpha", "curl -s -m 5 http://127.0.0.1:9000/")
    counts = as_user("fleet", "python3 -c \"import json, socket; s = socket.socket(socket.AF_UNIX); s.connect("
                              "'/run/founderizer-egress/control.sock'); s.sendall(b'{\\\"op\\\": \\\"counts\\\"}\\n'); "
                              "print(s.makefile().readline())\"")
    try:
        got["rows"] = sorted({(r["host"], r["port"]) for r in json.loads(counts)["rows"]})
    except (ValueError, KeyError):
        got["rows"] = counts[-500:]
    state = as_user("fleet", "python3 -c \"import socket; s = socket.socket(socket.AF_UNIX); s.connect("
                             "'/run/founderizer-egress/control.sock'); s.sendall(b'{\\\"op\\\": \\\"status\\\"}\\n'); "
                             "print(s.makefile().readline())\"")
    try:
        got["ways to a caller"] = sorted(json.loads(state)["callers"])
    except (ValueError, KeyError):
        got["ways to a caller"] = state[-500:]
    # a new program: the service user's word starts the hand-over, and systemd takes the new main process
    got["mainpid before"] = sh("systemctl show -p MainPID --value fleet-egress")
    sh("echo '# a new release' >> /usr/local/lib/fleet-vault/vault.py")
    as_user("fleet", "python3 -c \"import socket; s = socket.socket(socket.AF_UNIX); s.connect("
                     "'/run/founderizer-egress/control.sock'); s.sendall(b'{\\\"op\\\": \\\"status\\\"}\\n'); "
                     "s.makefile().readline()\"")
    sh("for i in $(seq 1 60); do [ \"$(systemctl show -p MainPID --value fleet-egress)\" != "
       f"\"{got['mainpid before']}\" ] && break; sleep 0.5; done")
    got["mainpid after"] = sh("systemctl show -p MainPID --value fleet-egress")
    got["restarts after the hand-over"] = sh("systemctl show -p NRestarts --value fleet-egress")
    # a cold start with an installed program that does not start: the launcher's safe copy
    sh("echo 'this is no python' >> /usr/local/lib/fleet-vault/vault.py; systemctl restart fleet-egress; sleep 4")
    pid = sh("systemctl show -p MainPID --value fleet-egress")
    got["gate runs after a cold start"] = sh(f"ps -o args= -p {pid}")
    got["page after a cold start"] = as_user("fleet-alpha", "curl -s -m 5 http://127.0.0.1:9000/")
    # a program that passes its check and ends at once: three ends that nobody asked for, then the safe copy serves
    sh("printf 'import sys\\nsys.exit(0 if \"--check\" in sys.argv else 1)\\n' > /usr/local/lib/fleet-vault/vault.py")
    sh("systemctl restart fleet-egress; sleep 14")
    got["crashes"] = sh("cut -d' ' -f1 /run/founderizer-egress/crashes | sort | uniq -c")
    pid = sh("systemctl show -p MainPID --value fleet-egress")
    got["gate runs after three crashes"] = sh(f"ps -o args= -p {pid}")
    sh("cp /usr/local/lib/founderizer-egress/vault.py /usr/local/lib/fleet-vault/vault.py")
    # the table stays while the gate does not run: a stop, then a start that fails on a port that another program
    # holds
    tables = "nft list tables; cat /run/founderizer-egress-table 2>/dev/null || echo 'no file'"
    sh("systemctl stop fleet-egress")
    got["tables after a stop"] = sh(tables)
    got["alpha after a stop"] = as_user("fleet-alpha", "curl -s -m 5 -o /dev/null -w '%{http_code}' "
                                                       "http://127.0.0.1:9000/")
    sh("systemd-run --unit=squatter python3 -c 'import socket, time; s = socket.socket(); "
       "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", 877)); s.listen(1); "
       "time.sleep(600)'; sleep 1")
    sh("systemctl start fleet-egress; sleep 6")
    got["gate with its port taken"] = sh("systemctl is-active fleet-egress")
    got["tables with its port taken"] = sh(tables)
    got["alpha with no gate"] = as_user("fleet-alpha", "curl -s -m 5 -o /dev/null -w '%{http_code}' "
                                                       "http://127.0.0.1:9000/")
    sh("systemctl stop squatter; sleep 8")
    got["gate after the port is free"] = sh("systemctl is-active fleet-egress")
    got["tables after the port is free"] = sh(tables)
    got["alpha after the port is free"] = as_user("fleet-alpha", "curl -s -m 5 http://127.0.0.1:9000/")
    # nftables.service flushes every table at its restart and its stop: the drop-in loads the gate's table again
    got["nftables drop-in"] = sh("systemctl cat nftables.service | grep -c 'egress-rules --config'")
    for when, verb in (("a restart", "restart"), ("a stop", "stop")):
        sh(f"systemctl {verb} nftables.service; sleep 2")
        got[f"tables after {when} of nftables"] = sh(tables)
    again = configure("--egress", "on")
    got["again state"], got["again changed"] = again.get("state"), again.get("changed")
    got["again answer"] = again
    off = configure("--egress", "off")
    got["off ok"], got["off answer"] = off.get("ok"), off
    got["mark setting"].append(sh(accept))
    got["table after off"] = sh("nft list table inet founderizer_egress 2>/dev/null")
    got["socket acl after off"] = sh("getfacl -p /run/systemd/resolve/io.systemd.Resolve")
    got["gate after off"] = sh("systemctl is-active fleet-egress")
    got["journal"] = sh("journalctl -u fleet-egress -n 15 --no-pager")[-2000:]
    print("RESULT " + json.dumps(got))


# How an agent's processes begin at a start, each with the unit whose first process is the first of that kind
AGENT_STARTS = {"its user manager": "user@2001.service", "cron": "cron.service", "a unit": "agent-own.service"}
# What a start has with the gate or without it
KEPT_STARTS = (*AGENT_STARTS.values(), "atd.service", "user@2500.service", "dbus.service", "systemd-logind.service",
               "systemd-resolved.service", "systemd-networkd.service", "ssh.socket", "multi-user.target")
BUS_ASK = ("busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager "
           "ResolveHostname isit 0 localhost 0 0")
RESOLVED_ASK = """import socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
try:
    s.connect("/run/systemd/resolve/io.systemd.Resolve")
    s.sendall(b'{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"localhost"}}' + bytes(1))
    print("an answer" if s.recv(100) else "an end")
except OSError as e:
    print(type(e).__name__)
"""


def started(seconds=60):
    """Wait for the end of the start, at most so long: systemd's word for it then."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        state = sh("systemctl is-system-running 2>/dev/null")
        if state in ("running", "degraded"):
            break
        time.sleep(0.25)
    return state


def boot_setup(cloud, step):
    """The users, an agent that starts something in each of its three ways, and the gate on. step: a command that the
    rules' step runs from the next start on instead of its own."""
    started()
    # what the agent sees of the table when it starts: the step's own mark, which is gone with /run at each start
    sees = "cat /run/founderizer-egress-table > /home/fleet-alpha/'{0}' || echo none > /home/fleet-alpha/'{0}'"
    text = sh(SERVER_SETUP + f"""
[ {cloud} = cloud ] || touch /etc/cloud/cloud-init.disabled
units=/home/fleet-alpha/.config/systemd/user
mkdir -p $units/default.target.wants /var/lib/systemd/linger
cat > $units/first.service <<'END'
[Service]
Type=oneshot
ExecStart=/bin/sh -c "{sees.format('its user manager')}"
END
ln -s ../first.service $units/default.target.wants/first.service
chown -R fleet-alpha:fleet-alpha /home/fleet-alpha/.config
touch /var/lib/systemd/linger/fleet-alpha /var/lib/systemd/linger/other
useradd -m -u 2600 third
cat > /etc/cron.d/agent <<'END'
@reboot fleet-alpha {sees.format('cron')}
END
cat > /etc/systemd/system/agent-own.service <<'END'
[Service]
Type=oneshot
RemainAfterExit=yes
User=fleet-alpha
ExecStart=/bin/sh -c "{sees.format('a unit')}"
[Install]
WantedBy=multi-user.target
END
systemctl enable agent-own.service
echo all set
""")
    if "all set" not in text.splitlines():
        raise SystemExit("the set-up did not end:\n" + text)
    answer = gate_on()
    if step:
        folder = f"/etc/systemd/system/{RULES_STEP}.d"
        os.makedirs(folder)
        with open(f"{folder}/test.conf", "w", encoding="utf-8") as f:
            f.write(f"[Service]\nExecStart=\nExecStart={step}\n")
    return {"unclosed": answer.get("unclosed"), "systemd": sh("systemctl --version | head -1"),
            "cloud-init": sh("dpkg-query -W -f '${Version}' cloud-init"), "kernel": sh("uname -r"),
            "acl support": sh("touch /run/acl-probe && setfacl -m g:fleet-agents:r /run/acl-probe 2>/dev/null && "
                              "echo yes; rm -f /run/acl-probe") == "yes",
            "drop-ins": [os.path.basename(os.path.dirname(path))[:-2] for path in glob.glob(drop_in("*"))]}


def gate_on():
    answer = configure("--egress", "on")
    if not answer.get("ok"):
        raise SystemExit(f"the root step did not turn the gate on: {answer}")
    return answer


def drop_in(unit):
    return f"/etc/systemd/system/{unit}.d/founderizer-egress.conf"


def boot_lock(unit):
    """Two files that nobody can remove, then the gate off."""
    paths = [RULES_FILE, drop_in(unit)]
    said = sh(f"chattr +i {shlex.join(paths)}")
    answer = configure("--egress", "off")
    return {"chattr": said, "off": answer, "stayed": [os.path.exists(path) for path in paths]}


def boot_free(unit):
    said = sh(f"chattr -i {shlex.join([RULES_FILE, drop_in(unit)])}")
    return {"chattr": said, "on": gate_on().get("changed")}


def shown(names):
    """{unit: its state and the times of its first process, in microseconds of the machine's clock}."""
    numbers = ("ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "ActiveEnterTimestampMonotonic")
    text = sh(f"systemctl show -p Id,LoadState,ActiveState,Result,ExecMainStatus,{','.join(numbers)} "
              + " ".join(names))
    out = {}
    for block in text.split("\n\n"):
        unit = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        out[unit["Id"]] = {key: int(value) if key in numbers else value for key, value in unit.items()}
    return out


def comes_after(names):
    """Each unit that systemd starts one of `names` after. systemctl puts a name with a backslash in quotes."""
    words = sh(f"systemctl show -p After --value -- {shlex.join(sorted(names))}").split()
    return {shlex.split(word)[0] if word.startswith('"') else word for word in words}


def comes_before(name):
    """Each unit that systemd starts `name` after, one behind the other."""
    found, ask = set(), {name}
    while ask:
        ask = comes_after(ask) - found
        found |= ask
    return sorted(found)


def boot_read(seconds):
    """One start, as root reads it at its end, or after so many seconds."""
    got = {"state": started(int(seconds))}
    got["cloud unit"] = next((name for name in ("cloud-init.service", "cloud-init-network.service")
                              if sh(f"systemctl show -p LoadState --value {name}") == "loaded"), "")
    order = [got["cloud unit"], "sysinit.target", "systemd-networkd-wait-online.service", "systemd-networkd.service",
             "network-pre.target", RULES_STEP]
    got["units"] = shown([*filter(None, order), *STARTERS, *KEPT_STARTS, "systemd-user-sessions.service",
                          "local-fs.target", "fleet-egress.service", "console-getty.service"])
    begun = int(sh("systemctl show -p UserspaceTimestampMonotonic --value"))
    done = got["units"]["multi-user.target"]["ActiveEnterTimestampMonotonic"]
    got["took"] = round((done - begun) / 1e6, 2) if done else None
    got["cloud-init skips the wait"] = os.path.exists("/run/cloud-init/.skip-network")
    got["needs"] = sh(f"systemctl show -p RequiredBy -p RequisiteOf -p BoundBy {RULES_STEP}")
    got["after"] = {name: sorted(comes_after([name]))
                    for name in [*filter(None, order), *AGENT_STARTS.values(), "systemd-user-sessions.service"]}
    got["comes before the step"] = comes_before(RULES_STEP)
    got["failed"] = sh("systemctl --failed --plain --no-legend")
    got["step says"] = sh(f"journalctl --no-pager -o cat -u {RULES_STEP}")[-2000:]
    got["tables"] = sh("nft list tables")
    got["agents set"] = sh("nft list set inet founderizer_egress agents")
    got["subuid"] = sh("cat /etc/subuid")
    got["agent asks the bus"] = as_user("fleet-alpha", BUS_ASK)
    # third is no agent at each of these reads: boot_after makes other one in the first start, third one in the last
    got["asks resolved"] = {user: sh(f"setpriv --reuid={user} --regid={user} --init-groups -- python3 -c "
                                     f"{shlex.quote(RESOLVED_ASK)}") for user in ("fleet-alpha", "third")}
    got["ssh"] = sh("timeout 5 bash -c 'head -n 1 < /dev/tcp/10.99.0.2/22'")
    got["agent saw"] = {}
    for kind in AGENT_STARTS:
        path = f"/home/fleet-alpha/{kind}"
        for _ in range(40 if got["state"] in ("running", "degraded") else 1):
            if os.path.exists(path) and os.path.getsize(path):
                break
            time.sleep(0.25)
        got["agent saw"][kind] = sh(f"cat '{path}'; rm -f '{path}'")
    got["journal"] = sh(f"journalctl --no-pager -o cat | grep -iE '{CIRCLE_WORDS}'")
    return got


def boot_after(turn):
    """In one start of a machine: each watched file changes, one at a time, and the step runs again by itself. Then the
    D-Bus policy goes and the step writes it again, on a machine that runs: when the bus refuses the agent. turn:
    "first" or "last", because a server has this twice, and each time the files get something new."""
    user, uid, subids, port, hub_port = {"first": ("other", 2500, "700000-700009", 9501, 8765),
                                         "last": ("third", 2600, "800000-800009", 9502, 8766)}[turn]
    kept = json.dumps({"ports": 1, "hub": "fleet", "git": "fleet", "gate": "other", "hub_port": hub_port})
    def runs():
        return int(sh(f"journalctl -u {RULES_STEP} --no-pager -o cat | grep -c '^Finished'"))

    def settled():
        """The count of runs once the step rests for a second."""
        count, since = runs(), time.monotonic()
        while time.monotonic() - since < 1:
            time.sleep(0.2)
            if runs() != count or sh(f"systemctl is-active {RULES_STEP}") == "activating":
                count, since = runs(), time.monotonic()
        return count
    files = {}
    for path, change, name, wanted in (
            ("/etc/group", f"gpasswd -a {user} fleet-agents", "agents", str(uid)),
            ("/etc/subuid", f"usermod --add-subuids {subids} fleet-alpha", "subagents", subids),
            ("/etc/fleet-browser/ports", f"mkdir -p /etc/fleet-browser && echo 'fleet-alpha step {port}' > "
                                         "/etc/fleet-browser/ports", "step", f"2001 . {port}"),
            ("/etc/founderizer-ports/ports.json", f"mkdir -p /etc/founderizer-ports && echo '{kept}' > "
                                                  "/etc/founderizer-ports/ports.json", "agents", "2001")):
        folder = os.path.isdir(os.path.dirname(path))
        before = settled()
        sh(change)
        until = time.monotonic() + 10
        while runs() == before and time.monotonic() < until:
            time.sleep(0.1)
        files[path] = {"runs": settled() - before, "wanted": wanted, "folder was there": folder,
                       "set": sh(f"nft list set inet founderizer_egress {name}")}
    sh(f"rm {BUS_POLICY}; systemctl reload dbus.service; sleep 1")
    open_first = as_user("fleet-alpha", BUS_ASK)
    asking = f"""import subprocess, time
end = time.monotonic() + 15
while time.monotonic() < end:
    at = time.monotonic()
    done = subprocess.run({BUS_ASK.split()!r}, capture_output=True, text=True)
    if "Access denied" in done.stderr:
        print(at)
        break
"""
    asks = subprocess.Popen(["setpriv", "--reuid=fleet-alpha", "--regid=fleet-alpha", "--init-groups", "--", "python3",
                             "-c", asking], stdout=subprocess.PIPE, text=True)
    time.sleep(0.5)
    sh(f"systemctl start {RULES_STEP}")
    at = asks.communicate(timeout=60)[0].strip()
    step = shown([RULES_STEP])[RULES_STEP]
    bus = {"open without the policy": "Access denied" not in open_first,
           "the policy is back": os.path.exists(BUS_POLICY)}
    if at:
        bus["refused after the step's end, in ms"] = round(
            float(at) * 1000 - step["ExecMainExitTimestampMonotonic"] / 1000)
        bus["the step took, in ms"] = round((step["ExecMainExitTimestampMonotonic"]
                                             - step["ExecMainStartTimestampMonotonic"]) / 1000)
    return {"files": files, "bus": bus}


BOOT_WORDS = {"--boot-setup": boot_setup, "--boot-read": boot_read, "--boot-after": boot_after,
              "--boot-lock": boot_lock, "--boot-free": boot_free}


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        inside()
    elif sys.argv[1:2] and sys.argv[1] in BOOT_WORDS:
        print("RESULT " + json.dumps(BOOT_WORDS[sys.argv[1]](*sys.argv[2:])))
    else:
        unittest.main()
