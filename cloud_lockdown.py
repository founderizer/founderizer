#!/usr/bin/env python3
"""Founderizer Cloud: a cloud server's private network and metadata service closed, and its first boot's user data
gone from cloud-init's copies (cloud hardening wave A1, part b). Root's program, standard library only, run from root's
own clone by `hub.sh --cloud` (cloud_prepare, cloud_finish) and `join.sh --cloud` (firewall, cloud_done).

`install`: one nftables table of its own, `inet founderizer_cloud_lockdown`, beside ufw's rules (a packet passes each
base chain, so ufw can let nothing through that this table drops):

- The metadata service (169.254.169.254) answers root alone: each packet to it from a socket of a user that is not
  root is refused (`meta skuid != 0`), so an agent's user never reads the server's user data, which held the first
  boot's callback token or join code.
- The private network's interface is closed by default, both ways: in, the hub's own port (8765) from the fleet's
  private range on the hub, and nothing on a worker; out, the hub's port at the hub's address alone on a worker, and
  nothing on the hub; DHCP both ways, loopback, and the answers of a connection that was let through. One worker
  never reaches another. The same holds for the server's private address, by address, so an interface that a later
  boot names otherwise is still closed for IPv4. IPv6 on the private interface is dropped both ways before any
  connection's answers are let through, so no IPv6 connection outlives a load of the rules.
- It stays across a restart: the rules in RULES, loaded by a boot unit before the network and before each user's
  services (which require it: no agent's session runs without the rule). A drop-in of nftables.service loads the
  table in the same transaction as each start, reload and stop of that unit, so a load that fails changes nothing
  and fails the unit.

`refresh`: at each start, after the network is up and before any user's services (which require it), the rules on
the interface that holds the private address now: when a boot named it otherwise, they move to it in one transaction,
so IPv6 on it (link-local included) is closed too. The kernel's table is checked each time, and RULES names the new
interface only once that table does, so a load or a check that failed is tried again by the next run. When no
interface holds the address, it changes nothing and fails, and no user's services start.

`scrub`: cloud-init's copies of the user data gone (user-data.txt, user-data.txt.i, cloud-config.txt and obj.pkl of
each instance, and /run/cloud-init's sensitive and combined files), only once the one secret in it is spent: the hub's
first-boot.json holds no callback token (hubsetup.py takes it out after the platform's callback), or the worker's
join.json is gone (join.sh cloud_done). Before then it refuses and changes nothing. A unit runs it again at each start,
after cloud-final, because cloud-init can write its copies again; that run (`--boot`) waits quietly while the secret is
not spent.

The server's role and addresses come from its own settings, never from a word on the command line: the hub's hub.json
or the worker's worker.json, of root's, written by the cloud steps before this one."""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time

CLOUD_ETC = "/etc/founderizer/cloud"
HUB_CONF = CLOUD_ETC + "/hub.json"                  # the hub's settings (hubsetup.py CLOUD_HUB)
WORKER_CONF = CLOUD_ETC + "/worker.json"            # a worker's settings (join.sh CLOUD_WORKER)
FIRST_BOOT = CLOUD_ETC + "/first-boot.json"         # the hub's user data (hubsetup.py CLOUD_FIRST_BOOT)
JOIN = CLOUD_ETC + "/join.json"                     # a worker's user data, with its join code (join.sh CLOUD)
RULES_NEXT = f"{CLOUD_ETC}/lockdown.next.nft"         # refresh's new rules, until the kernel holds them
RULES = CLOUD_ETC + "/lockdown.nft"                 # the table, as the boot unit and nftables.service load it
NFT_CONF = "/etc/nftables.conf"                     # the owner's rules, as Debian's nftables.service loads them
NFT_LOAD = CLOUD_ETC + "/nftables-load.nft"         # nftables.service's start and reload: NFT_CONF and RULES at once
NFT_STOP = CLOUD_ETC + "/nftables-stop.nft"         # nftables.service's stop: a flush and RULES at once
LIB = "/usr/local/lib/founderizer-cloud"
PROGRAM = LIB + "/cloud_lockdown.py"                # this program as `install` put it: what the scrub unit runs
UNITS = "/etc/systemd/system"
SERVICE = "founderizer-cloud-lockdown"              # the boot unit of the table
SCRUB_SERVICE = "founderizer-cloud-scrub"           # the scrub at each start
REFRESH_SERVICE = "founderizer-cloud-lockdown-refresh"  # the private interface found again at each start
REFRESH_TRIES, REFRESH_WAIT = 30, 2                 # how long a start waits for the private address to come up
CLOUD_LIB = "/var/lib/cloud"
CLOUD_RUN = "/run/cloud-init"
INSTANCE_COPIES = ("user-data.txt", "user-data.txt.i", "cloud-config.txt", "obj.pkl")
RUN_COPIES = ("instance-data-sensitive.json", "combined-cloud-config.json")
TABLE = "founderizer_cloud_lockdown"
VERSION = 1
METADATA = "169.254.169.254"
HUB_PORT = 8765                                     # the hub's own port, on the private network only
NFT = "/usr/sbin/nft"
PYTHON = "/usr/bin/python3"
APT_LOCK_WAIT = 600
OWNER = 0
IFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
RFC1918 = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MOST = 65536


class Refused(Exception):
    """A step that cannot be done. Its words say why."""


def run_argv(argv, input=None, timeout=120):
    """(exit code, standard output, standard error) of one command. A command that cannot start is code 1."""
    try:
        done = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout,
                              **({} if input is not None else {"stdin": subprocess.DEVNULL}))
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)
    return done.returncode, done.stdout or "", done.stderr or ""


def private_ip(value, what):
    """One IPv4 address of RFC 1918, in its one written form."""
    try:
        ip = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        ip = None
    if ip is None or str(ip) != value or not any(ip in net for net in RFC1918):
        raise Refused(f"{what} is no private IPv4 address: {value!r}")
    return ip


def private_range(value):
    """The fleet's private range: RFC 1918, from /16 to /28, in its one written form (hubsetup.py cloud_range)."""
    try:
        net = ipaddress.IPv4Network(value) if isinstance(value, str) else None
    except ValueError:
        net = None
    if net is None or str(net) != value or not 16 <= net.prefixlen <= 28 \
            or not any(net.subnet_of(one) for one in RFC1918):
        raise Refused(f"the fleet's private range is an IPv4 range of RFC 1918 from /16 to /28, not {value!r}")
    return net


def read_json(path):
    """The JSON object of a file of root's, or None when there is no file. A link, another owner or a file that others
    can change is refused: these settings say which traffic passes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Refused(f"{path} cannot be read: {e}") from None
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
            raise Refused(f"{path} is not a file of root's that only root can change")
        raw = f.read(MOST + 1)
    try:
        data = json.loads(raw) if len(raw) <= MOST else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise Refused(f"{path} holds no JSON object")
    return data


def settings(root=""):
    """{"role", "own", "hub", "range"} of this server, from its own cloud settings: the hub's hub.json, or a worker's
    worker.json. Exactly one of the two."""
    hub, worker = read_json(root + HUB_CONF), read_json(root + WORKER_CONF)
    if (hub is None) == (worker is None):
        raise Refused(f"this server is a cloud hub ({HUB_CONF}) or a cloud worker ({WORKER_CONF}), and "
                      + ("it has both files" if hub else "it has neither"))
    conf = hub if hub is not None else worker
    if conf.get("cloud_mode") is not True or type(conf.get("v")) is not int or conf["v"] != 1:
        raise Refused("this server's cloud settings are not of a cloud server (cloud_mode, v 1)")
    hub_ip = private_ip(conf.get("hub_private_ip"), "the hub's private address")
    if hub is not None:
        net = private_range(conf.get("private_cidr"))
        if hub_ip not in net or hub_ip in (net.network_address, net.broadcast_address):
            raise Refused(f"the hub's private address {hub_ip} is no host of the fleet's range {net}")
        return {"role": "hub", "own": str(hub_ip), "hub": str(hub_ip), "range": str(net)}
    own = private_ip(conf.get("private_ip"), "this server's private address")
    if own == hub_ip:
        raise Refused("a worker's private address is the hub's")
    return {"role": "worker", "own": str(own), "hub": str(hub_ip), "range": None}


def interface(own, run=run_argv):
    """The one interface that holds this server's private address: each rule of the private network goes there."""
    code, out, err = run(["ip", "-4", "-o", "addr", "show"])
    if code != 0:
        raise Refused(f"the interfaces could not be read: {(err or out).strip()[-200:]}")
    found = set()
    for line in out.splitlines():
        one = re.match(r"\s*[0-9]+:\s+(\S+)\s+inet\s+([0-9.]+)/", line)
        if one and one.group(2) == own:
            found.add(one.group(1).split("@", 1)[0])
    if len(found) != 1 or not IFACE.fullmatch(next(iter(found))):
        raise Refused(f"no one interface holds this server's private address {own}"
                      + (f" ({', '.join(sorted(found))})" if found else ""))
    return found.pop()


def rules_text(conf, iface):
    """The whole table, as one nft transaction that replaces the table of before. Every value is checked here again:
    nothing reaches the text that is not an address, a range or an interface's name."""
    if not IFACE.fullmatch(iface or ""):
        raise Refused(f"{iface!r} is no name of a network interface")
    hub = str(private_ip(conf["hub"], "the hub's private address"))
    own = str(private_ip(conf["own"], "this server's private address"))
    if conf["role"] == "hub":
        net = private_range(conf["range"])
        let_in = [f'iifname "{iface}" ip saddr {net} tcp dport {HUB_PORT} accept',
                  f'iifname "{iface}" counter drop',
                  f"ip daddr {own} ip saddr {net} tcp dport {HUB_PORT} accept"]
        let_out = [f'oifname "{iface}" counter drop']
    elif conf["role"] == "worker":
        let_in = [f'iifname "{iface}" counter drop']
        let_out = [f'oifname "{iface}" ip daddr {hub} tcp dport {HUB_PORT} accept',
                   f'oifname "{iface}" counter drop',
                   f"ip saddr {own} ip daddr {hub} tcp dport {HUB_PORT} accept"]
    else:
        raise Refused(f"no role {conf['role']!r}")
    # The interface's rules close it for each family and address; the address's rules close the private address
    # whatever its interface is called on a later boot (a renamed interface fails closed, not open).
    rule = "\n        ".join
    chains = (f"    chain input {{\n"
              f"        type filter hook input priority filter - 10; policy accept;\n"
              f"        " + rule(['iifname "lo" accept', f'iifname "{iface}" meta nfproto ipv6 counter drop',
                                  "ct state established,related accept",
                                  "udp sport 67 udp dport 68 accept", *let_in,
                                  f"ip daddr {own} counter drop"]) + "\n"
              f"    }}\n"
              f"    chain output {{\n"
              f"        type filter hook output priority filter - 10; policy accept;\n"
              f"        " + rule([f"ip daddr {METADATA} meta skuid != 0 counter reject", 'oifname "lo" accept',
                                  f'oifname "{iface}" meta nfproto ipv6 counter drop',
                                  "ct state established,related accept", "udp sport 68 udp dport 67 accept",
                                  *let_out, f"ip saddr {own} counter drop"]) + "\n"
              f"    }}\n")
    # The table's comment names these very rules: holds() takes no other table (a version before, or the rules of
    # another interface) for them.
    digest = hashlib.sha256(chains.encode()).hexdigest()[:16]
    return (f"table inet {TABLE}\n"
            f"delete table inet {TABLE}\n"
            f"table inet {TABLE} {{\n"
            f'    comment "{marker(VERSION, digest)}"\n'
            + chains + "}\n")


def marker(version, digest):
    return f"founderizer-cloud-lockdown {version} {digest}"


BOOT_UNIT = f"""# Founderizer Cloud: the private network and the metadata service closed (cloud_lockdown.py). Root's:
# `cloud_lockdown.py install` writes it. Each user's services require it.
[Unit]
Description=Founderizer Cloud: the private network and the metadata service closed, before the network
DefaultDependencies=no
Wants=network-pre.target
After=local-fs.target
Before=network-pre.target systemd-user-sessions.service shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={NFT} -f {RULES}

[Install]
WantedBy=sysinit.target
"""

USER_DROPIN = f"""# Founderizer Cloud: no user's services (an agent's session included) start without the rule
# that closes the metadata service to them, or before the rules name this start's private interface
# (cloud_lockdown.py). Root's: `cloud_lockdown.py install` writes it.
[Unit]
Requires={SERVICE}.service {REFRESH_SERVICE}.service
After={SERVICE}.service {REFRESH_SERVICE}.service
"""

REFRESH_UNIT = f"""# Founderizer Cloud: the rules moved to the interface that holds the private address at this start
# (cloud_lockdown.py), before any user's services, which require it. Root's: `cloud_lockdown.py install` writes it.
[Unit]
Description=Founderizer Cloud: the private network closed on this start's private interface
Wants=network-online.target
After=network-online.target
After={SERVICE}.service
Before=systemd-user-sessions.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=5min
ExecStart={PYTHON} -I {PROGRAM} refresh

[Install]
WantedBy=multi-user.target
"""

NFT_LOAD_TEXT = f"""# Founderizer Cloud: what nftables.service loads at its start and reload (cloud_lockdown.py): the owner's
# rules and the table, in one transaction, so a load either holds both or changes nothing.
include "{NFT_CONF}"
include "{RULES}"
"""

NFT_STOP_TEXT = f"""# Founderizer Cloud: what nftables.service loads at its stop (cloud_lockdown.py): every rule goes, and the
# table stays, in one transaction.
flush ruleset
include "{RULES}"
"""

NFT_DROPIN = f"""# Founderizer Cloud: this unit's start, reload and stop each hold the table of cloud_lockdown.py in their
# own transaction, and a failed load fails the unit. Root's: `cloud_lockdown.py install` writes it.
[Service]
ExecStart=
ExecStart={NFT} -f {NFT_LOAD}
ExecReload=
ExecReload={NFT} -f {NFT_LOAD}
ExecStop=
ExecStop={NFT} -f {NFT_STOP}
"""

SCRUB_UNIT = f"""# Founderizer Cloud: cloud-init's copies of the user data gone again at each start (cloud_lockdown.py),
# and again after a run that failed. Root's: `cloud_lockdown.py install` writes it.
[Unit]
Description=Founderizer Cloud: the first boot's user data gone from cloud-init's copies
After=cloud-final.service
StartLimitIntervalSec=1h
StartLimitBurst=20

[Service]
Type=oneshot
ExecStart={PYTHON} -I {PROGRAM} scrub --boot
Restart=on-failure
RestartSec=30s

[Install]
WantedBy=multi-user.target
"""


def files(rules, program):
    """{path: (bytes, mode)} of each file of `install`."""
    return {
        RULES: (rules.encode(), 0o644),
        NFT_LOAD: (NFT_LOAD_TEXT.encode(), 0o644),
        NFT_STOP: (NFT_STOP_TEXT.encode(), 0o644),
        PROGRAM: (program, 0o644),
        f"{UNITS}/{SERVICE}.service": (BOOT_UNIT.encode(), 0o644),
        f"{UNITS}/user@.service.d/{SERVICE}.conf": (USER_DROPIN.encode(), 0o644),
        f"{UNITS}/nftables.service.d/{SERVICE}.conf": (NFT_DROPIN.encode(), 0o644),
        f"{UNITS}/{SCRUB_SERVICE}.service": (SCRUB_UNIT.encode(), 0o644),
        f"{UNITS}/{REFRESH_SERVICE}.service": (REFRESH_UNIT.encode(), 0o644),
    }


def put(path, data, mode):
    """Write a file of root's whole: a new file beside it, then a rename. Each missing folder is made root's, 755, and
    a folder that another user can change is refused."""
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o755, exist_ok=True)
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
        raise Refused(f"{folder} is not a folder of root's that only root can change, so {path} is not written there")
    temp = f"{path}.new-{os.getpid()}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if os.geteuid() == 0:
                os.fchown(f.fileno(), OWNER, OWNER)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


def install(root="", run=run_argv, program=None):
    """The table now and at each start, and the scrub unit. Safe to run again. Returns the role."""
    conf = settings(root)
    iface = interface(conf["own"], run)
    rules = rules_text(conf, iface)
    if not os.path.exists(root + NFT):
        code, _out, err = run(["sh", "-c", f"DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout="
                                           f"{APT_LOCK_WAIT} install -y -q --no-install-recommends nftables "
                                           f"</dev/null >/dev/null"], timeout=APT_LOCK_WAIT + 120)
        if code != 0:
            raise Refused(f"this server has no {NFT}, and the package nftables did not install: {err.strip()[-200:]}")
    if program is None:
        with open(os.path.abspath(__file__), "rb") as f:
            program = f.read()
    for path, (data, mode) in files(rules, program).items():
        put(root + path, data, mode)
    for argv in (["systemctl", "daemon-reload"],
                 ["systemctl", "enable", f"{SERVICE}.service", f"{REFRESH_SERVICE}.service",
                  f"{SCRUB_SERVICE}.service"],
                 [NFT, "-f", RULES]):
        code, out, err = run(argv)
        if code != 0:
            raise Refused(f"{' '.join(argv)} did not end: {(err or out).strip()[-300:]}")
    if not holds(run, rules):
        raise Refused(f"the table {TABLE} is not in the kernel after its load")
    what = (f"the hub's port {HUB_PORT} from {conf['range']}" if conf["role"] == "hub"
            else f"only the hub's port {HUB_PORT} at {conf['hub']} out")
    print(f"the private network on {iface} is closed but for {what}; the metadata service answers root alone; "
          f"both hold at each start")
    return conf["role"]


def refresh(root="", run=run_argv, sleep=time.sleep):
    """At each start: the rules on the interface that holds the private address now. Waits for the address to come
    up; when no interface holds it, it writes and loads nothing and refuses. Returns the interface."""
    conf = settings(root)
    for n in range(REFRESH_TRIES):
        try:
            iface = interface(conf["own"], run)
            break
        except Refused:
            if n == REFRESH_TRIES - 1:
                raise
            sleep(REFRESH_WAIT)
    rules = rules_text(conf, iface)
    try:
        with open(root + RULES, encoding="utf-8") as f:
            same = f.read() == rules
    except FileNotFoundError:
        same = False
    if same and holds(run, rules):
        print(f"the private network's rules are on {iface} already")
        return iface
    # The kernel first, the file after: a load or a check that fails leaves the file as it was, so the next run
    # loads again, and a file that matches never stands in for the kernel's table.
    put(root + RULES_NEXT, rules.encode(), 0o644)
    try:
        code, out, err = run([NFT, "-f", RULES_NEXT])
        if code != 0:
            raise Refused(f"the rules for {iface} did not load: {(err or out).strip()[-300:]}")
        if not holds(run, rules):
            raise Refused(f"the table {TABLE} in the kernel does not name {iface} after its load")
        os.replace(root + RULES_NEXT, root + RULES)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(root + RULES_NEXT)
    print(f"the private network's rules moved to {iface}")
    return iface


def holds(run, rules):
    """True when the kernel's table is the one of `rules`: its comment, which names the digest of these very chains,
    is the table's (nft keeps a comment as it was written), and it closes the metadata service."""
    want = re.search(r'comment "(founderizer-cloud-lockdown [^"]+)"', rules).group(1)
    code, out, _err = run([NFT, "list", "table", "inet", TABLE])
    return code == 0 and f'comment "{want}"' in out and "meta skuid != 0" in out


def spent(conf_role, root=""):
    """True once the one secret of this server's user data is spent: the hub's first-boot.json is there and has no
    callback token (hubsetup.py keeps it so after the platform's callback; a missing one says nothing of the callback),
    or the worker's join.json is gone."""
    if conf_role == "hub":
        data = read_json(root + FIRST_BOOT)
        return data is not None and "callback_token" not in data
    return not os.path.lexists(root + JOIN)


def scrub(root="", boot=False):
    """cloud-init's copies of the user data gone, once its secret is spent. Returns the paths it removed."""
    conf = settings(root)
    if not spent(conf["role"], root):
        what = ("first-boot.json is missing or still holds the callback token" if conf["role"] == "hub"
                else "join.json is still there")
        if boot:
            print(f"cloud-init's copies stay until the first boot ends: {what}")
            return []
        raise Refused(f"cloud-init's copies are not removed yet: {what}, so the first boot has not ended")
    removed = []
    instances = root + CLOUD_LIB + "/instances"
    try:
        ids = sorted(os.listdir(instances))
    except FileNotFoundError:
        ids = []
    places = [os.path.join(instances, one) for one in ids]
    copies = [os.path.join(place, name) for place in places
              if stat.S_ISDIR(os.lstat(place).st_mode) for name in INSTANCE_COPIES]
    copies += [os.path.join(root + CLOUD_RUN, name) for name in RUN_COPIES]
    for path in copies:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(info.st_mode):
            raise Refused(f"{path} is a folder, not cloud-init's copy")
        try:
            os.unlink(path)                 # a link goes as a link: nothing it points at is touched
        except OSError as e:                # the scrub unit runs it again (Restart=on-failure)
            raise Refused(f"{path[len(root):]} could not be removed: {e.strerror or e}") from None
        removed.append(path[len(root):])
    print(f"cloud-init's copies of the user data are gone ({len(removed)} files)" if removed
          else "cloud-init holds no copy of the user data")
    return removed


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cloud_lockdown.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("install", help="the table now and at each start, and the scrub unit")
    sub.add_parser("refresh", help="at each start: the rules on the interface that holds the private address now")
    one = sub.add_parser("scrub", help="cloud-init's copies of the user data gone, once its secret is spent")
    one.add_argument("--boot", action="store_true", help="the run at each start: wait quietly while not spent")
    words = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("cloud_lockdown.py: run it as root", file=sys.stderr)
        return 2
    try:
        if words.command == "install":
            install()
        elif words.command == "refresh":
            refresh()
        else:
            scrub(boot=words.boot)
    except Refused as e:
        print(f"cloud_lockdown.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
