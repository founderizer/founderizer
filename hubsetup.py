#!/usr/bin/env python3
"""The Python half of the Founderizer hub installer (hub.sh): the first team.json, the owner claim and the end checks.
Standard library only, and it reads no credential of a model provider.

    python3 hubsetup.py template --address IP [--port N] [--timezone Z] [--owner IP] [--manager-name NAME]
                                                    print the first team.json; write nothing
    python3 hubsetup.py repository --tree PATH --bare PATH --kit PATH
                                                    this hub's own repository: the bare one that every machine of the
                                                    fleet fetches from, and the hub's checkout on the configuration ref
    python3 hubsetup.py claim --address IP --out PATH [--port N] [--timezone Z] [--wait S] [--reclaim] [--commit]
                              [--manager-later] [--manager-name NAME] [--shared] [--db PATH]
                                                    the owner claim, then write team.json, and commit it on the ref;
                                                    --manager-later: the app gives the manager a server of its own;
                                                    --manager-name: the manager's own name, `manager` without it;
                                                    --shared: one server for all, so this server takes agents;
                                                    --reclaim: a new owner for a hub that has one; a hub that runs
                                                    is stopped for the time of the claim and started again
    python3 hubsetup.py runtime --runtime claude|codex
                                                    install the runtime of an agent of this machine, so that the owner
                                                    can sign in to their own account from the app (it signs in to
                                                    nothing itself); a hub whose manager gets a server of its own
                                                    has no agent, so hub.sh runs it for none there
    python3 hubsetup.py agent-users --team PATH --machine NAME [--check]
                                                    one OS user for each agent of this machine, so that no agent's
                                                    user can read another agent's home
    python3 hubsetup.py agent-helper [--user NAME] [--repo URL] [--check]
                                                    the two root commands this machine's service user may run, and
                                                    the one sudoers file that says so
    python3 hubsetup.py vault --hub URL [--kit PATH] [--check]
                                                    this machine's vault broker: its own user keeps the store's key
                                                    and the handover key, so no agent of the machine can read either
    python3 hubsetup.py firewall [--check] [--cloud-hub CIDR | --cloud-worker IP [--private-ip IP]]
                                 [--private-iface NAME]
                                                    as root: incoming traffic over the private network only, SSH
                                                    included, and no public SSH rule of an earlier installer; on a
                                                    Founderizer Cloud server, no SSH at all and no Tailscale
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-first-boot [--payload PATH] [--hub-user fleet]
            [--listen IP] [--skip-hub-health | --no-callback]
                                                    as root on a new Founderizer Cloud hub: every root step, from the
                                                    provisioner's user data (the owner's signed statement, the first
                                                    owner device's CSR), and the certificates to the platform once
                                                    the hub answers on its socket; --no-callback: the root steps alone,
                                                    before the hub is installed (hub.sh --cloud)
    python3 hubsetup.py cloud-hub-info              as root on a cloud hub (hub.sh --cloud): hub.json's private
                                                    address, fleet id and name, as address=, fleet= and name= lines
    python3 hubsetup.py cloud-team --out PATH [--port 8765] [--runtime claude|codex] [--timezone Z]
                                   [--manager-name NAME] [--shape-step two|each] [--commit]
                                                    as the hub's user on a cloud hub (hub.sh --cloud): its first
                                                    team.json, with the owner by certificate and no claim; a cloud
                                                    team.json of this hub that is there stays as it is
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-gate-update [--setup-lock-fd N]
                                                    as root on a cloud hub, root's maintenance's own step: the gate's
                                                    program and unit from root's clone, rendered by that clone,
                                                    after the worker CA and the gate's copy of it
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-reclaim --csr-pem FILE --owner-p256-pub FILE
            --owner-key-sha256 HEX [--revoke-tbs HEX,...]
                                                    as root on a cloud hub, by its operator: a new owner, with the
                                                    hub stopped for it, and every certificate before it revoked, as
                                                    the fleet's reclaim_policy allows (delayed_7d: pending 7 days)
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-recovery --statement FILE --signature B64 [...]
                                                    as root on a cloud hub: a signed recovery statement of the owner
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-renew-cert
                                                    as root on a cloud hub (its daily timer): the gate's server
                                                    certificate, renewed at two thirds of its life
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-maintain
                                                    as root on a cloud hub (its maintenance timer): root's clone, the
                                                    central vault and the gate take the hub's signed release
    python3 /usr/local/lib/founderizer-kit/hubsetup.py cloud-ssh-off
                                                    as root on a cloud worker (join.sh --cloud): no sshd, and root's
                                                    password locked
    python3 hubsetup.py harden [--user NAME] [--check]
                                                    as root: SSH takes keys only with no X11 forwarding, npm takes no
                                                    package version newer than seven days, Tailscale updates itself,
                                                    and the memory gets a swap file and one limit for all users'
                                                    processes together
    python3 hubsetup.py ports [--hub-user fleet] [--check]
                                                    as root on the hub's Linux server: only the hub's user and root
                                                    answer on 8765 and 9418, and only the connect gate's user and root
                                                    on 127.0.0.1:8767, from the start of the server on (ports.py);
                                                    --check changes nothing and says whether that holds
    python3 hubsetup.py check --address IP [--port N] [--kit PATH] [--no-selftest]
                                                    the end checks on this machine: selftest.py and GET /health;
                                                    --no-selftest for a caller that runs verify next
    python3 hubsetup.py fleet-id [--db PATH] [--fleet ID]
                                                    this fleet's own id in the hub's key store, made once; --fleet: the
                                                    id that the fleet has already (a cloud hub's, from hub.json)
    python3 hubsetup.py hub-server --team PATH --repo URL [--db PATH]
                                                    as the hub's user, from the server service's own clone, and only
                                                    on a hub whose own server takes agents: that server's server
                                                    service, with its key's SHA-256 in the hub's records
    python3 hubsetup.py kit-clone [--hub-user fleet] [--source URL] [--first]
                                                    as root on the hub's machine: root's own clone of the published
                                                    repository at /usr/local/lib/founderizer-kit, at the revision of
                                                    the hub's signed release.json and never older; a clone stays where
                                                    it is while the hub has taken no release; --first is hub.sh's own
                                                    word, in the run that makes the hub: the first clone, at the commit
                                                    of the installer's tree; safe to run again
    python3 /usr/local/lib/founderizer-kit/hubsetup.py central-vault --owner-key KEY [--keep-owner]
            [--add-owner-key KEY | --remove-owner-key KEY] [--hub-user fleet] [--fleet ID]
                                                    as root on the hub's machine, from that clone only: the central
                                                    vault, its own user and service, which the hub's user can ask and
                                                    neither read nor replace; kit-clone and a second run of it are how
                                                    it is updated; a run keeps the vault's owner keys when its own key
                                                    is one of them, and adds or removes one key with its form
    python3 /usr/local/lib/founderizer-kit/hubsetup.py connect on|off [--hub-user fleet]
                                                    as root on the hub's Linux machine, from that clone only: the gate
                                                    of the remote MCP address, its own user and service, and Tailscale
                                                    Funnel on port 443 to it; off undoes the Funnel and the service

Why the claim exists. The owner is a Tailscale address and a key that the owner's computer made (hub.py
`owner_allowed`), so a hub with the wrong `addresses.owner` serves the owner's pages to the wrong machine, and one
with none serves them to nobody. The installer therefore proves the address before it finishes, with the same one-time
code that join.sh uses, the other way round: this machine makes the code, the owner's Mac sends it back, and the
address of that call is the owner. The same call carries the SHA-256 of that computer's key (OWNER_KEY_HEADER), which
the claim keeps beside the hub's records (keep_owner_key): a VM or a container on the owner's computer leaves through
that computer's address, and it has no key.

The claim listener holds the hub's own address and port, so the Tailscale access rules for port 8765 are proved
before the hub exists. It keeps only the code's SHA-256, never writes the code anywhere, takes one code once, and
stops as soon as it has the address. The script it serves at GET /claim then waits for the hub itself on the same
port and prints the address to paste in Founderizer, so the final check is made from the owner's own machine.

A second claim (`--reclaim`: the owner's Mac is lost, or it has a new address) finds a hub that runs, and that hub
holds the address and port. So the claim stops the hub's own service for its time and starts it again in every case
(HubPause). The hub reads team.json at that start: from then on it serves the owner's pages to the new address and
refuses the one from before.

This program never signs in to Claude, Codex or Grok, never reads or writes a provider credential, and never makes
a vault entry. The customer signs in to their own account in their own session; `"vault": "none"` in the template
says that the manager holds no credential of ours.
"""
import argparse
import base64
import collections
import contextlib
import datetime
import errno
import fcntl
import fnmatch
import glob
import hashlib
import inspect
import ipaddress
import http.server
import json
import os
import pathlib
import platform
import pwd
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zoneinfo

# One copy of this file in a process: hub.py imports this module at its end, and while this file runs as a program
# (`python3 hubsetup.py ...`, where it is `__main__`) that import gets it under this name, as hub.py does for itself.
_running = sys.modules.get(__name__)
if _running is not None and vars(_running) is globals():
    sys.modules.setdefault("hubsetup", _running)
# Root runs this program as `python3 -I <root's own clone>/hubsetup.py` (maintain_central_vault, a cloud hub's first
# boot and its renewal timer), and -I takes the program's own folder out of sys.path: its next lines would then import
# no hub.py. That folder is the one -I took out, never the working folder or a user's site.
if __name__ == "__main__" and os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cloud_recovery  # noqa: E402
import hub  # noqa: E402
import lifecycle  # noqa: E402
import onboard  # noqa: E402
import releases  # noqa: E402
import vault  # noqa: E402   the owner keys' own check (owner_key, OWNER_KEYS), as the vault makes it at its start

KIT = os.path.dirname(os.path.abspath(__file__))
CODE_LENGTH = 12                # hub.LINK_ALPHABET: 12 characters, 60 bits, as a join code
CLAIM_TRIES = hub.JOIN_TRIES    # wrong codes from one address; then the claim refuses that address
CLAIM_LIFE = hub.JOIN_LIFE      # seconds the claim waits for the owner's Mac
HUB_SERVICE = "fleet-hub.service"   # the hub, as `fleet.py service hub` installs it: a user service of the hub's user
PORT_TRIES = 20                 # readings of the hub's port, a second apart, after a claim stopped the hub's service
BACK_TRIES = 60                 # readings of GET /health, a second apart, after a claim started that service again
START_TRIES = 120               # readings of GET /health, a second apart, after the install started that service (first_health)
KEY_TRIES = 120                 # readings of the hub's agent keys before a hub server's own service starts (hub_server)
KEY_WAIT = 1                    # seconds between two of those readings
CLAIM_ENDS = ("SIGHUP", "SIGTERM")  # what ends a claim from outside: a terminal that closed, and a kill
# The manager's start policy, as team.json has it on the pilot hub, and a worker's or a lead's for the first one of a
# fleet, where the hub has no other worker to copy from (hub.py `server_agent_entry`). Both are that runtime's own
# entry of the runtime table (lifecycle.RUNTIMES "manager_access" and "first_worker"), so the installer writes the
# same start the hub would. The runtime signs in by itself, in the owner's own session: no argument of either form
# carries a key, and the installer sets none.
STARTS = {name: e["manager_access"]["start"] for name, e in lifecycle.RUNTIMES.items() if e["manager_access"]}
WORKER_STARTS = {name: e["first_worker"] for name, e in lifecycle.RUNTIMES.items() if e["first_worker"]}
FIRST_COMMIT = "The first team.json of this hub: one manager, and the owner's own Mac"
# The name of a new hub's manager when its installer is given none, as each hub had it until 14 November 2026. The
# published repository carries the manager's profile under this name (publish.py SEEDED), and `manager_profile` gives
# a manager with another name that file under its own.
MANAGER = "manager"
# Names that a new hub's manager cannot have, because the fleet uses each one itself on a server, as fleet-<name>:
# the hub's own two lists (hub.FLEET_OWN_NAMES and hub.FLEET_OWN_STARTS, which say what each name is), by which
# the hub also refuses the name of an agent that the owner adds or renames. hub.sh has the same names in its check,
# and a test holds that check to these lists.
FLEET_OWN_NAMES = hub.FLEET_OWN_NAMES
FLEET_OWN_STARTS = hub.FLEET_OWN_STARTS
OWNER_COMMIT = "The owner of this hub is another Mac: a second owner claim, made on the hub's own server"
# One OS user for each agent (PRODUCT.md P2), in this one place: both installers call the command that uses it, so
# no second copy of the name can drift from it. The agent's name comes from the hub's own pattern.
AGENT_USER = "fleet-%s"
DB_PATH = os.path.join("~", ".fleet", "pilot.db")   # the hub's own records, where hub.py --db keeps them
# The key of the owner's computer (hub.py, owner feature owner_key). The computer makes the key and sends its SHA-256
# in this header of its claim, beside the code; the claim's answer says in the second header that the SHA-256 is kept.
OWNER_KEY_HEADER = "X-Fleet-Owner-Key-Sha256"
OWNER_KEY_KEPT = "X-Fleet-Owner-Key"
USER_LIMIT = 32                                     # the longest user name this system makes (useradd)
AGENT_GROUP = "fleet-agents"                        # every agent user of this machine, and nobody else
VAULT_USER = "fleet-vault"                          # the broker's own user: the only one that reads the store's key
VAULT_LIB = "/usr/local/lib/fleet-vault"            # the broker program, root-owned and outside every checkout
VAULT_CONF_DIR = "/etc/fleet-vault"
VAULT_CONF = VAULT_CONF_DIR + "/vault.json"         # no secret in it, and root with mode 644: see vault_install()
VAULT_STATE = "/var/lib/fleet-vault"                # the store, its key and the handover key: the vault user alone
VAULT_UNIT = "/etc/systemd/system/fleet-vault.service"
VAULT_SOCKET = "/run/fleet-vault/vault.sock"
VAULT_SETTLE = 3                                    # seconds before the service is read: see vault_install()
VAULT_SOURCE = VAULT_LIB + "/source.git"            # root's own bare clone of the ref: see vault_program_script()
# The key swap (VAULT.md): the proxy that puts an API key into a request to the key's own site, as a second service of
# the same program with a user of its own. That user is not in RESERVED_USERS on purpose: a name there changes the
# bytes of the root helper fleet-agent-user, and no agent's user has this name anyway (each one begins with fleet-).
SWAP_USER = "founderizer-swap"
SWAP_SERVICE = "fleet-vault-swap"
SWAP_UNIT = "/etc/systemd/system/fleet-vault-swap.service"
SWAP_STATE = "/var/lib/fleet-vault-swap"
SWAP_PORT = 876                                     # below 1024: no user without the right can listen on it
SWAP_LOW_PORTS = "/proc/sys/net/ipv4/ip_unprivileged_port_start"
ROOT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"   # a root command's own PATH
SHARED_LOCKS = "/var/lib/fleet-shared"              # root's 0755 folder of locks that every agent user of a machine shares
HEAVY_JOB_LOCK = "heavy-job.lock"                   # `flock -w <secs> /var/lib/fleet-shared/heavy-job.lock <cmd>`: one heavy job
HELPER = "/usr/local/sbin/fleet-agent-user"         # one of the two root commands the server service may run
VAULT_UPDATE = "/usr/local/sbin/fleet-vault-program"    # the other: the broker's program, and nothing else
SUDOERS = "/etc/sudoers.d/fleet-agents"             # what that service may do, and nothing more
EXPORT_OK = "git-daemon-export-ok"                  # git daemon serves a repository only when this file is in it
# The central vault's own user: no login, no shell, no home. Not a fleet-* name, because the hub's user can put any
# fleet-* user into the agents' group (fleet-agent-user), and this user must be one that it cannot move (DevOps plan V2).
CENTRAL_USER = "founderizer-vault"
CENTRAL_SERVICE = "fleet-vault-central"
CENTRAL_LIB = "/usr/local/lib/fleet-vault-central"  # its program, root-owned 644, outside every checkout
CENTRAL_CONF_DIR = "/etc/fleet-vault-central"
CENTRAL_CONF = CENTRAL_CONF_DIR + "/vault.json"     # root with mode 644, and no secret in it
# The central vault's copy of the PUBLIC half of the owner's offline recovery key (cloud_recovery Level 2), root's 644:
# {"v": 1, "fleet", "recovery_sign_p256_pub"}. A file of its own, so a vault.py that takes only its own keys in
# vault.json (vault.CENTRAL_KEYS) starts as before. Never a private key or a passphrase.
CENTRAL_RECOVERY_SIGN = CENTRAL_CONF_DIR + "/recovery-sign.json"
# The anchor of root's recovery record (cloud_recovery.anchored), root's 644 in the central vault's folder, apart from
# the record: the SHA-256 of the record's text and of its text before, so a lost, edited or restored record stops
CENTRAL_RECOVERY_ANCHOR = CENTRAL_CONF_DIR + "/recovery-anchor.json"
# The record's text that a write in progress puts in place (cloud_recovery_write), root's 600 beside the anchor, until
# the anchor names it as committed: a write that stops half way is finished from it (cloud_recovery.unfinished).
CENTRAL_RECOVERY_STAGED = CENTRAL_CONF_DIR + "/recovery-staged.json"
CENTRAL_STATE = "/var/lib/fleet-vault-central"      # its key, the store's key, the store and the pins: its user alone
CENTRAL_UNIT = "/etc/systemd/system/fleet-vault-central.service"
# root's: one run of central-vault at a time, from its read of the configuration to its write (vault.configure_lock)
CENTRAL_LOCK = "/run/fleet-vault-central-install.lock"
# DevOps plan 0.3: what the vault program checks a release with, root-owned beside the broker's program and put there
# by the root step of a machine (agent_helper) and never by a release, and the floor of the releases it took.
RELEASE_CHECK = VAULT_LIB + "/releases.py"          # this checkout's releases.py, the one check of a release
RELEASE_KEYS = VAULT_LIB + "/release-key.pub"       # the release keys that this machine pinned
EARLY_KEYS = VAULT_LIB + "/early-key.pub"           # and the early ones: a fleet that takes releases early took one
VAULT_FLOOR = VAULT_LIB + "/release-floor"          # the newest release whose vault.py the broker took (first_floor)
HOST_PARTS = "/etc/ops-root"                        # ETC of host/ops-root: a server with the door's parts
VAULT_LOCK = "/run/fleet-vault-program"             # vault.PROGRAM_LOCK: the folder of the program's lock
RESERVED_USERS = (VAULT_USER, CENTRAL_USER)         # this machine's own users, which never become an agent's
# The check itself, run by root as python3 -I -S with the root-owned copy first on its path: the revision of a
# release.json that a pinned key of either file signed, and nothing for one that is held or that no such key signed.
VAULT_CHECK = vault.PROGRAM_CHECK                  # its text is the vault program's own, as hubsetup writes it
FLEET_ID = re.compile(r"[0-9a-f]{16}")              # hub.fleet_id(): sixteen lowercase hex characters
# Root's own clone of the published repository on the hub's machine, at the revision of a signed release (kit_clone).
# The owner's app runs central-vault as root from here and from nowhere else, so it never runs a program that the
# hub's user can change, or a path that the hub names (DevOps plan V2).
ROOT_KIT = "/usr/local/lib/founderizer-kit"
# one-server's own lock: two Macs that run the step at once on one hub's server (each confirmation gives root's step
# again until the service is there) would each make a key of the service, and the hub would keep one. Root's own file
# in /run, a folder that only root writes (as CENTRAL_LOCK and the vault's configure_lock): never /run/lock or /tmp,
# where another user of the server could make the file first and block the step
ONE_SERVER_LOCK = "/run/founderizer-one-server.lock"
# kit-clone's own lock (R22): root's maintenance timer (maintain_central_vault) and a Mac's root step each move root's
# own clone, and MACHINE_REPAIR says never to move it under a run that uses it; a second run stops at once, and changes
# nothing
KIT_CLONE_LOCK = "/run/founderizer-kit-clone.lock"
RELEASE_FILE = "release.json"                       # the signed manifest of the release a checkout runs (plan 0.1)
# The gate of the remote MCP address (connected apps, `connect on|off`): its own user, which cannot read the hub's or
# the vault's folders, its root-owned program, the folder of the hub's socket, and its service. Not a fleet-* name,
# for the reason of CENTRAL_USER.
CONNECT_USER = "founderizer-connect"
CONNECT_SERVICE = "founderizer-connect"
CONNECT_LIB = "/usr/local/lib/founderizer-connect"  # gate.py, root-owned 644, outside every checkout
CONNECT_STATE = "/var/lib/founderizer-connect"      # hub.sock: the hub's user, group founderizer-connect, 2750
CONNECT_UNIT = "/etc/systemd/system/founderizer-connect.service"
CONNECT_TARGET = "http://127.0.0.1:8767"            # gate.LISTEN and gate.PORT: the one target that Funnel publishes
CONNECT_HTTPS = 443                                 # the public port of the address
CONNECT_SETTLE = 2                                  # seconds before the gate's service is read after its start
# The review poster of founderizer-source (plan T-12848, D4; `review-poster on|off`): review_poster.py and the review
# App's key under a user of their own, which neither the hub's user nor an agent's can read or become. Not a fleet-*
# name, for the reason of CENTRAL_USER. The hub's half holds the user's name and the folder of its verdict socket
# (hub/tasks.py), and this program takes both from there, so that the two halves never name two.
REVIEW_USER = hub.REVIEW_USER
REVIEW_VERDICTS = hub.REVIEW_SOCKET_DIR             # hub.sock: the hub's user, group founderizer-review, 2750
REVIEW_STATE = "/var/lib/founderizer-review"        # the poster's own folder, 700: the key, the App's id, its clone
REVIEW_KEY = REVIEW_STATE + "/github-review-app.pem"    # the review App's private key: the poster's user, 400
REVIEW_APP = REVIEW_STATE + "/app-id"               # the App's id, a number and no secret: the poster's user, 400
REVIEW_LIB = "/usr/local/lib/founderizer-review"    # the poster's program, root-owned 644, outside every checkout
REVIEW_PROGRAMS = ("review_poster.py", "shiprebuild.py")    # the program and the one neighbour that it imports
REVIEW_SERVICE = "founderizer-review-poster"
REVIEW_UNIT = "/etc/systemd/system/founderizer-review-poster.service"
REVIEW_MADE = "/etc/founderizer-review-made"        # root's record that `review-poster on` made the parts: `off` asks it
REVIEW_MADE_AS = ("root:root:644:regular empty file", "root:root:644:regular file")     # as `stat` names it
REVIEW_LOCK = "/run/founderizer-review-poster.lock"  # one `review-poster on` or `off` at a time (one_run)
REVIEW_BUSY = "review-poster on or off runs on this machine already: try again when it has ended. Nothing was changed."
REVIEW_SETTLE = 2                                   # seconds before the poster's service is read after its start
REVIEW_KEY_MOST = 16384                             # bytes of a key on standard input at most
REVIEW_PEM = re.compile(rb"-----BEGIN (RSA |)PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END \1PRIVATE KEY-----\n")
# The names of the hub's own checkout in its user's home, as hub.sh gives them: founderizer on a new hub, fleet-pilot
# on each hub made before that name. hub.sh holds the same two, and test_hub_install holds them equal.
HUB_CHECKOUTS = ("founderizer", "fleet-pilot")
PRIVATE = re.compile(r"100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.(?:[0-9]{1,3})\.(?:[0-9]{1,3})$")


class Stop(Exception):
    """Something the installer must say and then stop for."""


def say(text):
    print("Founderizer: " + text, flush=True)


def address(value, what):
    """An IPv4 address in plain dotted form, as team.json keeps one."""
    parts = str(value).split(".")
    if len(parts) != 4 or not all(re.fullmatch(r"0|[1-9][0-9]{0,2}", p) and int(p) < 256 for p in parts):
        raise Stop(f"{what} must be an IPv4 address, not {value!r}.")
    return str(value)


def machine_timezone():
    """The server's own time zone when it names one that Python knows, else UTC."""
    for path in ("/etc/timezone",):
        try:
            with open(path, encoding="utf-8") as f:
                name = f.read().strip()
        except OSError:
            continue
        try:
            zoneinfo.ZoneInfo(name)
            return name
        except (ValueError, zoneinfo.ZoneInfoNotFoundError, OSError):
            continue
    link = "/etc/localtime"
    if os.path.islink(link):
        name = os.path.realpath(link).split("/zoneinfo/")[-1]
        try:
            zoneinfo.ZoneInfo(name)
            return name
        except (ValueError, zoneinfo.ZoneInfoNotFoundError, OSError):
            pass
    return "UTC"


def manager_name(name=None):
    """The name of a new hub's manager: the one that the installer was given, which is the owner's own choice, or
    `manager` when it was given none. It is one name by the hub's own rule for an agent's name (hub.AGENT_NAME, and
    not `owner` or `hub`), it is no name that the fleet uses itself on a server (FLEET_OWN_NAMES, FLEET_OWN_STARTS),
    and it is short enough for its OS user `fleet-<name>`. The hub lets nobody rename a manager that has a server
    (hub.rename_agent: only a manager with no server yet takes a new name), so a name that fails stops the install:
    hub.sh checks it before its first step, and the claim checks it here before it makes a code."""
    if name is None:
        return MANAGER
    if not isinstance(name, str) or not hub.AGENT_NAME.fullmatch(name) or name in hub.RESERVED_AGENT_NAMES \
            or name in FLEET_OWN_NAMES or name.startswith(FLEET_OWN_STARTS):
        raise Stop(f"{name!r} is not a name that the manager can have: a name has 2 to {USER_LIMIT - len(AGENT_USER % '')} "
                   f"characters a-z 0-9 -, starts with a letter, and is none of the names that the fleet uses itself "
                   f"({', '.join((*hub.RESERVED_AGENT_NAMES, *FLEET_OWN_NAMES))}, and each name that starts with "
                   f"{' or '.join(FLEET_OWN_STARTS)}).")
    if len(AGENT_USER % name) > USER_LIMIT:
        raise Stop(f"the manager's name {name!r} is too long: its OS user {AGENT_USER % name!r} has more than the "
                   f"{USER_LIMIT} characters that this system allows. Give a name of at most "
                   f"{USER_LIMIT - len(AGENT_USER % '')} characters.")
    return name


def shape_step(step=None, shared=False):
    """The step of the fleet's servers that a new hub keeps (hub.shape_view, owner feature fleet_shape): the one that
    the installer was given (hub.sh's FLEET_SHAPE_STEP, which the owner's app sends from its slider), `one` for one
    server for all, or None when it was given none. One server for all is the step `one` and no other, so the two
    words must agree: a pair that does not stops the install, as a manager's name that it cannot have does."""
    if step is not None and step not in hub.SHAPE_STEPS:
        raise Stop(f"{step!r} is no step of the fleet's servers: it is {', '.join(hub.SHAPE_STEPS[:-1])} or "
                   f"{hub.SHAPE_STEPS[-1]}.")
    if shared and step not in (None, "one"):
        raise Stop(f"one server for all is the step one of the fleet's servers, not {step}: give --shared, or "
                   f"--shape-step {step}, not both.")
    if step == "one" and not shared:
        raise Stop("the step one of the fleet's servers is one server for all: give --shared with it.")
    return "one" if shared else step


def template(hub_ip, port=8765, timezone=None, owner=None, runtime="claude", ssh_user="fleet", ssh_port=22,
             placed=True, manager=None, shared=False, shape=None):
    """The first team.json of a new hub: one manager, this machine's address, and the owner's Mac when the claim has
    proved it. Nothing here holds a credential: `"vault": "none"` says that the manager has no vault access, because
    its runtime is the customer's own subscription, signed in by the customer.

    `manager` is the manager's own name (manager_name): the agent's key in "agents", and with it its profile's file,
    its OS user, its checkout and its service. The hub finds the manager by its role, never by that name.

    `shared` (`claim --shared`; hub.sh's FLEET_HUB_SERVER=shared): the owner chose one server for all, so the hub's
    own server takes agents (`"hub": {"shared": true}`, hub.hub_shared). The file then names that server as a joined
    server is named (`servers`: Linux, with `ssh_user`, which hub.sh gives as the user of the hub's services), because
    its own server service installs each agent that the owner adds there (hub_server). It does not go with
    `placed=False`: that manager is on no server.

    `shape` (`claim --shape-step`; hub.sh's FLEET_SHAPE_STEP): the step of the fleet's servers that the owner chose
    in the first run, which the file keeps as `"shape": {"step"}` (shape_step). One server for all keeps `one`.

    `placed=False` (`claim --manager-later`; hub.sh's FLEET_MANAGER_SERVER=later, which Founderizer 0.1.112 and later
    set): the manager has no server yet (`"placed": false`, hub.unplaced), so no agent runs on the hub's server, and
    its own setup page in the app gives it a server of its own, then its provider and its sign-in. Its `machine` names
    this machine only so that the hub finds an address for it, and `runtime` is the provider that page offers first.
    Without it the manager runs beside the hub, as it always did: an app from before has no page that gives the manager
    a server, and a new hub clones the newest release, which reaches it before the app that /download gives does."""
    if runtime not in STARTS:
        raise Stop(f"the manager runs {' or '.join(sorted(STARTS))}, not {runtime!r}.")
    try:
        zoneinfo.ZoneInfo(timezone or "UTC")
    except (ValueError, zoneinfo.ZoneInfoNotFoundError, OSError):
        raise Stop(f"{timezone!r} is not a time zone that this machine knows.") from None
    addresses = {"hub": address(hub_ip, "the hub's address")}
    if owner is not None:
        addresses["owner"] = address(owner, "the owner's address")
    name = manager_name(manager)
    step = shape_step(shape, shared)
    if shared and not placed:
        raise Stop("one server for all puts the manager on the hub's server, so it does not go with a manager that "
                   "has no server yet: give --shared or --manager-later, not both.")
    manager = {"role": "manager", "machine": "hub", "runtime": runtime, "can": ["shell", "web"], "vault": "none",
               "start": STARTS[runtime]}
    if not placed:
        manager["placed"] = False
    team = {
        "hub": {"machine": "hub", "port": int(port)},
        "goals": {"sweep_minutes": 15, "review_hour": 9, "timezone": timezone or "UTC"},
        "addresses": addresses,
        "access": {"hub": {"ssh_user": ssh_user, "ssh_port": int(ssh_port)}},
        "agents": {name: manager},
    }
    if shared:
        team["hub"]["shared"] = True
        team["servers"] = {"hub": {"kind": "linux", "user": ssh_user}}
    if step:
        team["shape"] = {"step": step}
    return team


def install_runtime(runtime):
    """An agent's runtime, from the vendor's own installer at the version Founderizer pins, into ~/.local/bin. It
    installs the program and nothing else: no sign-in, no key, no token. The owner signs in to their own account
    afterwards, from the app (UI-API.md, "Sign a machine in"), and only they can.

    Grok is refused here: the fleet downloads Grok Build at its pin on the agent's own server, and it runs on the
    owner's xAI key, with no sign-in."""
    if runtime == "grok":
        raise Stop("This installer installs no Grok: the fleet downloads Grok on the agent's server, and it runs on "
                   "your xAI key.")
    if runtime not in STARTS:
        raise Stop(f"the manager runs claude or codex, not {runtime!r}.")
    here = lifecycle.exe(runtime)
    if here:
        say(f"{runtime} is installed on this machine ({here}).")
        return here
    pin, label = onboard.RUNTIME_PINS[runtime], lifecycle.RUNTIMES[runtime]["label"]
    # An installer that could not reach the internet runs again by itself (onboard.NETWORK_RETRIES). Its own words
    # go to this install's log, and the line that stops the install says what failed in plain words (T-35).
    for again in range(onboard.NETWORK_RETRIES + 1):
        say(f"installing {runtime} {pin} from its own installer, into ~/.local/bin"
            + (f" (again: {again} of {onboard.NETWORK_RETRIES})." if again else "."))
        done = subprocess.run(["sh", "-c", 'mkdir -p "$HOME/.local/bin" && ' + onboard.runtime_install(runtime, pin)],
                              capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL)
        here = lifecycle.exe(runtime)
        if done.returncode == 0 and here:
            break
        offline = onboard.network_failure(f"{done.stderr}\n{done.stdout}")
        say(f"{runtime} did not install{', a network error' if offline else ''}: "
            f"{(done.stderr or done.stdout or '').strip()[-300:]}")
        if not offline or again == onboard.NETWORK_RETRIES:
            raise Stop(f"{label} did not install: this server could not reach the internet." if offline else
                       f"{label} did not install.")
        time.sleep(onboard.NETWORK_WAIT)
    if runtime == "claude":         # its updates follow the stable channel, as on every other Founderizer machine
        subprocess.run([sys.executable, "-c", onboard.CLAUDE_CHANNEL, here], capture_output=True, text=True, timeout=120)
    say(f"{runtime} is installed ({here}). Nobody is signed in to it: that is the owner's own step, in the app.")
    return here


def agent_user(agent, conf=None):
    """The OS user that belongs to one agent: `fleet-<agent>`, or the user it keeps after a rename (its team.json
    entry's "user", owner feature agent_rename). Its home is where that agent's own runtime credential, vault token
    and session files go, and no other agent's user can open it."""
    if not hub.AGENT_NAME.fullmatch(str(agent or "")):
        raise Stop(f"{agent!r} is no agent name this fleet can give a user of its own.")
    kept = (conf or {}).get("user")
    if isinstance(kept, str) and hub.AGENT_OS_USER.fullmatch(kept):
        return kept
    user = AGENT_USER % agent
    if len(user) > USER_LIMIT:
        raise Stop(f"the agent {agent!r} needs the OS user {user!r}, which is longer than the {USER_LIMIT} characters "
                   f"this system allows. Rename the agent in the app, then run this line again.")
    return user


def agents_of(team, machine):
    """The agents that team.json gives this machine, in the order their users are made. An agent the owner has
    turned off keeps its user: the owner turns it on again from the app, and no install runs in between. A manager
    with no server yet is on no machine (hub.unplaced), so such a hub makes no user, runtime or service for it."""
    return sorted(name for name, conf in ((team or {}).get("agents") or {}).items()
                  if isinstance(conf, dict) and conf.get("machine") == machine and conf.get("placed") is not False)


def user_reading(user):
    """The shell that reads one agent's user, so that a second run of the installer changes nothing."""
    return ("id -u %(u)s >/dev/null 2>&1 && echo exists=yes || echo exists=no\n"
            "passwd -S %(u)s 2>/dev/null | awk '{print \"locked=\"$2}'\n"
            "id -nG %(u)s 2>/dev/null | tr ' ' '\\n' | grep -qxE 'sudo|admin|wheel' && echo sudo=yes || echo sudo=no\n"
            # systemd's own record of lingering is the file; loginctl can only answer for a user it still holds.
            "echo linger=$([ -e /var/lib/systemd/linger/%(u)s ] && echo yes || "
            "loginctl show-user %(u)s -p Linger --value 2>/dev/null || echo unknown)\n"
            "echo mode=$(stat -c %%a /home/%(u)s 2>/dev/null || echo none)\n"
            "echo owner=$(stat -c %%U /home/%(u)s 2>/dev/null || echo none)\n"
            # the group the machine's service user may become, so that it can install and read this agent
            "id -nG %(u)s 2>/dev/null | tr ' ' '\\n' | grep -qx %(g)s && echo group=yes || echo group=no\n"
            # its sub-ids hold no ID of this machine and no other user's (vault.subid_files_repaired, check)
            "echo subids=$(/usr/bin/python3 -I -c %(subid_py)s %(u)s %(g)s check 2>/dev/null || echo unknown)") % {
                "u": user, "g": AGENT_GROUP, "subid_py": shlex.quote(_SUBID_REPAIR_PY)}


# The repair of one agent user's sub-ids, as root on its machine (user_script, user_reading): the vault's own
# functions, from their source, so the install, the reading and the egress step's heal share one rule: each file read
# whole under shadow-utils' lock, the old and the new range of an agent that moves in root's record and in the egress
# table before the files change, and the processes of an agent that lost a range ended, its user manager started
# again (vault.subid_files_repaired). A third argument `check` writes nothing and prints yes when nothing would change,
# else no; a file that it cannot read ends it with no word, which the reading takes as `unknown`. A third argument
# `made` says that useradd made the user in this run: its own pick of sub-ids is then checked as a new range is.
_SUBID_REPAIR_PY = ("import fcntl,json,os,re,signal,subprocess,sys,time\n"
                    + "".join(inspect.getsource(part) for part in (
                        vault.subid_repaired, vault.subid_ranges, vault.subid_boot, vault.subid_held,
                        vault.subid_lines, vault.subid_write, vault.subid_shadow_lock, vault.subid_ns_owner,
                        vault.subid_scan, vault.subid_run, vault.subid_table_add, vault.subid_end, vault.subid_move,
                        vault.subid_files_repaired))
                    + "check=sys.argv[3:]==['check']\n"
                      "changed=subid_files_repaired(sys.argv[1],sys.argv[2],check=check,made=sys.argv[3:]==['made'])\n"
                      "check and print('no' if changed else 'yes')\n")


def repair_subids(user, subuid_path="/etc/subuid", subgid_path="/etc/subgid", passwd_path="/etc/passwd",
                  group_path="/etc/group", group=AGENT_GROUP, **more):
    """Ensure `user` and every `fleet-*` agent in `subuid_path` / `subgid_path` have strictly disjoint
    [100000 + k*65536, 100000 + (k+1)*65536) ranges with zero overlap against `/etc/passwd` or other subid ranges, a
    line by UID being its user's (vault.subid_files_repaired, with `more` of its own arguments). The files that
    changed."""
    return vault.subid_files_repaired(user, group, **{
        "subuid": subuid_path, "subgid": subgid_path, "passwd": passwd_path, "groups": group_path, "lock": None,
        "table_lock": None, "record": os.path.join(os.path.dirname(subuid_path), ".fleet-subid-retired"), **more})


def user_script(user):
    """The shell that makes one agent's user, each line safe to run again: a locked password, no sudo, its services
    kept after logout, disjoint non-overlapping /etc/subuid and /etc/subgid ranges, and a home of mode 700."""
    return (  # DevOps plan 0.3: any user of this machine outside the agents, and the vault's own, stay as they are
            "if id -u %(u)s >/dev/null 2>&1 && ! id -nG %(u)s | tr ' ' '\\n' | grep -qx %(g)s; then"
            " echo \"fleet: %(u)s is an OS user of this machine and no agent's, so it stays as it is\" >&2; exit 3; fi\n"
            "case %(u)s in %(reserved)s) echo \"fleet: %(u)s is a user of this machine's vault, never an agent's\" >&2;"
            " exit 3;; esac\n"
            # useradd's own sub-ids are its pick, the lowest free gap, which can be a range that root's record still
            # holds for another agent: `made` has the repair below check them as a new range (vault.subid_repaired).
            # No `-K SUB_UID_COUNT=0`: shadow 4.8.1 (Ubuntu 22.04) then fails to make the user at all.
            "made=; id -u %(u)s >/dev/null 2>&1 || { useradd --create-home --shell /bin/bash --user-group %(u)s;"
            " made=made; }\n"
            "passwd -l %(u)s >/dev/null\n"
            "groupadd -f %(g)s\n"
            "usermod -aG %(g)s %(u)s\n"
            "if [ -w /etc/subuid ] || [ -w /etc/subgid ]; then\n"
            "  /usr/bin/python3 -I -c %(subid_py)s %(u)s %(g)s $made\n"
            "fi\n"
            "chown %(u)s:%(u)s /home/%(u)s\n"
            "chmod 700 /home/%(u)s\n"
            "for g in sudo admin wheel; do gpasswd -d %(u)s $g >/dev/null 2>&1 || true; done\n"
            "loginctl enable-linger %(u)s 2>/dev/null || echo \"fleet: no lingering for %(u)s\"") % {
                "u": user, "g": AGENT_GROUP, "reserved": "|".join(RESERVED_USERS),
                "subid_py": shlex.quote(_SUBID_REPAIR_PY)}


def remove_script(user):
    """The shell that takes one agent's user away with its home (owner feature agent_remove), each line safe to run
    again: a user that is not there is gone already, and one outside the agents' group, or one of the vault's, stays
    as it is. Its lingering, its sessions and its processes end first, because userdel refuses a user that still runs a
    process; then the user, its group and its home go."""
    return ('id -u %(u)s >/dev/null 2>&1 || { echo "fleet-agent-user: %(u)s is not there"; exit 0; }\n'
            "if ! id -nG %(u)s | tr ' ' '\\n' | grep -qx %(g)s; then"
            " echo \"fleet: %(u)s is an OS user of this machine and no agent's, so it stays as it is\" >&2; exit 3; fi\n"
            "case %(u)s in %(reserved)s) echo \"fleet: %(u)s is a user of this machine's vault, never an agent's\" >&2;"
            " exit 3;; esac\n"
            "loginctl disable-linger %(u)s 2>/dev/null || true\n"
            "loginctl terminate-user %(u)s 2>/dev/null || true\n"
            "pkill -KILL -u %(u)s 2>/dev/null || true\n"
            "for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -u %(u)s >/dev/null 2>&1 || break; sleep 1; done\n"
            "crontab -r -u %(u)s 2>/dev/null || true\n"
            "userdel -r %(u)s 2>/dev/null || true\n"
            'if id -u %(u)s >/dev/null 2>&1; then echo "fleet-agent-user: %(u)s could not be removed" >&2; exit 4; fi\n'
            # Its two browser ports and their three rules of the fleet's table go too (build plan 04, D11), after the
            # user, so that the owner's Mac, which reads the users again under the same lock before it writes them,
            # never writes them back; and a user made later with its uid takes none of them. Each line of it ends
            # well, so that nothing of it stops a removal.
            "if [ -f %(ports)s ]; then\n"
            # the lock is the owner's Mac's, of mode 640: opened to read only, and never made here
            "  [ -r %(lock)s ] && command exec 9<%(lock)s && flock -w 60 9 || true\n"
            '  if l=$(grep "^%(u)s " %(ports)s 2>/dev/null) && set -- $l && [ "$#" = 3 ]; then\n'
            '    { grep -v "^%(u)s " %(ports)s; [ $? -le 1 ]; } > %(ports)s.fleet-new && chmod 644 %(ports)s.fleet-new'
            " && mv -f %(ports)s.fleet-new %(ports)s || rm -f %(ports)s.fleet-new\n"
            "    if [ -f %(table)s ]; then\n"
            '      { grep -v -F -e "tcp dport $2 meta" -e "tcp dport $3 meta" -e "tcp sport { $2, $3 } meta"'
            ' -e "tcp dport { $2, $3 } accept" %(table)s;'
            " [ $? -le 1 ]; } > %(table)s.fleet-new && chmod 644 %(table)s.fleet-new && mv -f %(table)s.fleet-new"
            " %(table)s && systemctl try-reload-or-restart fleet-browser-ports.service >/dev/null 2>&1"
            " || rm -f %(table)s.fleet-new\n"
            "    fi\n"
            "  fi\n"
            "  command exec 9<&- || true\n"
            "fi\n"
            "rm -rf -- /home/%(u)s") % {"u": user, "g": AGENT_GROUP, "reserved": "|".join(RESERVED_USERS),
                                        "ports": lifecycle.BROWSER_PARTS["ports"],
                                        "table": lifecycle.BROWSER_PARTS["table"], "lock": lifecycle.BROWSER_PORTS_LOCK}


def _shell(script, timeout=120):
    done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)
    return done.returncode, (done.stdout or "").strip(), (done.stderr or "").strip()


def kv(text):
    """key=value lines as a dict, as the readings of this installer print them."""
    out = {}
    for line in (text or "").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip()
    return out


def agent_users(team, machine, check=False, run=None):
    """One OS user for each agent of this machine, so that one agent's home is not readable by another's user.

    Today a machine runs every agent as the one user of its services, so each agent can read every other agent's
    runtime credential and vault token (README.md, "the vault token"). This makes the user that each agent's own
    files belong to: `fleet-<agent>`, with a locked password (nobody logs in as it), no sudo, lingering on, and a
    home of mode 700 that belongs to it alone.

    The agent's session runs as this user (PRODUCT.md, "What the move to per-agent users decided"): its checkout,
    its runtime, that runtime's credential and its systemd user service are all in this home. The user is also in
    the group `fleet-agents`, which `agent_helper` lets the machine's service user become, because that service
    installs an agent the owner adds later and `fleet.py verify` reads one. Safe to run again: a user that is as
    required is left exactly as it is.

    Returns the list of (agent, user, "made"|"there"|"would make")."""
    run = run or _shell
    agents = agents_of(team, machine)
    if not agents:
        say(f"team.json gives the machine {machine} no agent yet, so there is no user to make. Each agent gets its "
            f"own when it is added.")
        return []
    users = {}                  # one OS user for each agent: two agents of one user could each act as the other
    for agent in agents:
        user = agent_user(agent, team["agents"][agent])
        if user in users:
            raise Stop(f"the agents {users[user]} and {agent} would share the OS user {user} on {machine}: each agent "
                       f"needs a user of its own")
        users[user] = agent
    done, new = [], []
    for agent in agents:
        user = agent_user(agent, team["agents"][agent])
        before = kv(run(user_reading(user))[1])
        if (before.get("exists") == "yes" and before.get("locked") == "L" and before.get("sudo") == "no"
                and before.get("mode") == "700" and before.get("owner") == user
                and before.get("group") == "yes" and before.get("subids") == "yes"):
            say(f"{user} is the user of the agent {agent} already: locked password, no sudo, its own home")
            done.append((agent, user, "there"))
            continue
        if check:
            say(f"  would make the user {user} for the agent {agent}: locked password, no sudo, lingering on, and "
                f"the home /home/{user} of mode 700 that belongs to it")
            done.append((agent, user, "would make"))
            continue
        code, out, err = run(user_script(user))
        if before.get("exists") != "yes":
            new.append(user)
        after = kv(run(user_reading(user))[1])
        if code != 0 or after.get("exists") != "yes":
            raise Stop(f"the user {user} of the agent {agent} could not be made: {(err or out).strip()[-300:]}")
        # subids: a positive yes of the check after the repair, never `unknown` (a file that it could not read)
        bad = [f"{what} is {after.get(what)!r}" for what, want in (("locked", "L"), ("sudo", "no"),
                                                                   ("mode", "700"), ("owner", user),
                                                                   ("group", "yes"), ("subids", "yes"))
               if after.get(what) != want]
        if bad:
            raise Stop(f"the user {user} of the agent {agent} is not as Founderizer needs it: {', '.join(bad)}")
        say(f"{user} is the user of the agent {agent}: locked password, no sudo, and the home /home/{user} that only "
            f"it can open")
        if after.get("linger") != "yes":
            say(f"  {user} has no lingering on this machine, so its own services would not survive a reboot; "
                f"nothing of {agent} runs as it yet")
        done.append((agent, user, "made"))
    if new:
        agents_apart_new(new, run)
    return done


def agents_apart_new(new, run):
    """Each agent user that agent_users just made, kept apart (agents_apart) from its first real start: lingering
    started its manager before the drop-ins were there, and nothing of the agent runs as it yet, so agents_apart starts
    that idle manager again, with its own /proc, umask and temporary folder. Root's command fleet-agent-user
    (helper_script, whose bytes devops pins) does not take the step: root's next maintenance (maintain_machine) does.
    Fails closed: a user of the join that is not kept apart stops the join."""
    code, out, err = run("/usr/bin/python3 -I -c " + shlex.quote(_APART_PY) + " " + " ".join(new))
    said = (out or "").strip().removeprefix("fleet: ")
    if code != 0:
        raise Stop(f"the users {', '.join(new)} could not be kept apart from the other agents: "
                   f"{(err or said).strip()[-300:] or 'no words'}")
    say(said)


def browser_runtime_script():
    """Install the browser commands from the exact release that the local broker verified. The browser user that
    browser-setup makes (ports.browser_account: `fleet-browser-<agent>`, or `fbr-<agent>` past 32 bytes) then gets
    the sub-id repair of an agent user (_SUBID_REPAIR_PY, as user_script runs it): useradd's own pick of its sub-ids,
    the lowest free gap, can be a range that root's record still holds for another agent this boot, so `made` has
    that pick checked as a new range in the run that made the user. The copy holds every module that its fleet.py
    imports at its start: the browser's units and browser-control run that fleet.py (`python3 -Es`, its folder first on
    the path), so a module that the list leaves out stops each of them at import (R18's runner_io, until 3 December
    2026). A release before R18 has no runner_io.py, and its fleet.py imports none; a release before the move of the
    MCP address rules (4 December 2026) has no remote_mcp.py, and its lifecycle.py imports none. So the copy takes each
    of the two only where the release's tree has it (`git ls-tree`, whose read error stops the install). The copy's
    `.files` names its list: a folder of another list (an earlier helper's, which a root step had not yet replaced
    when the floor moved) is made again, never kept because it is there. Only a root step writes this helper (the join
    line, the Mac's or the PC's browser step, the door's fleet-helper form), never a release, and the server records
    the install of an older helper's copy as a success: a helper from before the move copies no remote_mcp.py, and
    lifecycle.py's guarded import lets that copy start with no address rules, which fail closed at each use."""
    return r"""PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
u=${1#*=}
x=${u#fleet-}
b=fleet-browser-$x
[ "${#b}" -le 32 ] || b=fbr-$x
# root's lock (ports.install_lock); the wait ends before the hub's call of this helper does (120 s, server.py)
mkdir -p /run/fleet-browser-guard
chmod 0700 /run/fleet-browser-guard
exec 8>>/run/fleet-browser-guard/install.lock
chmod 0600 /run/fleet-browser-guard/install.lock
flock -w 90 -x 8 || { echo "fleet-agent-user: another browser install or removal held the install lock for 90 s: nothing was changed" >&2; exit 75; }
if [ "${1%%=*}" = --remove-browser ]; then
  admin=/usr/local/lib/fleet-vault/browser-ports.py
  [ -f "$admin" ] || admin=/usr/local/lib/fleet-browser/ports.py
  exec /usr/bin/python3 -I "$admin" browser-remove "$u"
fi
grep -qxE "^$u 93[0-9]{2} 59[1-9][0-9]$" /etc/fleet-browser/ports || exit 4
base=/usr/local/lib/fleet-browser-releases
lib=/usr/local/lib/fleet-browser
rev=$(cat /usr/local/lib/fleet-vault/release-floor)
printf '%s' "$rev" | grep -qxE '[0-9a-f]{40,64}' || exit 4
files="fleet.py threads.py usage.py acp_programs.py runner_io.py lifecycle.py remote_mcp.py desktop.py onboard.py ports.py"
install -d -m 755 "$base"
if [ "$(cat "$base/$rev/.files" 2>/dev/null || :)" != "$files" ]; then
  tmp=$(mktemp -d "$base/.install-XXXXXX")
  trap 'rm -rf -- "$tmp" "$tmp.old"' EXIT
  has_runner_io=$(env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
    git -C /usr/local/lib/fleet-vault/source.git ls-tree --name-only "$rev" -- runner_io.py)
  has_remote_mcp=$(env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
    git -C /usr/local/lib/fleet-vault/source.git ls-tree --name-only "$rev" -- remote_mcp.py)
  for f in $files; do
    if [ "$f" = runner_io.py ] && [ -z "$has_runner_io" ]; then
      continue
    fi
    if [ "$f" = remote_mcp.py ] && [ -z "$has_remote_mcp" ]; then
      continue
    fi
    env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
      git -C /usr/local/lib/fleet-vault/source.git cat-file blob "$rev:$f" > "$tmp/$f"
    test -s "$tmp/$f"
    chmod 644 "$tmp/$f"
  done
  printf '{"agents":{},"hub":""}\n' > "$tmp/team.json"
  printf '%s\n' "$files" > "$tmp/.files"
  chmod 644 "$tmp/team.json" "$tmp/.files"
  chmod 755 "$tmp"
  [ ! -e "$base/$rev" ] || mv -T "$base/$rev" "$tmp.old"
  mv -T "$tmp" "$base/$rev"
fi
last=$(readlink "$lib" || :)
if [ "$last" != "$base/$rev" ]; then
  ln -sfn "$base/$rev" "$lib.new"
  mv -Tf "$lib.new" "$lib"
  for dir in "$base"/*; do
    [ "$dir" = "$base/$rev" ] || [ "$dir" = "$last" ] || rm -rf -- "$dir"
  done
fi
admin=/usr/local/lib/fleet-vault/browser-ports.py
if ! cmp -s "$lib/ports.py" "$admin"; then
  install -o root -g root -m 644 "$lib/ports.py" "$admin.new"
  mv -Tf "$admin.new" "$admin"
fi
made=
id -u "$b" >/dev/null 2>&1 || made=made
before=$(sha256sum /etc/subuid /etc/group 2>/dev/null || :)
/usr/bin/python3 -I /usr/local/lib/fleet-vault/browser-ports.py browser-setup "$u"
if [ -w /etc/subuid ] || [ -w /etc/subgid ]; then
  /usr/bin/python3 -I -c """ + shlex.quote(_SUBID_REPAIR_PY) + r""" "$b" fleet-browsers $made
fi
after=$(sha256sum /etc/subuid /etc/group 2>/dev/null || :)
if [ "$before" != "$after" ] && systemctl is-active --quiet fleet-egress.service; then
  systemctl start fleet-egress-rules.service
fi
exit 0
"""


def helper_script():
    """The one root command of this machine: `/usr/local/sbin/fleet-agent-user fleet-<agent>` makes that agent's OS
    user, and `fleet-agent-user --remove=fleet-<agent>` takes it away with its home once the owner deleted the agent
    (owner feature agent_remove), and nothing else. Its only input is that one argument, and it is checked against a
    closed pattern of the agent users this fleet can have, with or without `--remove=`, before any line reads it or
    any line of `user_script` or `remove_script` runs (selftest: a root command checks its argument first)."""
    name = r"(--remove=|--browser=|--remove-browser=)?fleet-[a-z][a-z0-9-]{1,%d}" % (USER_LIMIT - len(AGENT_USER % "") - 1)
    return ("#!/bin/sh\n"
            "# Founderizer: make the OS user of one agent, or remove it, and nothing else. hubsetup.py writes this file.\n"
            "#\n"
            "# It is the one root command that this machine's service user may run (%(sudoers)s), because\n"
            "# the server service installs an agent the owner adds in the app, and removes one the owner deletes, and has\n"
            "# no root of its own. The user it makes has a locked password, no sudo, lingering on, the group %(group)s\n"
            "# and a home of mode 700 that belongs to it alone. --remove= takes away only a user of that group, with its\n"
            "# home. Safe to run again: every line reads first.\n"
            "set -eu\n"
            'test "$(id -u)" = 0 || { echo "fleet-agent-user: this command needs root" >&2; exit 1; }\n'
            'test "$#" = 1 || { echo "fleet-agent-user: one argument, which is fleet-<agent> or --remove=fleet-<agent>"'
            ' >&2; exit 2; }\n'
            'printf %%s "$1" | grep -qxE %(name)s || { echo "fleet-agent-user: $1 is no agent user of a fleet" >&2;'
            ' exit 2; }\n'
            'case "$1" in *[!a-z0-9=-]*) echo "fleet-agent-user: $1 is no agent user of a fleet" >&2; exit 2;; esac\n'
            'case "$1" in --browser=*|--remove-browser=*)\n%(browser)s;; esac\n'
            "u=${1#--remove=}\n"
            'if [ "$u" != "$1" ]; then\n'
            'if [ -f /usr/local/lib/fleet-vault/browser-ports.py ]; then\n'
            '  mkdir -p /run/fleet-browser-guard\n'
            '  chmod 0700 /run/fleet-browser-guard\n'
            '  exec 8>>/run/fleet-browser-guard/install.lock\n'
            '  chmod 0600 /run/fleet-browser-guard/install.lock\n'
            '  flock -w 90 -x 8 || { echo "fleet-agent-user: another browser install or removal held the install lock'
            ' for 90 s: $u is not removed" >&2; exit 75; }\n'
            '  /usr/bin/python3 -I /usr/local/lib/fleet-vault/browser-ports.py browser-remove "$u"\n'
            'fi\n'
            "%(remove)s\n"
            'echo "fleet-agent-user: $u is removed"\n'
            "exit 0\n"
            "fi\n"
            "%(script)s\n"
            'echo "fleet-agent-user: $u is the OS user of that agent"\n') % {
                "sudoers": SUDOERS, "group": AGENT_GROUP, "name": shlex.quote(name), "script": user_script("$u"),
                "remove": remove_script("$u"), "browser": browser_runtime_script()}


def vault_program_script(repo, branch=lifecycle.CONFIG_BRANCH):
    """The second root command of this machine: `/usr/local/sbin/fleet-vault-program` brings the vault broker onto
    the `vault.py` of the fleet's configuration ref, and does nothing else. It takes no argument at all.

    **Why it exists.** A release updates every checkout on a machine and never the broker, which runs a root-owned
    copy of `vault.py` outside all of them as a system service, and `lifecycle.OWNER_ONLY` lets a commit that
    changes only that file count as taken. So a release that changed `vault.py` left every broker running the copy
    installed before it while each machine reported `current`, and the owner pasted one root command per machine to
    catch them up -- for ever, and from memory. Measured on 22 October 2026: two releases of one day changed
    `vault.py`, nobody in the fleet had cut either of them, both left every Linux broker behind, both brokers were
    brought level by hand that afternoon, and in between both lacked the `deposit` operation those releases
    shipped. What the hand route pastes is this command's own reason for existing: it installs `vault.py` from an
    agent's checkout, which that agent owns and can write, so automating it this way is narrower than the line it
    replaces and not wider.

    **What the service user gains, exactly.** It can ask root to replace the broker's program with the `vault.py`
    on the fleet's configuration ref and restart the broker. It cannot name the file, the source, the destination,
    the revision or the service, and it passes no bytes: the bytes are fetched here, as root, from the address this
    machine already takes all of its code from, into a bare repository that only root can write. So it removes the
    hop the pasted command had through a checkout a user can write -- that command read `vault.py` out of an
    agent's own checkout. Nothing else of the broker is touched: its user, its store, its store key and its
    handover key are never read here, and the handover key is never remade, because a new one would turn every
    agent's access into `vault_store_mismatch`.

    **What root's own clone proves, and the signature proves the rest** (DevOps plan 0.3). Root's own clone proves
    that nobody below root on this machine wrote those bytes. That they are the bytes the owner meant is the release
    signature: the ref's `release.json` is checked with root-owned copies of the check (`releases.py`, RELEASE_CHECK)
    and of the release keys (RELEASE_KEYS), which the root step of the machine put in place and no release changes, but
    for the one change of the keys that vault.renew_key_lists holds as fixed text; its revision must come after the
    floor of the releases this broker took (VAULT_FLOOR), and `vault.py` is read out of that signed revision and never
    out of the ref's own tree. So whoever can push the configuration ref still
    cannot put a program here: a release whose signature or floor is refused leaves the broker on its program.

    Nothing is fetched into a working tree and nothing of the fetched repository is ever run: the program is read
    out of the fetch with `git cat-file`, so no hook, filter or submodule of it executes as root.

    **A broker that does not come up keeps the program that was serving.** This runs unattended after a release, and
    an installed broker that is not serving means no agent of that machine can use a secret it holds. So the copy
    that was serving goes back, and the hub's own `vault_behind` warning is then the one that says this machine
    needs a person -- which is what that warning is for.

    `repo` is the address of the fleet's configuration ref, as the hub serves it to this machine. Without one the
    command refuses and says to run the join line again, because a source read from anywhere else on this machine
    is a source somebody else can write.

    The text is vault.program_text's, which also writes the keyed and the local source of the same program
    (`vault.py configure --source`, the root step that the keyed configuration ref needs on each machine installed
    before it): one implementation, because only vault.py is root's own program on a joined server."""
    return vault.program_text({"kind": "git", "repo": repo}, sudoers=SUDOERS, lib=VAULT_LIB, conf=VAULT_CONF,
                              git_source=VAULT_SOURCE, path=ROOT_PATH, branch=branch, settle=VAULT_SETTLE,
                              check=VAULT_CHECK, floor=VAULT_FLOOR, lock=VAULT_LOCK)


def sudoers_text(service_user):
    """What this machine's service user may do with root, and nothing else: the two helpers above as root, and any
    command as a member of `fleet-agents`, which holds the agent users alone. The service installs each agent under
    its own user with the last right, and `fleet.py verify` reads one with it (PRODUCT.md 4.1). That user is no
    agent and runs no AI session on a joined server, so this is not a way from one agent to another.

    **Both root rights are one mechanical act with no input.** `fleet-agent-user` makes the OS user of one agent,
    and its only argument is checked against the agent users a fleet can have before a line of it runs.
    `fleet-vault-program` takes no argument at all and fetches what it installs itself. Neither takes a path, a
    value or a command from the caller, so neither is a way for this user to run code of its own as root -- which
    is the one thing a second root right must not become.

    **The second rule says that in sudoers and not only in the program.** A command written with no arguments at
    all may be run with any arguments the caller chooses (sudoers(5): "If no command line arguments are specified,
    the user may run the command with any arguments they choose"), and `""` is how sudoers says "with no
    arguments". The program refuses an argument itself as well, so the two layers say the same thing; this is the
    one that holds whatever the program on the machine turns out to be."""
    return ("# Founderizer: hubsetup.py writes this file for the user that runs this machine's\n"
            "# Founderizer services, and nothing else: the helper that makes one agent's OS user, as root; the\n"
            "# helper that brings this machine's vault broker onto the vault.py of the fleet's configuration ref,\n"
            "# as root; any command as a member of the group %(group)s, which holds the agent users alone;\n"
            "# and the fixed port proof as a browser user. The proof cannot run a command of its caller.\n"
            "# Each root command does one mechanical thing and takes nothing from the caller: the first takes one\n"
            "# agent user name, which it checks itself, and the second takes no argument and fetches what it\n"
            "# installs itself. The empty argument list is sudoers saying \"with no arguments at all\"; a command\n"
            "# written with none may be run with any. This user may not become root.\n"
            "%(user)s ALL=(root) NOPASSWD: %(helper)s\n"
            '%(user)s ALL=(root) NOPASSWD: %(vault)s ""\n'
            "%(user)s ALL=(%%%(group)s) NOPASSWD: ALL\n"
            "%(user)s ALL=(%%fleet-browsers) NOSETENV: NOPASSWD: /usr/bin/python3 -I "
            "/usr/local/lib/fleet-vault/browser-ports.py browser-proof, /usr/bin/python3 -I "
            "/usr/local/lib/fleet-vault/browser-ports.py browser-proof screen\n") % {
                "group": AGENT_GROUP, "user": service_user, "helper": HELPER, "vault": VAULT_UPDATE}


def shared_job_lock(folder=None, owner=0):
    """The one lock that every agent user of a shared machine takes for a heavy job (a build, a test run): root's
    folder, 0755, and in it root's empty file, 0644. flock takes an exclusive lock on a descriptor open only to read,
    so each user can take it and no user can delete, replace or rename it. It is a lock between agents only, which
    root never waits on: an agent that holds it for ever stops only the other agents' heavy jobs, so they take it with
    `flock -w <seconds>`. Safe to run again: it keeps the file that is in place (the same inode).
    It never takes over what another user made: a folder at that path of another owner (`owner`, root outside the
    tests) or that others can write in, a link at either path, or a file there that is not root's own plain file with
    one name, is a Stop and is left as it is, because root's chmod of a hard link that a user put there would change the
    file that it names. The file opens with O_NOFOLLOW and O_NONBLOCK, so a link or a FIFO that a user puts there
    after the check above is refused too, and never waited on.
    The lock is there only once root has run this on the machine (`ops-root --browser-upgrade`, or the door's
    fleet-helper form): before that, `flock` cannot open it (no user but root can make it in root's folder)."""
    folder = folder or SHARED_LOCKS
    with contextlib.suppress(FileExistsError):
        os.mkdir(folder, 0o700)
    try:
        at = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Stop(f"{folder} is not a folder: {e.strerror}") from None
    try:
        held = os.fstat(at)
        if held.st_uid != owner or held.st_mode & 0o022:
            raise Stop(f"{folder} is not root's own folder that only root writes in: it is left as it is")
        os.fchmod(at, 0o755)

        def plain(st):
            return stat.S_ISREG(st.st_mode) and st.st_uid == owner and st.st_nlink == 1
        with contextlib.suppress(FileNotFoundError):
            if not plain(os.stat(HEAVY_JOB_LOCK, dir_fd=at, follow_symlinks=False)):
                raise Stop(f"{folder}/{HEAVY_JOB_LOCK} is not root's own plain file: it is left as it is")
        try:
            fd = os.open(HEAVY_JOB_LOCK, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         0o600, dir_fd=at)
        except OSError as e:
            raise Stop(f"{folder}/{HEAVY_JOB_LOCK} could not be opened: {e.strerror}") from None
        try:
            if not plain(os.fstat(fd)):
                raise Stop(f"{folder}/{HEAVY_JOB_LOCK} is not root's own plain file: it is left as it is")
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
    finally:
        os.close(at)
    return os.path.join(folder, HEAVY_JOB_LOCK)


def upgrade_browser_helper():
    """The root sweep upgrades only the agent helper, browser guard and its service permissions, and then puts the
    shared heavy-job lock in place (shared_job_lock), last. A path there that it refuses, or that the system refuses,
    stops no upgrade: it says so in one line and the upgrade ends well, so the door's fleet-helper form goes on to the
    guard's reload and `ops-root --browser-upgrade` reports the three files that it put."""
    import ports
    with ports.install_lock():          # root's own folder, a wait that ends (Door's lock fix of 3 December 2026)
        # Keep the service account of the original installation. It can differ from 'fleet'.
        sudoers = pathlib.Path(SUDOERS).read_text(encoding="utf-8")
        users = re.findall(r"^([a-z_][a-z0-9_-]{0,31}) ALL=\(root\) NOPASSWD: " + re.escape(HELPER) + "$",
                           sudoers, re.M)
        if len(users) != 1:
            raise Stop("the installed agent helper has no unique service account")
        rights = sudoers_text(users[0]).encode()
        subprocess.run(["/usr/sbin/visudo", "-cqf", "-"], input=rights, check=True)
        subprocess.run(["/usr/sbin/groupadd", "-f", "fleet-browsers"], check=True)
        for path, data, mode in ((VAULT_LIB + "/browser-ports.py", pathlib.Path(KIT, "ports.py").read_bytes(), 0o644),
                                 (HELPER, helper_script().encode(), 0o755), (SUDOERS, rights, 0o440)):
            if not ports.same(path, data, mode):
                ports.put(path, data, mode)
        try:
            shared_job_lock()
        except (Stop, OSError) as e:
            print(f"the shared heavy-job lock was not put in place: {e}", file=sys.stderr)


def helper_install_script(helper_from, vault_from, sudoers_from, check_from, keys_from, early_from, browser_from):
    """The shell that puts the group, the two root helpers, the sudoers file and the root-owned copies of the release
    check and of both release key files in place. `visudo -c` reads the new file before it is moved in, because a file that sudo
    cannot parse takes sudo away from the whole machine."""
    return ("groupadd -f %(group)s\n"
            "groupadd -f fleet-browsers\n"
            "install -d -o root -g root -m 755 %(lib)s\n"
            "install -o root -g root -m 644 %(check_from)s %(check)s\n"
            "install -o root -g root -m 644 %(keys_from)s %(keys)s\n"
            "install -o root -g root -m 644 %(early_from)s %(early)s\n"
            "install -o root -g root -m 644 %(browser_from)s %(lib)s/browser-ports.py\n"
            "install -o root -g root -m 755 %(helper_from)s %(helper)s\n"
            "install -o root -g root -m 755 %(vault_from)s %(vault)s\n"
            "visudo -cqf %(sudoers_from)s\n"
            "install -o root -g root -m 440 %(sudoers_from)s %(sudoers)s\n") % {
                "group": AGENT_GROUP, "browser_from": shlex.quote(browser_from), "helper_from": shlex.quote(helper_from), "helper": HELPER,
                "vault_from": shlex.quote(vault_from), "vault": VAULT_UPDATE,
                "sudoers_from": shlex.quote(sudoers_from), "sudoers": SUDOERS, "lib": VAULT_LIB,
                "check_from": shlex.quote(check_from), "check": RELEASE_CHECK,
                "keys_from": shlex.quote(keys_from), "keys": RELEASE_KEYS,
                "early_from": shlex.quote(early_from), "early": EARLY_KEYS}


def agent_helper(service_user="fleet", repo=None, check=False, run=None, read=None, kit=KIT):
    """The group, the two root helpers and the sudoers file that the agent-add path, the vault broker and `verify`
    need on this machine.

    An agent the owner adds later from the app is installed by the server service, which runs as this machine's
    service user without root (server.py), so it cannot make the OS user of the agent it installs, and it cannot
    bring the machine's vault broker onto the `vault.py` of a release either. This puts the two root commands in
    place that it may run, and the one sudoers file that says what it may do -- all three together, so that the
    rights and the commands they name can never be read apart. Both installers call it; nothing of it reaches a
    Mac, which runs one agent as its desktop account (PRODUCT.md P2) and whose vault is the signed app the owner's Mac
    updates itself.

    `repo` is the address of the fleet's configuration ref, which the vault helper fetches the broker's program
    from; both installers know it already. Without one that helper refuses and says to run the join line again.

    Safe to run again, and it changes nothing when all three files are already the ones this version writes.
    Returns "made", "there" or "would make"."""
    run = run or _shell
    read = read or (lambda path: pathlib.Path(path).read_text(encoding="utf-8"))
    helper, program, sudoers = helper_script(), vault_program_script(repo), sudoers_text(service_user)
    # A program of the keyed or the local source (`vault.py configure --source`, which the install runs after the
    # vault) stays: this git:// form in its place would fetch nothing once the hub serves git:// no more.
    try:
        held = read(VAULT_UPDATE)
    except OSError:
        held = ""
    if vault.PROGRAM_SOURCE_MARK in held:
        program = held
    # DevOps plan 0.3: the vault program checks a release with root's own copies of this checkout's check and keys
    release_check = pathlib.Path(kit, "releases.py").read_text(encoding="utf-8")
    release_keys = pathlib.Path(kit, "release-key.pub").read_text(encoding="utf-8")
    browser_ports = pathlib.Path(kit, "ports.py").read_text(encoding="utf-8")
    early_keys = pathlib.Path(kit, releases.EARLY_KEY_FILE).read_text(encoding="utf-8")
    try:
        there = read(HELPER) == helper and read(VAULT_UPDATE) == program and read(SUDOERS) == sudoers and \
            read(RELEASE_CHECK) == release_check and read(RELEASE_KEYS) == release_keys and read(EARLY_KEYS) == early_keys and \
            read(VAULT_LIB + "/browser-ports.py") == browser_ports
    except OSError:
        there = False
    if there:
        say(f"{HELPER}, {VAULT_UPDATE} and {SUDOERS} are in place already: the server service can make one agent's "
            f"OS user and bring this machine's vault broker onto a release, and nothing else with root")
        return "there"
    if check:
        say(f"  would write {HELPER}, the one root command that makes the OS user of one agent, {VAULT_UPDATE}, "
            f"which brings this machine's vault broker onto the vault.py of the fleet's configuration ref, and "
            f"{SUDOERS}, which lets {service_user} run those two commands and become the group {AGENT_GROUP} and "
            f"nothing else")
        return "would make"
    folder = tempfile.mkdtemp(prefix="fleet-agent-helper-")
    try:
        one, two = os.path.join(folder, "fleet-agent-user"), os.path.join(folder, "fleet-vault-program")
        three, four, five, six = (os.path.join(folder, name) for name in ("sudoers", "releases.py", "release-key.pub",
                                                                          releases.EARLY_KEY_FILE))
        for path, text in ((one, helper), (two, program), (three, sudoers), (four, release_check), (five, release_keys),
                           (six, early_keys), (os.path.join(folder, "browser-ports.py"), browser_ports)):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        code, out, err = run(helper_install_script(one, two, three, four, five, six, os.path.join(folder, "browser-ports.py")))
        if code != 0:
            raise Stop(f"the root helpers of this machine's agents and its vault broker could not be put in place: "
                       f"{(err or out).strip()[-300:]}")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    say(f"{HELPER} makes the OS user of one agent, {VAULT_UPDATE} brings this machine's vault broker onto the "
        f"vault.py of the fleet's configuration ref, and {SUDOERS} lets {service_user} run those two commands as "
        f"root and become the group {AGENT_GROUP}: nothing else, and never root")
    if not repo:
        say(f"  this run had no address for the configuration ref, so {VAULT_UPDATE} refuses until the join line "
            f"is run again; a release that changes vault.py then leaves this machine's broker behind")
    return "made"


KEPT_SPEC = re.compile(r"[0-9]{1,5}/(?:tcp|udp)$")
# A client's own port, which the server only receives answers on: DHCP over IPv4 and over IPv6.
CLIENT_PORTS = {("udp", "68"), ("udp", "546")}


def public_listeners(text, ssh_ports=("22",)):
    """The ports this machine answers on from the internet before its firewall goes on, read from `ss -H -ltnup` as
    root, as "80/tcp", "443/tcp", "41641/udp". A VPS whose firewall is off serves them today, so the firewall step
    keeps them open, and a website on that VPS stays up: only SSH moves to the private network (the owner, 4 November
    2026, of a VPS that a customer already uses: "it needs to work"). Left out: SSH on each of its ports, by its port
    and by its process, because a socket that systemd holds for sshd names systemd; what listens on loopback,
    link-local or Tailscale's own addresses; and a DHCP client's port. None of them is a service that the internet
    reaches today."""
    ssh = {str(port) for port in ssh_ports}
    kept = set()
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        address, _, port = fields[4].rpartition(":")
        address = address.split("%", 1)[0].strip("[]").lower()
        if not port.isdigit() or port in ssh or '"sshd' in " ".join(fields[5:]) or (fields[0], port) in CLIENT_PORTS:
            continue
        if (address.startswith(("127.", "::ffff:127.", "fe80:", "fd7a:115c:a1e0:")) or address == "::1"
                or PRIVATE.match(address)):
            continue
        kept.add(f"{port}/{fields[0]}")
    return sorted(kept, key=lambda spec: (int(spec.split("/")[0]), spec))


def firewall_script(kept=()):
    """The shell that sets this machine's firewall, as root. Everything on the private network comes in, SSH included,
    and nothing else does: no public SSH rule is added, and the one that the installers before 2 November 2026 added
    (comment `fleet ssh`, port 22 from anywhere) is removed. It is found by that comment, so a rule of the owner's own
    stays, and deleted from the highest number down, so that each number still names the rule it was read for. An
    active firewall keeps its defaults. A session that came in over the public address keeps going: only a new one
    is refused.

    A firewall that was off gets one rule for each port in `kept` (`public_listeners`) before its incoming default
    turns to deny, comment `fleet kept`, so that what the machine served before the install it serves after it. An
    active firewall gets none: its own rules already say what may come in."""
    for spec in kept:
        if not KEPT_SPEC.match(spec):
            raise ValueError(f"not a port of the firewall: {spec!r}")
    keep = "".join(f"    ufw allow {spec} comment 'fleet kept' >/dev/null\n"
                   f'    kept="$kept {spec}"\n' for spec in kept)
    return ("set -eu\n"
            "active=no\n"
            "ufw status 2>/dev/null | grep -q '^Status: active' && active=yes\n"
            "kept=\n"
            'if [ "$active" = no ]; then\n'
            + keep +
            "    ufw default deny incoming >/dev/null\n"
            "    ufw default allow outgoing >/dev/null\n"
            "fi\n"
            "ufw allow in on tailscale0 comment 'fleet tailscale' >/dev/null\n"
            '[ "$active" = yes ] || ufw --force enable >/dev/null\n'
            "removed=0\n"
            "for n in $(ufw status numbered | sed -n 's/^\\[ *\\([0-9][0-9]*\\)\\].*# fleet ssh *$/\\1/p' | sort -rn); do\n"
            '    ufw --force delete "$n" >/dev/null\n'
            "    removed=$((removed + 1))\n"
            "done\n"
            "ufw status | grep -q '^Status: active' || { echo 'the firewall did not turn on' >&2; exit 1; }\n"
            "if ufw status | grep -q '# fleet ssh *$'; then echo 'the public SSH rule is still there' >&2; exit 1; fi\n"
            'echo "removed=$removed"\n'
            'echo "kept=$kept"\n')


UFW_READ = "LC_ALL=C.UTF-8 ufw status verbose 2>/dev/null"      # the rules of an active firewall and its defaults
UFW_CONF = "/etc/ufw/ufw.conf"          # which says whether the firewall is on
# One rule on incoming traffic in that answer: where to, what the rule does, where from. Rules on outgoing and routed
# traffic (OUT, FWD) let nothing in to this machine.
UFW_RULE = re.compile(r"(\S.*?)\s+(ALLOW|LIMIT|DENY|REJECT) IN\s+(\S.*?)\s*$")
UFW_PORTS = re.compile(r"([0-9]+(?::[0-9]+)?(?:,[0-9]+(?::[0-9]+)?)*)(?:/([a-z]+))?$")
# The name of an application profile in brackets, which may hold any word, "DENY IN" too. ufw's own marks are no name.
UFW_NAME = re.compile(r" \((?!v6\)|log\)|log-all\))[^()]*(\(v6\))?\)")
UFW_ADDRESS = re.compile(r"(.+?)(?:/([a-z][a-z0-9]*))?$")      # with a protocol behind it when no side names a port
# A source of so many public addresses that it is the internet: 2000::/3, any address with /0, a mask with holes.
UFW_WIDE = re.compile(r"[^f].*/0*[1-7]$|.*/(?:0+|[0-9]+\..*)$")
# Sources that no caller from the internet has: private networks, Tailscale's addresses, loopback and link-local.
UFW_PRIVATE = [ipaddress.ip_network(one) for one in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7",
    "fe80::/10", "::1/128")]
# What ufw's rules let in from the internet. `ssh`: True, False, or None when it cannot be told. `ports`: the other
# ports, in words. `kept`: the ports with this installer's own comment. `more`: a rule can let in more than these.
# `some`: a rule lets in public addresses that it names, which are not the whole internet.
Openings = collections.namedtuple("Openings", "ssh ports kept more some")


def ufw_side(text):
    """One side of a rule of `ufw status verbose`, such as "22/tcp (OpenSSH)", "Anywhere (v6) on eth0" or "10.0.0.2
    443/tcp": (address or None for anywhere, ports as (first, last) or None for every port, protocol or "", network
    card or "")."""
    where, _on, card = re.sub(r" \(.*\)", "", text).partition(" on ")
    address, ports, proto = None, None, ""
    for word in where.split():
        found = UFW_PORTS.match(word)
        if found:
            ports = [tuple(int(n) for n in (part.split(":") * 2)[:2]) for part in found.group(1).split(",")]
            proto = found.group(2) or ""
        else:
            address, proto = UFW_ADDRESS.match(word).groups("")
    return None if address == "Anywhere" else address, ports, proto, card.strip()


def ufw_private(source):
    """Whether a rule's source address or range holds no public address."""
    try:
        net = ipaddress.ip_network(source, strict=False)
    except ValueError:
        return False
    return any(net.version == one.version and net.subnet_of(one) for one in UFW_PRIVATE)


def ufw_openings(run, ssh_ports=("22",)):
    """What the rules of an active firewall let in from the internet, by UFW_READ, as Openings; None when that gives no
    such answer. A read that fails stops no step: the rules stand already, and only the words need it. The first rule
    that matches decides, as in ufw, for IPv4 and IPv6 apart, and a default that allows is a last rule that lets
    everything in. With no `ssh_ports`, nobody could read SSH's port, so each TCP port that a rule lets in can be SSH.

    A rule for one source address or range is not the internet (a range as wide as UFW_WIDE is) but `some` of it, unless
    the addresses are private. A rule on Tailscale's card or loopback is neither. A rule that lets in from some source
    ports alone lets everybody in, because a client chooses its own port, and for the same reason a rule that closes for
    some source ports closes nothing. A rule for another network card, or to one address of this machine, can be either:
    `more`, and `ssh` None when it lets SSH in.

    Not seen: rules that are not ufw's, Docker's too; rules in ufw's own before.rules and after.rules, which `ufw status
    verbose` does not print; and a comment with a line end in it whose second line has the form of a rule, which only
    root can write."""
    try:
        code, text, _err = run(UFW_READ)
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    if code != 0:
        return None
    default = re.search(r"(?m)^Default: (allow|deny|reject) \(incoming\)", text)
    if not default or not re.search(r"(?m)^Status: active$", text):
        return None
    lines = text.splitlines()
    if default.group(1) == "allow":
        lines += ["Anywhere  ALLOW IN  Anywhere"] + ["Anywhere (v6)  ALLOW IN  Anywhere (v6)"] * ("(v6)" in text)
    ssh, shut, spans, kept, more, some = False, [], {}, [], False, False

    def closed(six, proto, first, last):
        return any((six, proto) == rule[:2] and rule[2] <= first and last <= rule[3] for rule in shut)

    for line in lines:
        rule, _hash, comment = line.partition(" # ")
        found = UFW_RULE.match(UFW_NAME.sub(r" \1", rule))
        if not found:
            continue
        to, does, source = found.groups()
        address, ports, proto, card = ufw_side(to)
        client, client_ports, client_proto, _ = ufw_side(source)
        allows, unsure, proto = does in ("ALLOW", "LIMIT"), bool(card or address), proto or client_proto
        part = client and not UFW_WIDE.match(client)
        if card == "lo" or card.startswith("tailscale") or (part and ufw_private(client)) or (
                (client or client_ports) and not allows):
            continue
        # ufw marks both sides of an IPv6 rule that names no address; one mark alone is a profile with the name "v6"
        six = ":" in (client or "") + (address or "") or ("(v6)" in to and "(v6)" in source)
        for first, last in ports or [(1, 65535)]:
            for one in (proto,) if proto else ("tcp", "udp"):
                if one not in ("tcp", "udp") or closed(six, one, first, last) or (unsure and not allows):
                    continue
                if not allows:
                    shut.append((six, one, first, last))
                    continue
                if part:
                    some = True
                    continue
                if one == "tcp" and not ssh_ports:
                    ssh = None
                if one == "tcp" and any(first <= int(port) <= last and not closed(six, one, int(port), int(port))
                                        for port in ssh_ports):
                    ssh = ssh or (None if unsure else True)
                if unsure:
                    more = True
                elif comment.strip() == "fleet kept":
                    kept += [f"{first}/{one}"] * (f"{first}/{one}" not in kept)
                elif not (one == "tcp" and first == last and str(first) in ssh_ports):
                    spans.setdefault((first, last), set()).add(one)
    named = []
    for (first, last), protos in spans.items():
        udp = "tcp" not in protos
        if ssh and udp and first == last and str(first) in ssh_ports:
            continue        # the UDP half of a rule such as `allow 22`, which SSH does not use
        named.append(f"every {'UDP ' * udp}port that no rule closes" if (first, last) == (1, 65535) else
                     (str(first) if first == last else f"{first} to {last}") + "/udp" * udp)
    return Openings(ssh, named, kept, more, some)


def own_rules(found):
    """The installer's words for what a firewall that was on already lets in from the internet by its own rules, from
    ufw_openings, or "" when those rules let nothing in from there."""
    unsure = not found or found.more or found.ssh is None
    if found and (found.ssh or found.ports):
        maybe = "maybe SSH or more" if found.ssh is None else "maybe more"
        return ("and they let in from the internet: " + ", ".join(["SSH"] * bool(found.ssh) + found.ports)
                + (f", and {maybe}. `ufw status verbose` lists them" if unsure else ""))
    if unsure:
        return ("but this step cannot tell whether they let in SSH or another port from the internet. `ufw status "
                "verbose` lists them")
    return "and they let some internet addresses in. `ufw status verbose` lists them" if found.some else ""


# sshd's privilege separation folder on Debian and Ubuntu. While it is missing, sshd's own checks (`sshd -t`, `sshd -T`)
# stop with "Missing privilege separation directory: /run/sshd" before they say anything of sshd's files. On Ubuntu
# 24.04 and 26.04 SSH starts from ssh.socket, and the folder is ssh.service's own (RuntimeDirectory): systemd removes it
# when the service stops. An update of openssh-server stops the service, and the socket starts it again only at the
# next connection. On 24.04 the folder is also missing from a start of the server to its first SSH connection.
# Measured on both systems on 14 November 2026.
SSHD_RUN = "/run/sshd"
# sshd's own reading of its settings, for one connection (-C): with a Match block in sshd_config, `sshd -T` with no
# connection can answer with no settings at all, so the firewall took no SSH port of its own and the hardening read
# its file as not taken. A port is never a setting of a Match block, so the connection changes no port that the read
# names. hub.sh and join.sh read SSH's port with the same words.
SSHD_READ = "sshd -T -C user=root,host=localhost,addr=127.0.0.1"


def sshd_ports(run):
    """SSH's ports by SSHD_READ: (those that sshd answers on, those of its `port` lines); none when sshd says none. A
    `port` line is only the default for an address without a port: with `ListenAddress 0.0.0.0:2222` and no Port, sshd
    prints "port 22" and "listenaddress 0.0.0.0:2222", and answers on 2222 alone (OpenSSH 9.6, 30 December 2026).

    The words use the first. The firewall step closes port 22 and the second alone, because the port of a
    `listenaddress` line is SSH's on that address only: a website can hold the same port on another one, and a socket of
    systemd can stand on another address than sshd's files say. So SSH on such a port stays open to the internet while
    systemd alone holds it, and the words say so. (What sshd's own process holds, public_listeners leaves out itself.)

    Not seen: a port that only a hand-made ssh.socket names (its ListenStream)."""
    read = f"{SSHD_READ} 2>/dev/null | sed -n 's/^port //p; s/^listenaddress \\([^ ]*\\).*/\\1/p'"
    said = (run(read)[1] or "").split()
    ports = [one for one in said if ":" not in one]
    return [one.rpartition(":")[2] for one in said if ":" in one] or ports, ports


def sshd_folder(root=""):
    """Makes sshd's privilege separation folder (SSHD_RUN) when it is missing, so that sshd's own checks answer for
    sshd's files, whether its service runs or not. A new server's first updates (its image's own run of apt, and until
    20 November 2026 the join's security updates, which came before the firewall) install an update of openssh-server
    when the server's image is older than it, and the join is one SSH session: no new connection starts the service
    again before the firewall and the hardening run. Until 14 November 2026 the hardening then read sshd's "Missing
    privilege separation directory" as a refusal of its own file and took the file back, so the first server that Add
    server made at a provider kept password login; and the firewall got no port from `sshd -T`.

    The folder is the one that ssh.service makes, with its owner and mode, and the service takes it as its own at its
    next start. Nothing removes it here: a running sshd needs it for each new connection. A folder that cannot be made
    changes nothing: sshd's own words then say what is missing."""
    path = root + SSHD_RUN
    try:
        os.mkdir(path, 0o755)
        os.chmod(path, 0o755)       # whatever the mode mask of this process is
    except OSError:
        pass


def firewall(check=False, run=None, cloud_hub=None, cloud_worker=None, private_iface=None, private_ip=None):
    """The firewall of this Linux machine: incoming traffic over the private network only, SSH included (the owner's
    words, 2 November 2026: SSH reachable only over Tailscale after setup). Both installers call it as their firewall
    step, and a machine that an earlier installer set up takes it as root in its own checkout, once.

    A Founderizer Cloud server has no Tailscale and no SSH: with cloud_hub (the fleet's private range, on the hub) or
    cloud_worker (the hub's private address, on a worker, with private_ip, its own) the rules are cloud_firewall's,
    and nothing below runs.

    It runs only on a machine that is on the private network, because a firewall that lets SSH in over Tailscale
    alone leaves no way in to a machine that is not on it. Its sign of the private network is an address from
    `tailscale ip -4` and a `tailscale status` that succeeds, as in the installers' network steps. An address alone is
    not enough. Tailscale gives one to a machine that waits for an admin of the tailnet to approve it
    (NeedsMachineAuth), and nothing on the private network reaches that machine until then. Neither read proves that
    the owner's Mac reaches SSH on that address.
    A machine whose firewall was off keeps open the ports that answered from the internet before
    (`public_listeners`): a VPS that a customer already uses keeps its website.
    The machine's own rules stay, also those that a firewall that was off had stored: they count again once it is on.
    The last line names what they let in from the internet (`ufw_openings`), or says that it cannot tell.
    Safe to run again. Returns "set" or "would set"."""
    if cloud_hub is not None or cloud_worker is not None:
        return cloud_firewall(cidr=cloud_hub, hub_ip=cloud_worker, iface=private_iface, own_ip=private_ip,
                              check=check, run=run)
    run = run or _shell

    def off_network(why):
        return Stop(f"this machine is not on the private network ({why}), so its firewall stays as it is: one that "
                    "lets SSH in over the private network only would leave no way in. Connect Tailscale, then run "
                    "this again.")

    _code, out, _err = run("tailscale ip -4 2>/dev/null | head -n 1")
    ip = (out or "").strip()
    if not PRIVATE.match(ip):
        raise off_network("tailscale ip -4 gave none of its addresses")
    # Plain `tailscale status` ends with 1 in each state but Running and Starting. `--json` ends with 0 in each state,
    # and it names the state (Tailscale 1.104.6, cmd/tailscale/cli/status.go).
    if run("tailscale status >/dev/null 2>&1")[0] != 0:
        _code, out, _err = run("tailscale status --json 2>/dev/null")
        try:
            status = json.loads(out or "{}")
        except ValueError:
            status = None
        backend = status.get("BackendState") if isinstance(status, dict) else None
        if backend == "NeedsMachineAuth":
            raise Stop("this machine waits for an admin to approve it in the fleet's Tailscale admin console. Until "
                       "then, nothing on the private network reaches it. So its firewall stays as it is: one that "
                       "lets SSH in over the private network only would leave no way in. Approve this machine there, "
                       "then run this again.")
        raise off_network("tailscale status failed" + (f"; Tailscale's state is {backend}"
                                                       if isinstance(backend, str) and backend.isalpha() else ""))
    _code, listening, _err = run("ss -H -ltnup 2>/dev/null")
    if not check:
        sshd_folder()       # without it `sshd -T` names no port, and SSH on a port of its own would stay open
    ports, defaults = sshd_ports(run)
    kept = public_listeners(listening, ssh_ports={"22", *defaults})
    if check:
        say(f"  would let everything on tailscale0 in, deny other incoming traffic, remove the public SSH rule of an "
            f"earlier Founderizer, and turn the firewall on: SSH then reaches this machine at {ip} only"
            + (f"; a firewall that is off now keeps open the ports that answer now: {', '.join(kept)}" if kept else ""))
        return "would set"
    code, out, err = run(firewall_script(kept))
    if code != 0:
        raise Stop(f"the firewall could not be set: {(err or out).strip()[-300:]}")
    said = kv(out)
    found = ufw_openings(run, ports)
    removed, stayed = said.get("removed", "0"), found.kept if found else said.get("kept", "").split()
    own = own_rules(found)
    say((f"the firewall is on. Your own rules stay, {own}. On the private network this machine is at {ip}" if own else
         f"the firewall is on: incoming traffic over the private network only, SSH included, at {ip}")
        + (f"; these ports stay open as they were: {', '.join(stayed)}" if stayed else "")
        + (f"; the public SSH rule of an earlier Founderizer is removed ({removed} lines)" if removed != "0" else ""))
    return "set"
# ---------------------------------------------------------------- the server's own hardening (join.sh)

SSHD_DIR = "/etc/ssh/sshd_config.d"
SSHD_HARDENING = SSHD_DIR + "/10-fleet-hardening.conf"
# sshd takes the first value that it reads of a setting, and sshd_config reads this folder before its own settings on
# every system the join takes (Ubuntu 22.04 to 26.04, Debian 12 and 13), so these lines come before the system's own
# and a provider's later file.
SSHD_TEXT = ("# Founderizer's join writes this file (hubsetup.py harden): SSH takes keys only, and no X11 forwarding.\n"
             "PasswordAuthentication no\n"
             "KbdInteractiveAuthentication no\n"
             "X11Forwarding no\n")
SSHD_WANTED = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "x11forwarding": "no"}
# Where an account of the server keeps the keys it logs in with over SSH (sshd's default AuthorizedKeysFile).
KEY_FILES = ("/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys",
             "/home/*/.ssh/authorized_keys2")
# How the session that runs the hardening logged in over SSH. sshd says it in one line of its own log, with the method:
# "Accepted publickey for root from 100.64.0.7 port 51234 ssh2: ED25519 SHA256:...", "Accepted password for ...", or
# "Accepted keyboard-interactive/pam for ...". Measured on 14 November 2026 on Ubuntu 24.04 (OpenSSH 9.6, sudo 1.9.15)
# and 26.04 (OpenSSH 10.2, sudo-rs 0.2.13), with real key and password logins as root and as a user who becomes root
# with `sudo -n -i`:
# - The process that logs the line is the session's own sshd process, which lives as long as the session: on 24.04
#   "sshd: root@notty" for root, the parent of the session's command, and "sshd: admin [priv]" for another user; on
#   26.04 "sshd-session: root [priv]". So it is above each command of the session, also through sudo.
# - SSH_CONNECTION holds the client's address and port of that line. A run that was started detached (`setsid sh -c
#   '...' &`, as the Mac app starts hub.sh) has no sshd process above it, and it keeps that variable, but not through
#   `sudo -i`, which clears it with both programs.
# - A detached run keeps the cgroup of its session (session-<id>.scope), also through sudo, and logind keeps that
#   session while one of its processes runs (state "closing"), with the process that logged the line as its leader.
# - Words in sshd's log are not proof. A client with no account puts any text into a line of sshd's own: it offers a
#   key exchange method named "x sshd[<id>]: Accepted password for root from ...", and sshd logs "Unable to negotiate
#   with ...: no matching key exchange method found. Their offer: x sshd[<id>]: Accepted password ...", from a process
#   of root's named sshd. A user with no root sends a line in sshd's words from its own program named sshd. rsyslog
#   writes such a line to /var/log/auth.log with the process id that its sender names.
# - The journal sets some fields itself, which no process sets for itself: _PID, _UID and _COMM. So the hardening
#   reads only the journal, only the lines of root's processes named sshd or sshd-session (_UID=0, _COMM; sshd-session
#   since OpenSSH 9.8), the process id from _PID and never from the words, and a message only from its start
#   (ACCEPTED.match). JSON keeps each message whole.
# - sshd collects a line from each failed login of the internet. At 1,000,262 of root's lines of sshd in this start
#   (Ubuntu 24.04; 1,000,326 on 26.04), a read of all of them took 9.55 s (4.84 s), and the read by process id, which
#   takes the journal's own index, 0.00 s. So the client's way reads sshd's newest SSHD_LOG_LAST lines only: 2.30 s
#   there (1.45 s), with a line at that bound found and the next one not. A read that takes longer than SSHD_LOG_WAIT
#   finds no line, and the step goes on as before.
SSHD_COMMS = ("sshd", "sshd-session")
# This start's lines only (-b): process ids begin again at each start of the server.
SSHD_LOG = ("journalctl -b -q --no-pager -o json --output-fields=_PID,_UID,_COMM,MESSAGE "
            "_UID=0 _COMM=sshd _COMM=sshd-session")
SSHD_LOG_LAST = 100000
SSHD_LOG_WAIT = 30
ACCEPTED = re.compile(r"Accepted ([a-z-]+)\S* for (\S+) from (\S+) port ([0-9]+) ssh2")
# sshd's methods that use no key, which keys only would take away ("none": an empty password).
WITH_PASSWORD = ("password", "keyboard-interactive", "none")
NPMRC = "/etc/npmrc"                    # npm's file for every user of the system on Debian and Ubuntu
NPM_RULE = "min-release-age=7"          # npm takes no package version that was published less than seven days ago
NPM_RULE_LINE = re.compile(r"^\s*min-release-age\s*=", re.M)


def put_file(path, text, mode, uid=None, gid=None):
    """The whole file at once, as root: a new file beside it, then renamed over it, so a reader never sees half.
    `text` as bytes is written as it is, for a file whose bytes are not all UTF-8."""
    folder = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(dir=folder, prefix=".fleet-")
    try:
        with (os.fdopen(fd, "wb") if isinstance(text, bytes) else os.fdopen(fd, "w", encoding="utf-8")) as f:
            f.write(text)
        os.chmod(temp, mode)
        if uid is not None:
            os.chown(temp, uid, gid)
        os.replace(temp, path)
    except BaseException:
        if os.path.exists(temp):
            os.remove(temp)
        raise


OWNER_ACCESS_NOTE = re.compile(r"[A-Za-z0-9@._+:-]{1,100}")   # a line's own comment, which step 15 keeps as it is
# The first 19 bytes of every Ed25519 public key in SSH's own form: the length and name of its kind, then the length of
# its 32 bytes (RFC 8709).
ED25519_START = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
# In root's key folder: the fingerprints of the keys that the Mac's rotation of the owner access key retired there, and
# the lock that it holds for its read and its write of root's keys (OwnerAccess.remoteRotateScript in the app's FleetCore).
RETIRED_KEYS, KEYS_LOCK = ".founderizer-retired-keys", ".founderizer-keys.lock"


def owner_access_key(line):
    """The key of a public line of one Ed25519 key ("ssh-ed25519 <base64> [comment]"), as base64, or None for any
    other text: another kind of key, options before the key, a key of another length, two lines."""
    parts = str(line).split()
    if len(parts) not in (2, 3) or parts[0] != "ssh-ed25519" or "\n" in str(line).strip():
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    if len(blob) != len(ED25519_START) + 32 or not blob.startswith(ED25519_START):
        return None
    if len(parts) == 3 and not OWNER_ACCESS_NOTE.fullmatch(parts[2]):
        return None
    return base64.b64encode(blob).decode()         # its one form: an older Python takes some forms that sshd does not


def retired_keys(folder_fd, folder):
    """The fingerprints in RETIRED_KEYS of root's key folder (opened as `folder_fd`), or none where there is no such
    file. The file is read as itself, never through a link, and only when it is a plain file."""
    try:
        fd = os.open(RETIRED_KEYS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
    except FileNotFoundError:
        return set()
    except OSError as e:
        raise Stop(f"{folder}/{RETIRED_KEYS} could not be read ({e.strerror}), so root's keys stay as they are") from None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Stop(f"{folder}/{RETIRED_KEYS} is not a plain file, so root's keys stay as they are")
        data = f.read(1 << 20)
    return {entry.strip().decode("ascii", "replace") for entry in data.split(b"\n")} - {""}


def owner_access(line, root=""):
    """As root: the fleet's owner access key in root's authorized_keys, once (hub.sh's word FLEET_OWNER_ACCESS). A hub
    that moved to a server that the owner's Mac did not make can then be reached as root with it, as each other server
    of the fleet can (OwnerAccessKey, OwnerAccessSweep); a copy of an older app holds its private half. It adds one
    line with its own plain comment (OWNER_ACCESS_NOTE), or with none, and changes no other line, no mode of a file
    that is there, and no setting of sshd.
    A line that holds the key after its kind, with any options or comment, is the key already. The key then counts
    for the hardening of step 15 (has_ssh_key), as each key line does.
    As the Mac's rotation of the key does, it holds KEYS_LOCK for its read and its write, and it puts in no key that
    RETIRED_KEYS names: a rotation took that key out of every server, and a copy of an older app can still hold it."""
    key = owner_access_key(line)
    note = "".join(" " + word for word in str(line).split()[2:3])     # the line's own comment, kept as it is
    if key is None:
        raise Stop("FLEET_OWNER_ACCESS is not the public line of one Ed25519 key, so root's authorized_keys stays as it "
                   "is")
    folder = root + "/root/.ssh"
    path = folder + "/authorized_keys"
    if not os.path.lexists(folder):
        os.makedirs(root + "/root", exist_ok=True)       # root's home: always there on a server, not in a test's folder
        os.mkdir(folder, 0o700)
        os.chmod(folder, 0o700)
    named = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key)).digest()).decode().rstrip("=")
    # The folder, the lock and the file are opened as themselves and never through a link, and the file never waits (a
    # FIFO in its place): it is read and written through that one descriptor, and only when it is a plain file.
    try:
        at = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise Stop(f"{folder} could not be opened as a folder of its own ({e.strerror}), so root's keys stay as they are"
                   ) from None
    try:
        try:
            lock = os.open(KEYS_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=at)
        except OSError as e:
            raise Stop(f"{folder}/{KEYS_LOCK} could not be opened as a file of its own ({e.strerror}), so root's keys "
                       "stay as they are") from None
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if named in retired_keys(at, folder):
                raise Stop(f"the fleet's owner access key {named} is retired on this server ({folder}/{RETIRED_KEYS}): "
                           "a rotation took it out of every server of the fleet, so root's authorized_keys stays as it "
                           "is. Give FLEET_OWNER_ACCESS the public line of a key of your own")
            try:
                fd = os.open("authorized_keys", os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                             0o600, dir_fd=at)
            except OSError as e:
                raise Stop(f"{path} could not be opened as a file of its own ({e.strerror}), so root's keys stay as they "
                           "are") from None
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise Stop(f"{path} is not a plain file, so root's keys stay as they are")
            with os.fdopen(fd, "r+b") as f:
                text = f.read().decode("utf-8", errors="replace")
                held = [found for found in map(held_line, text.split("\n")) if found and found[0] == key]
                if held:
                    limited = any(options for _key, options in held)
                    say(f"  root's authorized_keys has the fleet's owner access key already ({named})"
                        + ("; its line keeps its own options, which limit root's login with it" if limited else ""))
                    return
                f.write((("\n" if text and not text.endswith("\n") else "") +
                         f"ssh-ed25519 {key}{note}\n").encode())
        finally:
            os.close(lock)          # which ends the lock
    finally:
        os.close(at)
    say(f"  root's authorized_keys has the fleet's owner access key now ({named}, which `ssh-keygen -lf` of the copy's "
        f"key file shows too)")


# The options that sshd takes before a key in authorized_keys (sshd(8), AUTHORIZED_KEYS FILE FORMAT). A line whose
# options are not all of these is a line that sshd refuses, so its key is not there.
SSHD_KEY_OPTIONS = {"agent-forwarding", "cert-authority", "command", "environment", "expiry-time", "from",
                    "no-agent-forwarding", "no-port-forwarding", "no-pty", "no-user-rc", "no-x11-forwarding",
                    "permitlisten", "permitopen", "port-forwarding", "principals", "pty", "no-touch-required",
                    "verify-required", "restrict", "tunnel", "user-rc", "x11-forwarding"}


def split_options(options):
    """The options of one line, split at each comma outside double quotes, or None when a quote is not closed. A
    backslash goes with a double quote after it, inside or outside quotes, as sshd's sshkey_advance_past_options."""
    parts, quoted, start, i = [], False, 0, 0
    while i < len(options):
        if options[i] == "\\" and options[i + 1:i + 2] == '"':
            i += 1
        elif options[i] == '"':
            quoted = not quoted
        elif options[i] == "," and not quoted:
            parts.append(options[start:i])
            start = i + 1
        i += 1
    if quoted:
        return None
    return parts + [options[start:]]


def held_line(line):
    """(the Ed25519 key, its options) of one line of authorized_keys as sshd reads it, or None: for a comment, a blank
    line, a line of another kind, a line whose options sshd refuses, and a cert-authority line, whose key signs
    certificates and logs nobody in. Words are cut at spaces and tabs only."""
    text = line.lstrip(" \t")
    if not text or text.startswith("#"):
        return None
    options = ""
    if not text.startswith(("ssh-ed25519 ", "ssh-ed25519\t")):
        quoted, i = False, 0
        while i < len(text) and (quoted or text[i] not in " \t"):
            if text[i] == "\\" and text[i + 1:i + 2] == '"':
                i += 1
            elif text[i] == '"':
                quoted = not quoted
            i += 1
        if quoted:
            return None
        options, text = text[:i], text[i:].lstrip(" \t")
        parts = split_options(options)
        if parts is None:
            return None
        names = [re.match(r"([A-Za-z0-9-]+)(=\".*\")?$", part, re.S) for part in parts]
        if not all(names) or any(m.group(1).lower() not in SSHD_KEY_OPTIONS for m in names):
            return None
        if any(m.group(1).lower() == "cert-authority" for m in names):
            return None
    words = re.split(r"[ \t]+", text.strip(" \t"))
    return (words[1], options) if len(words) >= 2 and words[0] == "ssh-ed25519" else None


def held_key(line):
    """The Ed25519 login key of one line of authorized_keys, or None (held_line)."""
    found = held_line(line)
    return found[0] if found else None


def has_ssh_key(root=""):
    """Whether an account of this server logs in with an SSH key: a key line in root's authorized_keys or in that of a
    user in /home. Without one, a server whose SSH takes keys only would let nobody in. Any key line counts, also one
    that the person who runs the hardening does not hold (the provider's key of the server's creation, a lost Mac's):
    `ssh_login` covers that person when their session logged in with a password."""
    for pattern in KEY_FILES:
        for path in glob.glob(root + pattern):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    if any(line.strip() and not line.lstrip().startswith("#") for line in f):
                        return True
            except OSError:
                continue
    return False


def sshd_ancestors(root=""):
    """The ids of sshd's own processes above this one, the nearest first, from /proc: the processes of the SSH session
    that runs this, also through sudo. A detached run has none, because its parent is the system's first process.
    The walk ends at that process, whose parent is 0, which /proc does not have."""
    found, pid = [], "self"
    while pid:
        try:
            with open(f"{root}/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
                status = dict(line.split(":", 1) for line in f if ":" in line)
        except OSError:
            break
        if status.get("Name", "").strip() in SSHD_COMMS:
            found.append(pid)
        pid = status.get("PPid", "").strip()
    return found


def ssh_client(root=""):
    """The client's address and port of the SSH session that this process comes from, by SSH_CONNECTION in its
    environment as it started (/proc/self/environ), which a detached run keeps; None without one."""
    try:
        with open(root + "/proc/self/environ", "rb") as f:
            items = f.read().decode("utf-8", "replace").split("\0")
    except OSError:
        return None
    fields = next((item[len("SSH_CONNECTION="):].split() for item in items if item.startswith("SSH_CONNECTION=")), [])
    return (fields[0], fields[1]) if len(fields) == 4 else None


def session_leader(run, root=""):
    """The leader of the logind session that this process belongs to, by its cgroup (session-<id>.scope): the process
    that logged that session's login line. A detached run keeps its session's cgroup, also through sudo. None for a
    process in no session: a service, cloud-init, a container's own command."""
    try:
        with open(root + "/proc/self/cgroup", encoding="utf-8", errors="replace") as f:
            found = re.search(r"/session-([A-Za-z0-9]+)\.scope", f.read())
    except OSError:
        return None
    if not found:
        return None
    try:
        out = run(f"loginctl show-session -p Leader --value {found.group(1)}", timeout=SSHD_LOG_WAIT)[1].strip()
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    return out if out.isdigit() else None


def sshd_logins(run, more):
    """sshd's "Accepted" lines in the journal, oldest first, as (process id, method, user, client address, client
    port): SSHD_LOG with `more`, journalctl's own matches or options. The process id is the journal's own (_PID), and
    a message counts only from its start, so words that a client or a user put in a line change nothing. A read that
    fails, or that takes longer than SSHD_LOG_WAIT, finds no line."""
    try:
        out = run(f"{SSHD_LOG} {more}", timeout=SSHD_LOG_WAIT)[1]
    except (subprocess.SubprocessError, OSError, ValueError):
        return []
    found = []
    for line in out.splitlines():
        try:
            entry = json.loads(line)
            hit = ACCEPTED.match(entry["MESSAGE"])
        except (ValueError, TypeError, KeyError):
            continue
        if hit:
            found.append((entry.get("_PID"), *hit.groups()))
    return found


def ssh_login(run, root=""):
    """How the SSH session that runs this logged in, by sshd's own "Accepted" line for it: (method, user), such as
    ("publickey", "root") or ("password", "admin"), or None when no line is found: a run in the server's console, a run
    that no SSH session started, a log that this system does not keep, a read that failed.

    Three ways find the session, in this order: an sshd process above this one, the leader of this process's logind
    session (both by process id, in one read of the journal's own index), and the client's address and port of
    SSH_CONNECTION among sshd's newest SSHD_LOG_LAST lines. Each takes its newest line: a process id or a client's
    port can have served an older session."""
    pids, leader = sshd_ancestors(root), session_leader(run, root)
    if leader and leader not in pids:
        pids.append(leader)
    if pids:
        newest = {pid: (method, user) for pid, method, user, _address, _port in
                  sshd_logins(run, " ".join(f"_PID={pid}" for pid in pids))}
        for pid in pids:
            if pid in newest:
                return newest[pid]
    client = ssh_client(root)
    if client:
        by_client = [(method, user) for _pid, method, user, address, port in sshd_logins(run, f"-n {SSHD_LOG_LAST}")
                     if (address, port) == client]
        if by_client:
            return by_client[-1]
    return None


def one_line(text, limit=200):
    """What a program said on several lines, as one line of words, cut to its last `limit` characters."""
    return " ".join((text or "").split())[-limit:]


def harden_ssh(check, run, root=""):
    """SSH takes keys only, with no X11 forwarding, through one file in sshd's own folder. sshd checks the new file
    (sshd -t) before it reloads, and a file that it refuses is taken back. sshd's checks get the folder that they need
    first (`sshd_folder`), so they answer also while SSH's service is stopped and its socket waits for the next
    connection, which then starts sshd with the new file. sshd also checks its files once before the write: a check
    that fails already is a fault of the server's own files, so nothing is written, and the words are sshd's own and
    do not blame the new file.

    Nothing is written either when the session that runs this logged in over SSH with a password (`ssh_login`): the
    key that `has_ssh_key` finds can be one that its person does not hold, and keys only would then leave them the
    provider's console alone. Where sshd's own files take keys only already (another run, the Mac app's own repair),
    the words say so, and they tell that person to put a key of their own in place before they log out. A session that
    logged in with a key, and a run where no line of a session is found (the server's console, a log that this system
    does not keep), go on as before. The words of what it did."""
    _code, out, _err = run("systemctl is-active ssh.service ssh.socket")
    if "active" not in out.split():
        return "SSH: OpenSSH does not run on this server, so no password lets anybody in through it"
    if not has_ssh_key(root):
        return ("SSH keeps password login: no account on this server has an SSH key, and a server that takes keys only "
                "would let nobody in")
    login = ssh_login(run, root)
    if login and login[0] in WITH_PASSWORD:
        if lifecycle.sshd_keys_only(root + lifecycle.SSHD_CONFIG):
            return ("SSH takes keys only already: sshd's own files let nobody in with a password, but the session that "
                    "runs this step logged in with a password, so its next login with one is refused. Before you log "
                    f"out, add an SSH key that you hold to ~{login[1]}/.ssh/authorized_keys.")
        return ("SSH keeps password login: the session that runs this step logged in with a password, so its owner "
                "may hold no key that this server takes. Log in with an SSH key and run it again.")
    if not os.path.isdir(root + SSHD_DIR):
        return "SSH keeps its settings: this system has no folder for sshd's own files"
    path = root + SSHD_HARDENING
    try:
        with open(path, encoding="utf-8") as f:
            before = f.read()
    except OSError:
        before = None
    if check:
        return "would make SSH take keys only, with no X11 forwarding" if before != SSHD_TEXT \
            else "SSH takes keys only already, with no X11 forwarding"
    sshd_folder(root)
    if before != SSHD_TEXT:
        code, out, err = run("sshd -t")
        if code != 0:
            return ("SSH keeps its settings: sshd's own check fails on this server before any change "
                    f"({one_line(err) or one_line(out)})")
        put_file(path, SSHD_TEXT, 0o644, *((0, 0) if not root else ()))
        code, out, err = run("sshd -t")
        if code != 0:
            if before is None:
                os.remove(path)
            else:
                put_file(path, before, 0o644, *((0, 0) if not root else ()))
            return f"SSH keeps its settings: sshd refused the new file ({one_line(err) or one_line(out)})"
    run("systemctl try-reload-or-restart ssh.service")      # a session that is open keeps going
    code, out, _ = run(SSHD_READ)
    seen = dict(line.split(" ", 1) for line in out.lower().splitlines() if " " in line)
    still = [key for key, value in SSHD_WANTED.items() if seen.get(key) != value]
    if code != 0 or still:
        return "SSH does not take keys only yet: " + ("an earlier file of sshd sets " + ", ".join(still)
                                                      if code == 0 else "sshd -T did not answer")
    return "SSH takes keys only, with no X11 forwarding"


def harden_npm(service_user, check, root="", account=None):
    """npm takes no package version that is newer than seven days: for every user of the system (/etc/npmrc) and for
    the service user (its ~/.npmrc), each where no min-release-age line is yet, so a line of the owner's own stays. A
    new /etc/npmrc holds that one line and nothing else. The words of what it did."""
    if account is None:
        try:
            entry = pwd.getpwnam(service_user)
            account = (entry.pw_dir, entry.pw_uid, entry.pw_gid)
        except KeyError:
            account = None
    files = [(root + NPMRC, 0o644, None if root else 0, None if root else 0)]
    if account:
        files.append((root + os.path.join(account[0], ".npmrc"), 0o600, account[1], account[2]))
    added = []
    for path, mode, uid, gid in files:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            text = None
        except OSError:
            continue
        if text is not None and NPM_RULE_LINE.search(text):
            continue
        added.append(path[len(root):])
        if check:
            continue
        if text is None:
            put_file(path, NPM_RULE + "\n", mode, uid, gid)
        else:
            st = os.stat(path)
            put_file(path, text + ("" if not text or text.endswith("\n") else "\n") + NPM_RULE + "\n",
                     stat.S_IMODE(st.st_mode), st.st_uid if not root else None, st.st_gid if not root else None)
    if not added:
        return "npm takes no package version newer than seven days already"
    return ("would make" if check else "made") + " npm take no package version newer than seven days (" + \
        ", ".join(added) + ")"


def harden_tailscale(check, run, own=False):
    """Tailscale updates itself, which is its own setting for a new device of a new tailnet. The words of what it did.
    `own`: a server that its owner set up by hand (maintain_machine's own_ssh). There a choice that somebody made stays,
    on or off, and so does one that cannot be read; only a server where nobody chose gets them."""
    if check:
        return "would turn on Tailscale's own updates"
    if own:
        code, out, _err = run("tailscale debug prefs")      # its output is never said: it holds the node's settings
        try:
            chosen = json.loads(out)["AutoUpdate"]["Apply"] if code == 0 else "unread"
        except (ValueError, KeyError, TypeError):
            chosen = "unread"
        if chosen is not None:
            return {True: "Tailscale updates itself already",
                    False: "Tailscale's own updates stay off: this server's own setting"}.get(
                chosen if isinstance(chosen, bool) else None,
                "Tailscale's own updates stay as they are: its settings cannot be read")
    code, out, err = run("tailscale set --auto-update")
    if code != 0:
        return f"Tailscale's own updates stay as they are: {(err or out).strip()[-200:] or 'tailscale did not answer'}"
    return "Tailscale updates itself"


# Memory (the owner, 17 November 2026: "I dont want to be doing devops work on the fleet", after three servers of 4 GB
# with no swap ran out of memory in five days and each repair came to the owner as a root command or a click at the
# provider). Two parts. A swap file, as a reserve for a moment of full memory. And one limit for all users' processes
# together: the agents' sessions, their helpers and each login are in systemd's user.slice, and SSH, Tailscale and the
# system's own services are not. With the limit, the kernel ends the largest process of that group when the group is
# full, one of an agent's session first (fleet.score_server), and the rest of the server keeps its memory. With no
# limit the whole server takes the fault: on 17 November 2026 one server stayed at 95% of its memory for 55 minutes
# and then for 22, the kernel ended no process, and nothing answered until a restart at the provider. Measured on
# Ubuntu 24.04 (4 GB, cgroup v2, systemd 255) that this step hardened: a job that takes all the memory was ended after
# 9 seconds with the swap off and after 21 with it, and a program of the system, one of the service user and one of a
# second agent's user had no silence over 0.3 s.
SWAP_FILE = "/swapfile"
SWAP_LINE = SWAP_FILE + " none swap sw 0 0"
SWAP_MOST = 4 << 30                     # the largest swap file that the step makes: the memory, 4 GiB at most
SWAP_SPARE = 5 << 30                    # the free disk space that stays beside it
SWAP_SYSTEMS = ("ext2/ext3", "ext4")    # `stat -f -c %T /`: where a file that fallocate made can be swap
FSTAB = "/etc/fstab"
SWAP_SYSCTL = "/etc/sysctl.d/60-fleet-swap.conf"
SWAPPINESS = ("vm.swappiness", "/proc/sys/vm/swappiness", "60")     # the key, the kernel's word, and its default
SWAP_SYSCTL_TEXT = (
    "# Founderizer writes this file (hubsetup.py harden) with its swap file, /swapfile: the kernel takes that swap\n"
    "# as a reserve for a moment of full memory, and not as working memory.\n"
    "# To undo both: swapoff /swapfile, delete /swapfile, its line in /etc/fstab and this file, then run\n"
    "# sysctl -w vm.swappiness=60\n"
    "vm.swappiness = 10\n")
MEMORY_SHARE = 85                       # percent of the server's memory for all users' processes together
MEMORY_SWAP_SHARE = 50                  # and of swap, as a percent of the memory: a job that leaks ends sooner
MEMORY_DIR = "/etc/systemd/system/user.slice.d"
# The file's name sorts before the usual names of such files (10-..., 50-..., a word) on purpose. systemd takes the
# drop-ins of a unit from all the places that it reads in the order of their file names, whatever their folder, and
# the last one that sets a value decides. So a file of the server's own that sets MemoryMax decides over this one,
# also one that comes after this step ran, unless its name sorts before this one's (0-..., 00-a...).
MEMORY_LIMIT = MEMORY_DIR + "/00-fleet-memory.conf"
# The text has its two numbers as plain words, so that the app's own copy of it is compared with it byte for byte
# (ServerMemoryTests in app/); test_hub_install holds them to MEMORY_SHARE and MEMORY_SWAP_SHARE.
MEMORY_TEXT = (
    "# Founderizer writes this file (hubsetup.py harden): all users' processes together (the agents' sessions and\n"
    "# their helpers, the fleet's own services, each login) get at most 85% of this server's memory, and of its\n"
    "# swap as much as half of the memory. When both are full, the kernel ends the largest process of that group.\n"
    "# SSH, Tailscale and the system's own services are not in the group and keep the rest, so the server still\n"
    "# takes a login. systemd reads the percents at each start, so they follow a server that grows.\n"
    "# A file of this server's own that sets MemoryMax for user.slice decides over this one when its name sorts\n"
    "# after this file's: systemd takes such files in the order of their names, and the last one decides.\n"
    "# To undo it: delete this file, then run  systemctl daemon-reload\n"
    "[Slice]\n"
    "MemoryAccounting=yes\n"
    "MemoryMax=85%\n"
    "MemorySwapMax=50%\n")
# The places where systemd reads a unit's files and its drop-ins. A file of the server's own in any of them that
# sets a limit for user.slice is the server's choice: harden_memory then writes nothing, and where this step's file
# is there too, the other file decides by its name (MEMORY_LIMIT).
MEMORY_PLACES = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
                 "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                 "/usr/lib/systemd/system", "/lib/systemd/system")

# A server that stops (the same words of the owner's): two settings of the kernel's own, so that the server restarts by
# itself, at night too, with no agent, no owner's Mac and no key of its provider. Ubuntu's kernel waits forever after a
# panic (kernel.panic = 0), and a server at Hetzner has no watchdog device, so a server that stopped answered nothing
# until a restart at its provider. The kernel's software watchdog (softdog) is a device that restarts the server when
# the program that holds it open stops pinging it, and systemd pings it when RuntimeWatchdogSec is set. Ubuntu's
# kernel package lists softdog among the modules that never load by themselves, and systemd's loader of
# modules-load.d keeps that list, so a small unit loads it at each start. Measured on Ubuntu 24.04 (kernel 7.0,
# systemd 255) on 18 November 2026: with process 1 stopped, a watchdog of 30 seconds restarted the machine after
# about 30; a kernel crash restarted it after about 20 seconds with kernel.panic = 10, and left it dead with 0;
# systemd took the watchdog at once when softdog loaded after its own start; and `systemctl daemon-reload` reads the
# drop-in again, both ways, so the step and its undo need no restart. A time given to systemd through D-Bus
# (RuntimeWatchdogUSec) is not used: it stays over a daemon-reload and a daemon-reexec, until the next boot.
RESTART_PANIC_KEY = "kernel.panic"
RESTART_PANIC = 10                      # seconds after a kernel panic until the kernel restarts the server
RESTART_PANIC_FILE = "/etc/sysctl.d/60-fleet-restart.conf"
RESTART_PANIC_TEXT = (
    "# Founderizer writes this file (hubsetup.py harden): after a kernel panic the kernel restarts this server\n"
    "# after 10 seconds, where with its default (0) it waits forever and the server answers nothing.\n"
    "# To undo it: delete this file, then run  sysctl -w kernel.panic=0\n"
    "kernel.panic = 10\n")
RESTART_WATCHDOG = 600                  # seconds that systemd may stop before the watchdog restarts the server
RESTART_UNIT_NAME = "fleet-watchdog.service"
RESTART_UNIT = "/etc/systemd/system/" + RESTART_UNIT_NAME
# A start of the unit that hangs would hold sysinit.target, and so the boot, with no end: a oneshot unit has no time
# limit of its own.
RESTART_UNIT_TEXT = (
    "# Founderizer writes this file (hubsetup.py harden): it loads the kernel's software watchdog at each start,\n"
    "# which systemd pings (00-fleet-watchdog.conf). Ubuntu lists softdog among the modules that never load by\n"
    "# themselves, and systemd's own loader keeps that list, so a file in modules-load.d would not load it.\n"
    "# To undo it: systemctl disable fleet-watchdog.service, delete this file and 00-fleet-watchdog.conf, then\n"
    "# run  systemctl daemon-reload\n"
    "[Unit]\n"
    "Description=The kernel's software watchdog, which systemd pings\n"
    "DefaultDependencies=no\n"
    "Before=sysinit.target\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "TimeoutStartSec=30s\n"
    "ExecStart=-/sbin/modprobe softdog\n"
    "\n"
    "[Install]\n"
    "WantedBy=sysinit.target\n")
RESTART_CONF_DIR = "/etc/systemd/system.conf.d"
# The name sorts before the usual names of such files, as the memory limit's does: systemd takes the drop-ins of its
# own configuration in the order of their file names, and the last one that sets a value decides.
RESTART_CONF = RESTART_CONF_DIR + "/00-fleet-watchdog.conf"
RESTART_CONF_TEXT = (
    "# Founderizer writes this file (hubsetup.py harden): systemd pings the watchdog device that\n"
    "# fleet-watchdog.service loads, and when systemd stops for 10 minutes the watchdog restarts this server.\n"
    "# A drop-in of this server's own that sets RuntimeWatchdogSec decides over this one when its name sorts\n"
    "# after this file's: systemd takes such files in the order of their names, and the last one decides.\n"
    "# To undo it: delete this file, then run  systemctl daemon-reload\n"
    "[Manager]\n"
    "RuntimeWatchdogSec=10min\n")
# Where systemd reads its own configuration: its file, and the folders of its drop-ins. A file of the server's own
# there that sets RuntimeWatchdogSec is the server's choice.
RESTART_CONF_PLACES = ("/etc/systemd/system.conf", "/etc/systemd/system.conf.d", "/run/systemd/system.conf.d",
                       "/usr/local/lib/systemd/system.conf.d", "/usr/lib/systemd/system.conf.d")
# The watchdog program itself (its file in /etc stays after an `apt remove`, so it says nothing): a server that has it
# has a watchdog of its own, which would find the device held by systemd at its next boot.
RESTART_DAEMON = "/usr/sbin/watchdog"
# The link that enabling the unit makes: a unit with no such link loads no softdog at the next start, so a watchdog
# that is active now is not in force by itself.
RESTART_WANTS = "/etc/systemd/system/sysinit.target.wants/" + RESTART_UNIT_NAME
# softdog now, as the unit loads it at each start. While systemd holds no watchdog device and the drop-in is in force, it
# tries to open one at each reload and each time its own loop wakes, and systemd 259 at most once in five seconds: a
# device that comes after a try waits for the next one, which on a quiet server can take minutes. So softdog loads
# before the reload that reads the drop-in. Where the drop-in was in force before softdog loaded, a try in the five
# seconds before that reload holds its try back, and one more reload RESTART_RETRY seconds later opens the device.
RESTART_LOAD = "modprobe softdog"
RESTART_RETRY = 6


def swap_now(root=""):
    """The swap that the kernel uses now, by the names in /proc/swaps, or None when that file cannot be read."""
    try:
        with open(root + "/proc/swaps", encoding="utf-8", errors="replace") as f:
            return [line.split()[0] for line in f.read().splitlines()[1:] if line.split()]
    except OSError:
        return None


def fstab_swap(root=""):
    """Whether /etc/fstab has a line for swap: a line that is no comment, with `swap` as its type."""
    try:
        with open(root + FSTAB, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return False
    return any(len(fields) > 2 and fields[2] == "swap" for fields in
               (line.split() for line in lines if not line.lstrip().startswith("#")))


def memory_bytes(root=""):
    """The server's memory in bytes, by /proc/meminfo, or None when it cannot be read."""
    try:
        with open(root + "/proc/meminfo", encoding="ascii", errors="replace") as f:
            found = re.search(r"^MemTotal:\s+(\d+) kB", f.read(), re.M)
    except OSError:
        return None
    return int(found.group(1)) * 1024 if found else None


class SwapStep(Exception):
    """A command of the swap file's making that did not work, with the words for the step's line."""


def make_swap_file(path):
    """The swap file before it has any size: a new file for root only, and only where nothing is at its name, a
    link included."""
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))


def swap_line_there(root=""):
    """Whether /etc/fstab holds the swap file's own line (SWAP_LINE), as a whole line. A table that cannot be read
    says no."""
    try:
        with open(root + FSTAB, "rb") as f:
            return SWAP_LINE.encode("ascii") in f.read().splitlines()
    except OSError:
        return False


def disk_free(path):
    """The free bytes of the disk that holds `path`, as a user that is not root has them."""
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def own_swappiness(root=""):
    """What sets vm.swappiness on this server besides this step's own text, or None: another sysctl file
    (system_sysctl_setting), a file of another text or a link at this step's name, or, with no file of this step's, a
    kernel that holds another value than its default. The swap file's step then leaves the kernel's value alone."""
    (key, live, default), path = SWAPPINESS, root + SWAP_SYSCTL
    own = system_sysctl_setting(key, SWAP_SYSCTL, root)
    if own or os.path.islink(path):
        return own or SWAP_SYSCTL
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return SWAP_SYSCTL if f.read() != SWAP_SYSCTL_TEXT else None
    except FileNotFoundError:
        now = sysctl_value(root + live)
        return f"the kernel holds {now}" if now not in (None, default) else None


def harden_swap(check, run, root=""):
    """A swap file for a server that has no swap: as large as its memory, 4 GiB at most, with its line in /etc/fstab
    and the kernel told to keep it as a reserve. A server that has swap, names one in /etc/fstab or has a file at that
    name keeps what it has, and so does one whose disk or file system cannot take the file: the limit of harden_memory
    protects that server alone. A swappiness of the server's own stays too (own_swappiness). The file is made for root
    only before it has any size, and only where nothing is at its name; whatever stops a later step takes the swap and
    the file away again, and the table's line is written last and whole. The words of what it did."""
    active = swap_now(root)
    if active is None:
        return "swap stays as it is: this system does not say what swap it has"
    if active:
        return f"this server has swap already ({', '.join(active)})"
    if fstab_swap(root):
        return f"swap stays as it is: {FSTAB} names a swap of this server's own, which is not on"
    path = root + SWAP_FILE
    if os.path.lexists(path):
        return f"swap stays as it is: {SWAP_FILE} is there and is not swap now"
    memory = memory_bytes(root)
    if not memory:
        return "no swap file: this system does not say how much memory it has"
    size = min(SWAP_MOST, -(-memory // (1 << 30)) << 30)
    code, out, _err = run("stat -f -c %T /")
    if code != 0 or out.strip() not in SWAP_SYSTEMS:
        return f"no swap file: the file system of / ({out.strip() or 'not read'}) needs a way of its own for one"
    try:
        free = disk_free(root or "/")
    except OSError:
        return "no swap file: the free space of the disk cannot be read"
    if free < size + SWAP_SPARE:
        return (f"no swap file: the disk has {free >> 30} GiB free, and a file of {size >> 30} GiB needs "
                f"{(size + SWAP_SPARE) >> 30}")
    try:                # the table as its bytes are: a byte that is no UTF-8 stays as it is
        with open(root + FSTAB, "rb") as f:
            table = f.read()
        st = os.stat(root + FSTAB)
    except OSError as e:
        return f"no swap file: {FSTAB} cannot be read ({e.strerror or e})"
    if check:
        return f"would add a swap file of {size >> 30} GiB ({SWAP_FILE})"
    # From the file's making on, whatever stops a step, also a command that runs out of its time, a table that
    # cannot be written, a hang-up of the session or a stop of the program (stops_raise), takes the swap and the
    # file away again, so that no start finds a file that nothing names and no later run finds "a file at the
    # name". The table's line is the last step, and it is written whole. What nothing can catch (the server loses
    # its power, the program is killed outright) can leave the file with no line: every later run then leaves the
    # swap as it is, the limit of harden_memory still protects the server, and deleting /swapfile lets the next run
    # make it again.
    # The cleanup takes the file away only while the table does not name it (swap_line_there): a stop that comes
    # just after the table's line is written leaves a swap that is whole, and never a line for a file that is gone.
    with stops_raise():
        made = None     # None while the file is being made: a stop in that moment may have left it
        try:
            try:
                make_swap_file(path)
            except OSError as e:    # something is at the name, or the file cannot be made: nothing to take away
                made = False
                return f"no swap file: {SWAP_FILE} cannot be made ({e.strerror or e})"
            made = True
            for step in (f"fallocate -l {size} {SWAP_FILE}", f"mkswap -q {SWAP_FILE}", f"swapon {SWAP_FILE}"):
                code, out, err = run(step)
                if code != 0:
                    raise SwapStep(f"{step.split()[0]} did not work ({one_line(err) or one_line(out) or code})")
            put_file(root + FSTAB, table + (b"" if not table or table.endswith(b"\n") else b"\n")
                     + SWAP_LINE.encode("ascii") + b"\n", stat.S_IMODE(st.st_mode),
                     st.st_uid if not root else None, st.st_gid if not root else None)
        except BaseException as e:
            if made is not False and not swap_line_there(root):
                with contextlib.suppress(Exception):
                    run(f"swapoff {SWAP_FILE}")
                with contextlib.suppress(OSError):
                    os.remove(path)
            if not isinstance(e, Exception):    # a stop of the whole run: it goes on, with the server as one whole
                raise
            return "no swap file: " + (str(e) if isinstance(e, SwapStep) else
                                       f"a step stopped ({type(e).__name__}: {one_line(str(e)) or 'no words'})")
    try:                # the swap is on and the table names it: a fault of the kernel's setting takes nothing back
        own = own_swappiness(root)
        if own:
            return (f"added a swap file of {size >> 30} GiB ({SWAP_FILE}); how much the kernel uses it is this "
                    f"server's own setting ({SWAPPINESS[0]}: {own})")
        os.makedirs(os.path.dirname(root + SWAP_SYSCTL), mode=0o755, exist_ok=True)
        put_file(root + SWAP_SYSCTL, SWAP_SYSCTL_TEXT, 0o644, *((0, 0) if not root else ()))
        run(f"sysctl -q -p {SWAP_SYSCTL}")
    except Exception as e:
        return (f"added a swap file of {size >> 30} GiB ({SWAP_FILE}), as a reserve; the kernel's setting for it "
                f"({SWAP_SYSCTL}) was not written ({type(e).__name__}: {one_line(str(e)) or 'no words'})")
    return f"added a swap file of {size >> 30} GiB ({SWAP_FILE}), as a reserve"


def own_memory_limits(root=""):
    """The files of this server's own that set the memory limit of all users' processes: each file of systemd's for
    user.slice (a drop-in, or the unit itself) and each drop-in for every slice (slice.d), in each place that
    systemd reads (MEMORY_PLACES), other than this step's own file, that has a line `MemoryMax=` or, by its old
    name, `MemoryLimit=`. Also one that systemd has not read yet, one that `systemctl set-property` wrote, and one
    that says `infinity`: each is the server's own setting, whatever it sets. As systemd does, a file whose name
    starts with a dot is not read (glob)."""
    found = []
    for place in MEMORY_PLACES:
        here = glob.escape(root + place)
        for path in sorted(glob.glob(here + "/user.slice.d/*.conf")) + [root + place + "/user.slice"] + \
                sorted(glob.glob(here + "/slice.d/*.conf")):
            if path == root + MEMORY_LIMIT:
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            if re.search(r"(?m)^\s*Memory(Max|Limit)\s*=", text) and path[len(root):] not in found:
                found.append(path[len(root):])
    return found


@contextlib.contextmanager
def stops_raise():
    """While a step must not be cut in the middle: a hang-up of the session that runs it (SIGHUP) and a stop
    (SIGTERM) raise SystemExit where the program is, so that the step's own cleanup runs before the program ends.
    Each signal has its earlier handling again at the end. Outside the main thread, where Python sets no handler,
    nothing changes."""
    def stop(number, _frame):
        raise SystemExit(128 + number)
    kept = {}
    try:
        for number in (signal.SIGHUP, signal.SIGTERM):
            try:
                kept[number] = signal.signal(number, stop)
            except ValueError:
                pass
        yield
    finally:
        for number, handler in kept.items():
            signal.signal(number, handler)


def harden_memory(check, run, root=""):
    """One memory limit for all users' processes together (MEMORY_TEXT), through one file of systemd's own for
    user.slice, which systemd takes at once. A server that sets such a limit in a file of its own keeps it
    (own_memory_limits), also where systemd has not read that file yet, and so does one whose kernel says a limit
    with no file of this step's. Where the kernel has no file for that group, nothing is written. The words of what
    it did."""
    live, path = root + lifecycle.USER_SLICE_MAX, root + MEMORY_LIMIT
    try:
        with open(path, encoding="utf-8") as f:
            before = f.read()
    except OSError:
        before = None
    limited = lifecycle.memory_guard(live)
    if limited is None:
        return "no memory limit for the users' processes: this system has no memory group for them that it can set"
    own = own_memory_limits(root)
    if own:
        return f"the users' processes keep this server's own setting of their memory limit ({own[0]})"
    if limited and before is None:
        return "the users' processes have a memory limit of this server's own already"
    if limited and before == MEMORY_TEXT:
        return f"the users' processes together have at most {MEMORY_SHARE}% of the memory already"
    if check:
        return f"would give the users' processes together at most {MEMORY_SHARE}% of the memory"
    if before != MEMORY_TEXT:
        os.makedirs(root + MEMORY_DIR, mode=0o755, exist_ok=True)
        put_file(path, MEMORY_TEXT, 0o644, *((0, 0) if not root else ()))
    code, out, err = run("systemctl daemon-reload")
    if code != 0 or not lifecycle.memory_guard(live):
        return ("the memory limit of the users' processes is written and not in force yet: systemd takes it when it "
                f"reads its files again ({one_line(err) or one_line(out) or 'the kernel still says no limit'})")
    return (f"the users' processes together get at most {MEMORY_SHARE}% of the memory: the kernel ends the largest "
            "of them when that and their part of the swap are full, and SSH and Tailscale keep the rest")


# ---------------------------------------------------------------- each agent's user apart on its server (D1)

# Each agent runs as an OS user of its own (agent_users), and its home is its own (mode 700). Three paths stayed open
# between two agents of one server, and between an agent and the fleet's own services: every user saw every other
# user's processes and their command lines in /proc, a session's umask (0002) left its files in the shared /tmp open
# to every user, and one agent's job could take the memory of all of them (harden_memory caps all users together, not
# one). So each agent user gets two drop-ins of systemd's, both written by root alone:
#   - its slice (user-<uid>.slice), MemoryMax=AGENT_MEMORY: one agent's runaway job is ended alone, before it takes
#     the memory of the hub and the other agents. A share and not 1,750 MB: a builder's tests may need more, and must
#     not be killed. A code reviewer runs no tests and gets 1,750 MB through ops-root's user-memory form, whose file
#     (50-fleet-user-memory.conf) sorts after AGENT_APART, so it decides.
#   - its manager (user@<uid>.service), which starts the agent's helper, and with it the runtime, the sessions and
#     their tools: ProtectProc=invisible gives that manager and everything it starts a /proc of their own with
#     hidepid=invisible, so the agent sees only its own processes; TMPDIR names a folder in its home, of mode 700, so a
#     program that takes its temporary files where TMPDIR says leaves none in the shared /tmp; FLEET_AGENT_APART is the
#     mark of the drop-in's text (apart_mark), by which this step knows a manager that runs with it. No UMask=: Ubuntu's
#     pam_umask sets 0002 after it (Tess T-12928 finding 1), so the helper sets its own (fleet.private_umask).
# A file of the server's own that sets a memory limit for one agent's user decides (apart_memory): this step then writes
# no limit for that user, because systemd takes the drop-ins of a unit in the order of their names over all its folders.
# The limits are written for every agent user, also one whose ~/.tmp is not a folder of its own (a file, a link): that
# manager gets no TMPDIR, and the user is named in APART_WAITING (finding 7). Every other user (root, the hub's, the
# vault's, the egress gate's, a login) keeps the whole /proc. ProtectProc and TMPDIR hold from the next start of that
# user's manager (a start of the server, or of user@<uid>.service). Lingering starts a new user's manager before they
# exist (the join's agent_users, Add agent's fleet-agent-user, whose bytes devops pins and which stays as it is): so
# this step starts again a manager that runs without them when nothing of its agent runs, and only then, because a
# restart would end the agent's sessions; it reads the manager again after that restart, and never restarts it a
# second time for the same text (APART_RESTARTED), so a restart that does not give them is said and not repeated every
# run. A busy manager, or one that cannot be read, waits for its next start (finding 6). A manager that should run (its
# user lingers, or this step's restart took it down) and does not is started, at every run, and with its drop-in always:
# an agent that makes its own start fail must not get out of the settings by it. Each such user is named in
# APART_WAITING. The join takes the step for the users it made (agents_apart_new), root's maintenance
# (maintain_machine) for every user. The slice's limit holds at systemd's next reload, which this step makes, and makes
# again at each run until one succeeds (APART_RELOAD, finding 8).
# An agent user can make no cron or at job (APART_DENY): such a job runs in system.slice, outside both limits and with
# the host's whole /proc (finding 4). A job that an agent made before leaves the spool for APART_JOBS, root's alone.
# An agent user is what the fleet calls one (ports.py, vault.py, ops-root's user-memory): in AGENT_GROUP, by its own
# group or as a member, not in APART_BROWSERS (a browser's user runs its browser in user.slice itself), not uid 0. A
# file of this step's whose uid is no agent user's (a user removed, whose uid a later user would take) goes.
AGENT_APART = "40-fleet-agent-apart.conf"
AGENT_MEMORY = "75%"
AGENT_TMP = ".tmp"
APART_UNITS = "/etc/systemd/system"
APART_BROWSERS = "fleet-browsers"       # ports.BROWSER_GROUP
APART_HOME = r"/home/[a-z_][a-z0-9_-]{0,31}"
APART_STATE = "/var/lib/fleet-agent-apart"              # root's own, mode 755 (its files say no secret)
APART_WAITING = APART_STATE + "/waiting"    # the agent users that are not wholly apart yet, one line of why for each
APART_RESTARTED = APART_STATE + "/restarted"    # "<uid> <mark>": a manager this step restarted for that text
APART_RELOAD = APART_STATE + "/reload"      # there while systemd has not read a change of this step's
APART_LINGER = "/var/lib/systemd/linger"    # one file for each user whose manager systemd starts with the server
APART_FLEET = (AGENT_APART, "50-fleet-user-memory.conf")    # the fleet's own drop-ins of a slice: this, and ops-root's
APART_JOBS = APART_STATE + "/jobs"          # the cron and at jobs that agent users made before APART_DENY
APART_DENY = ("/etc/cron.deny", "/etc/at.deny")
APART_ALLOW = ("/etc/cron.allow", "/etc/at.allow")      # where one is there, cron or at reads it and not the deny file
APART_DENY_SHUT = ("/etc/at.deny",)     # where it is not there, its program already lets no user but root (at(1))
APART_SPOOLS = ("/var/spool/cron/crontabs", "/var/spool/cron/atjobs")


def apart_texts(home, tmp=True):
    """(the slice's drop-in, the manager's drop-in) of one agent user whose home is `home`; `tmp`: its AGENT_TMP is a
    folder of its own, which TMPDIR then names. The manager's ends with the mark of its text (apart_mark)."""
    head = "# Founderizer writes this file (hubsetup.py agents_apart) for one agent's user.\n" \
           "# To undo it: delete it, then run  systemctl daemon-reload\n"
    body = "[Service]\nProtectProc=invisible\n" + (f"Environment=TMPDIR={home}/{AGENT_TMP}\n" if tmp else "")
    mark = hashlib.sha256(body.encode()).hexdigest()[:16]
    return (head + "[Slice]\nMemoryAccounting=yes\nMemoryMax=" + AGENT_MEMORY + "\n",
            head + body + f"Environment=FLEET_AGENT_APART={mark}\n")


def apart_memory(uid, root=""):
    """The file of the server's own that sets a memory limit for the slice of the user `uid`, or None: a drop-in for
    that user, for each user (user-.slice.d) or for each slice, or the unit itself, in each place that systemd reads
    (MEMORY_PLACES), whatever limit it sets, as own_memory_limits reads those of all users together."""
    for place in MEMORY_PLACES:
        paths = [f"{place}/user-{uid}.slice"]
        for folder in (f"{place}/user-{uid}.slice.d", f"{place}/user-.slice.d", f"{place}/slice.d"):
            try:
                names = sorted(os.listdir(root + folder))
            except OSError:
                continue
            paths += [f"{folder}/{name}" for name in names
                      if name.endswith(".conf") and not name.startswith(".") and name not in APART_FLEET]
        for path in paths:
            try:
                with open(root + path, encoding="utf-8", errors="replace") as f:
                    if re.search(r"(?m)^\s*Memory(Max|Limit)\s*=", f.read()):
                        return path
            except OSError:
                continue
    return None


def apart_mark(text):
    "The mark of a manager's drop-in: what its manager's environment holds when it runs with that text."
    return re.search(r"^Environment=FLEET_AGENT_APART=([0-9a-f]+)$", text, re.M)[1]


def apart_accounts(root=""):
    """[(name, uid, gid, home)] of each agent user of this server, from its own files (passwd and group)."""
    groups = {}
    with open(root + "/etc/group", encoding="utf-8", errors="replace") as f:
        for line in f:
            part = line.rstrip("\n").split(":")
            if len(part) == 4 and part[2].isdigit():
                groups[part[0]] = (int(part[2]), set(filter(None, part[3].split(","))))
    found = []
    with open(root + "/etc/passwd", encoding="utf-8", errors="replace") as f:
        for line in f:
            part = line.rstrip("\n").split(":")
            if len(part) != 7 or not part[2].isdigit() or not part[3].isdigit():
                continue
            name, uid, gid, home = part[0], int(part[2]), int(part[3]), part[5]
            def member(group):
                return group in groups and (gid == groups[group][0] or name in groups[group][1])
            if uid != 0 and member(AGENT_GROUP) and not member(APART_BROWSERS):
                found.append((name, uid, gid, home))
    return found


def apart_tmp(path, uid, gid, check):
    """The agent's own temporary folder `path` (its home's AGENT_TMP), mode 700 and its own: made or put right with
    the folder's own descriptor, never by a name that the agent could turn into a link to a file of root's. None when
    it is as it should be or now is, else the words of why not."""
    home = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if check:
            try:
                st = os.stat(os.path.basename(path), dir_fd=home, follow_symlinks=False)
            except FileNotFoundError:
                return "would make it"
            if not stat_dir(st.st_mode):
                return f"{path} is no folder"
            return None if (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (uid, gid, 0o700) else "would put it right"
        try:
            os.mkdir(os.path.basename(path), 0o700, dir_fd=home)
        except FileExistsError:
            pass
        try:
            fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home)
        except OSError as e:        # a link (ELOOP) or a file (ENOTDIR) of the agent's own: root follows neither
            return f"{path} is no folder ({os.strerror(e.errno)})"
        try:
            st = os.fstat(fd)
            if (st.st_uid, st.st_gid) != (uid, gid):
                os.fchown(fd, uid, gid)
            if st.st_mode & 0o7777 != 0o700:
                os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
        return None
    finally:
        os.close(home)


def stat_dir(mode):
    return mode & 0o170000 == 0o040000


def apart_put(path, text, like=None):
    """Root's file `path` with `text`, written whole beside it and renamed over it, of mode 644, or of the mode, owner
    and group of `like` (the stat of the file it replaces); its folder is made with mode 755. True when it changed."""
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return False
    except FileNotFoundError:
        pass
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o755, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=folder, prefix=".fleet-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if like is not None:
            os.chown(temp, like.st_uid, like.st_gid)
        os.chmod(temp, like.st_mode & 0o7777 if like is not None else 0o644)
        os.replace(temp, path)
    except BaseException:
        if os.path.exists(temp):
            os.remove(temp)
        raise
    return True


def apart_manager(uid, mark, run, root=""):
    """(the pid of user@<uid>.service's manager or 0, whether it runs with the drop-in whose mark is `mark` (its
    environment holds FLEET_AGENT_APART=<mark>), the pids of every other process of that uid but the manager's own
    (sd-pam)). Of the last two, None where /proc cannot say (Tess T-12928 finding 6): that is a wait, never an idle
    manager. pam_umask sets the manager's umask whatever its unit says, so the umask tells nothing (finding 1).
    A systemctl that cannot say is (None, None, None), never "no manager" (Tess T-12989). The mark counts only in a
    manager that started after its drop-in was written: the agent's own user.conf can put the mark, which is public,
    in its manager's environment (ManagerEnvironment=), and daemon-reexec keeps the pid and its start (T-12989 6)."""
    code, out, _err = run(f"systemctl show -p MainPID --value user@{uid}.service")
    if code != 0 or not out.strip().isdigit():
        return None, None, None
    pid = int(out.strip())
    if not pid:
        return 0, None, []
    try:
        with open(f"{root}/proc/{pid}/environ", "rb") as f:
            has = f"FLEET_AGENT_APART={mark}".encode() in f.read().split(b"\0")
        if has:     # btime is whole seconds, so the start read may be up to one second early
            has = apart_started(pid, root) + 1 >= os.stat(
                f"{root}{APART_UNITS}/user@{uid}.service.d/{AGENT_APART}").st_mtime
    except (OSError, ValueError, IndexError, StopIteration):
        has = None
    try:
        entries = os.listdir(root + "/proc")
    except OSError:
        return pid, has, None
    others = []
    for entry in entries:
        if not entry.isdigit() or int(entry) == pid:
            continue
        try:
            with open(f"{root}/proc/{entry}/status", encoding="utf-8", errors="replace") as f:
                fields = dict(line.rstrip("\n").split(":", 1) for line in f if ":" in line)
        except OSError:         # a process that ended meanwhile
            continue
        if fields.get("Uid", "").split()[:1] == [str(uid)] and fields.get("Name", "").strip() != "(sd-pam)":
            others.append(int(entry))
    return pid, has, sorted(others)


def apart_start(uid, run):
    """Starts the manager of `uid`, which does not run; reset-failed, because systemd starts no unit that failed too
    often. Who asks reads the manager after it."""
    unit = f"user@{uid}.service"
    run(f"systemctl reset-failed {unit}; systemctl start {unit}")


def apart_away(path, root=""):
    """Takes this step's drop-in `path` away, and its folder when nothing of the server's own is in it. The mark comes
    first (Tess T-12989 finding 3): a run that stops leaves the reload due."""
    apart_put(root + APART_RELOAD, "systemd has not read a change of agents_apart yet\n")
    os.remove(path)
    try:
        os.rmdir(os.path.dirname(path))
    except OSError:
        pass


def apart_started(pid, root=""):
    "When process `pid` started, in seconds since the epoch: /proc/stat's btime and field 22 of /proc/<pid>/stat."
    with open(f"{root}/proc/stat", encoding="ascii", errors="replace") as f:
        boot = next(int(line.split()[1]) for line in f if line.startswith("btime "))
    with open(f"{root}/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
        ticks = int(f.read().rsplit(")", 1)[1].split()[19])     # its name, in brackets, may hold anything
    return boot + ticks / os.sysconf("SC_CLK_TCK")


def apart_keep(src, folder):
    """Moves the job `src` into `folder` (root's alone) under a name that no kept job has yet, so that no job is ever
    overwritten (Tess T-12989 finding 5): a link, which never replaces a name, then the removal of `src`; across two
    file systems a copy instead of the link. The name that it took."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    base = os.path.basename(src)
    for number in range(10000):
        keep = f"{folder}/{base}" + (f".{number}" if number else "")
        try:
            os.link(src, keep, follow_symlinks=False)
        except FileExistsError:
            continue
        except OSError as e:
            if e.errno not in (errno.EXDEV, errno.EPERM, errno.EOPNOTSUPP):
                raise
            try:
                out = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                continue
            try:
                into = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    while True:
                        chunk = os.read(into, 1 << 16)
                        if not chunk:
                            break
                        while chunk:            # a short write (a size limit) never cuts the job short
                            chunk = chunk[os.write(out, chunk):]
                finally:
                    os.close(into)
                os.fsync(out)
            except BaseException:
                os.close(out)
                os.remove(keep)
                raise
            os.close(out)
        os.remove(src)
        return keep
    raise RuntimeError(f"no free name for {base} in {folder}")


def apart_jobs(names, uids, check, root=""):
    """No cron or at job of an agent user (finding 4): its name in each file of APART_DENY, whose lines of the
    server's own, mode, owner and group stay; a job that one made before goes from the spool to APART_JOBS (root's
    alone), never run and never deleted. (files that change or would, words)."""
    changed, words = 0, []
    for path in APART_DENY:
        try:
            with open(root + path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            like = os.lstat(root + path)
        except FileNotFoundError:
            text, like = "", None
        if like is not None and not (like.st_mode & 0o170000 == 0o100000):
            words.append(f"{path} is no file of its own, so it stays as it is")
            continue
        if like is None and path in APART_DENY_SHUT:    # at(1): with neither file only root may, and a new
            continue                                    # at.deny would let every user it does not name (T-12989)
        listed = {line.strip() for line in text.splitlines()}
        new = [name for name in names if name not in listed]
        if new:
            changed += 1
            if not check:
                apart_put(root + path, text + ("\n" if text and not text.endswith("\n") else "")
                          + "".join(name + "\n" for name in new), like)
    for path in APART_ALLOW:
        try:
            with open(root + path, encoding="utf-8", errors="replace") as f:
                listed = [name for name in names if name in {line.strip() for line in f}]
        except OSError:
            continue
        if listed:
            words.append(f"{path} lets " + ", ".join(listed) + " make jobs all the same")
    moved = 0
    for spool in APART_SPOOLS:
        try:
            entries = sorted(os.listdir(root + spool))
        except OSError:
            continue
        for entry in entries:
            try:
                st = os.lstat(f"{root}{spool}/{entry}")
            except OSError:
                continue
            if not (st.st_mode & 0o170000 == 0o100000) or (entry not in names and st.st_uid not in uids):
                continue
            moved += 1
            if not check:
                apart_keep(f"{root}{spool}/{entry}", f"{root}{APART_JOBS}/{os.path.basename(spool)}")
    changed += moved
    if moved and not check:
        words.append(f"{moved} cron or at jobs of agent users kept in {APART_JOBS}, where none runs")
    if changed and not check:
        words.insert(0, "no cron or at job for " + ", ".join(names))
    return changed, words


def apart_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return set(f.read().splitlines())
    except FileNotFoundError:
        return set()


def agents_apart(check=False, run=None, root="", accounts=None, must=()):
    """Each agent user of this server apart from the others (the drop-ins above, APART_DENY), and no file of this
    step's for a uid that is no agent user's. Safe to run again: a file that is as it should be is left as it is, and
    systemd reloads only after a change, or while one was not read (APART_RELOAD). A manager that runs without the
    drop-ins (its environment has not their mark: lingering started it before them, as for a user of Add agent's
    fleet-agent-user) starts again when nothing of its agent runs, and is read again after it; one whose agent runs,
    or that cannot be read, waits for its next start, and is never stopped here: that would end the agent's sessions.
    A manager that should run and does not (its user lingers, or this step's restart took it down) is started, at every
    run. One that does not start stays down with its drop-in and is named: UPKEEP_OFF is the way back, by root's hand.
    Each user that is not wholly apart is named in the words and in APART_WAITING, which Felix's reading reads.
    `must`: users that the join just made, for whom a wait or a missing part is a fault (RuntimeError, after the rest
    is done). The words of what it did."""
    run = run or (lambda script: (lambda r: (r.returncode, r.stdout, r.stderr))(
        subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)))
    accounts = apart_accounts(root) if accounts is None else accounts
    units = root + APART_UNITS
    done, notmp, changed, kept, limited = [], [], [], [], []
    for name, uid, gid, home in accounts:
        if not re.fullmatch(APART_HOME, home):
            why = f"its home {home!r} is not one that the fleet makes"
        else:
            try:
                why = apart_tmp(root + home + "/" + AGENT_TMP, uid, gid, check)
            except OSError as e:        # no home, or a home that is a link: root makes nothing in it
                why = f"its home: {os.strerror(e.errno) if e.errno else e}"
        tmp = not why or why.startswith("would")
        if not tmp:
            notmp.append((name, why))
        slice_text, manager_text = apart_texts(home, tmp)
        own = apart_memory(uid, root)
        if own:
            limited.append(f"{name} ({own})")
        files = ((f"{units}/user-{uid}.slice.d/{AGENT_APART}", None if own else slice_text),    # None: no such file
                 (f"{units}/user@{uid}.service.d/{AGENT_APART}", manager_text))
        for path, text in files:
            try:
                with open(path, encoding="utf-8") as f:
                    same = f.read() == text
            except FileNotFoundError:
                same = text is None
            if not same:
                changed.append(path)
                if not check and text is None:
                    apart_away(path, root)
                elif not check:     # the mark before the change (Tess T-12989 finding 3): a stop leaves the reload due
                    apart_put(root + APART_RELOAD, "systemd has not read a change of agents_apart yet\n")
                    apart_put(path, text)
        done.append(name)
        kept.append((name, uid, apart_mark(manager_text)))
    uids = {uid for _n, uid, _g, _h in accounts}
    try:
        names = sorted(os.listdir(units))
    except FileNotFoundError:
        names = []
    for folder in names:
        number = re.fullmatch(r"user(?:-|@)([0-9]{1,10})\.(?:slice|service)\.d", folder)
        path = f"{units}/{folder}/{AGENT_APART}"
        if number and int(number[1]) not in uids and os.path.lexists(path):
            changed.append(path)
            if not check:
                apart_away(path, root)
    jobs, job_words = apart_jobs(done, uids, check, root) if done else (0, [])
    words = ("would keep " if check else "keeps ") + (", ".join(done) or "no agent user") + " apart"
    if notmp:
        words += "; no private temporary folder: " + "; ".join(f"{n} ({why})" for n, why in notmp)
    if limited:
        words += "; the memory limit is this server's own: " + ", ".join(limited)
    if check:
        count = len(changed) + jobs
        return words + (f" ({count} files would change)" if count else "")
    reload_mark = root + APART_RELOAD
    if changed or os.path.lexists(reload_mark):
        code, out, err = run("systemctl daemon-reload")
        if code != 0:
            words += f"; systemd has not read the change yet ({(err or out).strip()[-200:] or 'no words'})"
            apart_must(must, [n for n, _w in notmp] + [n for n, _u, _m in kept])
            return words
        os.remove(reload_mark)
        words += ": the memory limit holds now"
    words += "".join("; " + w for w in job_words)
    restarted = apart_lines(root + APART_RESTARTED)
    started, up, waiting, failed, down, still = [], [], [], [], [], set()
    for name, uid, mark in kept:
        due = os.path.lexists(f"{root}{APART_LINGER}/{name}")       # its manager should run
        pid, has, others = apart_manager(uid, mark, run, root)
        if pid is None:             # systemd cannot say: a wait, never "no manager"
            waiting.append(name)
            continue
        if pid and not has:
            if has is None or others is None or others:
                waiting.append(name)
                continue
            if f"{uid} {mark}" in restarted:    # restarted once for this text already: never again for it
                failed.append(name)
                still.add(f"{uid} {mark}")
                continue
            code, _out, _err = run(f"systemctl try-restart user@{uid}.service")
            pid, has, _others = apart_manager(uid, mark, run, root)
            if pid != 0 and not has:            # None: systemd cannot say, so no success
                failed.append(name)
                still.add(f"{uid} {mark}")
                continue
            if pid or code == 0 and not due:
                started.append(name)
                continue
            due = True              # that restart took it down
        if pid or not due:          # one that has them, or no manager yet (its first start has them)
            continue
        apart_start(uid, run)
        pid, has, _others = apart_manager(uid, mark, run, root)
        if pid != 0 and not has:
            failed.append(name)
            still.add(f"{uid} {mark}")
        else:                       # down: with its drop-in, and the next run tries it again
            (up if pid else down).append(name)
    if still:
        apart_put(root + APART_RESTARTED, "".join(line + "\n" for line in sorted(still)))
    elif os.path.lexists(root + APART_RESTARTED):
        os.remove(root + APART_RESTARTED)
    apart_record(root, notmp, waiting, failed, down)
    if started:
        words += "; started the idle manager of " + ", ".join(started) + " again, which now has them"
    if up:
        words += "; started the manager of " + ", ".join(up) + ", which did not run"
    if down:
        words += "; apart: its manager does not start: " + ", ".join(down)
    if failed:
        words += "; apart: its manager's restart did not give them: " + ", ".join(failed)
    if waiting:
        words += "; apart: waits for its manager's restart: " + ", ".join(waiting)
    apart_must(must, [n for n, _w in notmp] + waiting + failed + down)
    return words


def apart_record(root, notmp, waiting, failed, down):
    """APART_WAITING: one line for each agent user that is not wholly apart, or no file when none is."""
    path = root + APART_WAITING
    lines = ([f"apart: no private temporary folder: {name} ({why})\n" for name, why in notmp]
             + [f"apart: its manager does not start: {name}\n" for name in down]
             + [f"apart: its manager's restart did not give them: {name}\n" for name in failed]
             + [f"apart: waits for its manager's restart: {name}\n" for name in waiting])
    if lines:
        apart_put(path, "".join(lines))
    elif os.path.lexists(path):
        os.remove(path)


def apart_must(must, short):
    "A RuntimeError when a user of `must` is in `short` (not wholly apart)."
    missed = [name for name in must if name in short]
    if missed:
        raise RuntimeError("not kept apart: " + ", ".join(missed))


# ---------------------------------------------------------------- the upkeep's switch and its record

# Root's upkeep (maintain_machine) is switched off on one server by a file of root's, which stays there over each host
# update and each repair of the timer (ops-root's install_ssh_timer writes other files of that folder and removes none):
#   install -D -m 644 /dev/null /usr/local/lib/founderizer-hardening/off
#   systemctl start founderizer-ssh-hardening.service
# That run takes the settings of each agent's user back (upkeep_off), and no later run writes one until the file is
# deleted. The hub's own updates (maintain_central_vault, cloud_gate_from_clone) go on: they are no setting.
UPKEEP_OFF = "/usr/local/lib/founderizer-hardening/off"


def apart_down(run, root=""):
    """Starts each agent user's manager that should run (its user lingers) and does not, with what its drop-ins say
    now. The names of those that still do not run, or that cannot be read. agents_apart does the same with its own
    texts; this is for a run that does not take that step (upkeep_off, a missing lock)."""
    down = []
    for name, uid, _gid, _home in apart_accounts(root):
        if not os.path.lexists(f"{root}{APART_LINGER}/{name}"):
            continue
        pid = apart_manager(uid, "", run, root)[0]
        if pid == 0:
            apart_start(uid, run)
            pid = apart_manager(uid, "", run, root)[0]
        if not pid:
            down.append(name)
    return down


def upkeep_off(run, root=""):
    """The way back of agents_apart while UPKEEP_OFF is there: no agent's user keeps its drop-ins, systemd reads that,
    and a manager that should run and does not (its user lingers) starts, at every run, so an agent is never left
    without one. A manager that runs is left alone, because a restart would end its agent's sessions, and it keeps what
    it started with until its next start. APART_RELOAD stands until all of it succeeded, so the next run finishes a run
    that stopped; with nothing to take back and nothing due, it only reads the managers. The names in APART_DENY, the
    jobs in APART_JOBS and the host's /proc of a reviewer's server (proc_hidden) stay as they are. The words of what it
    did."""
    units, due = root + APART_UNITS, root + APART_RELOAD
    for folder in sorted(os.listdir(units)):
        path = f"{units}/{folder}/{AGENT_APART}"
        if re.fullmatch(r"user(?:-|@)[0-9]{1,10}\.(?:slice|service)\.d", folder) and os.path.lexists(path):
            apart_away(path, root)
    words = "switched off on this server: its settings stay as they are, and no agent's user has settings of its own"
    if os.path.lexists(due):
        code, out, err = run("systemctl daemon-reload")
        if code != 0:
            return f"{words}; systemd has not read the change yet ({one_line(err or out) or 'no words'})"
    down = apart_down(run, root)
    if down:
        return f"{words}; the manager of " + ", ".join(down) + " did not start yet: the next run tries again"
    for path in (due, root + APART_WAITING, root + APART_RESTARTED):
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)
    return words


def apart_hidden(pid, root=""):
    "Whether the process `pid` has a /proc of its own that hides the others, by its mounts; None: they cannot be read."
    try:
        with open(f"{root}/proc/{pid}/mountinfo", encoding="utf-8", errors="replace") as f:
            last = [line for line in f if line.split()[4:5] == ["/proc"]][-1]       # the last mount there is on top
    except (OSError, IndexError):
        return None
    return bool(re.search(r"\bhidepid=(?:invisible|2)\b", last))


def apart_state(uid, held, run, root=""):
    """The key of lifecycle.UPKEEP_STATES that is true of the agent user `uid` now, from its drop-in and from its
    manager that runs, never from what the step meant to do. `held`: why this run wrote no drop-in, or None."""
    try:
        with open(f"{root}{APART_UNITS}/user@{uid}.service.d/{AGENT_APART}", encoding="utf-8") as f:
            mark = apart_mark(f.read())
    except (OSError, ValueError, TypeError):        # no file, or one that is not this step's
        mark = None
    pid, has, _others = apart_manager(uid, mark or "", run, root)
    hidden = apart_hidden(pid, root) if pid else None
    if mark is None:
        return "switched_off_next" if held == "switched_off" and hidden else held or "stopped"
    if pid is None:
        return "unread"
    if not pid:
        return "not_running"
    if has is None or hidden is None:
        return "unread"
    if has:
        return "on" if hidden else "not_held"
    return "restart_failed" if f"{uid} {mark}" in apart_lines(root + APART_RESTARTED) else "waits"


def upkeep_record(off, own_ssh, held, run, root="", lists=None):
    """Writes lifecycle.UPKEEP_RECORD, what the server's own reading says of this run (lifecycle.upkeep). `lists`:
    "new" or "old", root's lists of release keys (renew_keys), or None on a server that has none."""
    agents = {name: apart_state(uid, held, run, root) for name, uid, _gid, _home in apart_accounts(root)}
    apart_put(root + lifecycle.UPKEEP_RECORD, json.dumps(
        {"v": 1, "ran_at": int(time.time()), "off": off, "own_ssh": own_ssh, "agents": agents, "lists": lists}) + "\n")


_APART_PY = ("import errno,hashlib,os,re,subprocess,tempfile\n"
             + "".join(f"{name} = {globals()[name]!r}\n" for name in (
                 "AGENT_GROUP", "AGENT_APART", "AGENT_MEMORY", "AGENT_TMP", "APART_UNITS", "APART_BROWSERS",
                 "APART_HOME", "APART_STATE", "APART_WAITING", "APART_RESTARTED", "APART_RELOAD", "APART_LINGER",
                 "APART_FLEET", "MEMORY_PLACES", "APART_JOBS", "APART_DENY", "APART_ALLOW", "APART_DENY_SHUT",
                 "APART_SPOOLS"))
             + "".join(inspect.getsource(part) for part in (
                 apart_texts, apart_memory, apart_mark, apart_accounts, apart_tmp, stat_dir, apart_put, apart_manager,
                 apart_start, apart_away, apart_started, apart_keep, apart_jobs, apart_lines, agents_apart, apart_record,
                 apart_must))
             + "import sys\nprint('fleet: ' + agents_apart(must=sys.argv[1:]))\n")


# ---------------------------------------------------------------- the host's /proc on a reviewer's server (D1)

# Tess T-12928 finding 2: a process of an agent's uid that runs outside its manager (a sudo -u of this service's, a
# login) can open /proc/<pid>/root/proc of any process that the manager started (the same uid may), which is the
# host's whole /proc again. On a server that holds a reviewer agent, whose network the gate limits (the hub's setting
# egress.allow, which the gate keeps as a policy of mode "allow" in PROC_POLICY: one list, D3's), the host's /proc is
# mounted with hidepid=invisible (Felix, Q-2006): no user sees another user's processes there, but the members of
# PROC_GROUP. The readers of the fleet's that need them get that group: systemd-logind (sessions, and so sudo's and
# SSH's logins), polkit, fleet-vault (its takeover check reads the browser user's x11vnc), and ops-agent where the
# host kit made it (its ps). Every other server keeps /proc, logind and polkit exactly as they are: a policy that is
# not there, cannot be read, is of another mode or names no agent user of this server changes nothing. Each reader
# restarts only when its drop-in is new; systemd-logind keeps its sessions over a restart (systemd 255 of Ubuntu
# 24.04: they are kept in /run/systemd and handed back through its file-descriptor store), which this step checks by
# their count before and after. The host state it adds is the PR's "Planned host change" list, which devops pins.
PROC_POLICY = "/var/lib/founderizer-egress/policy.json"    # vault.EGRESS_STATE + "/policy.json"
PROC_GROUP = "fleet-proc"
PROC_DROPIN = "40-fleet-proc.conf"
PROC_READERS = ("systemd-logind.service", "polkit.service", "fleet-vault.service")
PROC_OPS = "ops-agent"
PROC_FSTAB = "/etc/fstab"
# The readers whose drop-in is written and that have not restarted since, one a line (Tess T-12989 finding 1): written
# before the first drop-in, and each reader leaves it only after its own restart succeeded, so a run that stopped
# half-way (a failed reload or restart, logind's count) is finished by the next one before /proc is hidden.
PROC_PENDING = APART_STATE + "/proc-readers"
PROC_FLAGS = "nosuid,nodev,noexec"      # the host's /proc has them: a remount takes its flags from the fstab line


def proc_reviewers(root=""):
    """The agent users of this server that the gate's policy of mode "allow" names; [] when there is none, or the
    policy cannot be read or is of another shape."""
    try:
        with open(root + PROC_POLICY, encoding="utf-8") as f:
            policy = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(policy, dict) or policy.get("version") != 2 or policy.get("mode") != "allow" \
            or not isinstance(policy.get("users"), list):
        return []
    try:
        agents = {name for name, _u, _g, _h in apart_accounts(root)}
    except OSError:
        return []
    return [name for name in policy["users"] if isinstance(name, str) and name in agents]


def proc_group(root=""):
    "(gid, members) of PROC_GROUP, or None where this server has no such group."
    with open(root + "/etc/group", encoding="utf-8", errors="replace") as f:
        for line in f:
            part = line.rstrip("\n").split(":")
            if len(part) == 4 and part[0] == PROC_GROUP and part[2].isdigit():
                return int(part[2]), set(filter(None, part[3].split(",")))
    return None


def proc_line(gid):
    "The line of PROC_FSTAB that mounts the host's /proc hidden, as this step writes it."
    return f"proc\t/proc\tproc\tdefaults,{PROC_FLAGS},hidepid=invisible,gid={gid}\t0 0"


def proc_hidden(check, run, root=""):
    """The host's /proc with hidepid=invisible on a server that holds a reviewer agent (proc_reviewers), and its
    readers in PROC_GROUP; nothing at all on any other. Safe to run again: each part checks first. The words of what
    it did; a RuntimeError where a part failed, before /proc is hidden."""
    reviewers = proc_reviewers(root)
    if not reviewers:
        return "the host's /proc stays as it is: this server holds no reviewer agent"
    try:
        with open(root + PROC_FSTAB, encoding="utf-8", errors="replace") as f:
            fstab = f.read()
        like = os.lstat(root + PROC_FSTAB)
    except FileNotFoundError:
        fstab, like = "", None
    lines = fstab.splitlines()
    own = [line for line in lines if not line.lstrip().startswith("#") and line.split()[1:2] == ["/proc"]]
    group = proc_group(root)
    if check:
        return "would hide the host's /proc from all but its readers (for " + ", ".join(reviewers) + ")"
    if own and (group is None or own != [proc_line(group[0])]):
        raise RuntimeError(f"{PROC_FSTAB} has a /proc line of the server's own ({own[0]!r}): /proc stays as it is")
    if group is None:
        code, out, err = run(f"groupadd --system {PROC_GROUP}")
        group = proc_group(root)
        if group is None:
            raise RuntimeError(f"no group {PROC_GROUP}: {(err or out).strip()[-200:] or code}")
    gid, members = group
    line = proc_line(gid)
    try:
        with open(root + "/etc/passwd", encoding="utf-8", errors="replace") as f:
            ops = any(entry.split(":", 1)[0] == PROC_OPS for entry in f)
    except OSError:
        ops = False
    if ops and PROC_OPS not in members:
        code, out, err = run(f"usermod -a -G {PROC_GROUP} {PROC_OPS}")
        if code != 0:
            raise RuntimeError(f"{PROC_OPS} is not in {PROC_GROUP}: {(err or out).strip()[-200:]}")
    head = "# Founderizer writes this file (hubsetup.py proc_hidden): this reader sees the host's whole /proc.\n"
    text, pending = head + f"[Service]\nSupplementaryGroups={PROC_GROUP}\n", root + PROC_PENDING
    paths = {unit: f"{root}{APART_UNITS}/{unit}.d/{PROC_DROPIN}" for unit in PROC_READERS}
    waits = apart_lines(pending)
    new = []
    for unit in PROC_READERS:
        try:
            with open(paths[unit], encoding="utf-8") as f:
                same = f.read() == text
        except FileNotFoundError:
            same = False
        if unit in waits or not same:
            new.append(unit)

    def left(units):
        if units:
            apart_put(pending, "".join(unit + "\n" for unit in units))
        elif os.path.lexists(pending):
            os.remove(pending)
    left(new)                           # before the first drop-in
    for unit in PROC_READERS:
        apart_put(paths[unit], text)
    if new:
        code, out, err = run("systemctl daemon-reload")
        if code != 0:
            raise RuntimeError(f"systemd has not read the readers' group: {(err or out).strip()[-200:]}")
    for number, unit in enumerate(new):
        lost = None
        if unit == "systemd-logind.service":
            before = run("loginctl list-sessions --no-legend")[1].splitlines()
            code, out, err = run(f"systemctl try-restart {unit}")
            after = run("loginctl list-sessions --no-legend")[1].splitlines()
            if len(after) < len(before):
                lost = (f"logind's restart lost sessions ({len(before)} before, {len(after)} after): "
                        "/proc stays as it is")
        else:
            code, out, err = run(f"systemctl try-restart {unit}")
        if code != 0 and run(f"systemctl show -p LoadState --value {unit}")[1].strip() not in ("not-found", "masked"):
            raise RuntimeError(f"{unit} did not restart, so it has no {PROC_GROUP} yet: /proc stays as it is: "
                               f"{(err or out).strip()[-200:] or code}")
        left(new[number + 1:])          # this one has the group now (or is not installed)
        if lost:
            raise RuntimeError(lost)
    if not own:
        apart_put(root + PROC_FSTAB, fstab + ("\n" if fstab and not fstab.endswith("\n") else "") + line + "\n",
                  like)
    wanted = {"hidepid=invisible", f"gid={gid}", *PROC_FLAGS.split(",")}
    if not wanted <= set(run("findmnt -n -o OPTIONS /proc")[1].strip().split(",")):
        code, out, err = run(f"mount -o remount,{PROC_FLAGS},hidepid=invisible,gid={gid} /proc")
        if not wanted <= set(run("findmnt -n -o OPTIONS /proc")[1].strip().split(",")):
            raise RuntimeError(f"/proc did not take hidepid: {(err or out).strip()[-200:] or code}")
        return "hides the host's /proc from all but its readers now (for " + ", ".join(reviewers) + ")"
    return "hides the host's /proc from all but its readers (for " + ", ".join(reviewers) + ")"


def harden_panic(check, run, root=""):
    """After a kernel panic the kernel restarts the server (RESTART_PANIC_TEXT), where Ubuntu's default waits forever.
    Each setting of the server's own stays: a sysctl file that sets kernel.panic (system_sysctl_setting), a link at
    this step's file (a mask), and a kernel that restarts after a panic already with no file of this step's (a boot
    parameter). A container, which its host restarts, gets nothing. The words of what it did."""
    if lifecycle.in_container(root):
        return "a kernel panic stays as it is: this system is a container, and its host restarts it"
    path, live = root + RESTART_PANIC_FILE, root + lifecycle.PANIC_SECONDS
    own = system_sysctl_setting(RESTART_PANIC_KEY, RESTART_PANIC_FILE, root)
    if own and os.path.lexists(path) and not os.path.islink(path):  # a file of its own that came after an earlier run
        return (f"a kernel panic keeps this server's own setting: {own} sets {RESTART_PANIC_KEY}, and so does "
                f"{RESTART_PANIC_FILE} of an earlier run; of the two, the file that a start reads last decides")
    if own:
        return f"a kernel panic keeps this server's own setting: {own} sets {RESTART_PANIC_KEY}"
    if os.path.islink(path):
        return f"a kernel panic keeps this server's own setting: {RESTART_PANIC_FILE} is a link of this server's own"
    try:
        with open(path, encoding="utf-8") as f:
            before = f.read()
    except OSError:
        before = None
    now = sysctl_value(live)
    if now is None:
        return "a kernel panic stays as it is: this system does not say what it does after one"
    if before is None and now != "0":
        return f"a kernel panic keeps this server's own setting: the kernel restarts it {now} seconds after one"
    if before == RESTART_PANIC_TEXT and now != "0":
        return f"the server restarts {RESTART_PANIC} seconds after a kernel panic already"
    if check:
        return f"would restart the server {RESTART_PANIC} seconds after a kernel panic"
    if before != RESTART_PANIC_TEXT:
        os.makedirs(root + SYSCTL_DIR, mode=0o755, exist_ok=True)
        put_file(path, RESTART_PANIC_TEXT, 0o644, *((0, 0) if not root else ()))
    code, out, err = run(f"sysctl -q -p {RESTART_PANIC_FILE}")
    if code != 0 or sysctl_value(live) in (None, "0"):
        return ("the restart after a kernel panic is written and not in force yet: the kernel takes it at the next "
                f"start ({one_line(err) or one_line(out) or 'the kernel still says 0'})")
    return f"the server restarts {RESTART_PANIC} seconds after a kernel panic"


def own_watchdog_settings(root=""):
    """The files of this server's own that set systemd's RuntimeWatchdogSec: systemd's own configuration file and each
    drop-in of it, in each place that systemd reads (RESTART_CONF_PLACES), other than this step's own file. As systemd
    does, a drop-in whose name starts with a dot is not read (glob), and a folder that is a link is followed."""
    found = []
    for place in RESTART_CONF_PLACES:
        paths = [root + place] if place.endswith(".conf") else sorted(glob.glob(glob.escape(root + place) + "/*.conf"))
        for path in paths:
            if path == root + RESTART_CONF:
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            if re.search(r"(?m)^[ \t]*RuntimeWatchdogSec[ \t]*=", text):
                found.append(path[len(root):])
    return found


def harden_watchdog(check, run, root=""):
    """When systemd stops for ten minutes, the kernel's software watchdog restarts the server: RESTART_UNIT loads it at
    each start, and RESTART_CONF has systemd ping it, which systemd takes at its reload. The unit is enabled first,
    with no reload, so that an enable that fails leaves no device and the server's reading says so; then softdog loads
    (RESTART_LOAD), then systemd reloads, and where no watchdog is active after that, it reloads once more
    RESTART_RETRY seconds later. What the kernel says then decides the line, also where a reload's answer was lost.
    Only a unit that is enabled (RESTART_WANTS) holds the watchdog over the next start. Each setting of
    the server's own stays: a file of systemd's own configuration that sets RuntimeWatchdogSec
    (own_watchdog_settings), a link at one of this step's files (a mask), the watchdog program (RESTART_DAEMON), and a
    watchdog that is active with no file of this step's. Where systemd does not run the system (no /run/systemd/system,
    which is how systemd's own sd_booted tells), and in a container, nothing is written. The words of what it did."""
    if lifecycle.in_container(root):
        return "the watchdog stays as it is: this system is a container, and its host restarts it"
    if not os.path.isdir(root + "/run/systemd/system"):
        return "the watchdog stays as it is: systemd does not run this system"
    watchdogs = root + lifecycle.WATCHDOG_DEVICES
    own = own_watchdog_settings(root)
    if own and os.path.lexists(root + RESTART_CONF) and not os.path.islink(root + RESTART_CONF):
        return (f"the watchdog keeps this server's own setting: {own[0]} sets RuntimeWatchdogSec, and so does "
                f"{RESTART_CONF} of an earlier run; of the two, the file that systemd reads last decides")
    if own:
        return f"the watchdog keeps this server's own setting: {own[0]} sets RuntimeWatchdogSec"
    masked = [path for path in (RESTART_UNIT, RESTART_CONF) if os.path.islink(root + path)]
    if masked:
        return f"the watchdog keeps this server's own setting: {masked[0]} is a link of this server's own"
    if os.path.lexists(root + RESTART_DAEMON) and os.path.lexists(root + RESTART_CONF):
        return (f"the watchdog keeps this server's own: the watchdog program is installed ({RESTART_DAEMON}), and "
                f"this step's files of an earlier run take the device from it at each start: to let the program "
                f"have it, disable {RESTART_UNIT_NAME} and delete its file and {RESTART_CONF}")
    if os.path.lexists(root + RESTART_DAEMON):
        return f"the watchdog keeps this server's own: the watchdog program is installed ({RESTART_DAEMON})"
    texts = {}
    for path in (RESTART_UNIT, RESTART_CONF):
        try:
            with open(root + path, encoding="utf-8") as f:
                texts[path] = f.read()
        except OSError:
            texts[path] = None
    active = lifecycle.watchdog_active(watchdogs)
    if active and texts[RESTART_CONF] is None:
        return "a watchdog of this server's own is active already"
    if active and texts[RESTART_UNIT] == RESTART_UNIT_TEXT and texts[RESTART_CONF] == RESTART_CONF_TEXT \
            and os.path.islink(root + RESTART_WANTS):
        return f"the watchdog restarts the server when systemd stops for {RESTART_WATCHDOG // 60} minutes already"
    if check:
        return f"would have the watchdog restart the server when systemd stops for {RESTART_WATCHDOG // 60} minutes"
    for path, text in ((RESTART_UNIT, RESTART_UNIT_TEXT), (RESTART_CONF, RESTART_CONF_TEXT)):
        if texts[path] != text:
            os.makedirs(os.path.dirname(root + path), mode=0o755, exist_ok=True)
            put_file(root + path, text, 0o644, *((0, 0) if not root else ()))

    def failed(code, out, err, command):
        return ("the watchdog is written and not in force: a command of systemd failed, and the next run tries "
                f"again ({' '.join(command.split()[:2])}: {one_line(err) or one_line(out) or f'status {code}'})")
    command = f"systemctl enable --no-reload {RESTART_UNIT_NAME}"
    code, out, err = run(command)
    if code != 0:
        return failed(code, out, err, command)
    code, out, err = run(RESTART_LOAD)
    if code != 0:
        return ("the watchdog is written and not in force: softdog did not load, and the next run tries again "
                f"({one_line(err) or one_line(out) or f'status {code}'})")
    code, out, err = run("systemctl daemon-reload")
    if not lifecycle.watchdog_active(watchdogs):
        run(f"sleep {RESTART_RETRY}")
        code, out, err = run("systemctl daemon-reload")
    if lifecycle.watchdog_active(watchdogs):
        return f"the watchdog restarts the server when systemd stops for {RESTART_WATCHDOG // 60} minutes"
    if code != 0:
        return failed(code, out, err, "systemctl daemon-reload")
    return ("the watchdog is written and not in force yet: systemd opened no watchdog device, and the next run tries "
            "again")


def harden_part(name, part, *args):
    """One part of the hardening, which never takes the other parts' lines with it: its own line, or a line that
    says what stopped it. A command that runs out of its time and a file that cannot be written are faults of that
    part alone."""
    try:
        return part(*args)
    except Exception as e:
        return f"{name} stays as it is: this part stopped ({type(e).__name__}: {one_line(str(e)) or 'no words'})"


def passwords_stay(run, root=""):
    """Whether sshd may let somebody in with a password: by its files, and where those say no
    (`lifecycle.sshd_keys_only`), by sshd's own answer for root, because the read of the files stops at the first Match
    block, which can turn passwords on again."""
    if not lifecycle.sshd_keys_only(root + lifecycle.SSHD_CONFIG):
        return True
    try:
        code, out, _err = run(SSHD_READ)
    except (subprocess.SubprocessError, OSError, ValueError):
        return False
    return code == 0 and any(f"{key} yes" in out.lower().splitlines() for key in lifecycle.SSHD_PASSWORDS)


def harden_ssh_words(check, run, root=""):
    """harden_ssh, and its words. Where password login may stay and the firewall's own rules let SSH in from the internet
    (`ufw_openings`), the words say so: anybody there can then try passwords. Where that cannot be told, they say that
    too. The firewall step ran before this one, so a firewall that is off gets no word here."""
    line = harden_ssh(check, run, root)
    if line.startswith(("SSH takes keys only", "would make SSH take keys only", "SSH: OpenSSH does not run")):
        return line
    if not passwords_stay(run, root):
        return line
    try:
        with open(root + UFW_CONF, encoding="utf-8", errors="replace") as f:
            if not re.search(r"(?mi)^ENABLED=[\"']?yes\b", f.read()):
                return line
    except OSError:
        return line
    try:
        ports = sshd_ports(run)[0]
    except (subprocess.SubprocessError, OSError, ValueError):
        ports = []          # what was done to SSH stands, and so do its words
    found = ufw_openings(run, ports)
    if found and found.ssh:
        risk = "Your own firewall rules let SSH in from the internet, so anybody there can try passwords."
    elif not found or found.ssh is None:
        risk = ("This step cannot tell whether your own firewall rules let SSH in from the internet. If they do, "
                "anybody there can try passwords.")
    else:
        return line
    return line.rstrip(".") + ". " + risk


def harden(service_user="fleet", check=False, run=None, root="", account=None):
    """The server's own hardening, which the join takes after its firewall (the owner, 3 November 2026: Add server
    ends at the baseline, for any user): SSH takes keys only with no X11 forwarding, npm takes no package version
    newer than seven days, Tailscale updates itself, the server's memory has a reserve and a limit (a swap file,
    and one limit for all users' processes together), and the server restarts by itself when it stops (after a kernel
    panic, and when systemd stops). Each part checks first, so a second run changes nothing. A
    part that cannot be done says why and leaves the server as it was, and a part that stops says so and stops no
    other part (harden_part): none of them stops the join, and the server's own reading
    (lifecycle.Lifecycle.security) tells the hub what holds. Returns the lines that it said."""
    run = run or _shell
    said = [harden_part("SSH", harden_ssh_words, check, run, root),
            harden_part("npm's rule", harden_npm, service_user, check, root, account),
            harden_part("Tailscale", harden_tailscale, check, run),
            harden_part("swap", harden_swap, check, run, root),
            harden_part("the memory limit", harden_memory, check, run, root),
            harden_part("the restart after a kernel panic", harden_panic, check, run, root),
            harden_part("the watchdog", harden_watchdog, check, run, root)]
    for line in said:
        say(line)
    return said


def renew_keys(root=""):
    """The vault program's lists of release keys on this server become the new ones, once (vault.renew_key_lists), with a
    line for each change and each list that stays old: "new", "old" when one of them is, or None where there is none.

    A key of before signed the release that brings this step, so a program with the new lists refuses it. The lists wait
    until the vault.py beside them is that release's, or none is there. Those of a server with the door's parts change
    by its own ops-root, which the same release brings only after that server's check of it: here they are only read."""
    try:
        taken = vault.KEY_LISTS["release-key.pub"] in pathlib.Path(root + VAULT_LIB, "vault.py").read_text("utf-8")
    except FileNotFoundError:
        taken = True
    except (OSError, ValueError):
        taken = False
    states = set()
    for folder, write in ((VAULT_LIB, taken), (HOST_PARTS, False)):
        said = harden_part(f"the release keys in {folder}", vault.renew_key_lists, folder, write, root)
        state, changed, why = ("old", [], said) if isinstance(said, str) else said
        states.add(state)
        if state == "old" and not write and not why:
            why = f"the release keys in {folder} are those of before: they change after that program took this release"
        for line in filter(None, (*(changed if write else ()), why)):
            say(line)
    return "old" if "old" in states else "new" if "new" in states else None


def maintain_machine(hub=False, own_ssh=False, run=None, root=""):
    """Run the system settings from root's signed kit. Root never reads or writes a service user's
    .npmrc during a maintenance pass. Install still sets that file when it makes the account. On the
    hub's machine (`hub`: root's own clone is there), the central vault takes the hub's signed release
    too (maintain_central_vault), and so does a cloud hub's gate after it, in a program of root's clone
    (cloud_gate_from_clone), whose first hour's restart hold ends here as well (cloud_reboot_release).

    `own_ssh`: the server's SSH file is its owner's own (ops-root's MACHINE_REPAIR). No step here reads or writes SSH,
    each step leaves a setting that somebody made by hand, and Tailscale's own updates stay as that owner chose them.
    UPKEEP_OFF switches the settings off on this server (upkeep_off), but never the one change of the release keys that
    root's own programs check a release with (renew_keys): those are no setting.

    The shared heavy-job lock (shared_job_lock) comes before each agent's user gets settings of its own: from then on no
    agent sees another's job, and the lock alone keeps two heavy ones apart. Where it cannot be put in place, a server
    that has no such settings yet waits for it, and one that has them keeps them: the reading names the lock on both.
    Each run leaves its record for the server's own reading (upkeep_record). `run` and `root` are for the tests."""
    run = run or _shell
    at = (False, run) + ((root,) if root else ())
    off = os.path.lexists(root + UPKEEP_OFF)
    held = "switched_off" if off else "no_lock"     # why an agent's user has no settings of its own after this run

    def lock():
        nonlocal held
        placed = shared_job_lock(root + SHARED_LOCKS if root else None)
        held = "stopped"
        return f"the shared heavy-job lock is in place ({placed})"

    def apart():
        nonlocal held
        if held == "no_lock" and not glob.glob(f"{root}{APART_UNITS}/user@*.service.d/{AGENT_APART}"):
            down = apart_down(run, root)        # an agent runs, whatever its settings wait for
            return "agents apart waits for the shared heavy-job lock" + (
                "; the manager of " + ", ".join(down) + " did not start yet: the next run tries again" if down else "")
        said = agents_apart(*at)
        held = None
        return said
    steps = (("the upkeep", upkeep_off, (run, root)),) if off else (
        ("npm", harden_npm, ("fleet", False, root, False)),
        ("Tailscale", harden_tailscale, (False, run) + ((True,) if own_ssh else ())),
        ("swap", harden_swap, at),
        ("memory", harden_memory, at),
        ("the shared heavy-job lock", lock, ()),
        ("agents apart", apart, ()),
        ("the host's /proc", proc_hidden, at),
        ("restart", harden_panic, at),
        ("watchdog", harden_watchdog, at))
    for name, part, arguments in steps:
        say(harden_part(name, part, *arguments))
    lists = renew_keys(root)
    fault = harden_part("the upkeep's record", upkeep_record, off, own_ssh, held, run, root, lists)
    if fault:
        say(fault)
    # The Linux installers and ServerLibraries require libatomic1.
    if not off and shutil.which("apt-get"):
        missing = [package for package in ("libatomic1",)
                   if run("dpkg-query -W -f='${Status}' " + package)[1].strip() != "install ok installed"]
        if missing:
            code, out, err = run("DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30"
                                 " install -y --no-install-recommends --no-remove " + " ".join(missing), timeout=300)
            if code:
                say("a required package is still missing: " + one_line(err or out))
    if hub:
        for name, part in (("the central vault", maintain_central_vault), ("the cloud gate", cloud_gate_from_clone),
                           ("the cloud hub's restart hold", cloud_reboot_release)):
            said = harden_part(name, part)
            if said:
                say(said)


def root_program(argv, timeout=900, fds=()):
    """(exit status, output) of one program as root, with root's own PATH, no input and nothing else of the caller's
    environment: the step of maintain_central_vault. `fds`: descriptors that the program gets as they are (a cloud
    hub's gate step gets the lock of its root steps, cloud_gate_from_clone)."""
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
                           env={"PATH": ROOT_PATH, "LANG": "C.UTF-8"}, pass_fds=tuple(fds))
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return r.returncode, (r.stdout + r.stderr).strip()


def maintain_central_vault(run=None, kit=ROOT_KIT, conf=CENTRAL_CONF, installed=CENTRAL_LIB + "/vault.py",
                           owned=None, python="/usr/bin/python3"):
    """**The central vault takes each signed release by itself** (R22; the owner, 6 November 2026: "Nothing needs to
    be done by hand!"), from root's maintenance timer, with no Mac of the owner's open. Root's own clone (ROOT_KIT)
    takes the hub's signed release with kit-clone, which takes only a release that a release key signed and never an
    older one. When the vault then runs another program than the clone's vault.py, the install's root step runs again
    from the clone, with the first owner key that the vault's own configuration names and --keep-owner: the step keeps
    the vault's owner keys, its store and its keys as they are (central_install). They are the two commands that the
    owner's app runs over SSH for the same update (CentralVaultRemote.install), each as a python3 -I of its own from
    the clone, so the new release's own code installs it. A machine with no central vault, or whose clone root does
    not hold alone, gets nothing.

    Returns the line to say, or None when there is nothing to say. It has kit-clone's own word on a clone that
    changed in its place, or that git could not read (kit_put): nobody else reads the words of a run that goes well.
    A program that ends well and says nothing did not do its work, since both steps always say what they did: an empty
    file is such a program. run, owned and python are for the tests: root_program, root_owned and the system's
    Python."""
    run, owned = run or root_program, owned or root_owned
    if not os.path.isfile(conf):
        return None
    if not os.path.isdir(os.path.join(kit, ".git")) or not owned(kit):
        return f"the central vault keeps its program: root's own clone {kit} is not root's alone"
    try:
        with open(conf, encoding="utf-8") as f:
            current = json.load(f)
        keys, uid = current.get("owner_keys"), current.get("hub_uid")
        user = pwd.getpwuid(uid).pw_name if isinstance(uid, int) and not isinstance(uid, bool) else "fleet"
    except (OSError, ValueError, AttributeError, KeyError):
        return f"the central vault keeps its program: its configuration {conf} cannot be read"
    if not (isinstance(keys, list) and keys and isinstance(keys[0], str)):
        return "the central vault keeps its program: its configuration names no owner key"
    program = ran = [python, "-I", os.path.join(kit, "hubsetup.py")]
    code, out = run(ran + ["kit-clone", "--hub-user", user])
    if code and os.path.realpath(KIT) != os.path.realpath(kit) and owned(KIT):
        # A clone from before kit_steps cannot walk over a change of the release keys. This program can be newer: a
        # host's timer runs it from the release that the host took (ops-root's MACHINE_REPAIR), and it checks each
        # step with the clone's own keys, as the clone's program does.
        ran = [python, "-I", os.path.join(KIT, "hubsetup.py")]
        code, out = run(ran + ["kit-clone", "--hub-user", user])
    if code:
        return "the central vault keeps its program: root's own clone did not take the hub's release: " + \
            one_line(out, 400)                              # with the whole command of kit_by_hand, at a mount point too
    if not out.strip():
        return f"the central vault keeps its program: {ran[2]} ended without a word, so it did nothing"
    said = [line.removeprefix("Founderizer: ") for line in out.splitlines()
            if KIT_IN_PLACE in line or KIT_BROKEN in line]
    try:
        source = pathlib.Path(kit, "vault.py").read_bytes()
        same = bool(source.strip()) and source == pathlib.Path(installed).read_bytes()
    except OSError:
        same = False
    if not same:
        code, out = run(program + ["central-vault", "--owner-key", keys[0], "--keep-owner", "--hub-user", user])
        done = not code and out.strip()
        said.append("the central vault runs the program of the hub's release" if done else
                    "the central vault keeps its program: its update stopped: " +
                    (one_line(out)[-300:] or f"{program[2]} ended without a word"))
    return "; ".join(said) or None


# ---------------------------------------------------------------- the hub's TCP window (hub.sh)

SYSCTL_DIR = "/etc/sysctl.d"
HUB_TCP = SYSCTL_DIR + "/60-fleet-hub-tcp.conf"
HUB_TCP_KEY = "net.ipv4.tcp_slow_start_after_idle"
HUB_TCP_LIVE = "/proc/sys/net/ipv4/tcp_slow_start_after_idle"     # the value that the kernel uses now
# Where a file of the system itself can set the value: each folder that systemd-sysctl and `sysctl --system` read at a
# start, in their order (a file name in an earlier folder hides the same name in a later one, and a link to /dev/null
# there switches the later file off), and the one old file.
SYSCTL_SOURCES = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")
SYSCTL_CONF = "/etc/sysctl.conf"
HUB_TCP_TEXT = (
    "# Founderizer's hub installer writes this file (hubsetup.py tcp): a kept connection keeps its TCP window\n"
    "# over an idle time. The Mac app reads this hub's state every 3 seconds on one kept connection, and with the\n"
    "# default (1) each answer starts again from a window of 10 packets: an answer of 474 KB took 6 round trips,\n"
    "# and with 0 it takes 1 (0.29 s against 0.06 s at a round trip of 56 ms, measured on 10 November 2026).\n"
    "# To undo it: delete this file, then run  sysctl -w net.ipv4.tcp_slow_start_after_idle=1\n"
    "net.ipv4.tcp_slow_start_after_idle = 0\n")


def sysctl_value(path):
    """The value in one file of /proc/sys, as its text, or None when it cannot be read."""
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


def sets_sysctl_key(text, name):
    """Whether the text of a sysctl file sets the key `name`: a line `key = value` whose key, read as systemd-sysctl
    reads one ("/" as ".", a "-" before it, a glob such as net.ipv4.tcp_*), names it. A "*" here also crosses a ".",
    which systemd's does not: such a key counts too, and the step then writes nothing, the safe side."""
    for line in text.lstrip("\ufeff").splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip().lstrip("-").strip().replace("/", ".")
        if key and fnmatch.fnmatchcase(name, key):
            return True
    return False


def system_sysctl_setting(name, mine, root=""):
    """The file of the system itself that sets the key `name` (its path, without `root`), or None. It is a setting of
    the owner's own, or of the system's vendor, and it decides at every start: a step that writes `mine` for the same
    key leaves it. Only the files that a start reads count: of each file name, the one in the first folder of
    SYSCTL_SOURCES."""
    first = {}
    for folder in SYSCTL_SOURCES:
        for path in sorted(glob.glob(glob.escape(root + folder) + "/*.conf")):
            first.setdefault(os.path.basename(path), path)
    for path in [first[n] for n in sorted(first)] + [root + SYSCTL_CONF]:
        if path == root + mine:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                if sets_sysctl_key(f.read(), name):
                    return path[len(root):]
        except OSError:
            continue
    return None


def system_tcp_setting(root=""):
    """The file of the system itself that sets net.ipv4.tcp_slow_start_after_idle (system_sysctl_setting): hub_tcp
    leaves it."""
    return system_sysctl_setting(HUB_TCP_KEY, HUB_TCP, root)


def hub_tcp_step(check, root):
    own = system_tcp_setting(root)
    if own and os.path.lexists(root + HUB_TCP):         # a file of the system's own that came after an earlier run
        return (f"TCP keeps this server's own setting: {own} sets {HUB_TCP_KEY}, and so does {HUB_TCP} of an earlier "
                "run; of the two, the file that a start reads last decides")
    if own:
        return f"TCP keeps this server's own setting: {own} sets {HUB_TCP_KEY}"
    path, live = root + HUB_TCP, root + HUB_TCP_LIVE
    try:
        with open(path, encoding="utf-8") as f:
            before = f.read()
    except OSError:
        before = None
    if before == HUB_TCP_TEXT and sysctl_value(live) == "0":
        return "a kept connection keeps its TCP window over an idle time already"
    if check:
        return f"would keep the TCP window of a kept connection over an idle time ({HUB_TCP_KEY} = 0 in {HUB_TCP})"
    if before != HUB_TCP_TEXT:
        try:
            os.makedirs(root + SYSCTL_DIR, mode=0o755, exist_ok=True)
            put_file(path, HUB_TCP_TEXT, 0o644, *((0, 0) if not root else ()))
        except OSError as e:
            return f"TCP keeps its setting: {HUB_TCP} could not be written ({e.strerror or e})"
    try:
        with open(live, "w", encoding="ascii") as f:
            f.write("0\n")
    except OSError as e:
        return (f"this server did not take {HUB_TCP_KEY} = 0 now ({e.strerror or e}): {HUB_TCP} sets it at a start "
                "where /proc/sys can be written")
    now = sysctl_value(live)
    if now != "0":
        return (f"this server still reads {HUB_TCP_KEY} = {now or 'nothing'} after the write: {HUB_TCP} sets 0 at a "
                "start where /proc/sys can be written")
    return f"a kept connection keeps its TCP window over an idle time ({HUB_TCP_KEY} = 0)"


def hub_tcp(check=False, root=""):
    """A kept connection to the hub keeps its TCP window over an idle time (the owner, 10 November 2026: "Yes, every
    hub"). The Mac app reads the whole state every 3 seconds on one kept connection. Linux starts an answer that comes
    after an idle time longer than the connection's retransmission time-out (about 0.26 s at a round trip of 56 ms)
    from a window of 10 packets again (net.ipv4.tcp_slow_start_after_idle, RFC 5681 4.1): the state of 474 KB took 6
    round trips, 0.29 s of each read, and with the value 0 it takes one, 0.06 s. A connection that is open takes the
    value at its next answer, so nothing restarts.

    One file in /etc/sysctl.d holds the value for every start, and the kernel takes it at once as well. A file of the
    system itself that sets the value stays the one that decides, and this step then writes nothing. A server that does
    not take the value now (a container whose /proc/sys is read-only) keeps the file, which a start reads only where
    /proc/sys can be written. Like the join's hardening, it stops no install. It runs as root from the copy of
    Founderizer that the installer runs from, or from root's own clone (kit_clone), never from a folder that the hub's
    user can change. Returns the words of what it did, which it also says."""
    line = hub_tcp_step(check, root)
    say(line)
    return line
# ---------------------------------------------------------------- the machine's vault broker (PRODUCT.md P5)

def vault_reading(user=VAULT_USER, group=AGENT_GROUP):
    """The shell that reads this machine's broker, so that a second run of the installer changes nothing."""
    return ("id -u %(u)s >/dev/null 2>&1 && echo user=yes || echo user=no\n"
            "getent group %(g)s >/dev/null 2>&1 && echo group=yes || echo group=no\n"
            "command -v age >/dev/null 2>&1 && echo age=yes || echo age=no\n"
            "command -v age-keygen >/dev/null 2>&1 && echo keygen=yes || echo keygen=no\n"
            "echo program=$(sha256sum %(lib)s/vault.py 2>/dev/null | cut -d' ' -f1)\n"
            "test -s %(state)s/age.key && echo key=yes || echo key=no\n"
            "echo active=$(systemctl is-active fleet-vault 2>/dev/null || true)\n"
            # A broker that crashes on its own configuration is `active` for an instant and then gone, so the count
            # of restarts since the last reset is what says whether it stayed up. worker4 reported a finished
            # install three times over a service systemd had already given up on.
            "echo restarts=$(systemctl show -p NRestarts --value fleet-vault 2>/dev/null || echo unknown)\n"
            "echo recipient=$(sed -n 's/^# public key: //p' %(state)s/age.key 2>/dev/null)\n") % {
                "u": user, "g": group, "lib": VAULT_LIB, "state": VAULT_STATE}


def vault_user_script(user=VAULT_USER, group=AGENT_GROUP):
    """The shell that makes the broker's user and the folders it needs, each line safe to run again. The user has no
    login and no home of its own making; its state folder is made here, because the handover key is written into it
    before the service starts for the first time (systemd's StateDirectory comes too late for that)."""
    return ("id -u %(u)s >/dev/null 2>&1 || useradd --system --home-dir %(state)s --shell /usr/sbin/nologin %(u)s\n"
            "groupadd -f %(g)s\n"
            "install -d -o root -g root -m 755 %(lib)s %(conf_dir)s\n"
            "install -d -o %(u)s -g %(u)s -m 700 %(state)s\n") % {
                "u": user, "g": group, "lib": VAULT_LIB, "conf_dir": VAULT_CONF_DIR, "state": VAULT_STATE}


# Seconds that each apt-get of an install waits for the package lock. A new Ubuntu server runs its first updates for
# about 9 minutes after its first boot, and they hold the lock: in the proof run of 5 November 2026 a wait of 5 minutes
# stopped the vault step of a join, and the same step passed 10 minutes later. hub.sh and join.sh wait as long.
APT_LOCK_WAIT = 1200
# `apt-get update` tries the lock of the package lists once: apt reads DPkg::Lock::Timeout only for the lock of dpkg.
# The first updates of a new server hold the lock of the lists while they read the lists, so `update` gets up to 10
# tries, 15 seconds apart, as hub.sh's and join.sh's apt_update does: the 10th try comes after the loop, so that its
# words and its exit status are the step's.
_UPDATE_ONCE = f"apt-get -o DPkg::Lock::Timeout={APT_LOCK_WAIT} update -q </dev/null >/dev/null"
APT_UPDATE = f"for try in 1 2 3 4 5 6 7 8 9; do {_UPDATE_ONCE} && break; sleep 15; false; done || {_UPDATE_ONCE}"
AGE_INSTALL = ("export DEBIAN_FRONTEND=noninteractive\n"
               f"{APT_UPDATE}\n"
               f"apt-get -o DPkg::Lock::Timeout={APT_LOCK_WAIT} install -y -q --no-install-recommends age "
               "</dev/null >/dev/null\n")
# The time of AGE_INSTALL: the wait of its `apt-get install` for the lock of dpkg, the 9 pauses of APT_UPDATE, and the
# work, with room to spare.
AGE_INSTALL_TIME = 2 * APT_LOCK_WAIT + 300


def vault_key_script(user=VAULT_USER):
    """The shell that makes the broker's handover key, once. A key that is there is kept: a new one would leave
    every handover already made for this machine unreadable, and the hub pins its public half."""
    return ("umask 077\n"
            "test -s %(key)s || age-keygen -o %(key)s >/dev/null 2>&1\n"
            "chown %(u)s:%(u)s %(key)s\n"
            "chmod 600 %(key)s\n") % {"u": user, "key": VAULT_STATE + "/age.key"}


def vault_config(hub_address, group=AGENT_GROUP, before=None, owner_keys=None, fleet=None):
    """The broker's own configuration, which holds no secret: what it opens, where its keys are, and who may ask it.

    A machine that has no broker yet gets **the fleet's own store** (`store`, `store_key`): one age file on this
    machine, made by `vault.py store-init`, with no account, no organization and no token, so that installing a
    machine needs nothing of the owner. A broker that is already there keeps its store, its keys and its values.
    This installer writes no Bitwarden key: Founderizer has no Bitwarden backend any more, and a broker refuses a
    configuration that names one (vault.py, load_config).

    `worker_group` is the one field this always brings up to date: the group of every agent user of this machine
    (AGENT_GROUP), so an agent added later, or one whose OS user changed, reaches the broker with no change here.
    `ssh` is added once and kept as it is after that.
    An existing `worker_uid` stays beside it, because a uid of this machine's own making is an agent user either
    way and removing a field the owner did not write buys nothing."""
    conf = dict(before or {})
    if not conf:
        conf = {"hub": hub_address, "store": VAULT_STATE + "/store.age", "store_key": VAULT_STATE + "/store.key",
                "age_key": VAULT_STATE + "/age.key", "socket": VAULT_SOCKET, "age": "/usr/bin/age"}
    # The curl program that the broker sends an agent's API request with (call_api). A broker whose configuration
    # names none sends no request, so every call_api of its machine is refused (broker_without_requests). join.sh's
    # base packages put curl at this path; one that is missing, or that an agent could change, stops the broker at
    # its start, as such an age does. Added once, and a path that is there is kept.
    conf.setdefault("curl", "/usr/bin/curl")
    conf["worker_group"] = group
    # place left the broker (DevOps plan 0.3), and with it the ssh client it wrote a key into a target with.
    conf.pop("ssh", None)
    # The owner's keys and the fleet's ID (DevOps plan 0.3): the broker hands a login over only to a recipient that
    # the owner signed a pin for, checked with these. Given by the root step of the machine, and kept after it. The
    # step adds the keys that it is given and takes none away (F8, piece E1), as `vault.py configure` does, so the
    # step for one Mac of the owner keeps the key of another. Only a configuration of another fleet keeps none of its
    # keys. A key that is no point of the curve, and more keys than the broker takes, stop here, before anything is
    # written: the broker would not start with them.
    if owner_keys:
        for key in owner_keys:
            owner_public_key(key)
        had = conf.get("owner_keys") if conf.get("fleet") in (None, fleet) else None
        had = list(had) if isinstance(had, list) else []
        keys = had + [key for key in dict.fromkeys(owner_keys) if key not in had]
        if len(keys) > vault.OWNER_KEYS:
            raise Stop(f"a vault broker takes at most {vault.OWNER_KEYS} owner keys, and this one would have "
                       f"{len(keys)}: nothing was changed.")
        conf.update(owner_keys=keys, fleet=fleet)
    return conf


def vault_install(kit=None, hub_address=None, user=VAULT_USER, group=AGENT_GROUP, check=False, run=None, read=None,
                  system=None, owner_keys=None, fleet=None):
    """This machine's vault broker, as a step of installing the machine instead of a page of commands the owner runs
    by hand (WORKER-INSTALL.md, "Vault broker").

    The broker holds the key of the store and the key that opens sealed handovers, as its own user, so that no agent
    of this machine can read either and no answer of it gives a login (UI-API.md, "Vault isolation (V3)"). Every
    part of that is mechanical and needs root, which the installer has: the user, the folders, `age`, the root-owned
    copy of the broker program, the handover key, the configuration, the store and the service. Nothing here reads
    or writes a credential of the owner's.

    It belongs to the machine and not to one agent, so it is installed before the machine has its first agent: such
    a broker has no `agent` of its own and every request to it names its caller (`vault.py`). The agents the owner
    adds later reach it through `worker_group` with no change to it.

    **The configuration is root with mode 644 and holds no secret.** Group-reading it would be worse than useless:
    the service sets `Group=`, so the vault user's own group is not among its groups, and the broker would fail on
    its own configuration and the service would restart for ever.

    Safe to run again: each step reads first, and the service is restarted only when something changed. Returns
    `{"state": "made"|"there"|"would make", "store": ..., "recipient": ..., "active": ...}`; the recipient is the
    broker's public handover key, which the hub records when the owner first gives an agent of this machine its
    vault (`hub.offered_store`)."""
    run = run or _shell
    read = read or (lambda path: pathlib.Path(path).read_text(encoding="utf-8"))
    kit = kit or KIT
    if system and system != "Linux":
        # A Mac's vault is the signed Fleet Vault.app in the user's login session: the app repository's
        # Vault/install.py installs it once as root, with a root updater that puts each newer signed vault of the
        # release channel in place by itself (Vault/update.zsh). Nothing of this program runs there, and a file
        # written for it would be read by no process.
        say(f"this machine runs {system}, whose vault is the signed Fleet Vault app with its own installer and "
            f"updater, so there is nothing to set up here")
        return {"state": "there", "store": None, "recipient": None, "active": None}
    if not hub_address:
        raise Stop("the vault broker needs the hub's address, which the installer reads from this machine's join.")
    before = kv(run(vault_reading(user, group))[1])
    try:
        current = json.loads(read(VAULT_CONF))
        current = current if isinstance(current, dict) else None
    except (OSError, ValueError):
        current = None
    conf = vault_config(hub_address, group, current, owner_keys, fleet)
    # A configuration of the old Bitwarden backend names no store: the broker refuses it, and the install stops
    # below with the broker's own words in its journal.
    store = "the fleet's own store" if "store" in conf else "no store that this vault opens"
    try:
        program = hashlib.sha256(pathlib.Path(os.path.join(kit, "vault.py")).read_bytes()).hexdigest()
    except OSError:
        raise Stop(f"{os.path.join(kit, 'vault.py')} is not readable, so the broker program cannot be installed.") from None
    done = (before.get("user") == "yes" and before.get("age") == "yes" and before.get("keygen") == "yes"
            and before.get("key") == "yes" and before.get("program") == program and current == conf
            and before.get("active") == "active")
    if done:
        say(f"this machine's vault broker is in place already, kept by {user}: it opens {store}, and the agent "
            f"users of {group} may ask it")
        return {"state": "there", "store": store, "recipient": before.get("recipient") or None, "active": True}
    if check:
        say(f"  would {'install' if current is None else 'bring up to date'} this machine's vault broker: the user "
            f"{user}, age, the root-owned broker program, its handover key, {store}, and the service that keeps "
            f"them away from every agent of this machine")
        return {"state": "would make", "store": store, "recipient": before.get("recipient") or None, "active": False}
    for script, what in ((vault_user_script(user, group), f"the user {user} and the folders of the vault broker"),
                         (AGE_INSTALL if before.get("age") != "yes" or before.get("keygen") != "yes" else "",
                          "the age program, which locks the store and a handover"),
                         (vault_key_script(user), "the broker's handover key")):
        if not script:
            continue
        code, out, err = run(script, timeout=AGE_INSTALL_TIME if script == AGE_INSTALL else 900)
        if code != 0:
            raise Stop(f"{what} could not be put in place: {(err or out).strip()[-300:]}")
    folder = tempfile.mkdtemp(prefix="fleet-vault-install-")
    try:
        one = os.path.join(folder, "vault.json")
        with open(one, "w", encoding="utf-8") as f:
            f.write(json.dumps(conf, indent=2) + "\n")
        # The program first, because `unit` and `store-init` are run from the installed copy, which checks that the
        # worker's user can neither change nor replace it; then the configuration it reads.
        code, out, err = run("install -o root -g root -m 644 %s %s/vault.py\n"
                             "install -o root -g root -m 644 %s %s\n"
                             % (shlex.quote(os.path.join(kit, "vault.py")), VAULT_LIB, shlex.quote(one), VAULT_CONF))
        if code != 0:
            raise Stop(f"the broker program and its configuration could not be installed: {(err or out).strip()[-300:]}")
        if "store" in conf:     # the fleet's own store: its key and an empty store, and a store that is there stays
            code, out, err = run(f"python3 {VAULT_LIB}/vault.py store-init --config {VAULT_CONF} --user {user}",
                                 timeout=300)
            if code != 0:
                raise Stop(f"the fleet's own store could not be made on this machine: {(err or out).strip()[-300:]}")
        code, unit, err = run(f"python3 {VAULT_LIB}/vault.py unit --config {VAULT_CONF} --user {user} --group {group}")
        if code != 0 or "ExecStart=" not in unit:
            raise Stop(f"the service of the vault broker could not be written: {(err or unit).strip()[-300:]}")
        two = os.path.join(folder, "fleet-vault.service")
        with open(two, "w", encoding="utf-8") as f:
            f.write(unit if unit.endswith("\n") else unit + "\n")
        # The restart counter is zeroed first, so what it reads afterwards is this start and no earlier one, and
        # the settle gives a broker that refuses its own configuration time to exit before it is read.
        code, out, err = run("install -o root -g root -m 644 %s %s\nsystemctl daemon-reload\n"
                             "systemctl enable fleet-vault >/dev/null 2>&1\n"
                             "systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\n"
                             "systemctl restart fleet-vault\nsleep %d\n"
                             % (shlex.quote(two), VAULT_UNIT, VAULT_SETTLE), timeout=300)
        if code != 0:
            raise Stop(f"the vault broker service could not be started: {(err or out).strip()[-300:]}")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    after = kv(run(vault_reading(user, group))[1])
    if after.get("active") != "active" or after.get("restarts") not in ("0", "unknown"):
        raise Stop(f"the vault broker of this machine is {after.get('active') or 'not running'} "
                   f"{VAULT_SETTLE} seconds after its install"
                   + (f", having restarted {after['restarts']} time(s)" if after.get("restarts") not in (None, "unknown")
                      else "") + ". It is installed and not serving, so no agent of this machine can use a secret "
                   f"it holds. Read `journalctl -u fleet-vault -n 30` on this machine: a broker that refuses its "
                   f"own configuration says so on its first line.")
    if not after.get("recipient"):
        raise Stop("the vault broker runs, but its handover key has no public half, so the hub could not pin it.")
    say(f"this machine's vault broker runs as {user}: it opens {store}, the agent users of {group} may ask it, and "
        f"its store key and handover key belong to {user} alone")
    say(f"  its public handover key is {after['recipient']}; Founderizer records it when you first give an agent of "
        f"this machine its vault")
    return {"state": "made", "store": store, "recipient": after["recipient"], "active": True}


def first_floor(kit, lib=None, source=None, lock=None, git=None, run=None):
    """The first floor of the releases that this machine's broker took (VAULT_FLOOR), on a fleet that has taken none.

    The vault program writes the floor from a signed release alone, and a new fleet has no release.json: its hub runs
    the newest published code, and takes its first release when a newer one comes. The browser install reads its code
    at the floor (browser_runtime_script, and the browser step of the owner's app), so until then no server of a new
    fleet got a browser (found on 2 December 2026). So an install writes the first floor, after the vault program's own
    first run (so a signed release wins), and nothing else does: the commit of the fleet's code ref that this run
    installs from, where

    - there is no floor;
    - `kit` is the tree that this run of root runs from, with no change in it, and root's own: git refuses one of
      another user;
    - that tree differs from that commit in the owner's data alone (lifecycle.data_move). So the code at the floor is
      code that root runs in this same run, and the floor opens no way to root for any other;
    - the broker is up on that commit's vault.py, as the vault program asks before it writes a floor.

    No key signed this commit, so a mark beside the floor names it too (VAULT_FLOOR + ".first", written first). While
    the two are equal, the vault program takes each signed release that is not older: a fleet from a copy with a commit
    of its own has a first floor that no release descends from. Root's own maintenance (host/ops-root) takes no marked
    floor, and runs code that a key signed alone. The vault program removes the mark with its first signed floor.

    Root's own repository takes the commit too, because the browser install reads it there. All of it is under the
    vault program's lock: a run of that program may write the floor, and it removes git's lock files there. An install
    goes on when this cannot end: the floor then comes with the next release, as before. Returns the commit, or None."""
    lib, source, lock, git = lib or VAULT_LIB, source or VAULT_SOURCE, lock or VAULT_LOCK, git or git_root
    floor, kit, run = os.path.join(lib, os.path.basename(VAULT_FLOOR)), os.path.realpath(kit), run or _shell

    def read(*args, cwd=source):
        code, out, err = git(*args, cwd=cwd)
        if code != 0:
            raise OSError(err[-200:] or f"git {args[0]} ended with {code}")
        return out
    old = os.umask(0o077)
    try:
        os.makedirs(lock, exist_ok=True)
        with open(os.path.join(lock, "lock"), "a", encoding="utf-8") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            if os.path.lexists(floor):
                return None
            head = read("rev-parse", "HEAD", cwd=kit)
            commit = read("merge-base", head, f"refs/remotes/origin/{hub.CODE_BRANCH}", cwd=kit)
            if read("status", "--porcelain", "--untracked-files=no", cwd=kit):
                raise OSError("this install's tree has changes that no commit holds")
            # HEAD, which holds the commit: a fetch by a commit's id needs a ref of it. A fetch from a shallow tree ends
            # well and writes no ref, so the third step asks for the commit.
            read("init", "-q", "--bare", source, cwd=None)
            read("fetch", "-q", "--no-tags", kit, "+HEAD:refs/fleet/installed")
            read("merge-base", "--is-ancestor", commit, head)
            changed = lifecycle.changed_paths(source, lambda argv, timeout: git(*argv[1:]), commit, head)
            if changed is None or not all(lifecycle.data_move(path, mode) for path, mode in changed):
                raise OSError("this install's tree is not the fleet's own code")
            for look in (1, 2):
                now = kv(run(vault_reading())[1])
                restarts = now.get("restarts") not in (None, "", "0", "unknown")
                if look == 1 and restarts and now.get("active") == "active":
                    # restarts of weeks ago count until a reset: one reset and a second look, as in the vault program
                    run(f"systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\nsleep {VAULT_SETTLE}\n")
                else:
                    break
            if now.get("active") != "active" or restarts or read("rev-parse", f"{commit}:vault.py") != \
                    read("hash-object", "--no-filters", os.path.join(lib, "vault.py")):
                raise OSError("the vault is not up on this install's program")
            for path in (floor + ".first", floor):
                vault.write_root_file(path, commit.encode() + b"\n", 0o600, os.getuid(), os.getgid())
            return commit
    except (Stop, OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as e:
        say(f"  the browsers of this server's agents come with the fleet's next release: {str(e).rstrip('. ')}")
        return None
    finally:
        os.umask(old)


def json_line(text):
    """The last line of `text` that is one JSON object, or None."""
    for line in reversed((text or "").strip().splitlines()):
        try:
            got = json.loads(line)
        except ValueError:
            continue
        return got if isinstance(got, dict) else None
    return None


def swap_install(check=False, run=None):
    """This machine's key swap (VAULT.md, "The key swap"), on a machine that has its vault broker: an API key that an
    agent reads and that has a site then stays out of its sessions. `hubsetup.py vault --swap` runs it after
    vault_install, and `hubsetup.py key-swap` runs it alone, as join.sh and hub.sh do at an install.

    The step is the installed program's own `configure --swap on` (vault.py configure; Part B of the changed key swap,
    the manager's choice C43 of 15 November 2026): one implementation for an install and for the owner's Mac, which
    runs the same command over SSH on a live server. It makes the proxy's own user, writes the part "swap" into the
    broker's configuration, restarts the broker, and installs and starts the proxy's service; a broker that does not
    stay up gets the old configuration back; it changes no line of the root helpers and of the sudoers file; and it
    stops on a machine where each user can listen on the proxy's port. The part is the switch: with it, the broker
    gives a key that has a site as a placeholder or not at all, and a vault.py from before the swap does not start on
    it, so no release steps the machine down. Safe to run again. Returns "made", "there" or "would make"."""
    run = run or _shell
    code, out, err = run(f"python3 -I {VAULT_LIB}/vault.py configure --config {VAULT_CONF} --swap on"
                         + (" --check" if check else ""), timeout=300)
    answer = json_line(out)
    if answer is None and check:
        say("  would switch this machine's key swap on, after its vault broker is in place")
        return "would make"
    if answer is None:
        raise Stop(f"the vault broker program of this machine does not know this step, so nothing changed: "
                   f"{(err or out).strip()[-300:]}. Run `hubsetup.py vault` from a checkout at the release first.")
    if answer.get("ok") is not True:
        raise Stop(str(answer.get("reason") or "the key swap was not switched on, and the program said no reason."))
    state = answer.get("state")
    if state == "there":
        say(f"this machine's key swap is in place already: {SWAP_USER} runs the vault's proxy on "
            f"127.0.0.1:{SWAP_PORT}")
    elif state == "would make":
        say(f"  would switch this machine's key swap on: the user {SWAP_USER}, the part swap of {VAULT_CONF}, and the "
            f"service {SWAP_SERVICE}, which puts an API key into a request to the key's own site and cannot read the "
            f"store")
    else:
        say(f"this machine's key swap is on: {SWAP_USER} runs the vault's proxy on 127.0.0.1:{SWAP_PORT}. A key that "
            f"an agent reads and that has a site now reaches a session as a placeholder, and the proxy puts the key "
            f"into a request to that site only, in the key's own form")
    return state


def egress_install(check=False, run=None):
    """This machine's outgoing gate (`agent-outgoing-connections-proposal.md`, step 1), on a machine that has its
    vault broker: the kernel sends each TCP connection and each DNS question of an agent user to the gate, which runs
    as a user of its own and records where each agent connects. In this step it refuses no host. The kernel refuses
    an agent's UDP other than DNS and its ICMP, and no agent asks systemd-resolved, tailscaled or snapd to connect
    for it. `hubsetup.py egress` runs it, as join.sh and hub.sh do at an install after the key swap.

    The step is the installed program's own `configure --egress on` (vault.py configure_egress), as the key swap's is:
    one implementation for an install and for a later root step on a live server, and root runs only root's own
    program. It makes the gate's user, its files, units and launcher, starts the gate before the table, loads the
    table, the closures and the path unit, and takes each agent user out of the container groups. A gate that does
    not start leaves no table, so that each agent connects as before. Safe to run again. Returns "made", "there" or
    "would make"."""
    run = run or _shell
    code, out, err = run(f"python3 -I {VAULT_LIB}/vault.py configure --config {VAULT_CONF} --egress on"
                         + (" --check" if check else ""), timeout=300)
    answer = json_line(out)
    if answer is None and check:
        say("  would switch this machine's outgoing gate on, after its vault broker is in place")
        return "would make"
    if answer is None:
        raise Stop(f"the vault program of this machine does not know this step, so nothing changed: "
                   f"{(err or out).strip()[-300:]}. Run `hubsetup.py vault` from a checkout at the release first.")
    if answer.get("ok") is not True:
        raise Stop(str(answer.get("reason") or "the outgoing gate was not switched on, and the program said no reason."))
    state = answer.get("state")
    for words in answer.get("groups_to_leave") or []:
        say(f"  would take this agent user out of a container group, which would run its containers outside the "
            f"gate: {words}")
    removed = answer.get("groups_removed") or []
    if removed:
        say(f"  each of these agent users left a container group, which would run its containers outside the gate: "
            f"{', '.join(removed)}")
    for words in answer.get("unclosed") or []:
        say(f"  this machine cannot close a local service for the agents, so an agent can still ask it: {words}")
    if state == "would make":
        say("  would switch this machine's outgoing gate on: the user founderizer-egress, its kernel rules, its "
            "units and the closures of the local services that resolve or connect for any user")
    elif answer.get("egress"):
        say("this machine's outgoing gate is on: each connection and DNS question of an agent goes through it and is "
            "recorded, and no host is refused")
    return state


def vault_source_install(source, check=False, run=None):
    """The source of this machine's vault program (`vault.py configure --source`; the keyed configuration ref): on a
    joined server ("keyed") the fleet's code on the hub's own port with this server's key, which the step copies to a
    file of root's alone; on the hub's own machine ("local") the repository that the hub serves, read as the hub's user.
    join.sh and hub.sh run it after the vault (`hubsetup.py vault-source`), and the owner's Mac runs the same command on
    a live machine: one implementation, root's own program, and no value from the hub. The check of the signed release
    stays as it is in each form. Safe to run again. Returns "made", "there" or "would make"."""
    run = run or _shell
    try:
        # the step runs the vault program once at its end (at most 300 s, its fetch at most 240 s): more than that
        code, out, err = run(f"python3 -I {VAULT_LIB}/vault.py configure --config {VAULT_CONF} --source {source}"
                             + (" --check" if check else ""), timeout=420)
    except subprocess.TimeoutExpired:
        raise Stop("the step that sets the vault program's source did not end in 7 minutes. Read: journalctl -u "
                   "fleet-vault -n 30, and run this step again.") from None
    answer = json_line(out)
    if answer is None and check:
        say("  would give this machine's vault program its source, after its vault broker is in place")
        return "would make"
    if answer is None:
        raise Stop(f"the vault program of this machine does not know this step, so nothing changed: "
                   f"{(err or out).strip()[-300:]}. Run `hubsetup.py vault` from a checkout at the release first.")
    if answer.get("ok") is not True:
        raise Stop(str(answer.get("reason") or "the vault program's source did not change, and the program said no "
                                               "reason."))
    state = answer.get("state")
    where = ("the fleet's code on the hub's own port, with this server's key" if source == "keyed" else
             "the repository that this hub serves, read as the hub's own user")
    say(f"  would fetch this machine's vault program from {where}" if state == "would make" else
        f"this machine's vault program fetches from {where}")
    return state


def ports_install(hub_user="fleet", kit=None, check=False, run=None, hub_port=8765):
    """The hub's ports answer only as their own users (ports.py; VAULT.md limit 29): a kernel rule of root's, its
    units, and the one root command that ends another user's listener on them. hub.sh runs it in its firewall step,
    before the claim, and one_server before anything else, so that no listener of an agent's user answers on the
    hub's ports while the step runs. The program is `ports.py` of `kit`, the copy that root runs from: hub.sh's own
    tree, or root's own clone. It starts and stops no service of the hub. Stops when the rule does not hold: an agent
    on this server could then answer as the hub. `hub_port` is the hub's own port (hub.sh --port, team.json's
    hub.port), which the rule and the holder keep in place of 8765. Returns "made" or "there"; with check, the answer
    of the reading, which changes nothing."""
    run = run or _shell
    program = os.path.join(kit or KIT, "ports.py")
    code, out, err = run(f"python3 -I {shlex.quote(program)} install --hub-user {shlex.quote(hub_user)} "
                         f"--hub-port {int(hub_port)}" + (" --check" if check else ""), timeout=2 * APT_LOCK_WAIT + 900)
    answer = json_line(out)
    if answer is None:
        raise Stop(f"the program of the hub's ports did not answer, so they have no kernel rule: "
                   f"{(err or out).strip()[-300:] or f'exit {code}'}")
    for line in (answer.get("said") or []) + (answer.get("problems") or []):
        say(f"  {line}")
    if check:
        return answer
    if answer.get("ok") is not True and answer.get("part") == "ssh":     # after the rule and its units: they hold
        raise Stop(f"the hub's ports are kept for their own users, but the SSH part of their step did not hold: "
                   f"{answer.get('reason') or 'no reason given'}")
    if answer.get("ok") is not True:
        raise Stop(f"the hub's ports are not kept for their own users: {answer.get('reason') or 'no reason given'}. "
                   f"An agent's user on this server could answer as the hub, so this step stops here")
    for line in answer.get("lines") or []:
        say(f"  {line}")
    return answer.get("state")


# The last line of `ports --keep` when the rule holds: the owner's Mac app reads it as the step's end (HubPorts.held).
PORTS_KEPT = "the hub's ports answer only as their own users"
PORTS_KEEP_LOCK = "/run/founderizer-ports-keep.lock"     # one run of the step at a time: two Macs of one owner
TEAM_MOST = 16 * 1024 * 1024                            # the largest team.json that the step reads


def hub_port_of_team(path, hub_uid):
    """The hub's port in the hub's own team.json, read as the hub reads it (hub.hub_address: `hub.port`, a number or
    its digits, 8765 when it names none; or the port of a `hub` that is an address), with ports.py's own rule for a
    hub's port (hub_port_of). The hub's user writes that folder: root reads a regular file of that user's or of root's,
    never a link or a pipe as the file itself (as kit_clone reads release.json), and no more than TEAM_MOST; a link
    among the folders above it is the hub user's own choice of its port, which that user writes in any case. The file
    is not checked as a team.json beyond its port: a running hub can keep entries that a later release refuses
    (validate_team's kept), and the port is all that the step takes from it. Stops when the port is not known."""
    no_rule = "so the hub's port is not known and its ports get no rule from this step."
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise Stop(f"{path} cannot be read ({e.strerror or e}), {no_rule}")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (hub_uid, 0) or info.st_size > TEAM_MOST:
            raise Stop(f"{path} is not a plain file of the hub's user of at most {TEAM_MOST // (1024 * 1024)} MiB, "
                       f"{no_rule}")
        data = b""
        while len(data) <= TEAM_MOST:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            data += chunk
        if len(data) > TEAM_MOST:
            raise Stop(f"{path} grew past {TEAM_MOST // (1024 * 1024)} MiB while it was read, {no_rule}")
        team = json.loads(data.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise Stop(f"{path} is not JSON that can be read ({str(e)[:200]}), {no_rule}")
    finally:
        os.close(fd)
    entry = team.get("hub") if isinstance(team, dict) else None
    if isinstance(entry, dict):
        port = entry.get("port") or 8765
    else:
        found = re.match(r"https?://([^:/]+)(?::(\d+))?", str(entry or ""))
        port = found.group(2) if found and found.group(2) and "CHANGE" not in found.group(1) else 8765
    if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port.strip()):
        port = int(port.strip())
    import ports as ports_program        # root's clone: the program next to this one
    try:
        return ports_program.hub_port_of(port)
    except ports_program.Refused as e:
        raise Stop(f"the hub's port in {path}: {e}, so its ports get no rule from this step.")


def ports_foreign(answer, agents):
    """The users of a reading's lines (ports.py holder_round, `port <n>: held by <user>, not ended (...)`) that hold one
    of the hub's ports, have an account of their own on this machine and are not agents of it (a port's own user is
    "own" in its line, never "held by"): the install would end their listener, which can be a hub that runs as another
    user. An agent's listener is what the step is for, so it is
    no stop; nor is a uid with no account (ports.py name_of gives its number, and an account's name is never all
    digits): a hub runs as a user of its own, while an agent's process in a user namespace of its sub-uid range has such
    a uid, and must not keep the rule away by listening."""
    found = []
    for line in answer.get("lines") or []:
        for part in str(line).partition(": ")[2].split("; "):
            if part.startswith("held by "):
                user = part[len("held by "):].split(",", 1)[0].strip()
                if user and not user.isdigit() and user not in agents and user not in found:
                    found.append(user)
    return found


def agent_user_names():
    """The names of this machine's agents' users: the members of AGENT_GROUP, and the users whose own group it is. An
    empty set on a machine with no such group (one from before the agents' users, 17 October 2026)."""
    import grp
    try:
        group = grp.getgrnam(AGENT_GROUP)
    except KeyError:
        return set()
    return set(group.gr_mem) | {user.pw_name for user in pwd.getpwall() if user.pw_gid == group.gr_gid}


def ports_keep(hub_user="fleet", kit=None, run=None, account=None, lock=None, agents=None):
    """**The kernel rule of the hub's ports, kept on a hub that runs** (the Door area, 28 November 2026): root's step
    that the owner's Mac app runs on the hub's machine once for each release of the hub (FleetCore `HubPorts`), from
    root's own clone, with no word of the hub's or of a page in its command. A hub installed before ports.py (23
    November 2026) never got the rule, a release runs no code as root, and a flush by hand (`nft flush ruleset`) takes
    it away: then an agent's user on the hub's machine can take the hub's port while fleet-hub restarts and answer as
    the hub. So the step reads the rule first (ports.py install --check), installs it only when it does not hold
    (ports_install, the step of hub.sh's firewall and of one-server), and reads it again: it says PORTS_KEPT only when
    the second reading holds, and else stops. The hub's port is its team.json's (hub_port_of_team). A listener on one
    of the ports of a user that is neither the port's own nor an agent's stops the step before the install, which would
    end it: a hub that runs as another user than `hub_user` gets no rule that locks it out. A listener of root's is
    never ended, so it stops the step at the reading after the install. One run at a time, under
    PORTS_KEEP_LOCK: two Macs of one owner take the same release in the same minute. Returns "there" or "made"."""
    import fcntl
    run = run or _shell
    info = (account or hub_account)(hub_user)
    team_path = os.path.join(hub_checkout(info["home"]), "team.json")
    port = hub_port_of_team(team_path, info["uid"])
    fd = os.open(lock or PORTS_KEEP_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        first = ports_install(hub_user, kit=kit, run=run, hub_port=port, check=True)
        made = "there"
        if first.get("ok") is not True:
            foreign = ports_foreign(first, agent_user_names() if agents is None else agents)
            if foreign:
                raise Stop(f"{', '.join(foreign)} listens on a port of the hub's ({port}, 9418 or 127.0.0.1:8767) and is "
                           f"neither {hub_user} nor an agent's user, so the rule's step, which would end that listener, "
                           f"did not run. Find out what that program is first.")
            ports_install(hub_user, kit=kit, run=run, hub_port=port)     # stops when the rule does not hold
            made = "made"
            again = ports_install(hub_user, kit=kit, run=run, hub_port=port, check=True)
            if again.get("ok") is not True:
                raise Stop(f"the hub's ports are not kept for their own users after their step: "
                           f"{'; '.join(again.get('problems') or []) or 'the reading after it does not hold'}.")
    finally:
        os.close(fd)
    say(f"{PORTS_KEPT} (port {port}, 9418 and 127.0.0.1:8767; {'made now' if made == 'made' else 'already'})")
    return made


def keep_fleet_id(db=None, fleet=None):
    """This fleet's own id in the hub's key store: sixteen hex characters, made once and never again.

    It identifies this fleet to the release channel and says nothing about its owner (PRODUCT.md 4.2): it is derived
    from no address, no name and no account. A second id would orphan the fleet's subscription, so the installer
    makes one only when the store has none, and a second run of the line finds the same one.

    `fleet`: the id that this fleet has already, made by the platform for a cloud hub (hub.json's fleet_id, which
    hub.sh --cloud gives): kept where the store has none, and a store with another id stops the step, because the
    hub then opens no cloud socket (hub.py cloud_fleet_checked) and the owner signs for hub.json's fleet.

    **The installer claims no entitlement with it.** A claim key works once, so the claim has exactly one caller and
    that is the app (PRODUCT.md 4.5): it reads this id from the hub, calls the website and posts the token back. Had
    both claimed, the second would be refused and the customer would need a new key."""
    if fleet is not None and not FLEET_ID.fullmatch(fleet):
        raise Stop(f"--fleet is this fleet's id: sixteen lowercase hex characters, not {fleet!r}.")
    path = os.path.expanduser(db or DB_PATH)
    if not os.path.exists(path):
        raise Stop(f"the hub keeps no records in {path} yet, so this fleet's id cannot be kept there. The hub writes "
                   f"them when it starts: look at systemctl --user status fleet-hub")
    kept, hub.DB = hub.DB, sqlite3.connect(path, timeout=30)    # a store this program opened, never one it found
    hub.DB.row_factory = sqlite3.Row
    try:
        found = hub.kv_get("fleet_id")
        if found and fleet and found != fleet:
            raise Stop(f"this hub's records are of the fleet {found}, and hub.json names the fleet {fleet}: the hub "
                       f"opens no cloud socket for them, and no id is made a second time. Nothing was changed.")
        if found:
            say(f"this fleet's id is {found} already, and it is never made a second time.")
            return found
        if fleet:
            hub.kv_set("fleet_id", fleet)
            say(f"this fleet's id is {fleet}, the one that hub.json names: the platform made it with the fleet.")
            return fleet
        made = hub.fleet_id()           # it makes one and keeps it in the same store the app reads it from
        say(f"this fleet's id is {made}: it identifies this fleet to us and nothing else — no address, no name, no "
            f"account. The app binds it to a subscription; this installer claims nothing.")
        return made
    except sqlite3.Error as e:
        raise Stop(f"this fleet's id could not be kept in {path}: {e}. The hub writes its records when it starts: "
                   f"look at systemctl --user status fleet-hub") from None
    finally:
        hub.DB.close()
        hub.DB = kept


def hub_server(team_path, db=None, repo=None):
    """The server service of a hub's own server that takes agents (team.json `"hub": {"shared": true}`, owner feature
    hub_shared), as the hub's own user: the service's key and its settings in that user's ~/.fleet, the SHA-256 of the
    key in the hub's records, and the service itself, written and started.

    **Why the installer writes the key's record.** A server gets its server service by a join with a join code, and
    the hub refuses a join from its own address (hub.join_server). That refusal is correct: an agent on the hub's
    server calls from that address too. So the one that may write the hub's records, the hub's own user, puts the
    SHA-256 there: the hub then knows the service by its key, as it knows each server's. No agent of this server can
    read the key (its file has mode 600 and belongs to the hub's user) or write the records.

    **The service starts for the first time only when each agent of this server has its agent key in the hub's
    records.** hub.sh installs the manager with no key step: its helper registers its own key while it is alone on
    the server. The hub takes no such key any more from the moment the server's service reports that it gives new
    agents their keys (hub.py helper_key), so a service that started first would leave the manager with no key, and
    the server could never take a second agent (`agent_not_ready`). The wait ends at the key, or at KEY_TRIES
    readings, a second apart: then this stops with the reason, and the same line again goes on from here. A server
    whose service the hub knows already has no such wait: there the service gives each new agent its key.

    **It runs from the service's own clone, never from the hub's checkout.** The service brings its checkout up to
    date by itself (server.py `update`), and the hub's checkout is the hub's to move. hub.sh clones
    /home/fleet/fleet-server for it, as join.sh does on a joined server.

    Safe to run again: the key that is there stays, and its record is written only when it differs. `repo`: the
    address that this fleet's machines clone from, which the service gives each new agent's checkout."""
    import server                       # the service's own program; only this command needs it
    team = read_team(team_path)
    if team is None:
        raise Stop(f"{team_path} is not a team.json the hub can run, so this server gets no server service.")
    conf = team["hub"]
    name = conf["machine"]
    if conf.get("shared") is not True:
        raise Stop(f"this hub's own server takes no agent (\"hub\": {{\"shared\": true}} is not in {team_path}), so "
                   f"it gets no server service. A hub's first install decides that, or the owner's own command in "
                   f"Founderizer for a hub that runs.")
    if os.path.realpath(server.KIT) == os.path.realpath(os.path.dirname(os.path.abspath(team_path))):
        raise Stop("run hub-server from the server service's own clone, not from the hub's checkout: the service "
                   "brings its checkout up to date by itself, and the hub's checkout is the hub's to move.")
    if not isinstance(repo, str) or not repo.startswith("git://"):
        raise Stop("--repo must be the git:// address that this fleet's machines clone from.")
    path = os.path.expanduser(db or DB_PATH)
    if not os.path.exists(path):
        raise Stop(f"the hub keeps no records in {path} yet, so its server service cannot be made known there. The "
                   f"hub writes them when it starts: look at systemctl --user status fleet-hub")
    waiting = []
    for reading in range(KEY_TRIES):
        records = sqlite3.connect(path, timeout=30)
        try:
            if records.execute("SELECT 1 FROM server_keys WHERE server=?", (name,)).fetchone():
                break                   # a second run: the service started before, and the keys are its own work
            keyed = {row[0] for row in records.execute("SELECT agent FROM agent_keys")}
        except sqlite3.Error as e:
            raise Stop(f"the agent keys could not be read in {path}: {e}. The hub writes its records when it "
                       f"starts: look at systemctl --user status fleet-hub") from None
        finally:
            records.close()
        waiting = [agent for agent in agents_of(team, name) if agent not in keyed]
        if not waiting:
            break
        if not reading:
            say(f"{', '.join(waiting)} has no agent key in the hub's records yet: its helper registers one at its "
                f"start, so the records are read up to {KEY_TRIES} times, a second apart")
        time.sleep(KEY_WAIT)
    if waiting:
        raise Stop(f"{', '.join(waiting)} has no agent key in the hub's records, so the server service of {name} "
                   f"does not start yet: with it, the hub takes no key from an agent's own helper any more. Look at "
                   f"the agent's service (systemctl --user status fleet-{waiting[0]}, as its own user), then run "
                   f"the line again.")
    key = server.server_key(make=True)
    digest = hashlib.sha256(key.encode()).hexdigest()
    server.save_conf({"name": name, "hub": f"http://{team['addresses'][name]}:{int(conf.get('port') or 8765)}",
                      "repo": repo})
    records = sqlite3.connect(path, timeout=30)
    try:
        with records:
            kept = records.execute("SELECT sha256 FROM server_keys WHERE server=?", (name,)).fetchone()
            if kept and kept[0] == digest:
                say(f"the hub knows the server service of {name} by its key already")
            else:
                records.execute("INSERT INTO server_keys(server,sha256,created) VALUES(?,?,?) ON CONFLICT(server) DO "
                                "UPDATE SET sha256=excluded.sha256, created=excluded.created",
                                (name, digest, time.time()))
                say(f"the hub knows the server service of {name} by its key: the key stays in this user's ~/.fleet, "
                    f"and the hub keeps only its SHA-256")
    except sqlite3.Error as e:
        raise Stop(f"the server service of {name} could not be made known in {path}: {e}. The hub writes its "
                   f"records when it starts: look at systemctl --user status fleet-hub") from None
    finally:
        records.close()
    server.install_service()
    say(f"the server service of {name} runs: it installs each agent that the owner adds on this server, each under "
        f"its own OS user")
    return digest


def one_server(hub_user="fleet", kit=None, run=None, account=None, vault=None, known=None, swap=None, gate=None,
               source_step=None):
    """The root part of one server for a hub that runs (owner feature hub_shared_later), as root on the hub's server,
    from root's own clone: what a first install with FLEET_HUB_SERVER=shared makes in its two steps, for a hub whose
    owner chose that step afterwards (hub.set_shape wrote `"hub": {"shared": true}` into team.json).

    - The kernel rule of the hub's ports (ports_install), first: from then on no agent's user of this server answers
      on 8765, 9418 or 127.0.0.1:8767, also after a start of the server, and the clone below meets none.
    - The root helpers of this server's agent users and its vault broker (agent_helper), which each hub's install
      makes: again here, because a hub from before them has none, and its server service needs them.
    - This server's own vault broker (vault_install), from root's clone: the program that root installs is one that
      the hub's user cannot change.
    - Its key swap and its outgoing gate (swap_install, egress_install), as hub.sh's vault step and join.sh switch
      them on after the broker, before the service starts: else an agent here gets each API key as a value, and no
      host of it is recorded (the reads of the areas "Vault, keys and access", MUST 2, and "Door and security", M2,
      of 23 November 2026). Each goes on when it stops, as at an install, and says why; the answer names its state.
      Where an agent runs here already, the key swap is left to the owner's Mac, whose rule asks the owner first
      (C31; the validator's R3-S3): "left".
    - As the hub's user: the server service's own clone beside the hub's checkout, from the hub's own repository by
      its path and never over git://, which proves no server; then its origin is the git:// address, as on a joined
      server. And hub_server, which makes the service's key, writes its SHA-256 into the hub's records and starts the
      service. That part needs no root, and the key is a file of the hub's user.

    It restarts no service of the hub, and it is safe to run again: each part reads first. The word is the owner's
    command alone: without it in team.json this stops and changes nothing. Returns {"server", "vault", "service",
    "swap", "egress"}: the vault and the service "made" or "there", the key swap and the gate as their steps said
    ("made", "there"), or "stopped", and the key swap "left" where an agent runs here already."""
    run = run or _shell
    kit = kit or KIT
    info = (account or hub_account)(hub_user)
    checkout = hub_checkout(info["home"])
    team_path = os.path.join(checkout, "team.json")
    team = read_team(team_path)
    if team is None:
        raise Stop(f"{team_path} is not a team.json the hub can run, so this server gets no server service.")
    conf = team["hub"]
    name = conf["machine"]
    if conf.get("shared") is not True:
        raise Stop("this hub's own server takes no agent: the owner chooses one server in Founderizer first, and "
                   "then this step makes the server ready. Nothing changed.")
    address, port = team["addresses"][name], int(conf.get("port") or 8765)
    # The address that this fleet's machines clone from: the hub's checkout has the hub's bare repository as its
    # origin, and the hub's git service serves that folder under its own name (hub.py served_repository).
    code, origin, err = git("config", "--get", "remote.origin.url", folder=checkout)
    served = os.path.basename((origin or "").rstrip("/"))
    if code != 0 or not re.fullmatch(r"[A-Za-z0-9._-]+\.git", served):
        raise Stop(f"the origin of the hub's checkout {checkout} is not the hub's own repository, so the address "
                   f"that this fleet's machines clone from is not known: {(err or origin)[-200:]}")
    repo = f"git://{address}/{served}"
    ports_install(hub_user, kit=kit, run=run, hub_port=port)
    agent_helper(service_user=hub_user, repo=repo, run=run, kit=kit)
    broker = (vault or vault_install)(kit=kit, hub_address=f"http://{address}:{port}", run=run)
    parts = {}
    if agents_of(team, name):
        # An agent runs here already (a manager from an install before 0.1.112): its keys with a site would become
        # placeholders with no word of the owner's, and the fleet's rule switches such a server only on the owner's yes
        # (C31, the card "Switch on the key swap on ...?"). The owner's Mac's key swap round does it by that rule.
        say("the key swap is left to the owner's Mac: an agent runs on this server already, and the Mac switches it on "
            "by the fleet's rule, which asks the owner first where an agent here reads a key with a site.")
        parts["swap"] = "left"
    for part, step, words, after in (
            ("swap", swap or swap_install, "the key swap", "this server gives each API key to a session as a value"),
            ("egress", gate or egress_install, "the outgoing gate",
             "the agents of this server connect with no record of their hosts")):
        if part in parts:
            continue
        try:
            parts[part] = step(run=run)
        except (Stop, subprocess.TimeoutExpired, OSError) as e:     # _shell's time-out too: hub.sh goes on after it
            say(f"{words} is not switched on: {str(e).rstrip('. ')}. The step goes on, and {after}.")
            parts[part] = "stopped"
    # The vault program's source, as hub.sh gives it: the repository that this hub serves, read as the hub's user.
    try:
        (source_step or vault_source_install)("local", run=run)
    except (Stop, subprocess.TimeoutExpired, OSError) as e:
        say(f"this server's vault program keeps its source: {str(e).rstrip('. ')}. The step goes on, and the program "
            f"keeps the source that it has.")
    first_floor(kit, run=run)
    had = (known or server_known)(os.path.join(info["home"], ".fleet", "pilot.db"), name)
    as_user = ("runuser -u %(u)s -- env HOME=%(home)s XDG_RUNTIME_DIR=/run/user/%(uid)d "
               "PATH=%(home)s/.local/bin:/usr/local/bin:/usr/bin:/bin " % {
                   "u": shlex.quote(hub_user), "home": shlex.quote(info["home"]), "uid": info["uid"]})
    server_kit = os.path.join(info["home"], "fleet-server")
    if not os.path.isdir(os.path.join(server_kit, ".git")):
        # From the hub's own bare repository, by its path in the hub user's home: the folder that the git service
        # serves under the same name. git:// proves no server, and a listener of another user on 9418 would give the
        # hub's user its code here. Then origin is the git:// address, which the service fetches from as on a joined
        # server (MUST 3 of the read "F1 P8" of the area "Vault, keys and access").
        source = os.path.join(info["home"], served)
        code, out, err = run(f"cd / && {as_user}git clone -q -b {lifecycle.CONFIG_BRANCH} {shlex.quote(source)} "
                             f"{shlex.quote(server_kit)} </dev/null && {as_user}git -C {shlex.quote(server_kit)} "
                             f"remote set-url origin {shlex.quote(repo)} </dev/null", timeout=600)
        if code != 0:
            raise Stop(f"the checkout of the server service could not be cloned from {source} with the origin "
                       f"{repo}: {(err or out).strip()[-300:]}")
    # This python3 has no -I, which central_status gives its own: this program is the hub user's own checkout, so
    # that user decides its code in any case, and root takes only its exit status and its lines, each said after
    # "Founderizer: ". -I would also take the program's own folder out of sys.path, and then its `import hub` fails.
    code, out, err = run(f"cd / && {as_user}python3 {shlex.quote(os.path.join(server_kit, 'hubsetup.py'))} hub-server "
                         f"--team {shlex.quote(team_path)} --repo {shlex.quote(repo)} </dev/null", timeout=900)
    for line in (out or "").splitlines():
        if line.strip():
            say(line.strip().removeprefix("Founderizer: "))
    if code != 0:
        raise Stop(f"the server service of {name} could not be made: {(err or out).strip()[-300:]}")
    return {"server": name, "vault": "there" if broker.get("state") == "there" else "made",
            "service": "there" if had else "made", **parts}


def server_known(db, name):
    """True when the hub's records hold the key of this server's own server service. Read and never written: this
    runs as root, and a write could leave a file of root's beside the hub's own records."""
    try:
        con = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            return con.execute("SELECT 1 FROM server_keys WHERE server=?", (name,)).fetchone() is not None
        finally:
            con.close()
    except sqlite3.Error:
        return False


# ---------------------------------------------------------------- root's own clone (DevOps plan V2)
#
# The central vault is installed and updated as root, so the program that does it must be one that the hub's user
# cannot change: the hub's own checkout is that user's, and a hub that is broken into could put anything there. So
# root keeps a clone of the published repository of its own, in one fixed place (ROOT_KIT), at the revision of the
# release that the hub runs, whose manifest (release.json on the configuration ref) one of the release keys signed.
# The keys are the clone's own, at its current revision, or, the first time, those of the copy of this program that
# runs. A revision that does not descend from the clone's own is refused, so no old release comes back. A second run
# with nothing new changes nothing.
#
# **Before the hub's first release** (15 November 2026). A new hub runs the code of its installer and has no
# release.json: it writes one only with the first release that it takes, and the public source gives a new hub code
# that its channel offers only later. Until then no manifest names the code that the hub runs, and every root step of
# the owner's app stopped at its first command, because nothing had made the clone. So two things, and no more:
#
# 1. **The installer makes the first clone, for a hub that it makes itself and for no other** (hub.sh, in its step
#    of the repository: `kit-clone --first`), from its own tree at that tree's commit. It gives the word only when
#    its own step made the hub's user in this install, with a new home folder (a mark in root's own folder says so,
#    and goes before the installer runs anything as that user), and neither the hub's repository nor its checkout is
#    there yet. The installer has run nothing as the hub's user then, and that user has no file of its own that
#    could run, so "this hub has no release" is what root itself knows, and not something that the hub's user
#    shows: the two folders alone would not say it, because they are that user's to move away. The tree
#    is root's alone (roots_alone): root owns it, everything in it and each folder above it, nobody else can write
#    them, and nothing in it is a link. So nothing of the hub's user or of the network is in the clone, and its commit
#    is the code that root runs as root in that same run: a tree that were wrong has root already, with or without a
#    clone. Without the word, a run with no release.json makes no clone: a hand command, a later run of the installer
#    and the app's own steps stop there as before, and get the first clone with the hub's first signed release.
# 2. **A clone that is there stays where it is while the hub's checkout has no release.json**, and `kit-clone` ends
#    well, so the app's steps run from it. That gives the hub's user nothing new. With a clone at release R it can
#    make root's steps run R's code today: it puts R's own signed manifest back, and `kit-clone` says "there
#    already". Taking release.json away has the same effect and no other: the clone never goes to an older revision,
#    and never to code of the hub's user.
#
# Each move of the clone keeps the rule of above: only to a release that a key of the clone's own files signed and
# that its channel does not hold, and only forward.
#
# **A stop in the middle leaves a whole clone** (27 December 2026). Root's timer runs this program from the clone, and
# nobody can sign in to a Cloud hub: a clone with half of its files could not even start its own repair. So no run
# changes a file of the clone that is there; at most it brings git's own store there more objects (kit_steps). The next
# clone is made whole in a folder beside it (kit_room, kit_copy), is on the disk, and then the two change places in one
# step of the system (kit_put). A run that is killed, that finds the disk full or that loses its power costs that run,
# and the clone is the one of before or the new one. A system that cannot do this step (KIT_CANNOT) has its clone
# changed in its own place, as every hub had before. Any other refusal, such as no memory or a fault of the disk, stops
# the run.
#
# **What stops one run does not stop each later one.** The next clone takes the objects of the one that is there, so it
# is asked first whether git can read them (kit_readable), and once more, all of them, when git fails after that
# (kit_damaged); when git cannot, all comes from the source again. In its own place, what a stopped git left is taken
# away first (kit_free).
#
# **These clones are left for a hand.** The stop gives the command (kit_by_hand) for one that no longer says at which
# commit it stands, since nothing then shows that a release is newer; for one that git cannot read in its own place;
# and for a file of release keys that is not the one of the clone's commit (kit_keys). A hub that has taken no release
# keeps such a folder until its first one: before that, the command would leave no clone at all. With no command: a
# folder, a link or a `.git` there that is no such clone; a file that cannot be removed; and a clone that must come
# whole and whose commit the source does not have. One is not said by this program at all: a clone whose own
# hubsetup.py is damaged, by the disk or by a cut in its own place (root's timer then says that the program ended
# without a word, or what Python says). Where that timer runs from a release of the host's own, and the damaged program
# ends with a fault, the program of that release makes the clone again (maintain_central_vault).

def git_root(*args, cwd=None, timeout=releases.GIT_WAIT):
    """(exit status, stdout, stderr) of one git command as root, with no prompt and no hooks of anybody's. All that git
    writes for itself is on the disk before it goes on (core.fsync). A git before 2.36 does not know the word: there
    os.sync() before the exchange does it (kit_put). Nothing of git's goes on after the command has ended
    (gc.autoDetach): a fetch that packs the objects again does it before the next step reads the same folder."""
    try:
        r = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true",
                            "-c", "core.fsync=all", "-c", "gc.autoDetach=false", *args],
                           cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout,
                           env={"PATH": ROOT_PATH, "GIT_TERMINAL_PROMPT": "0", "HOME": "/nonexistent",
                                "GIT_NO_REPLACE_OBJECTS": "1"})
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def root_owned(path):
    """True when root owns the path, and no group or other user can write it or anything in it."""
    for folder, dirs, files in os.walk(path):
        for one in [folder] + [os.path.join(folder, f) for f in files]:
            info = os.lstat(one)
            if info.st_uid != 0 or info.st_mode & 0o022:
                return False
    return os.path.isdir(path)


def give_to_root(path):
    """Every file of the clone root's, and writable by no one else."""
    code, out, err = _shell(f"chown -R root:root {shlex.quote(path)} && chmod -R go-w {shlex.quote(path)}")
    if code != 0 or not root_owned(path):
        raise Stop(f"root's own clone could not be given to root: {(err or out).strip()[-200:]}")


def roots_alone(path):
    """True when nobody but root can change this folder or put another in its place: root owns it and everything in
    it, no group or other user can write any of it, nothing in it is a link (a link would lead out of what is checked
    here), and root owns each folder above it, up to the root of the file system, with no write for anybody else.
    /root/fleet-kit, where every install puts the installer's tree, is such a folder; a copy in a home folder or in
    /tmp is not, whoever owns its files."""
    path = os.path.realpath(path)
    if not _is_folder(path):
        return False
    for folder, folders, files in os.walk(path):
        for one in [folder] + [os.path.join(folder, name) for name in folders + files]:
            info = os.lstat(one)
            if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
                return False
    while True:
        above = os.path.dirname(path)
        if above == path:
            return True
        path = above
        info = os.lstat(path)
        if info.st_uid != 0 or info.st_mode & 0o022:
            return False


def installer_commit(tree, git, alone):
    """The commit that root's first clone takes from the installer's own tree, or None when `tree` cannot give one.
    The tree must be root's alone (roots_alone), which is asked before git reads anything there; its `.git` must be a
    folder of its own, never a file that names a repository elsewhere, and with no file that sends git to objects or
    refs of another folder (a clone from the published repository has none); and it must be the top folder of a
    checkout with a commit. The hub's own checkout is its user's, so it never passes."""
    inside = os.path.join(tree, ".git")
    elsewhere = (os.path.join(inside, "objects", "info", "alternates"), os.path.join(inside, "commondir"))
    if not _is_folder(inside) or any(os.path.lexists(one) for one in elsewhere) or not alone(tree):
        return None
    code, top, _ = git("rev-parse", "--show-toplevel", cwd=tree)
    if code != 0 or os.path.realpath(top) != tree:
        return None
    code, commit, _ = git("rev-parse", "--verify", "--quiet", "HEAD^{commit}", cwd=tree)
    return commit if code == 0 and releases.REVISION.fullmatch(commit) else None


def _is_folder(path):
    """True for a folder itself, never for a link to one."""
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def hub_checkout(home):
    """The hub's own checkout in the home folder of its user: the first name of HUB_CHECKOUTS that is a folder there,
    and the first name when none is. A link is not taken: root reads that folder, and a link of the hub's user could
    lead it to another one, so a hub with a link of the new name to its old folder is read in the old folder."""
    for name in HUB_CHECKOUTS:
        path = os.path.join(home, name)
        try:
            if stat.S_ISDIR(os.lstat(path).st_mode):
                return path
        except OSError:
            pass
    return os.path.join(home, HUB_CHECKOUTS[0])


KIT_IN_PLACE = "this server cannot exchange two folders in one step"
KIT_BROKEN = "git cannot read all of root's own clone"
KIT_CANNOT = (errno.EINVAL, errno.ENOSYS, errno.EXDEV, errno.EBUSY)     # a system that can never do _change_places here
KIT_BEGUN = ".git.next"     # in a mount point: the `.git` of a first clone that is not whole yet (kit_fill)
KIT_NEXT = ".next-"         # with mkdtemp's eight characters: the folder beside root's clone where the next one is made
RENAME_EXCHANGE = 2         # renameat2(2): the two names change places


def _change_places(one, other):
    """The folders `one` and `other` (absolute paths) change places in one step of the system, so that neither name is
    without a folder at any moment. Returns None, or the system's words when it can never do it there (KIT_CANNOT): a
    file system that has no such step (ZFS before 2.2), a mount point, a folder from a lower layer of a layered file
    system, or a system with no such call (macOS). Any other refusal is an OSError: no memory, no space, a fault of the
    disk. Nothing changed in both."""
    import ctypes
    try:
        call = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        return os.strerror(errno.ENOSYS)
    here = -100                                             # AT_FDCWD, which an absolute path does not use
    if call(here, os.fsencode(one), here, os.fsencode(other), RENAME_EXCHANGE) == 0:
        return None
    code = ctypes.get_errno()
    if code not in KIT_CANNOT:
        raise OSError(code, os.strerror(code), one, None, other)
    return os.strerror(code)


def kit_there(root_kit):
    """True when root's clone is there: a folder with a `.git` folder in it, neither of them a link."""
    return _is_folder(root_kit) and _is_folder(os.path.join(root_kit, ".git"))


def kit_whole(root_kit, git):
    """True when the files of root's clone are those of its own commit. Only a look: it writes nothing there (a plain
    `git status` writes the list of files again), and a git that cannot say what is changed is no word that nothing
    is."""
    code, changed, _ = git("--no-optional-locks", "status", "--porcelain", cwd=root_kit)
    return code == 0 and not changed


def kit_leftovers(root_kit):
    """Removes the folders that runs which are gone left beside root's clone (kit_room). Only under the lock of
    kit-clone, where no other run is at work; only a folder of exactly such a name, and never through a link. One that
    cannot be removed stays, and stops nothing."""
    above, name = os.path.split(root_kit)
    with contextlib.suppress(OSError):
        for one in sorted(os.listdir(above)):
            if re.fullmatch(re.escape(name + KIT_NEXT) + "[a-z0-9_]{8}", one) and _is_folder(os.path.join(above, one)):
                shutil.rmtree(os.path.join(above, one), ignore_errors=True)


@contextlib.contextmanager
def kit_room(root_kit):
    """A folder for this run alone, beside root's clone and so on the same file system. It is root's alone from its
    first moment (mkdtemp makes it 0700), and its name is new each time: a git that outlived its run can still write in
    the folder of that run. It goes at the end, with all that is in it."""
    above, name = os.path.split(root_kit)
    os.makedirs(above, exist_ok=True)
    room = tempfile.mkdtemp(prefix=name + KIT_NEXT, dir=above)
    try:
        yield room
    finally:
        shutil.rmtree(room, ignore_errors=True)


def kit_readable(root_kit, git):
    """True when git can read each commit of root's clone and each file of the commit where it stands: all that the
    next clone takes from it. Only a look."""
    return (git("-c", "core.commitGraph=false", "rev-list", "--quiet", "HEAD", cwd=root_kit)[0] == 0
            and git("archive", "--format=tar", "-o", os.devnull, "HEAD", cwd=root_kit)[0] == 0)


def kit_damaged(root_kit, git):
    """True when git finds a fault in root's clone: in any of its files, of the older commits too. git can need one of
    those that kit_readable does not ask for, as the base of what a fetch brings or for a file that comes back. Only a
    look, of some seconds, so only after git failed. A look that does not end is a fault too."""
    return git("fsck", "--full", "--no-dangling", "--no-progress", cwd=root_kit)[0] != 0


def kit_no_locks(at):
    """Removes the lock files that a stopped git left in the clone `at`. Only where no git is at work. Each of git's
    ends in `.lock`, and no name of a branch or a tag may."""
    for folder, _, files in os.walk(os.path.join(at, ".git")):
        for name in files:
            if name.endswith(".lock"):
                with contextlib.suppress(OSError):          # git then says itself what it cannot do
                    os.unlink(os.path.join(folder, name))


def kit_mounted(path):
    """True when `path` is a mount point, one of a folder of the same file system too (os.path.ismount misses that)."""
    path = os.path.realpath(path)
    with contextlib.suppress(OSError), open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
        return any(line.split()[4] == path for line in f)
    return os.path.ismount(path)


def kit_by_hand(root_kit, hub_user):
    """What a person does about a clone that no run can replace, as the end of a stop's words: the old folder goes to
    another name, and its own program makes the next clone. It trusts the keys of the files there, as each run does.
    No `mv` moves a mount point, so there the files go."""
    old = f"{root_kit}.old"
    away = (f"mkdir {old} && cp -aT {root_kit} {old} && find {root_kit} -mindepth 1 -delete" if kit_mounted(root_kit)
            else f"mv -T {root_kit} {old}")
    return (f"As root, once: {away} && /usr/bin/python3 -I {old}/hubsetup.py kit-clone --hub-user "
            f"{shlex.quote(hub_user)}")


def kit_keys(root_kit, git):
    """The end of a stop's words when a file of release keys in root's clone is missing or is not the one of the
    clone's own commit, and "" when they are: no release is trusted without them, and git has them."""
    names = git("--no-optional-locks", "diff", "--name-only", "HEAD", "--", releases.KEY_FILE, releases.EARLY_KEY_FILE,
                cwd=root_kit)[1].split()
    return (f". The clone's {' and '.join(names)} changed on this server's disk. As root, once: git -C {root_kit} "
            f"checkout HEAD -- {' '.join(names)}") if names else ""


def kit_git_at_work(root_kit):
    """True when a git runs in root's clone: one can outlive the run that started it. Read from /proc, so never on a
    Mac, which has no hub of root's."""
    inside = os.path.realpath(root_kit)
    for one in glob.glob("/proc/[0-9]*"):
        with contextlib.suppress(OSError):                  # it has ended meanwhile
            at = os.readlink(os.path.join(one, "cwd"))
            if at == inside or at.startswith(inside + os.sep):
                with open(os.path.join(one, "comm"), encoding="utf-8", errors="replace") as f:
                    if f.read().startswith("git"):
                        return True
    return False


def kit_free(root_kit, git):
    """Root's clone, ready to be changed in its own place: without what a stopped git left there, its lock files and a
    list of files that cannot be read. Each later git would stop at them."""
    if kit_git_at_work(root_kit):
        raise Stop("a git of an earlier run is still at work in root's own clone, so this run leaves it alone. The "
                   "next one goes on")
    kit_no_locks(root_kit)
    if git("ls-files", cwd=root_kit)[0] != 0:
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(root_kit, ".git", "index"))


def kit_copy(root_kit, at, source, git, whole):
    """The clone that is there, once more in `at` and with no files yet: its commit, its tags and its `origin`. The
    objects are the same ones on the disk (hard links); a lock file of git's packing, which lies among them, goes.
    `whole`: git cannot read the clone that is there, and all comes from the source.

    Where the system makes no hard link, git copies the objects; with `--local` it would stop there instead. That is
    so for a clone that is a mount point, which is no folder to exchange either: kit_put then changes it in its own
    place."""
    origin = git("config", "--get", "remote.origin.url", cwd=root_kit)[1] or source
    code, _, err = git("clone", "-q", "--no-checkout", source if whole else root_kit, at)
    if code != 0:
        raise Stop(f"root's own clone could not be copied{f' from {source}' if whole else ''}: "
                   f"{' '.join(err.split())[-200:]}")
    kit_no_locks(at)
    git("remote", "set-url", "origin", origin, cwd=at)


def kit_empty(root_kit):
    """Takes a first clone that is not whole out of its mount point again, KIT_BEGUN last: while that name is there,
    the next run knows what the folder holds."""
    for name in sorted(os.listdir(root_kit), key=lambda name: name == KIT_BEGUN):
        path = os.path.join(root_kit, name)
        if _is_folder(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                os.unlink(path)


def kit_fill(new, root_kit, git, own):
    """The whole clone `new` in the empty mount point root_kit, where the system puts no folder. Its `.git` gets its
    name last, in one step, and until then no run takes the folder for a clone (kit_there). A run that is cut off
    leaves KIT_BEGUN there, and the next one empties the folder and begins again."""
    begun = os.path.join(root_kit, KIT_BEGUN)
    try:
        os.mkdir(begun)
        shutil.copytree(new, root_kit, symlinks=True, dirs_exist_ok=True,
                        ignore=lambda folder, names: [".git"] if folder == new else [])
        shutil.copytree(os.path.join(new, ".git"), begun, symlinks=True, dirs_exist_ok=True)
        (own or give_to_root)(root_kit)
        os.sync()
        os.rename(begun, os.path.join(root_kit, ".git"))
    except (Stop, OSError):
        kit_empty(root_kit)
        raise
    cloud_fsync_dir(root_kit)
    git("update-index", "-q", "--refresh", cwd=root_kit)    # the list of files knows those of `new`


class KitOlder(Stop):
    """The release is no later one than root's clone: git worked, so no look at the clone's files can help."""


def kit_put(root_kit, commit, what, start, git, own, by_hand):
    """Root's clone with the files of `commit`: made whole beside its place, on the disk, and then put there in one step
    (_change_places; a plain rename where no clone is). `start(at, whole)` makes the clone without its files in `at`,
    and raises Stop when it cannot; with `whole` it takes nothing from the clone that is there, because git cannot read
    that one, as the look before it said or the fault that git then met. `what` names the commit in the words of a stop,
    and `by_hand` is what they end with when only a person can go on.

    Whether the system can do the step is asked with two empty folders before any work. When it cannot, or when it
    cannot for the clone itself, the clone is changed in its own place, and one line says so. Never two renames one
    after the other: between them there would be no clone. A first clone whose place is an empty mount point is copied
    there from the one beside it (kit_fill)."""
    there, above, refused = kit_there(root_kit), os.path.dirname(root_kit), None
    stays = ". The clone that is there did not change" if there else ""
    if not there and _is_folder(os.path.join(root_kit, KIT_BEGUN)):
        kit_empty(root_kit)
    if not there and os.path.lexists(root_kit) and (not _is_folder(root_kit) or os.listdir(root_kit)):
        raise Stop(f"root's own clone could not be made: {root_kit} is there already and is not such a clone. Look at "
                   f"what it is, and remove it")

    def make(at, whole=False):
        start(at, whole)
        code, _, err = git("checkout", "-q", "--force", "--detach", commit, cwd=at)
        if code != 0 or git("rev-parse", "HEAD", cwd=at)[1] != commit:
            raise Stop(f"root's own clone could not take {what}: {' '.join(err.split())[-200:]}")
        code, _, err = git("clean", "-q", "-f", "-d", "-x", cwd=at)
        (own or give_to_root)(at)
        git("update-index", "-q", "--refresh", cwd=at)      # else each look of a later run reads every file again
        os.sync()                                           # git leaves the files themselves to the system
        if code != 0:
            raise Stop(f"root's own clone could not take {what}: a file that is not part of it could not be removed. "
                       f"{' '.join(err.split())[-200:]}")

    try:
        with kit_room(root_kit) as room:
            if there:
                empty = [os.path.join(room, name) for name in ("one", "other")]
                for one in empty:
                    os.mkdir(one)
                refused = _change_places(*empty)
            if not refused:
                new, whole = os.path.join(room, "kit"), there and not kit_readable(root_kit, git)
                if not whole:
                    try:
                        make(new)
                    except Stop as e:
                        whole = there and not isinstance(e, KitOlder) and kit_damaged(root_kit, git)
                        if not whole:
                            raise
                        shutil.rmtree(new, ignore_errors=True)
                if whole:
                    say(f"{KIT_BROKEN}, so the next one comes whole from its source")
                    make(new, whole)
                if there:
                    refused = _change_places(new, root_kit)
                else:
                    try:
                        os.rename(new, root_kit)
                    except OSError as e:
                        if e.errno not in KIT_CANNOT:
                            raise
                        say(f"{KIT_IN_PLACE} ({e.strerror}), so root's own clone is made in its own place")
                        kit_fill(new, root_kit, git, own)
                if not refused:
                    stays = ""
                    cloud_fsync_dir(os.path.realpath(above))    # before the folder of the last clone goes
    except OSError as e:
        raise Stop(f"root's own clone could not take {what}: {str(e.strerror or e)[-200:]}{stays}") from None
    except Stop as e:
        raise Stop(f"{e}{stays}") from None
    if refused:
        say(f"{KIT_IN_PLACE} ({refused}), so root's own clone changes in its own place, file by file")
        kit_free(root_kit, git)
        try:
            make(root_kit)
        except Stop as e:
            if isinstance(e, KitOlder) or not kit_damaged(root_kit, git):
                raise
            raise Stop(f"{KIT_BROKEN}, and here the next one cannot come whole from its source. {by_hand}") from None


def kit_clone(hub_user="fleet", source=None, root_kit=None, checkout=None, git=None, own=None, keys=None,
              first=False, tree=None, alone=None, texts=None):
    """As root on the hub's machine: root's own clone of the published repository at the revision of the hub's signed
    release.json (the section above). Returns {"revision", "version", "state": "made"|"moved"|"there"|"kept"}.

    A hub that has taken no release has no release.json. A clone that is there then stays where it is ("kept", and
    "version" is None). Where there is no clone, the run stops as before, but for the installer's own run that makes
    the hub: `first` is its word (hub.sh), and the clone is then made from the installer's tree, at that tree's commit
    (installer_commit, kit_first). A release.json that is there and cannot be read, that no release key signed, or
    whose release is held, stops the run as before, and so does a checkout that is not a folder.

    checkout: the hub's own checkout, where release.json is read (default: hub_checkout of the hub user). source: the
    published repository (releases.DEFAULT_UPSTREAM); the signature names the commit, so it is the same commit from
    any source. A clone that stands at that commit already stays there (kit_stands). A clone whose keys are of before a
    change of them takes the release that brings the next ones first (kit_steps). git, own, keys, tree, alone and texts
    are for the tests: git_root, the step that gives the clone to root, the release keys a run trusts when it cannot
    read them from the clone itself, the folder of this program, roots_alone, and hub_releases."""
    git, root_kit = git or git_root, root_kit or ROOT_KIT
    source = source or releases.DEFAULT_UPSTREAM
    checkout = checkout or hub_checkout(hub_account(hub_user)["home"])
    there = kit_there(root_kit)
    kit_leftovers(root_kit)
    try:
        # The hub's user writes this folder: root reads a plain file of it, never a link or a pipe of that user's
        fd = os.open(os.path.join(checkout, RELEASE_FILE), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                raise ValueError("not a plain file")
            raw = json.loads(os.read(fd, 65537).decode("utf-8"))
        finally:
            os.close(fd)
    except (OSError, ValueError) as e:
        # No release.json in a checkout that is a folder: the hub has taken no release yet. Anything else stops.
        unreleased = isinstance(e, FileNotFoundError) and _is_folder(checkout)
        if unreleased and there:
            return kit_kept(root_kit, checkout, source, git, own)
        if unreleased and first:
            tree = os.path.realpath(tree or KIT)
            commit = installer_commit(tree, git, alone or roots_alone)
            if not commit:
                raise Stop(f"the installer's tree {tree} gives no first clone: it must be a git checkout with a "
                           f"commit that root alone can write, with each folder above it. Root's own clone then "
                           f"comes with the first release that the hub takes") from None
            return kit_first(root_kit, tree, commit, source, git, own)
        raise Stop(f"the hub's checkout {checkout} carries no {RELEASE_FILE} that can be read, so no release is "
                   f"signed for it yet: the hub writes one with the release it takes") from None
    if there:
        stands = kit_stands(raw, root_kit, git)
        if stands:
            return stands
        kit_steps(raw, root_kit, source, git, own, texts or (lambda: hub_releases(checkout, hub_user)),
                  hub_user)
    trusted = releases.every_key(root_kit) if there else (keys if keys is not None else releases.every_key(KIT))
    try:
        manifest = releases.check(raw, trusted)
    except releases.Untrusted as e:
        raise Stop(f"the hub's {RELEASE_FILE} is not a release that this clone can trust: {e}"
                   f"{kit_keys(root_kit, git) if there else ''}") from None
    revision = manifest["revision"]
    if manifest["hold"]:
        # Its channel stopped it, and no machine takes it (lifecycle.may_take, door.take, ops-root's self-update). The
        # hub writes no release.json for a held release, so this one is its user's, signed as it is.
        raise Stop(f"release {manifest['version']} ({revision[:12]}) is held: no fleet takes it, so root's own clone "
                   f"stays where it is")
    return kit_take(manifest, there, root_kit, source, git, own, hub_user)


def kit_stands(raw, root_kit, git):
    """kit_clone's answer for a clone that stands at the very commit that the hub's text names, with each file as that
    commit has it and no other file; else None. **It asks for no signature**: the clone took this commit under a
    signature of the keys that it had then. A release that changes the keys is signed by a key that it takes out, so a
    clone that took it knew no key of its text any more, and refused it on each later run until the next release came.
    Nothing is fetched, moved or written here. A text that holds its release gets no answer, and kit_clone refuses it."""
    try:
        manifest = releases.read_manifest(raw)
    except releases.Untrusted:
        return None
    revision = manifest["revision"]
    if manifest["hold"] or git("rev-parse", "HEAD", cwd=root_kit)[:2] != (0, revision) or \
            git("--no-optional-locks", "status", "--porcelain", "--untracked-files=all", cwd=root_kit)[:2] != (0, ""):
        return None
    say(f"root's own clone is at release {manifest['version']} already ({revision[:12]})")
    return {"revision": revision, "version": manifest["version"], "state": "there"}


def kit_take(manifest, there, root_kit, source, git, own, hub_user):
    """kit_clone's move: root's clone at the revision of `manifest`, a release that its keys verified and that is not
    held. A clone that is `there` only goes forward."""
    revision = manifest["revision"]
    current = None
    if there:
        code, current, _ = git("rev-parse", "HEAD", cwd=root_kit)
        if code != 0:
            raise Stop(f"root's own clone in {root_kit} names no revision. {kit_by_hand(root_kit, hub_user)}")
        if kit_whole(root_kit, git) and current == revision:
            say(f"root's own clone is at release {manifest['version']} already ({revision[:12]})")
            return {"revision": revision, "version": manifest["version"], "state": "there"}

    def start(at, whole):
        if not there:
            code, _, err = git("clone", "-q", "--no-checkout", source, at)
            if code != 0:
                raise Stop(f"root's own clone of {source} could not be made: {err[-200:]}")
            return
        if at != root_kit:
            kit_copy(root_kit, at, source, git, whole)
        if current == revision:
            return                                          # its files alone, from its own objects
        # --negotiation-tip: a copy of a copy has no branch of the source, and git would ask for the whole history
        code, _, err = git("fetch", "-q", "--negotiation-tip=HEAD", source, cwd=at)
        if code != 0:
            raise Stop(f"root's own clone could not fetch {source}: {err[-200:]}")
        code, _, err = git("merge-base", "--is-ancestor", current, revision, cwd=at)
        if code == 1 or (code and whole):                   # git cannot name a commit that the source does not have
            raise KitOlder(f"release {manifest['version']} ({revision[:12]}) does not descend from the revision that "
                           f"root's own clone holds ({current[:12]}), so it is not taken: an older release never comes "
                           f"back")
        if code != 0:
            raise Stop(f"root's own clone could not compare {current[:12]} with release {manifest['version']} "
                       f"({revision[:12]}): {err[-200:]}")

    kit_put(root_kit, revision, f"release {manifest['version']} ({revision[:12]})", start, git, own,
            kit_by_hand(root_kit, hub_user))
    say(f"root's own clone is at release {manifest['version']} ({revision[:12]}) in {root_kit}")
    return {"revision": revision, "version": manifest["version"], "state": "moved" if there else "made"}


KIT_STEPS = 4                       # changes of the release keys that one run walks over (kit_steps)
KIT_TEXTS = 4 << 20                 # bytes of release texts that root reads from the hub's checkout, thousands of them


def kit_steps(raw, root_kit, source, git, own, texts, hub_user):
    """**A clone that slept over a change of the release keys** (29 December 2026) knows no key of the release that the
    hub runs, and refused it, and each one after it, for good. The last release that its own keys verify brought the
    next keys, so root's clone takes that one first, and then knows the hub's: the way of a machine's checkout
    (lifecycle.key_step). Each step passes what any move of the clone passes: a signature of the clone's own keys of
    that moment, no hold, and only forward; and it is on the way to the release of `raw`. `texts` gives the release
    texts that the hub took, the newest first: words of the hub's user, which open nothing without a signature, as the
    release.json that this user shows (hub_releases). With no such text the clone stays, and kit_clone says why."""
    def signed(text):
        try:
            return releases.check(text, releases.every_key(root_kit))
        except releases.Untrusted:
            return None
    try:
        wanted = releases.read_manifest(raw)["revision"]
    except releases.Untrusted:
        return
    for _ in range(KIT_STEPS):
        if signed(raw):
            return
        step = next((one for one in map(signed, texts()) if one and not one["hold"]), None)
        current = git("rev-parse", "HEAD", cwd=root_kit)[1]
        if not step or step["revision"] == current or \
                git("fetch", "-q", "--negotiation-tip=HEAD", source, cwd=root_kit)[0] != 0 or \
                any(git("merge-base", "--is-ancestor", old, new, cwd=root_kit)[0] != 0
                    for old, new in ((current, step["revision"]), (step["revision"], wanted))):
            return
        say(f"root's own clone does not know the keys of the hub's release: it takes release {step['version']} first, "
            f"the last one that its own keys verify")
        kit_take(step, True, root_kit, source, git, own, hub_user)


def hub_releases(checkout, hub_user, runs=None):
    """The release texts (release.json) that the hub took, the newest first, from the history of its checkout; [] when
    they cannot be read. git runs there as the hub's user and never as root, because the settings of that repository
    are that user's and can name programs, and root reads no more than KIT_TEXTS of what it says. runs: what comes
    before `git`, for the tests."""
    if runs is None:
        try:
            home = hub_account(hub_user)["home"]
        except Stop:
            return []                   # no such user here, so nobody to run git as
        runs = ["timeout", "-k", "5", "120", "runuser", "-u", hub_user, "--", "env", "-i", f"HOME={home}",
                "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "GIT_TERMINAL_PROMPT=0"]

    def asked(*words, given=b""):
        try:
            with subprocess.Popen([*runs, "git", "-C", checkout, *words], cwd="/", stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                threading.Thread(target=hand_in, args=(child, given), daemon=True).start()
                said = child.stdout.read(KIT_TEXTS + 1)
                if len(said) > KIT_TEXTS:
                    child.kill()
                    return b""
        except OSError:
            return b""
        return said if child.returncode == 0 else b""

    def hand_in(child, given):
        with contextlib.suppress(OSError, ValueError):
            child.stdin.write(given)
            child.stdin.close()
    commits = [one for one in asked("log", "--first-parent", "--max-count=4000", "--format=%H", "HEAD", "--",
                                    RELEASE_FILE).decode("ascii", "replace").split() if releases.REVISION.fullmatch(one)]
    said, texts = asked("cat-file", "--batch", given="".join(f"{one}:{RELEASE_FILE}\n" for one in commits).encode()), []
    while said:
        head, _, said = said.partition(b"\n")
        size = head.split()[-1] if head.split()[1:2] == [b"blob"] else b""
        if not size.isdigit():
            continue                    # "<commit>:release.json missing": a commit that took the file away
        text, said = said[:int(size)], said[int(size) + 1:]
        with contextlib.suppress(ValueError, RecursionError):
            texts.append(json.loads(text.decode("utf-8")))
    return texts


def kit_kept(root_kit, checkout, source, git, own):
    """kit_clone on a hub that has taken no release, with root's clone there: the clone stays at its own commit. A
    clone whose files are not that commit's (a first clone that stopped half-way, in any of its steps) gets them
    again, from its own objects when git can read them, and its `origin` is set as kit_first sets it."""
    keep = ("Keep the folder until the hub takes its first release: only then can the next one be made, and kit-clone "
            "says how")
    code, current, _ = git("rev-parse", "--verify", "--quiet", "HEAD", cwd=root_kit)
    if code != 0 or not releases.REVISION.fullmatch(current):
        raise Stop(f"root's own clone in {root_kit} names no revision. {keep}")
    if not kit_whole(root_kit, git):
        def start(at, whole):
            if at != root_kit:
                kit_copy(root_kit, at, source, git, whole)
            git("remote", "set-url", "origin", source, cwd=at)

        kit_put(root_kit, current, f"its own revision again ({current[:12]})", start, git, own, keep)
    say(f"root's own clone stays at {current[:12]}: the hub's checkout {checkout} carries no {RELEASE_FILE}, so the "
        f"hub has taken no release yet")
    return {"revision": current, "version": None, "state": "kept"}


def kit_first(root_kit, tree, commit, source, git, own):
    """kit_clone on the installer's word, in the run that makes the hub: root's clone is made from the installer's own
    tree, at that tree's commit (installer_commit gave both). Nothing comes from the network or from the hub's user.
    Its `origin` is the published repository, as in a clone that a release made."""
    def start(at, whole):
        code, _, err = git("clone", "-q", "--no-checkout", "--no-local", tree, at)
        if code != 0:
            raise Stop(f"root's own clone of {tree} could not be made: {' '.join(err.split())[-200:]}")
        git("remote", "set-url", "origin", source, cwd=at)

    kit_put(root_kit, commit, f"the installer's revision ({commit[:12]})", start, git, own, "")
    say(f"root's own clone is at the installer's revision ({commit[:12]}) in {root_kit}: the hub has taken no "
        f"release yet")
    return {"revision": commit, "version": None, "state": "made"}


# ---------------------------------------------------------------- the central vault (owner feature central_vault)
#
# One vault on the hub's machine that holds every secret of the fleet, as a service of its own user. The hub's user
# may ask it over its socket and can neither read its files nor replace its program, and it seals a copy only to a
# machine key, and its backup only to a recovery key, that the owner signed with the key named here. So this is a
# root step, run by the owner (his app does it over his own SSH) from root's own clone (ROOT_KIT), and kit-clone and a
# second run of it are how the vault is updated: there is no sudoers line and no root helper that lets the hub's user
# install or change it.

def owner_public_key(value, option="--owner-key"):
    """The owner's public key as his app gives it: the base64 of a 65-byte uncompressed P-256 point (0x04, X, Y) that
    is a point of the curve. This is the check of the central vault itself (vault.owner_key), made before anything
    is written: the vault refuses to start with a key that fails it, and so would leave every secret behind it."""
    try:
        vault.owner_key(value)
    except (ValueError, TypeError):
        raise Stop(f"{option} is the base64 of the owner's 65-byte P-256 public key, as their app gives it.") from None
    return value


def hub_account(user):
    """{uid, group, home} of the hub's own user: the central vault admits that uid alone, and its socket belongs to
    that user's primary group."""
    import grp
    import pwd
    try:
        info = pwd.getpwnam(user)
    except KeyError:
        raise Stop(f"there is no user {user} on this machine: name the user the hub runs as with --hub-user.") from None
    if info.pw_uid == 0:
        raise Stop("the hub never runs as root, so root cannot be the one user the central vault answers.")
    try:
        group = grp.getgrgid(info.pw_gid).gr_name
    except KeyError:
        group = str(info.pw_gid)
    return {"uid": info.pw_uid, "group": group, "home": info.pw_dir}


def hub_fleet(db):
    """This fleet's id as the hub keeps it (hub.fleet_id), read and never written: this runs as root, and a write
    could leave a file of root's beside the hub's own records."""
    if not os.path.exists(db):
        raise Stop(f"the hub keeps no records in {db}, so this fleet's id is not known here: give it with --fleet.")
    try:
        con = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            row = con.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()
        finally:
            con.close()
    except sqlite3.Error as e:
        raise Stop(f"this fleet's id could not be read from {db}: {e}. Give it with --fleet.") from None
    if not row or not FLEET_ID.fullmatch(str(row[0] or "")):
        raise Stop("the hub has made no fleet id yet: run `python3 hubsetup.py fleet-id` as the hub's user, or give "
                   "it with --fleet.")
    return row[0]


def central_config(hub_uid, fleet, owner_key, current=None, add=None, remove=None, exact=None):
    """The central vault's configuration (vault.py, central mode), which holds no secret: the one uid it answers, the
    fleet each signed statement must name, the owner's public keys, and where its files are.

    The owner keys (F8, piece E1). When the configuration of now (`current`) names this run's key, its list stays,
    in its order, with keep_owner or without: so the run of one Mac of the owner never takes the key of another Mac
    away, and a list that did not change gives the same configuration, which starts nothing again. Any other run
    writes this run's key alone, so a run from a new Mac replaces the key of a lost one: root on the hub's machine
    is the owner's own authority, and the key files themselves are never replaced (central_install). The fleet is no
    condition of the keep: the hub's user can write the fleet id that a run reads (hub_fleet), and with such a
    condition a broken hub that changed it would make the next update of one Mac take the other Mac's key away.

    The add form (`add`) puts one key at the end of the list, and the remove form (`remove`) takes one key out of
    it, also a key that is no point of the curve, which a list changed by hand can hold. A form changes only a list
    that holds this run's key: on any other configuration it stops, because the run would first write its own key
    alone and so take the keys of the other Macs away. A key that is in the list already, or a key that is not in
    it, changes no key, and the run still starts the vault again (central_install).

    The exact form (`exact`, root's recovery: cloud_recovery) makes the list exactly `exact`, in one write, whatever
    the list of now holds: its first key is this run's key. A list of vault.OWNER_KEYS keys is changed whole, never
    by an add before a remove.

    Stop when the list is not one that the vault starts with: no key, more than vault.OWNER_KEYS, or a key that is
    not a point of the curve. central_install asks this before it writes anything and puts nothing back after it,
    so a list that the vault refuses would leave the vault down, with every secret behind it."""
    had = current.get("owner_keys") if isinstance(current, dict) else None
    kept = isinstance(had, list) and owner_key in had
    if exact is not None:
        if add or remove or not isinstance(exact, list) or not exact or exact[0] != owner_key or \
                len(set(exact)) != len(exact):
            raise Stop("the exact form names the whole owner key list, with this run's key first and no key twice, "
                       "and no other form: nothing was changed.")
        had, kept = list(exact), True
    elif (add or remove) and not kept:
        raise Stop("--add-owner-key and --remove-owner-key change only the owner keys of a central vault that holds "
                   "this run's key (--owner-key), and this vault does not hold it: nothing was changed.")
    keys = list(had) if kept else [owner_key]
    if add and add not in keys:
        keys.append(add)
    if remove:
        keys = [key for key in keys if key != remove]
    if not keys:
        raise Stop("the central vault keeps at least one owner key, and --remove-owner-key names its last one: "
                   "nothing was changed.")
    if len(keys) > vault.OWNER_KEYS:
        raise Stop(f"the central vault takes at most {vault.OWNER_KEYS} owner keys, and this run would give it "
                   f"{len(keys)}: nothing was changed.")
    for key in keys:
        try:
            vault.owner_key(key)
        except (ValueError, TypeError):
            raise Stop("the central vault's configuration names an owner key that is not the base64 of a P-256 "
                       "public key of the curve, so the vault would not start with it: nothing was changed.") from None
    return {"central": True, "hub_uid": hub_uid, "fleet": fleet, "owner_keys": keys, "age": "/usr/bin/age",
            "age_key": CENTRAL_STATE + "/age.key", "store": CENTRAL_STATE + "/store.age",
            "store_key": CENTRAL_STATE + "/store.key", "socket": hub.CENTRAL_SOCKET,
            "state": CENTRAL_STATE + "/central.json"}


def central_reading():
    """The shell that reads the central vault, so that a second run changes nothing. It names no key's content."""
    return ("id -u %(u)s >/dev/null 2>&1 && echo user=yes || echo user=no\n"
            "command -v age >/dev/null 2>&1 && echo age=yes || echo age=no\n"
            "command -v age-keygen >/dev/null 2>&1 && echo keygen=yes || echo keygen=no\n"
            "echo program=$(sha256sum %(lib)s/vault.py 2>/dev/null | cut -d' ' -f1)\n"
            "for f in age.key store.key store.age; do test -s %(state)s/$f && echo $f=yes || echo $f=no; done\n"
            "echo active=$(systemctl is-active %(svc)s 2>/dev/null || true)\n"
            "echo restarts=$(systemctl show -p NRestarts --value %(svc)s 2>/dev/null || echo unknown)\n") % {
                "u": CENTRAL_USER, "lib": CENTRAL_LIB, "state": CENTRAL_STATE, "svc": CENTRAL_SERVICE}


def central_user_script():
    """The central vault's user and folders, each line safe to run again. Its state folder is made here, because its
    own key goes in before the service first starts. A state folder that is there already is given to this user
    whole: a vault installed before the user's name left fleet-* (fleet-vault-central, DevOps plan V2) keeps its keys,
    its store and the owner's pins and recovery key in files of the old user, which the vault reads only as its own."""
    return ("id -u %(u)s >/dev/null 2>&1 || useradd --system --home-dir %(state)s --shell /usr/sbin/nologin %(u)s\n"
            "if test -d %(state)s; then chown -R %(u)s:%(u)s %(state)s; fi\n"
            "install -d -o root -g root -m 755 %(lib)s %(conf)s\n"
            "install -d -o %(u)s -g %(u)s -m 700 %(state)s\n") % {
                "u": CENTRAL_USER, "lib": CENTRAL_LIB, "conf": CENTRAL_CONF_DIR, "state": CENTRAL_STATE}


def central_key_script():
    """The central vault's own key, which owners seal new values to, made once. A key that is there is kept: a new
    one would leave every copy sealed to the old one unreadable."""
    return ("umask 077\n"
            "test -s %(key)s || age-keygen -o %(key)s >/dev/null 2>&1\n"
            "chown %(u)s:%(u)s %(key)s\n"
            "chmod 600 %(key)s\n") % {"u": CENTRAL_USER, "key": CENTRAL_STATE + "/age.key"}


def central_unit_text(run, group):
    """The central vault's service, as its own installed program prints it (vault.py unit --central). Reading it
    changes nothing."""
    code, unit, err = run(f"python3 {CENTRAL_LIB}/vault.py unit --central --config {CENTRAL_CONF} "
                          f"--group {shlex.quote(group)}")
    if code != 0 or f"User={CENTRAL_USER}" not in unit or \
            f"ExecStart=/usr/bin/python3 {CENTRAL_LIB}/vault.py serve" not in unit:
        raise Stop("this kit's vault.py does not print the central vault's service (vault.py unit --central), so it "
                   "is older than the central vault: " + (err or unit or "no output").strip()[-300:])
    return unit if unit.endswith("\n") else unit + "\n"


# Asked as the hub's user, because the central vault answers that uid alone: one status line, and nothing that a key
# file holds. The socket's path is its one argument. Root starts it with `/usr/bin/python3 -I` (central_status): a
# process of the hub's user gets that user's home from runuser, and without -I Python runs a usercustomize.py or a
# .pth file of the user site there, which the hub's user can write.
CENTRAL_ASK = ("import socket, sys\n"
               "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
               "s.settimeout(10)\n"
               "s.connect(sys.argv[1])\n"
               "s.sendall(b'{\"v\": 2, \"op\": \"status\"}\\n')\n"
               "data = b''\n"
               "while not data.endswith(b'\\n'):\n"
               "    chunk = s.recv(65536)\n"
               "    if not chunk:\n"
               "        break\n"
               "    data += chunk\n"
               "sys.stdout.write(data.decode())\n")


def central_keys_reading():
    """The shell that reads, as root, the public half of the central vault's two keys from their own files: the
    `# public key:` line that age-keygen writes, as the broker's reading does (vault_reading). sed prints only what
    follows that comment, so no line of a private key leaves the file."""
    return ("echo recipient=$(sed -n 's/^# public key: //p' %(state)s/age.key 2>/dev/null)\n"
            "echo store_recipient=$(sed -n 's/^# public key: //p' %(state)s/store.key 2>/dev/null)\n") % {
                "state": CENTRAL_STATE}


def central_status(run, hub_user, fleet):
    """The central vault's public keys, {recipient, store_recipient, fleet}, which the owner's app pins
    (cmd_central_vault). Root reads them from the vault's own key files (central_keys_reading), so no process of the
    hub's user decides what is printed. The vault's status is also asked over its socket as the hub's user, with
    `python3 -I`, which proves that the hub reaches the vault. That status must name the same two keys: when it names
    another one, a process of the hub's user can have changed the answer, and the run stops with no key to pin."""
    files = kv(run(central_keys_reading())[1])
    own = (files.get("recipient"), files.get("store_recipient"))
    if not all(isinstance(k, str) and hub.AGE_RECIPIENT.fullmatch(k) for k in own):
        raise Stop(f"root reads no public key in the central vault's key files ({CENTRAL_STATE}/age.key and "
                   f"store.key).")
    code, out, err = run(f"runuser -u {shlex.quote(hub_user)} -- /usr/bin/python3 -I -c {shlex.quote(CENTRAL_ASK)} "
                         f"{hub.CENTRAL_SOCKET}", timeout=60)
    try:
        answer = json.loads(out.strip().splitlines()[-1]) if code == 0 and out.strip() else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict) or answer.get("ok") is not True or answer.get("central") is not True:
        said = answer.get("error") if isinstance(answer, dict) and isinstance(answer.get("error"), str) else \
            (err or out or "no answer").strip()[-200:]
        raise Stop(f"the central vault does not answer the hub's user {hub_user} on {hub.CENTRAL_SOCKET}: {said}")
    if answer.get("fleet") != fleet:
        raise Stop(f"the central vault answers for another fleet than {fleet}.")
    keys = (answer.get("recipient"), answer.get("store_recipient"))
    if not all(isinstance(k, str) and hub.AGE_RECIPIENT.fullmatch(k) for k in keys):
        raise Stop("the central vault's status gives no public key.")
    if keys != own:
        raise Stop(f"the central vault's status, as the hub's user {hub_user} reads it, names another public key "
                   f"than the vault's own key files. So this run gives no key to pin: a program of the hub's user can "
                   f"have changed that answer. Examine the hub's server before the next Set up.")
    return {"recipient": own[0], "store_recipient": own[1], "fleet": fleet}


# The descriptor of CENTRAL_LOCK while a recovery step of this process holds it (central_lock): central_install takes
# no second flock of its own then (lock=None), because a flock is the open file's and a second open would find it held.
_CENTRAL_HELD = None


@contextlib.contextmanager
def central_lock(root=""):
    """The central vault's lock (CENTRAL_LOCK, vault.configure_lock), held by a recovery step from its read of the
    owner keys and the recovery key that authorize it to its last write (Hugo 4): no central-vault run of a Mac adds
    or removes a key between the check and the install. A step that finds it held changes nothing."""
    global _CENTRAL_HELD
    if _CENTRAL_HELD is not None:
        yield _CENTRAL_HELD
        return
    path = root + CENTRAL_LOCK
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        fd = vault.configure_lock(path)
    except vault.ConfigureStop:
        raise Stop("the central vault's keys are being changed by another step now, so no recovery step ran. It runs "
                   "again at the next maintenance.") from None
    _CENTRAL_HELD = fd
    try:
        yield fd
    finally:
        _CENTRAL_HELD = None
        os.close(fd)


def central_lock_arg():
    """central_install's `lock` for a run inside a recovery step: none of its own while central_lock is held."""
    return None if _CENTRAL_HELD is not None else CENTRAL_LOCK


class OtherOwner(Stop):
    """central-vault --keep-owner on a machine whose central vault holds another owner key: nothing was changed."""


def central_install(owner_key, hub_user="fleet", fleet=None, kit=None, run=None, read=None, account=None, db=None,
                    keep_owner=False, add=None, remove=None, lock=CENTRAL_LOCK, exact=None):
    """The central vault on the hub's machine, as root (HUB-INSTALL.md, "The central vault"): age, its own user, the
    kit's vault.py as a root-owned program, its configuration, its own key, the store's key and the empty store, its
    service, and then its public keys, which root reads from their files and its status asked as the hub's user must
    name (central_status).

    Safe to run again, and that is how it is updated: each step reads first, the service is restarted only when
    something changed, and a key, a store or a state file that is there is never replaced (age-keygen behind
    `test -s`, and `vault.py store-init`, which keeps what it finds). The configuration is written whole on every run
    that changes it. Its owner keys stay as they are when they name this run's key, and are this run's key alone
    when they do not; `add` adds one key and `remove` takes one away (central_config). A run that changes the keys
    starts the vault again, because a running vault reads them only at its start: until then it would still take a
    statement of a key that was removed. A run with a form starts it again also when the list is as the form makes
    it, so the same form again finishes a run that a lost connection cut after its write. The remove form changes no state of the vault: what a removed key signed
    stays (VAULT.md, "The owner's keys of the central vault"). keep_owner: the owner's app runs it by itself, so a
    vault whose configuration names another owner key, or cannot be read, is left as it is (OtherOwner): only the
    owner's own Set up takes a vault over. The fleet id is the one given, else the hub's own (hub_fleet).

    One run at a time: each run holds root's lock (CENTRAL_LOCK, the vault's own configure_lock) from its first read
    to its answer, and a run that finds it held changes nothing. Without it, the update of one Mac that read the keys
    before another Mac's remove form would write the removed key back after it. The program is read once, under the
    lock, and the bytes that were hashed are the bytes that are installed, so a kit-clone that changes root's clone
    at the same time cannot put a program in place that this run did not read. A vault that does not stay up gets
    nothing back: the keys are checked with the vault's own check before the write, so they are not what stops it,
    and to put back the program and the configuration is a later piece. Returns
    {"state": "made"|"there", "recipient", "store_recipient", "fleet"}: public keys only, because of a key file root
    reads only its public key line, and nothing here prints a private key."""
    run = run or _shell
    read = read or (lambda path: pathlib.Path(path).read_text(encoding="utf-8"))
    kit, key = kit or KIT, owner_public_key(owner_key)
    add = owner_public_key(add, "--add-owner-key") if add is not None else None
    try:
        held = vault.configure_lock(lock) if lock else None
    except vault.ConfigureStop as e:
        raise Stop(str(e)) from None
    try:
        return central_install_locked(run, read, kit, key, add, remove or None, hub_user, fleet, account, db,
                                      keep_owner, exact)
    finally:
        if held is not None:
            os.close(held)


def central_install_locked(run, read, kit, key, add, remove, hub_user, fleet, account, db, keep_owner, exact=None):
    """central_install from its first read to its answer, while it holds the lock."""
    who = (account or hub_account)(hub_user)
    fleet = fleet or hub_fleet(db or os.path.join(who["home"], ".fleet", "pilot.db"))
    if not FLEET_ID.fullmatch(fleet):
        raise Stop("--fleet is this fleet's id: sixteen lowercase hex characters, as GET /ui/vault gives it.")
    try:
        source = pathlib.Path(kit, "vault.py").read_bytes()        # one snapshot: hashed here and installed below
    except OSError:
        raise Stop(f"{os.path.join(kit, 'vault.py')} is not readable, so the central vault cannot be installed.") from None
    if not source.strip():
        raise Stop(f"{os.path.join(kit, 'vault.py')} is empty, so the central vault cannot be installed from it. "
                   f"Nothing changed.")
    program = hashlib.sha256(source).hexdigest()
    before = kv(run(central_reading())[1])
    try:
        current = json.loads(read(CENTRAL_CONF))
    except OSError:
        current = None
    except ValueError:
        current = False                 # there, and not readable: another owner's, for keep_owner
    if keep_owner and current is not None and not (isinstance(current, dict) and key in (current.get("owner_keys") or [])):
        raise OtherOwner("the central vault on this machine holds another owner key")
    conf = central_config(who["uid"], fleet, key, current, add, remove, exact)     # before anything is written
    try:
        unit_now = read(CENTRAL_UNIT)
    except OSError:
        unit_now = None
    # A form is never "there": a run that a lost connection cut after its write and before its start leaves the
    # running vault on the keys of before, with the new list in the file, so the same form again starts it again.
    if not (add or remove or exact) and \
            all(before.get(k) == "yes" for k in ("user", "age", "keygen", "age.key", "store.key", "store.age")) and \
            before.get("program") == program and current == conf and before.get("active") == "active" and \
            unit_now and central_unit_text(run, who["group"]) == unit_now:
        say(f"the central vault is in place already, kept by {CENTRAL_USER}: only {hub_user} may ask it")
        return dict(central_status(run, hub_user, fleet), state="there")
    for script, what in ((central_user_script(), f"the user {CENTRAL_USER} and the central vault's folders"),
                         (AGE_INSTALL if before.get("age") != "yes" or before.get("keygen") != "yes" else "",
                          "the age program, which locks the store and every sealed copy"),
                         (central_key_script(), "the central vault's own key")):
        if not script:
            continue
        code, out, err = run(script, timeout=AGE_INSTALL_TIME if script == AGE_INSTALL else 900)
        if code != 0:
            raise Stop(f"{what} could not be put in place: {(err or out).strip()[-300:]}")
    folder = tempfile.mkdtemp(prefix="fleet-vault-central-")
    try:
        one, copy = os.path.join(folder, "vault.json"), os.path.join(folder, "vault.py")
        with open(one, "w", encoding="utf-8") as f:
            f.write(json.dumps(conf, indent=2) + "\n")
        with open(copy, "wb") as f:
            f.write(source)
        # The program first: store-init and unit run from the installed copy, which no checkout can change.
        code, out, err = run("install -o root -g root -m 644 %s %s/vault.py\n"
                             "install -o root -g root -m 644 %s %s\n"
                             % (shlex.quote(copy), CENTRAL_LIB, shlex.quote(one), CENTRAL_CONF))
        if code != 0:
            raise Stop(f"the central vault's program and configuration could not be installed: "
                       f"{(err or out).strip()[-300:]}")
        code, out, err = run(f"python3 {CENTRAL_LIB}/vault.py store-init --config {CENTRAL_CONF} --user {CENTRAL_USER}",
                             timeout=300)
        if code != 0:
            raise Stop(f"the central vault's store could not be made: {(err or out).strip()[-300:]}")
        two = os.path.join(folder, CENTRAL_SERVICE + ".service")
        with open(two, "w", encoding="utf-8") as f:
            f.write(central_unit_text(run, who["group"]))
        # A restart and not `enable --now` alone: a running vault reads a new program or a new owner key only when
        # it starts again. The restart counter is zeroed first, so what is read after it is this start's.
        code, out, err = run("install -o root -g root -m 644 %s %s\nsystemctl daemon-reload\n"
                             "systemctl enable %s >/dev/null 2>&1\n"
                             "systemctl reset-failed %s >/dev/null 2>&1 || true\n"
                             "systemctl restart %s\nsleep %d\n"
                             % (shlex.quote(two), CENTRAL_UNIT, CENTRAL_SERVICE, CENTRAL_SERVICE, CENTRAL_SERVICE,
                                VAULT_SETTLE), timeout=300)
        if code != 0:
            raise Stop(f"the central vault's service could not be started: {(err or out).strip()[-300:]}")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    after = kv(run(central_reading())[1])
    if after.get("active") != "active" or after.get("restarts") not in ("0", "unknown"):
        raise Stop(f"the central vault is {after.get('active') or 'not running'} {VAULT_SETTLE} seconds after its "
                   f"install. Read `journalctl -u {CENTRAL_SERVICE} -n 30` on this machine: a vault that refuses its "
                   f"own configuration says so on its first line.")
    done = central_status(run, hub_user, fleet)
    say(f"the central vault runs as {CENTRAL_USER}, and only {hub_user} may ask it; its public key is "
        f"{done['recipient']}")
    return dict(done, state="made")


# ---------------------------------------------------------------- the gate of the remote MCP address (connected apps)
#
# The owner's app runs `connect on` as root over the owner's SSH, from root's own clone (ROOT_KIT), as for the central
# vault: the gate's user and group, the folder of the hub's socket, gate.py as a root-owned program, its service, and
# then Tailscale Funnel on port 443 to the gate. Each part reads first and says one line, so a second run changes
# nothing. `connect off` undoes the Funnel and the service, and keeps the user, the folder and the program. Nothing
# runs this step by itself: the hub opens its socket only when team.json says hub.connect, and until the last commit
# of the feature validate_team refuses that key.

def tailscale_argv(what, target=CONNECT_TARGET):
    """The Tailscale commands of this step, with their exact arguments. what: status, serve-status, funnel-on,
    funnel-off or funnel-status. The funnel forms are those of the CLI since Tailscale 1.52. A real Funnel took each
    of them with Tailscale 1.104.7 on 13 November 2026: on, off, and `funnel status --json`, which prints the serve
    config, also for a user that is not root."""
    return {
        "status": ["tailscale", "status", "--json"],
        "serve-status": ["tailscale", "serve", "status", "--json"],
        "funnel-on": ["tailscale", "funnel", "--bg", "--yes", f"--https={CONNECT_HTTPS}", target],
        "funnel-off": ["tailscale", "funnel", f"--https={CONNECT_HTTPS}", "off"],
        "funnel-status": ["tailscale", "funnel", "status", "--json"],
    }[what]


def connect_unit_text(name):
    """The gate's service: its own user, no state directory (the folder of the hub's socket belongs to the hub's
    user), and the network of a listener on 127.0.0.1 only. name: the hub's DNS name, which the gate holds every
    request's Host to."""
    if not isinstance(name, str) or not hub.HOST_NAME.fullmatch(name) or "." not in name:
        raise Stop(f"the hub's DNS name {name!r} is not a full name of the private network.")
    return f"""[Unit]
Description=Founderizer connect gate (forwards the hub's public MCP address to the hub's own socket)
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
User={CONNECT_USER}
Group={CONNECT_USER}
ExecStart=/usr/bin/python3 -I {CONNECT_LIB}/gate.py --name {name}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"""


def connect_reading():
    """The shell that reads the gate's parts, so that a second run changes nothing. user= is the user's primary group,
    or empty when there is no such user; folder= is owner:group:mode."""
    return ("echo user=$(id -u %(u)s >/dev/null 2>&1 && id -gn %(u)s)\n"
            "echo folder=$(stat -c '%%U:%%G:%%a' %(state)s 2>/dev/null)\n"
            "echo program=$(sha256sum %(lib)s/gate.py 2>/dev/null | cut -d' ' -f1)\n"
            "echo started=$(cat %(lib)s/started 2>/dev/null)\n"
            "echo active=$(systemctl is-active %(svc)s 2>/dev/null || true)\n"
            "echo enabled=$(systemctl is-enabled %(svc)s 2>/dev/null || true)\n"
            "echo restarts=$(systemctl show -p NRestarts --value %(svc)s 2>/dev/null || echo unknown)\n") % {
                "u": CONNECT_USER, "state": CONNECT_STATE, "lib": CONNECT_LIB, "svc": CONNECT_SERVICE}


def connect_user_script():
    """The gate's group and user: a system user with no login, no shell and no home, each line safe to run again."""
    return ("getent group %(u)s >/dev/null 2>&1 || groupadd --system %(u)s\n"
            "id -u %(u)s >/dev/null 2>&1 || useradd --system --gid %(u)s --no-create-home --home-dir /nonexistent "
            "--shell /usr/sbin/nologin %(u)s\n") % {"u": CONNECT_USER}


def connect_folder_script(hub_user):
    """The folder of the hub's socket: the hub's user makes hub.sock in it, and the gate's group may only reach it.
    The setgid bit gives the socket that group."""
    return ("install -d -o %(h)s -g %(u)s -m 2750 %(state)s\n"
            "chown %(h)s:%(u)s %(state)s\n"
            "chmod 2750 %(state)s\n") % {"h": shlex.quote(hub_user), "u": CONNECT_USER, "state": CONNECT_STATE}


def _json_of(run, what, empty=None):
    """The JSON object that one Tailscale command prints. Stop when it fails or prints no object."""
    argv = tailscale_argv(what)
    code, out, err = run(shlex.join(argv), timeout=60)
    if code != 0:
        raise Stop(f"`{shlex.join(argv)}` failed: {(err or out or 'no output').strip()[-300:]}")
    if not out.strip() and empty is not None:
        return empty
    try:
        value = json.loads(out)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise Stop(f"`{shlex.join(argv)}` printed no JSON object.")
    return value


CONNECT_FUNNEL_TIME = 60            # seconds for `tailscale funnel` to turn Funnel on: it waits for ever without the right
# What stops `connect on` before it changes anything, when the private network does not let this machine publish.
# The owner's app reads these words (the Mac app's ConnectGate), so a change here is a change there.
CONNECT_NO_FUNNEL = ("the policy of the private network does not give this machine the funnel attribute, so Tailscale "
                     "Funnel cannot publish the address. Nothing was changed.")
CONNECT_NO_HTTPS = ("HTTPS certificates are off for the private network, so Tailscale Funnel cannot publish the "
                    "address. Nothing was changed.")
CONNECT_FUNNEL_WAITS = (f"Tailscale did not turn Funnel on in {CONNECT_FUNNEL_TIME} seconds: the private network does "
                        f"not let this machine publish the address yet.")


CONNECT_RIGHT_LOOKS = 7             # looks at the machine's rights before the step stops for one, 5 seconds apart
CONNECT_RIGHT_PAUSE = 5             # seconds between two of them: a new tag's right reached a machine in about 4
CONNECT_PUBLIC_TRIES = 36           # looks at the public address after Funnel is on, CONNECT_PUBLIC_PAUSE apart
CONNECT_PUBLIC_PAUSE = 5            # seconds between two looks
CONNECT_PUBLIC_TIME = 180           # seconds for the whole wait: no look starts after it, and no answer is waited for
CONNECT_PUBLIC_ANSWER = 8           # seconds for one answer of one address, or what is left of the whole wait


def public_addresses(name):
    """The public IPv4 addresses that this machine's resolver gives for the hub's name. A fleet machine does not take
    the private network's DNS (--accept-dns=false), so these are Tailscale's public addresses of Funnel. An address
    of the private network (a machine that takes MagicDNS gets its own) is left out: tailscaled answers there with
    the same certificate, and an answer would say nothing of the way from the Internet."""
    found = {a[4][0] for a in socket.getaddrinfo(name, CONNECT_HTTPS, socket.AF_INET, socket.SOCK_STREAM)}
    return sorted(a for a in found if ipaddress.ip_address(a).is_global)


def public_answer(name, address, timeout=CONNECT_PUBLIC_ANSWER):
    """True when https://<name>/ answers at this address: a TLS connection with a certificate that is valid for the
    name, and any HTTP answer. Only this machine's tailscaled has that certificate, so an answer is the gate's, also a
    502 while the hub's socket is not open yet. The first connection makes tailscaled ask for the certificate."""
    try:
        with socket.create_connection((address, CONNECT_HTTPS), timeout) as plain:
            with ssl.create_default_context().wrap_socket(plain, server_hostname=name) as tls:
                tls.settimeout(timeout)
                tls.sendall(f"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {name}\r\n"
                            f"Connection: close\r\n\r\n".encode())
                return tls.recv(16).startswith(b"HTTP/1.")
    except (OSError, ValueError):
        return False


def connect_public(name, addresses=public_addresses, answer=public_answer, tries=CONNECT_PUBLIC_TRIES,
                   pause=CONNECT_PUBLIC_PAUSE, sleep=time.sleep, clock=time.monotonic, limit=CONNECT_PUBLIC_TIME):
    """Waits until the public address answers at every public IPv4 address of its name in one look: at most `tries`
    looks, and at most `limit` seconds in all, whatever each address does (an address that drops every packet takes
    its whole time for each answer, and the owner's Mac waits for this step). After Funnel turns on, each of
    Tailscale's public addresses starts to serve the name at its own time, up to about 75 seconds later, and the
    certificate comes with the first connection (a real Funnel test, 13 November 2026): a sign-in that the owner
    starts before that fails. Returns (True, looks) when it answers, (False, looks) when it does not, where looks
    counts the looks that had an address, and (None, 0) when no look found a public address of the name here. It
    changes nothing."""
    end, looks = clock() + limit, 0
    for look in range(1, tries + 1):
        try:
            found = addresses(name)
        except OSError:
            found = []
        if found:
            looks += 1
            # every address in each look, so that a slow one hides no other, each within what is left of the time
            answers = [answer(name, a, timeout=min(CONNECT_PUBLIC_ANSWER, left))
                       if (left := end - clock()) > 0 else False for a in found]
            if all(answers):
                return True, looks
        if look == tries or clock() + pause >= end:
            break
        sleep(pause)
    return (False, looks) if looks else (None, 0)


def tailnet_self(run):
    """(this machine's full name on the private network, its rights) from one `tailscale status --json`. The name is
    Self.DNSName, the name of the public address. The rights are the names of Self.CapMap and Self.Capabilities,
    where the network says what this machine may do ("funnel", "https"), or None when the status has neither field
    (an older Tailscale): then nothing is known, and nothing is refused on it."""
    me = _json_of(run, "status").get("Self") or {}
    name = str(me.get("DNSName") or "").rstrip(".").lower()
    if not hub.HOST_NAME.fullmatch(name) or "." not in name:
        raise Stop("Tailscale gives this machine no full DNS name: turn on MagicDNS for the private network.")
    caps, old = me.get("CapMap"), me.get("Capabilities")
    if not isinstance(caps, dict) and not isinstance(old, list):
        return name, None
    return name, {str(c) for c in (caps if isinstance(caps, dict) else {})} | \
        {str(c) for c in (old if isinstance(old, list) else [])}


def connect_right(rights, what):
    """True when the network gives this machine the right `what` ("funnel" or "https"), by its short name or by the
    older address form (https://tailscale.com/cap/funnel)."""
    return what in rights or f"https://tailscale.com/cap/{what}" in rights


def serve_configs(conf):
    """A Tailscale serve config and every config inside it (Foreground, Services), each as a dict."""
    if not isinstance(conf, dict):
        return
    yield conf
    for key in ("Foreground", "Services"):
        inner = conf.get(key)
        if isinstance(inner, dict):
            for one in inner.values():
                yield from serve_configs(one)


def serve_targets(conf):
    """Every target of a serve config (`tailscale serve status --json`): [{"port", "where", "target", "funnel"}].
    target: a proxy address, or tcp://<address> for a TCP forward, or what else the handler serves (text, a path, a
    redirect). funnel: True when Funnel publishes that host and port."""
    out = []
    for one in serve_configs(conf):
        allow = one.get("AllowFunnel") if isinstance(one.get("AllowFunnel"), dict) else {}
        funnel = {str(k) for k, v in allow.items() if v is True}
        tcp = one.get("TCP") if isinstance(one.get("TCP"), dict) else {}
        for port, handler in tcp.items():
            if isinstance(handler, dict) and handler.get("TCPForward"):
                out.append({"port": str(port), "where": f"TCP {port}", "target": f"tcp://{handler['TCPForward']}",
                            "funnel": any(k.rpartition(":")[2] == str(port) for k in funnel)})
        web = one.get("Web") if isinstance(one.get("Web"), dict) else {}
        for hostport, server in web.items():
            handlers = server.get("Handlers") if isinstance(server, dict) else None
            for mount, h in (handlers.items() if isinstance(handlers, dict) else ()):
                h = h if isinstance(h, dict) else {}
                target = h.get("Proxy") or (h.get("Path") and "path " + str(h["Path"])) or \
                    (h.get("Text") and "text") or (h.get("Redirect") and "redirect " + str(h["Redirect"])) or "unknown"
                out.append({"port": str(hostport).rpartition(":")[2], "where": f"{hostport}{mount}",
                            "target": str(target), "funnel": str(hostport) in funnel})
        for hostport in funnel:                 # Funnel on with no handler of its own
            if not any(t["where"].startswith(hostport) for t in out):
                out.append({"port": hostport.rpartition(":")[2], "where": hostport, "target": "none", "funnel": True})
    return out


def connect_conflicts(conf):
    """What stops `connect on`: every target on port 443 other than the gate at the root path, and every other
    target that Funnel publishes (the hub keeps its socket closed while Funnel publishes anything but the gate)."""
    found = []
    for t in serve_targets(conf):
        ours = t["target"] == CONNECT_TARGET and t["where"].endswith(":443/")
        if t["port"] == str(CONNECT_HTTPS) and not ours:
            found.append(f"{t['where']} to {t['target']}")
        elif t["funnel"] and t["target"] != CONNECT_TARGET:
            found.append(f"Funnel {t['where']} to {t['target']}")
    return found


def connect_in_place(conf, name):
    """True when Funnel publishes https://<name>:443/ to the gate and to nothing else."""
    if not isinstance(conf, dict) or connect_conflicts(conf):
        return False
    tcp = (conf.get("TCP") or {}).get(str(CONNECT_HTTPS)) if isinstance(conf.get("TCP"), dict) else None
    web = (conf.get("Web") or {}).get(f"{name}:{CONNECT_HTTPS}") if isinstance(conf.get("Web"), dict) else None
    allow = conf.get("AllowFunnel") if isinstance(conf.get("AllowFunnel"), dict) else {}
    return isinstance(tcp, dict) and tcp.get("HTTPS") is True and isinstance(web, dict) and \
        web.get("Handlers") == {"/": {"Proxy": CONNECT_TARGET}} and allow.get(f"{name}:{CONNECT_HTTPS}") is True


def connect_on(hub_user="fleet", kit=None, run=None, read=None, account=None, public=None, sleep=None):
    """`connect on`, as root on the hub's Linux machine (the build specification of the remote MCP address, section
    7, step 2). First the checks that change nothing: the machine's name, port 443, which may hold no other Funnel or
    Serve target, and the two rights that the private network must give this machine, Funnel and HTTPS
    certificates. Without them `tailscale funnel` prints a link and waits for ever (a real Funnel test, 13 November
    2026), so the run stops here with the reason, and no part is made; a right that is not there yet gets
    CONNECT_RIGHT_LOOKS looks first, because it follows the owner's change of the network by some seconds. Then each part, read first: the user and
    group founderizer-connect, the folder of the hub's socket, gate.py in /usr/local/lib/founderizer-connect/, the
    unit and its service, and Funnel. Last, it waits until the public address answers from the Internet side
    (connect_public), so that the address works when this run ends; an address that does not answer in that time is a
    line of this run and "public": false, never a stop, because the look can fail where Funnel works (a machine that
    may not reach Tailscale's public addresses); the wait takes at most CONNECT_PUBLIC_TIME seconds. Returns {"name", "address", "state": "made"|"there", "public"}."""
    run = run or _shell
    read = read or (lambda path: pathlib.Path(path).read_text(encoding="utf-8"))
    kit = kit or KIT
    (account or hub_account)(hub_user)
    name, rights = tailnet_self(run)
    conf = _json_of(run, "serve-status", empty={})
    other = connect_conflicts(conf)
    if other:
        raise Stop(f"this machine's Tailscale already publishes {other[0]}, so the connect gate is not put in place. "
                   f"Nothing was changed.")
    if rights is not None and not connect_in_place(conf, name):
        # The owner's app writes the policy lines, the tag and the HTTPS setting a moment before it runs this step,
        # and Tailscale gives a machine its new rights some seconds later: so the step looks again before it stops.
        for _ in range(CONNECT_RIGHT_LOOKS - 1):
            if connect_right(rights, "funnel") and connect_right(rights, "https"):
                break
            (sleep or time.sleep)(CONNECT_RIGHT_PAUSE)
            rights = tailnet_self(run)[1] or set()
        if not connect_right(rights, "funnel"):
            raise Stop(CONNECT_NO_FUNNEL)
        if not connect_right(rights, "https"):
            raise Stop(CONNECT_NO_HTTPS)
    try:
        program = hashlib.sha256(pathlib.Path(kit, "gate.py").read_bytes()).hexdigest()
    except OSError:
        raise Stop(f"{os.path.join(kit, 'gate.py')} is not readable, so the connect gate cannot be installed.") from None
    unit = connect_unit_text(name)
    # What a start that ended well leaves behind (CONNECT_LIB/started): the program and the unit that it started.
    # A run that put one of them in place and then stopped (a lost SSH connection, a reload that failed) leaves the
    # old mark or none, so the next run starts the gate again, where it would have found each part in place and
    # left an older gate running.
    mark = hashlib.sha256((program + "\n" + unit).encode()).hexdigest()
    before = kv(run(connect_reading())[1])
    made = False

    def step(script, what, timeout=120):
        code, out, err = run(script, timeout=timeout)
        if code != 0:
            raise Stop(f"{what} could not be put in place: {(err or out or 'no output').strip()[-300:]}")

    if before.get("user") == CONNECT_USER:
        say(f"the user {CONNECT_USER} is there")
    elif before.get("user"):
        raise Stop(f"the user {CONNECT_USER} is there with another group ({before['user']}). Nothing more was changed.")
    else:
        step(connect_user_script(), f"the user {CONNECT_USER}")
        made = True
        say(f"made the system user {CONNECT_USER}, with no login and no home")
    want = f"{hub_user}:{CONNECT_USER}:2750"
    if before.get("folder") == want:
        say(f"the folder {CONNECT_STATE} is there ({want})")
    else:
        step(connect_folder_script(hub_user), f"the folder {CONNECT_STATE}")
        made = True
        say(f"made the folder {CONNECT_STATE}: {hub_user} makes the hub's socket in it, {CONNECT_USER} may only reach it")
    changed = False
    if before.get("program") == program:
        say(f"the gate's program in {CONNECT_LIB} is this kit's")
    else:
        step("install -d -o root -g root -m 755 %s\ninstall -o root -g root -m 644 %s %s/gate.py\n"
             % (CONNECT_LIB, shlex.quote(os.path.join(kit, "gate.py")), CONNECT_LIB), "the gate's program")
        changed = True
        say(f"installed the gate's program in {CONNECT_LIB}, owned by root")
    try:
        unit_now = read(CONNECT_UNIT)
    except OSError:
        unit_now = None
    if unit_now == unit:
        say(f"the service {CONNECT_SERVICE} is written as it should be")
    else:
        folder = tempfile.mkdtemp(prefix="founderizer-connect-")
        try:
            one = os.path.join(folder, CONNECT_SERVICE + ".service")
            with open(one, "w", encoding="utf-8") as f:
                f.write(unit)
            # set -e: without it the step's exit code is the reload's alone, and a unit that was not written passed
            step(f"set -e\ninstall -o root -g root -m 644 {shlex.quote(one)} {CONNECT_UNIT}\n"
                 f"systemctl daemon-reload\n", f"the service {CONNECT_SERVICE}")
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        changed = True
        say(f"wrote the service {CONNECT_SERVICE}")
    if not changed and before.get("active") == "active" and before.get("enabled") == "enabled" \
            and before.get("started") == mark:
        say(f"the gate runs as {CONNECT_USER} on {CONNECT_TARGET}")
    else:
        # A restart and not `enable --now` alone: a running gate reads a new program only when it starts again.
        # The reload first: a run that wrote the unit and then failed at its reload leaves the unit in place, and
        # the next run writes nothing, so it would start the gate from a unit that systemd never read. A reload that
        # fails stops the step: its exit code is the last command's, and a gate that started from the old unit would
        # get the mark of the new one.
        step("systemctl daemon-reload || exit 1\nsystemctl enable %(s)s >/dev/null 2>&1\n"
             "systemctl reset-failed %(s)s >/dev/null 2>&1 || true\n"
             "systemctl restart %(s)s\nsleep %(t)d\n" % {"s": CONNECT_SERVICE, "t": CONNECT_SETTLE},
             f"the service {CONNECT_SERVICE}", timeout=120)
        after = kv(run(connect_reading())[1])
        if after.get("active") != "active" or after.get("restarts") not in ("0", "unknown"):
            raise Stop(f"the gate is {after.get('active') or 'not running'} {CONNECT_SETTLE} seconds after its start. "
                       f"Read `journalctl -u {CONNECT_SERVICE} -n 30` on this machine.")
        step(f"set -e\nprintf '%s\\n' {mark} > {CONNECT_LIB}/started\n"
             f"chown root:root {CONNECT_LIB}/started\nchmod 644 {CONNECT_LIB}/started\n",
             "the mark of the gate's start")
        made = True
        say(f"started the gate as {CONNECT_USER} on {CONNECT_TARGET}")
    if connect_in_place(conf, name):
        say(f"Funnel publishes https://{name} to the gate already")
    else:
        try:
            step(shlex.join(tailscale_argv("funnel-on")), "Tailscale Funnel on port 443", timeout=CONNECT_FUNNEL_TIME)
        except subprocess.TimeoutExpired:
            # a status that names no rights (an older Tailscale), or a right that went after the check above
            raise Stop(CONNECT_FUNNEL_WAITS) from None
        made = True
        say(f"Funnel publishes https://{name} to the gate")
    if not connect_in_place(_json_of(run, "funnel-status", empty={}), name):
        raise Stop(f"`{shlex.join(tailscale_argv('funnel-status'))}` does not show https://{name} published to "
                   f"{CONNECT_TARGET} alone. The Tailscale policy may not give this machine the funnel attribute.")
    answers, looks = (public or connect_public)(name)
    if answers:
        say(f"https://{name} answers from the Internet")
    elif answers is None:
        say(f"this machine finds no public address of {name}, so it did not look at https://{name} from the Internet")
    else:
        say(f"https://{name} does not answer from the Internet yet, after {looks} looks: Tailscale can need some "
            f"minutes more")
    say(f"the remote MCP address is https://{name}/mcp")
    return {"name": name, "address": f"https://{name}/mcp", "state": "made" if made or changed else "there",
            "public": answers}


def connect_off(run=None):
    """`connect off`, as root on the hub's machine: Funnel off on port 443 when it publishes the gate, then the
    gate's service stopped and disabled. A port 443 that holds another target is left as it is. The user, the folder
    and the program stay, so that a later `connect on` is quick. Returns {"state": "off"}."""
    run = run or _shell
    targets = serve_targets(_json_of(run, "serve-status", empty={}))
    on_443 = [t for t in targets if t["port"] == str(CONNECT_HTTPS)]
    ours = [t for t in on_443 if t["target"] == CONNECT_TARGET]
    if ours and len(ours) == len(on_443):
        argv = tailscale_argv("funnel-off")
        code, out, err = run(shlex.join(argv), timeout=60)
        if code != 0:
            raise Stop(f"`{shlex.join(argv)}` failed: {(err or out or 'no output').strip()[-300:]}")
        say("Funnel publishes nothing on port 443 now")
    elif ours:
        say("port 443 holds the gate beside another target, so Funnel is left as it is: the gate stops, and that "
            "path answers no more")
    elif on_443:
        say("port 443 holds another target, which is left as it is")
    else:
        say("Funnel publishes nothing on port 443")
    before = kv(run(connect_reading())[1])
    if before.get("active") in ("active", "activating") or before.get("enabled") == "enabled":
        code, out, err = run(f"systemctl disable --now {CONNECT_SERVICE}", timeout=120)
        if code != 0:
            raise Stop(f"the service {CONNECT_SERVICE} could not be stopped: {(err or out or 'no output').strip()[-300:]}")
        say(f"stopped and disabled the service {CONNECT_SERVICE}")
    else:
        say(f"the service {CONNECT_SERVICE} does not run")
    return {"state": "off"}


# ---------------------------------------------------------------- the review poster's own user (plan T-12848, D4)
#
# `review-poster on|off`, as root on the hub's Linux machine, from root's own clone (ROOT_KIT), as `connect on`. It is
# the one root step of the review poster, and the owner runs it: no install and no release runs it, so a hub where
# nobody ran it has no such user, and its hub opens no verdict socket (hub.review_socket_open). The key of the review
# App comes on standard input alone (--key-stdin): never in an argument, a path or a line that this program prints.
def review_unit_text():
    """The poster's service: its own user, its own folder the only one that it writes, and no start on a machine that
    holds no key (ConditionPathExists). `-E -s` and not `-I`: the program imports its neighbour from its own folder,
    which is root's alone, and the user has no home whose site could load anything.

    RestartSec=60: what the program knows of fetches that failed is in its memory alone, and a new start forgets it.
    So a program that ends with a fault again and again starts at most once a minute.

    OOMPolicy=continue: by systemd's default (stop) the whole service ends when the system ends one of its processes
    for lack of memory. Here that is a git most of all, and the program takes a git that ended so as a fetch that
    failed. An end of the program itself is a fault as before, and Restart= starts it again."""
    return f"""[Unit]
Description=Founderizer review poster (the review check of founderizer-source, as its own user)
After=network-online.target
Wants=network-online.target
ConditionPathExists={REVIEW_KEY}

[Service]
User={REVIEW_USER}
Group={REVIEW_USER}
SupplementaryGroups=
ExecStart=/usr/bin/python3 -E -s -B {REVIEW_LIB}/{REVIEW_PROGRAMS[0]}
WorkingDirectory={REVIEW_STATE}
Environment=HOME={REVIEW_STATE}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
ProtectProc=invisible
ReadWritePaths={REVIEW_STATE}
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Restart=on-failure
RestartSec=60
OOMPolicy=continue

[Install]
WantedBy=multi-user.target
"""


def review_reading():
    """The shell that reads the poster's parts, so that a second run changes nothing. user= is the user's primary
    group and groups= every group of it, or empty without the user; members= the other users of its group; each
    folder and file is owner:group:mode. It reads no file's content but the programs' and the start mark's. Then the
    user's own fields (uid, home, shell, and lock: the state of its password, L when locked), the machine's first
    uid of a person (uid_min), the group's id and the other users whose first group it is (others), what kind of file
    each folder's own path is, read without following a link, root's record (made), the program's folder (lib) and
    the verdict socket that the hub made in its folder (socket).
    The last line, read=whole, says that the shell came to its end: review_read takes no reading without it."""
    return ("echo user=$(id -u %(u)s >/dev/null 2>&1 && id -gn %(u)s)\n"
            "echo groups=$(id -u %(u)s >/dev/null 2>&1 && id -Gn %(u)s)\n"
            "echo members=$(getent group %(u)s 2>/dev/null | cut -d: -f4)\n"
            "echo verdicts=$(stat -c '%%U:%%G:%%a' %(verdicts)s 2>/dev/null)\n"
            "echo folder=$(stat -c '%%U:%%G:%%a' %(state)s 2>/dev/null)\n"
            "echo key=$(stat -c '%%U:%%G:%%a' %(key)s 2>/dev/null)\n"
            "echo programs=$(cat %(programs)s 2>/dev/null | sha256sum | cut -d' ' -f1)\n"
            "echo unit=$(sha256sum %(unit)s 2>/dev/null | cut -d' ' -f1)\n"
            "echo started=$(cat %(lib)s/started 2>/dev/null)\n"
            "echo active=$(systemctl is-active %(svc)s 2>/dev/null || true)\n"
            "echo enabled=$(systemctl is-enabled %(svc)s 2>/dev/null || true)\n"
            "echo uid=$(id -u %(u)s 2>/dev/null)\n"
            "echo home=$(getent passwd %(u)s 2>/dev/null | cut -d: -f6)\n"
            "echo shell=$(getent passwd %(u)s 2>/dev/null | cut -d: -f7)\n"
            "echo lock=$(passwd -S %(u)s 2>/dev/null | cut -d' ' -f2)\n"
            "echo uid_min=$(awk '$1 == \"UID_MIN\" {print $2}' /etc/login.defs 2>/dev/null)\n"
            "echo group=$(getent group %(u)s 2>/dev/null | cut -d: -f3)\n"
            "echo others=$(getent passwd 2>/dev/null | awk -F: -v g=\"$(getent group %(u)s 2>/dev/null | cut -d: -f3)\" "
            "-v u=%(u)s 'g != \"\" && $4 == g && $1 != u {print $1}')\n"
            "echo verdicts_kind=$(LC_ALL=C stat -c %%F %(verdicts)s 2>/dev/null)\n"
            "echo folder_kind=$(LC_ALL=C stat -c %%F %(state)s 2>/dev/null)\n"
            "echo made=$(LC_ALL=C stat -c '%%U:%%G:%%a:%%F' %(made)s 2>/dev/null)\n"
            "echo lib=$(LC_ALL=C stat -c '%%U:%%G:%%a:%%F' %(lib)s 2>/dev/null)\n"
            "echo socket=$(LC_ALL=C stat -c '%%U:%%G:%%a:%%F' %(verdicts)s/%(socket)s 2>/dev/null)\n"
            "echo read=whole\n") % {
                "made": REVIEW_MADE, "u": REVIEW_USER, "verdicts": REVIEW_VERDICTS, "state": REVIEW_STATE, "key": REVIEW_KEY,
                "programs": " ".join(f"{REVIEW_LIB}/{name}" for name in REVIEW_PROGRAMS), "unit": REVIEW_UNIT,
                "lib": REVIEW_LIB, "svc": REVIEW_SERVICE, "socket": hub.REVIEW_SOCKET_NAME}


def review_timed(run):
    """`run`, where a command that takes longer than its limit is a failed one (exit 124, as `timeout` has it) and no
    exception: each reader of an exit code then says it as it says every other failure, and a stop after the
    service's start still takes the service down."""
    def timed(script, timeout=120):
        try:
            return run(script, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "", f"it took longer than {timeout} seconds"
    return timed


def review_read(run, changed="Nothing was changed."):
    """The reading of this machine as a dict. A reading whose shell failed, or that did not come to its last line,
    is a stop and never "nothing is there": `on` would make what is there already, and `off` would leave it.
    changed: the stop's last words, which say what the command did before this reading: only a command's first
    reading comes before every change."""
    code, out, err = run(review_reading())
    got = kv(out)
    if code != 0 or got.get("read") != "whole" or "user" not in got:
        raise Stop(f"this machine could not be read (exit {code}: {(err or 'no words').strip()[-200:]}), so it is not "
                   f"known what of the review poster is there. {changed}")
    return got


def review_account():
    """The machine's own reading again, for review_held: the fields of the poster's user."""
    return review_read(review_timed(_shell), changed="This reading changed nothing.")


def review_unrecorded(a):
    """What the reading `a` holds of the poster's parts, as words: what `review-poster on` may not take over, and
    `off` not remove, on a machine without root's record. The program's folder and a service of the poster's name
    count as the user and the folders do: `off` removes that folder whole and stops that service."""
    found = [word for name, word in (("user", f"a user {REVIEW_USER}"), ("group", f"a group {REVIEW_USER}"),
                                     ("verdicts", REVIEW_VERDICTS), ("folder", REVIEW_STATE), ("key", REVIEW_KEY),
                                     ("unit", REVIEW_UNIT), ("lib", REVIEW_LIB),
                                     ("started", f"{REVIEW_LIB}/started")) if a.get(name)]
    if a.get("programs") not in (None, "", hashlib.sha256(b"").hexdigest()) and REVIEW_LIB not in found:
        found.append(f"a program in {REVIEW_LIB}")
    if a.get("enabled") == "enabled" or a.get("active") in ("active", "activating"):
        found.append(f"a service {REVIEW_SERVICE} that is enabled or runs")
    return found


def review_user_faults(a):
    """What makes the user of the reading `a` another one than `review-poster on` makes (review_user_script), as a
    list of words: a system user (its uid below the machine's first uid of a person, 1000 where login.defs names
    none), with no login shell, no home and a locked password."""
    faults = []
    low = int(a["uid_min"]) if (a.get("uid_min") or "").isdigit() else 1000
    if not (a.get("uid") or "").isdigit() or not 0 < int(a["uid"]) < low:
        faults.append(f"its uid is {a.get('uid') or 'not known'}, and no system user's (1 to {low - 1})")
    if a.get("shell") != "/usr/sbin/nologin":
        faults.append(f"its shell is {a.get('shell') or 'not known'}, and not /usr/sbin/nologin")
    if a.get("home") != "/nonexistent":
        faults.append(f"its home is {a.get('home') or 'not known'}, and not /nonexistent")
    if a.get("lock") not in ("L", "LK"):
        faults.append("its password is not locked")
    return faults


def review_acl(path):
    """True when `path` itself (a link is not followed) has an access list beside its mode, or a folder one for the
    files made in it: the mode then does not say who reaches it. A file system that keeps no such lists has none;
    every other failure of the read is the caller's fault to name."""
    import errno
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as e:
        if e.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            return False
        raise
    return bool({"system.posix_acl_access", "system.posix_acl_default"} & set(names))


def review_user_script():
    """The poster's group and user: a system user with no login, no shell, no home and no other group, each line safe
    to run again."""
    return ("getent group %(u)s >/dev/null 2>&1 || groupadd --system %(u)s\n"
            "id -u %(u)s >/dev/null 2>&1 || useradd --system --gid %(u)s --no-create-home "
            "--home-dir /nonexistent --shell /usr/sbin/nologin %(u)s\n") % {"u": REVIEW_USER}


def review_folders_script(hub_user):
    """The two folders. The verdict socket's: the hub's user makes hub.sock in it and the poster's group may only
    reach it; the setgid bit gives the socket that group, which the hub's own mode of the socket (660) then lets in.
    The poster's own: its user alone. A folder that is there is set right, and nothing in it is touched."""
    return ("install -d -o %(h)s -g %(u)s -m 2750 %(verdicts)s\n"
            "chown %(h)s:%(u)s %(verdicts)s\n"
            "chmod 2750 %(verdicts)s\n"
            "install -d -o %(u)s -g %(u)s -m 700 %(state)s\n"
            "chown %(u)s:%(u)s %(state)s\n"
            "chmod 700 %(state)s\n") % {"h": shlex.quote(hub_user), "u": REVIEW_USER, "verdicts": REVIEW_VERDICTS,
                                         "state": REVIEW_STATE}


def review_key_bytes(key):
    """The bytes of the key file to keep, from what standard input gave: one PEM private key and nothing else. Stop
    names what is wrong and never a byte of it."""
    if not isinstance(key, bytes) or not key.strip():
        raise Stop("no key came on standard input: give the review App's .pem file as the command's input. Nothing "
                   "was changed.")
    if len(key) > REVIEW_KEY_MOST:
        raise Stop(f"what came on standard input is longer than a key file ({REVIEW_KEY_MOST} bytes at most). "
                   f"Nothing was changed.")
    key = key.replace(b"\r\n", b"\n").strip() + b"\n"
    if not REVIEW_PEM.fullmatch(key):
        raise Stop("what came on standard input is not one PEM private key, as GitHub's \"Generate a private key\" "
                   "saves it. Nothing was changed.")
    return key


def _review_kept(folder, name, data, uid, gid):
    """True when the file `name` of the open folder is a plain file of uid:gid with mode 400 that holds `data`."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o400):
            return False
        return st.st_size == len(data) and os.read(fd, len(data) + 1) == data
    finally:
        os.close(fd)


def review_key_write(key, app_id, uid, gid, state=REVIEW_STATE, first=None):
    """Put the key and the App's id into the poster's folder, each as a file of uid:gid with mode 400, and say
    whether a file changed. Root writes here into a folder of another user, so it holds the folder open and never
    follows a name in it: each file is made under a new name, with its owner and mode before its first byte, and
    then takes its place whole. A run that was killed between the two leaves such a new name, which can hold a whole
    key: those are removed first. `first` is called once before the first file is written, and not at all when both
    are kept already. Stop names the step that failed and no byte of the key."""
    try:
        folder = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise Stop(f"the poster's folder {state} could not be opened ({errno.errorcode.get(e.errno, e.errno)}), so "
                   f"the key was not kept.") from None
    try:
        st = os.fstat(folder)
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
            raise Stop(f"the poster's folder {state} is not its user's alone, so the key was not kept.")
        changed = False
        names = "|".join(re.escape(os.path.basename(path)) for path in (REVIEW_KEY, REVIEW_APP))
        for old in sorted(os.listdir(folder)):
            if not re.fullmatch(rf"\.(?:{names})\.[0-9a-f]{{16}}", old):
                continue
            try:
                os.unlink(old, dir_fd=folder)
            except OSError as e:
                raise Stop(f"{old}, which a run that was cut off left in {state}, could not be removed "
                           f"({errno.errorcode.get(e.errno, e.errno)}), so the key was not kept.") from None
            say(f"removed {old}, which a run that was cut off left in {state}")
        for path, data in ((REVIEW_KEY, key), (REVIEW_APP, f"{app_id}\n".encode())):
            name = os.path.basename(path)
            if _review_kept(folder, name, data, uid, gid):
                continue
            if first and not changed:
                first()
            new = f".{name}.{secrets.token_hex(8)}"
            try:
                fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=folder)
                try:
                    os.fchown(fd, uid, gid)
                    os.fchmod(fd, 0o400)
                    left = memoryview(data)
                    while left:
                        left = left[os.write(fd, left):]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.rename(new, name, src_dir_fd=folder, dst_dir_fd=folder)
            except OSError as e:
                with contextlib.suppress(OSError):
                    os.unlink(new, dir_fd=folder)
                raise Stop(f"{name} could not be written into {state} "
                           f"({errno.errorcode.get(e.errno, e.errno)}).") from None
            changed = True
        return changed
    finally:
        os.close(folder)


def _review_reach(st, uid, gids):
    """True when a process of `uid` with the groups `gids` gets any of read, write or search on what `st` is of, by
    the mode alone, as the kernel reads it for a user that is not root."""
    if uid == st.st_uid:
        return bool(st.st_mode & 0o700)
    if st.st_gid in gids:
        return bool(st.st_mode & 0o070)
    return bool(st.st_mode & 0o007)


def review_held(hub_uid, lstat=os.lstat, users=None, groups=None):
    """What is wrong with the poster's user, folders and key on this machine, as a list of sentences: empty when all
    holds. Read from the machine itself after the step, never from what the step ran. The user: there, not fleet-*,
    in its own group alone, and that group nobody else's. The verdict folder: the hub's user's, the poster's group,
    2750 exactly. The poster's folder 700 and each file kept in it 400, its user's. And then every other user of the
    machine but root, an agent's first: none reaches the poster's folder or a file kept in it, and none but the
    hub's user reaches the verdict folder. The user is the one that `on` makes (review_user_faults, from the
    machine's reading), and no folder or file has an access list beside its mode (review_acl), because the reach
    above is read from the mode. users: (name, uid, gid) of each; groups: (name, gid, members) of each."""
    import grp
    if users is None:
        users = [(p.pw_name, p.pw_uid, p.pw_gid) for p in pwd.getpwall()]
    if groups is None:
        groups = [(g.gr_name, g.gr_gid, tuple(g.gr_mem)) for g in grp.getgrall()]
    mine = [u for u in users if u[0] == REVIEW_USER]
    if len(mine) != 1:
        return [f"this machine has no one user {REVIEW_USER}"]
    uid, gid = mine[0][1], mine[0][2]
    faults = []
    if REVIEW_USER.startswith("fleet-") or REVIEW_USER in RESERVED_USERS:
        faults.append(f"{REVIEW_USER} is a name that the hub's user can move into the agents' group")
    if uid == 0 or uid == hub_uid:
        faults.append(f"{REVIEW_USER} is root or the hub's own user")
    if [g for g in groups if g[1] == gid and g[0] != REVIEW_USER] or not [g for g in groups if g[1] == gid]:
        faults.append(f"the group of {REVIEW_USER} is not its own group {REVIEW_USER}")

    def gids(name, first):
        return {first} | {g[1] for g in groups if name in g[2]}

    more = sorted(g[0] for g in groups if g[1] in gids(REVIEW_USER, gid) - {gid})
    if more:
        faults.append(f"{REVIEW_USER} is in the group {more[0]} too")
    try:
        faults.extend(f"the user {REVIEW_USER} is not the one that `review-poster on` makes: {one}"
                      for one in review_user_faults(review_account()))
    except Stop:
        faults.append(f"the user {REVIEW_USER} could not be read")
    found = {}
    for path, kind, want, must in ((REVIEW_VERDICTS, stat.S_ISDIR, (hub_uid, gid, 0o2750), True),
                                   (REVIEW_STATE, stat.S_ISDIR, (uid, gid, 0o700), True),
                                   (REVIEW_KEY, stat.S_ISREG, (uid, gid, 0o400), False),
                                   (REVIEW_APP, stat.S_ISREG, (uid, gid, 0o400), False)):
        try:
            st = lstat(path)
        except OSError:
            if must:
                faults.append(f"{path} is not there")
            continue
        found[path] = st
        if not kind(st.st_mode) or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != want:
            faults.append(f"{path} is not {want[0]}:{want[1]} with mode {want[2]:o}")
        try:
            if review_acl(path):
                faults.append(f"{path} has an access list beside its mode (getfacl shows it, setfacl -b removes it)")
        except OSError:
            faults.append(f"the access list of {path} could not be read")
    for name, one, first in sorted(users):
        if one == 0 or name == REVIEW_USER:
            continue
        for path, st in found.items():
            if path == REVIEW_VERDICTS and one == hub_uid:
                continue
            if _review_reach(st, one, gids(name, first)):
                faults.append(f"the user {name} can reach {path}")
    return faults


def review_ids():
    """(uid, gid) of the poster's user on this machine."""
    try:
        info = pwd.getpwnam(REVIEW_USER)
    except KeyError:
        raise Stop(f"the user {REVIEW_USER} is not there after its own step.") from None
    return info.pw_uid, info.pw_gid


def review_fingerprint(run):
    """The fingerprint of the kept key as GitHub shows it beside the key (SHA256:<base64>), or "" where this machine
    cannot read it (no openssl). The key's path goes to openssl, and nothing of the key comes back but this."""
    code, out, _ = run(f"openssl pkey -in {REVIEW_KEY} -pubout -outform DER 2>/dev/null | openssl dgst -sha256 "
                       f"-binary 2>/dev/null | openssl base64 2>/dev/null", timeout=60)
    out = (out or "").strip()
    empty = base64.b64encode(hashlib.sha256(b"").digest()).decode()
    return "SHA256:" + out if code == 0 and re.fullmatch(r"[A-Za-z0-9+/]{43}=", out) and out != empty else ""


def review_on(hub_user="fleet", kit=None, key=None, app_id=None, run=None, account=None, held=None, write=None,
              ids=None):
    """`review-poster on`, as root on the hub's Linux machine. Each part is read first, so a second run with the same
    input changes nothing: the user and group founderizer-review, the folder of the hub's verdict socket, the
    poster's own folder, with `key` (bytes from standard input) and `app_id` the key and the App's id in it, and,
    where this kit holds the poster's program, the program in /usr/local/lib/founderizer-review/ and its unit. The
    service is enabled and started only when the program and a key are both there; without one of them nothing is
    started, and a service that runs is stopped. A key with a kit that does not hold the whole program is a stop
    before any change: no machine keeps a key that it cannot use. A new key is written only after the mark of the
    last start is gone, so that a run that is cut off before the restart leaves the restart to the next one. It takes
    over nothing: a user, group, folder, key, unit, program folder or running service that is there without root's
    record (REVIEW_MADE) is a stop before any change, and so are a user that is not the one it makes, another user in
    its group, a link at a folder's path and a key file that is not its user's alone with
    mode 400, with or without a new key. The machine itself is read (review_held) before the service is enabled or
    started and again at the end: anything wrong is a stop that leaves the service stopped and disabled and says so,
    as every stop from the service's start on does. Returns {"state": "made"|"there", "key", "service": "on"|"off",
    "why", "fingerprint", "hub"}: why is the reason of a service that is off, and hub says that the hub must start
    again, because it opens the verdict socket only at its own start and has not made it; each is "" where there is
    nothing to say, and one short line of ASCII, which the door's form passes on (ops-root, REVIEW_SAID)."""
    run = review_timed(run or _shell)
    kit = kit or KIT
    who = (account or hub_account)(hub_user)
    if hub_user == REVIEW_USER:
        raise Stop(f"the hub never runs as {REVIEW_USER}: the poster's user is apart from the hub's. Nothing was "
                   f"changed.")
    if (key is None) != (app_id is None):
        raise Stop("a key and the App's id come together (--key-stdin with --app-id). Nothing was changed.")
    if key is not None:
        key = review_key_bytes(key)
        if type(app_id) is not int or not 0 < app_id < 10 ** 12:
            raise Stop("--app-id is the review App's number, as its page on GitHub shows it. Nothing was changed.")
    sources, missing = [], []
    for name in REVIEW_PROGRAMS:
        try:
            sources.append(pathlib.Path(kit, name).read_bytes())
        except OSError:
            missing.append(name)
    no_program = f"this kit holds no {' and no '.join(missing)}" if missing else ""
    if no_program and key is not None:
        raise Stop(f"{no_program}, so the review poster cannot run on this machine and the key was not kept. Nothing "
                   f"was changed.")
    before = review_read(run)
    made = False
    if before.get("key") and before["key"] != f"{REVIEW_USER}:{REVIEW_USER}:400":
        raise Stop(f"{REVIEW_KEY} is there as {before['key']}, and not as {REVIEW_USER}'s alone with mode 400, so "
                   f"another user could read it: run `review-poster off`, make a new key for the review App on GitHub "
                   f"and remove this one there, and give the new key with --key-stdin. Nothing was changed.")
    if before.get("made") and before["made"] not in REVIEW_MADE_AS:
        raise Stop(f"{REVIEW_MADE} is there as {before['made']}, and not as root's own record ({REVIEW_MADE_AS[0]}). "
                   f"Nothing was changed.")
    if not before.get("made"):
        found = review_unrecorded(before)
        if found:
            raise Stop(f"this machine has {', '.join(found)}, and no record ({REVIEW_MADE}) that `review-poster on` "
                       f"made it: this command takes over nothing that it did not make. Remove it by hand if it is "
                       f"not needed, and run this again. Nothing was changed.")
    for name, path in (("verdicts", REVIEW_VERDICTS), ("folder", REVIEW_STATE)):
        if (before.get(name) or before.get(name + "_kind")) and before.get(name + "_kind") != "directory":
            raise Stop(f"{path} is there as {before.get(name + '_kind') or 'something that could not be read'}, and "
                       f"not as a folder: a link is never followed. Nothing was changed.")

    def step(script, what, timeout=120):
        code, out, err = run(script, timeout=timeout)
        if code != 0:
            raise Stop(f"{what} could not be put in place: {(err or out or 'no output').strip()[-300:]}")

    def record():
        if not before.get("made"):
            step(f"install -o root -g root -m 644 /dev/null {REVIEW_MADE}", f"root's record {REVIEW_MADE}")
            before["made"] = REVIEW_MADE_AS[0]

    def hold():
        """The machine's own read. Anything wrong stops the service, so that no poster runs on a machine that does
        not hold its parts, and is a stop."""
        faults = (held or review_held)(who["uid"])
        if not faults:
            return
        raise Stop(f"the review poster's user, folders or key are not held as they must be: {'; '.join(faults[:5])}. "
                   f"{down()} `review-poster off` removes them.")

    def down():
        """The service stopped and disabled, and the machine read again: the words that say which it is. A unit
        that failed counts as up while it is enabled, because the next boot would start it, and so does one whose
        stop took too long (124): it is disabled then, and its process can still be there."""
        code, _, _ = run(f"systemctl disable --now {REVIEW_SERVICE}", timeout=120)
        try:
            now = review_read(run, changed="")
            up = code == 124 or now.get("active") in ("active", "activating") or now.get("enabled") == "enabled"
        except Stop:
            up = True
        return (f"Its service {REVIEW_SERVICE} could NOT be stopped: stop it by hand "
                f"(systemctl disable --now {REVIEW_SERVICE})." if up else
                f"Its service {REVIEW_SERVICE} is stopped and disabled.")

    if before.get("user") == REVIEW_USER:
        others = " ".join(x for x in (before.get("members"), before.get("others")) if x)
        if before.get("groups") != REVIEW_USER or others:
            raise Stop(f"the user {REVIEW_USER} shares a group with another user (its groups: "
                       f"{before.get('groups') or 'none'}; its group's other users: {others or 'none'}"
                       f"). Nothing was changed.")
        wrong = review_user_faults(before)
        if wrong:
            raise Stop(f"the user {REVIEW_USER} is there, and it is not the one that this command makes: "
                       f"{'; '.join(wrong)}. Nothing was changed.")
        say(f"the user {REVIEW_USER} is there")
    elif before.get("user"):
        raise Stop(f"the user {REVIEW_USER} is there with another group ({before['user']}). Nothing was changed.")
    elif before.get("members") or before.get("others"):
        raise Stop(f"the group {REVIEW_USER} has another user already ("
                   f"{' '.join(x for x in (before.get('members'), before.get('others')) if x)}), who would reach the "
                   f"hub's verdict socket. Nothing was changed.")
    else:
        record()
        step(review_user_script(), f"the user {REVIEW_USER}")
        made = True
        say(f"made the system user {REVIEW_USER}, with no login, no home and no other group")
    want = (f"{hub_user}:{REVIEW_USER}:2750", f"{REVIEW_USER}:{REVIEW_USER}:700")
    if (before.get("verdicts"), before.get("folder")) == want:
        say(f"the folders {REVIEW_VERDICTS} and {REVIEW_STATE} are there")
    else:
        record()
        step(review_folders_script(hub_user), f"the folders {REVIEW_VERDICTS} and {REVIEW_STATE}")
        made = True
        say(f"made the folder {REVIEW_VERDICTS} ({want[0]}: {hub_user} makes the verdict socket in it, "
            f"{REVIEW_USER} may only reach it) and the folder {REVIEW_STATE} ({want[1]})")

    def forget():
        if before.get("started"):
            step(f"rm -f {REVIEW_LIB}/started", "the removal of the mark of the poster's last start")
            before["started"] = ""

    new_key = False
    if key is not None:
        new_key = (write or review_key_write)(key, app_id, *(ids or review_ids)(), first=forget)
        made = made or new_key
        say(("kept the review App's key" if new_key else "the review App's key is the one kept already")
            + f" in {REVIEW_STATE}, which {REVIEW_USER} alone reads")
    hold()
    has_key = key is not None or bool(before.get("key"))
    runs = before.get("active") in ("active", "activating") or before.get("enabled") == "enabled"
    service, why = "off", []
    if missing or not has_key:
        if missing:
            why.append(f"{no_program}, so no program and no service is written")
        if not has_key:
            why.append(f"{REVIEW_STATE} holds no key of the review App, so nothing is started")
        for one in why:
            say(one)
        if runs:
            step(f"systemctl disable --now {REVIEW_SERVICE}", f"the stop of the service {REVIEW_SERVICE}")
            made = True
            say(f"stopped and disabled the service {REVIEW_SERVICE}")
    if not missing:
        unit = review_unit_text()
        programs = hashlib.sha256(b"".join(sources)).hexdigest()
        mark = hashlib.sha256((programs + "\n" + unit).encode()).hexdigest()
        changed = False
        if before.get("programs") == programs:
            say(f"the poster's program in {REVIEW_LIB} is this kit's")
        else:
            step(f"set -e\ninstall -d -o root -g root -m 755 {REVIEW_LIB}\n" + "".join(
                f"install -o root -g root -m 644 {shlex.quote(os.path.join(kit, name))} {REVIEW_LIB}/{name}\n"
                for name in REVIEW_PROGRAMS), "the poster's program")
            changed = True
            say(f"installed the poster's program in {REVIEW_LIB}, owned by root")
        if before.get("unit") == hashlib.sha256(unit.encode()).hexdigest():
            say(f"the service {REVIEW_SERVICE} is written as it should be")
        else:
            folder = tempfile.mkdtemp(prefix="founderizer-review-")
            try:
                one = os.path.join(folder, REVIEW_SERVICE + ".service")
                with open(one, "w", encoding="utf-8") as f:
                    f.write(unit)
                step(f"set -e\ninstall -o root -g root -m 644 {shlex.quote(one)} {REVIEW_UNIT}\n"
                     f"systemctl daemon-reload\n", f"the service {REVIEW_SERVICE}")
            finally:
                shutil.rmtree(folder, ignore_errors=True)
            changed = True
            say(f"wrote the service {REVIEW_SERVICE}")
        made = made or changed
        if has_key:
            service = "on"
            if not (changed or new_key) and before.get("started") == mark and before.get("enabled") == "enabled" \
                    and before.get("active") == "active":    # "activating" (a crash loop) or "inactive" starts again
                say(f"the service {REVIEW_SERVICE} is enabled, as {REVIEW_USER}")
            else:
                made = True
                try:                # from the enable on, each stop leaves the service stopped and disabled, and says so
                    step("set -e\nsystemctl enable %(s)s >/dev/null 2>&1\n"
                         "systemctl reset-failed %(s)s >/dev/null 2>&1 || true\n"
                         "systemctl restart %(s)s\nsleep %(t)d\n" % {"s": REVIEW_SERVICE, "t": REVIEW_SETTLE},
                         f"the start of the service {REVIEW_SERVICE}", timeout=120)
                    if review_read(run, changed=f"The service {REVIEW_SERVICE} was enabled and started just before."
                                   ).get("active") != "active":   # a crash loop reads "activating" (Restart=)
                        raise Stop(f"the poster does not run {REVIEW_SETTLE} seconds after its start. Read `journalctl "
                                   f"-u {REVIEW_SERVICE} -n 30` on this machine.")
                    step(f"set -e\nprintf '%s\\n' {mark} > {REVIEW_LIB}/started\n"
                         f"chown root:root {REVIEW_LIB}/started\nchmod 644 {REVIEW_LIB}/started\n",
                         "the mark of the poster's start")
                except Stop as stop:
                    raise Stop(f"{stop} {down()}") from None
                say(f"started the service {REVIEW_SERVICE} as {REVIEW_USER}")
    hold()
    restart = ""
    if before.get("socket") != f"{hub_user}:{REVIEW_USER}:660:socket":      # as the hub makes it in that folder
        restart = ("restart the hub: it opens the socket of the review verdicts only when it starts, and until then "
                   "the review check gets no verdict")
        say(restart)
    return {"state": "made" if made else "there", "key": has_key, "service": service, "why": "; ".join(why),
            "fingerprint": review_fingerprint(run) if has_key else "", "hub": restart}


def review_off_script():
    """Everything of `review-poster on` away, each line safe to run again: the service first, so that no process of
    the user is left, then the unit, the key with the poster's folder, the program, the verdict folder, and the user
    and its group, and root's record of them last, so that an `off` that was cut short can run again."""
    return ("set -e\n"
            "systemctl disable --now %(s)s >/dev/null 2>&1 || true\n"
            "rm -f %(unit)s\n"
            "systemctl daemon-reload\n"
            "rm -rf -- %(state)s %(lib)s %(verdicts)s\n"
            "if id -u %(u)s >/dev/null 2>&1; then userdel %(u)s; fi\n"
            "if getent group %(u)s >/dev/null 2>&1; then groupdel %(u)s; fi\n"
            "rm -f %(made)s\n") % {
                "made": REVIEW_MADE, "s": REVIEW_SERVICE, "unit": REVIEW_UNIT, "state": REVIEW_STATE, "lib": REVIEW_LIB,
                "verdicts": REVIEW_VERDICTS, "u": REVIEW_USER}


def review_off(run=None):
    """`review-poster off`, as root on the hub's machine: the service stopped and disabled, and its unit, the key,
    both folders, the program, the user and its group removed. A machine that has none of them is left as it is.
    The hub's verdict socket goes with its folder: the hub then answers no poster, and opens none at its next start.
    It removes only what `on` made: where root's record (REVIEW_MADE) is not there, a user, group, folder, unit,
    program folder or service of these names is somebody else's, and a stop before any change. A machine that cannot be read is a stop too.
    Returns {"state": "off"|"there"}: "there" when nothing was there to remove."""
    run = review_timed(run or _shell)
    before = review_read(run)
    parts = ("user", "group", "verdicts", "folder", "key", "unit", "started", "lib", "made")
    if not before.get("made") and not review_unrecorded(before):
        say(f"this machine has no review poster: no user {REVIEW_USER}, no folder, no key and no service")
        return {"state": "there"}
    if before.get("made") not in REVIEW_MADE_AS:
        found = ", ".join(review_unrecorded(before)) or "a record that is not root's"
        raise Stop(f"this machine has parts with the review poster's names ({found}), and no record of root's "
                   f"({REVIEW_MADE}, {REVIEW_MADE_AS[0]}) that `review-poster on` made them: this command removes only "
                   f"what that one made. Nothing was changed.")
    code, out, err = run(review_off_script(), timeout=300)
    after = review_read(run, changed=f"The removal ran just before (exit {code}), so parts of the review poster can "
                        f"be gone and others left: run `review-poster off` again.")
    left = [k for k in parts if after.get(k)]
    if code != 0 or left:
        raise Stop(f"the review poster could not be removed whole (left: {', '.join(left) or 'not known'}): "
                   f"{(err or out or 'no output').strip()[-300:]}")
    say(f"stopped the service {REVIEW_SERVICE} and removed the key, the folders {REVIEW_STATE} and {REVIEW_VERDICTS}, "
        f"the program and the user {REVIEW_USER}")
    return {"state": "off"}


# ---------------------------------------------------------------- Founderizer Cloud: the hub's root steps (C2a)
#
# A cloud hub has no SSH and no Tailscale (founderizer-plans, founderizer-cloud-release-2026-12-06/PLAN-v2.md, and its
# review's C-M1, C-M2, C-M7 to C-M11, C-S3, C-S4, C-S6 and C-S14). So each root step of the hub is in one command,
# `cloud-first-boot`, which the provisioner's user data runs as root from a clone of a signed release that root alone
# can write, and which can run again: each step reads first and keeps what is there. It checks the owner's signed
# create statement and the first owner device's CSR, waits for the clock, holds the hub's restarts for its first hour,
# shuts the firewall to all but 443 and the hub's port from the fleet's private range, turns sshd off, makes root's
# own clone, makes the Hub CA, the server certificate and the first owner certificate once, writes the hub's cloud
# settings and the owner's handover file, gives the central vault the owner's P-256 key, keeps git's port shut, puts
# the gate, the server certificate's renewal and root's maintenance in place, and posts the public Hub CA and the
# owner's certificate to the platform once the hub answers on its socket. Once the platform took them, or after a
# reclaim, a first boot never touches the owner again. `cloud-reclaim` is the operator's Level 3 recovery on the same
# code: with the hub stopped, a new owner and their new keys, the certificate before it revoked, and every certificate
# that the hub issued before the reclaim revoked by the hub at its start. The forms of hub.json and of the owner's
# handover are frozen in lanes/cloud-bootstrap.md.
#
# The hub and the gate read what these steps write byte for byte. The Hub CA's files are cloud_hub.py's own (hub-ca.key
# and hub-ca.crt, made as its init_ca makes them), in a folder of the hub's user, because the hub issues each device's
# certificate with that key. A device certificate has cloud_hub.issue_device_cert's extensions, revoked.txt has its
# writer's form with `# end`, and a certificate's digest is the SHA-256 of its signed tbsCertificate, as
# cloud_gate.tbs_sha256 makes it. Root never runs or copies a program that the hub's user can change: the gate's program
# comes from root's own clone, a file of the hub's user is read with no link followed, and root's own files (the
# handover, the restart hold, its locks) are in root's folders; where root writes in a folder of the hub's user, it sets
# each mode and owner on the open descriptor (cloud_put, _folder).

CLOUD_ETC = "/etc/founderizer/cloud"                    # root's, 755: the gate reads its server files here
CLOUD_FIRST_BOOT = CLOUD_ETC + "/first-boot.json"       # the provisioner's user data, root's with mode 600 (C-M2)
CLOUD_HUB = CLOUD_ETC + "/hub.json"                     # the hub's cloud settings, root:<hub user> 644 (C-M8, N8)
CLOUD_WORKER = CLOUD_ETC + "/worker.json"               # a worker's, which join.sh --cloud writes
CLOUD_SERVER_CERT = CLOUD_ETC + "/server.crt"           # the gate's TLS certificate, root's 644
CLOUD_SERVER_KEY = CLOUD_ETC + "/server.key"            # and its key, root:founderizer-gate 640
CLOUD_GATE_CA = CLOUD_ETC + "/hub-ca.crt"               # the public Hub CA for the gate, which cannot open CLOUD_CA
CLOUD_OWNER_CERT = CLOUD_ETC + "/owner.crt"             # the newest owner certificate that root issued, root's 644
CLOUD_OWNER = CLOUD_ETC + "/owner.json"                 # root's own record of that owner, root's 600
CLOUD_BOOTSTRAP = CLOUD_ETC + "/bootstrap-owner.json"   # the owner that the hub takes at its start, root:<hub user> 640
CLOUD_RECLAIMED = CLOUD_ETC + "/reclaimed"              # cloud-reclaim's mark (its revoke_before), root's 644
# The owner's recovery and the reclaim policy (cloud_recovery, B-50): root's record, which the hub reads for its state,
# root:<hub user> 640, and the mark of a hub of the beta, whose owner may choose reclaim_policy immediate: a plain file
# of root's that the platform writes, never the hub's user
CLOUD_RECOVERY = CLOUD_ETC + "/recovery.json"
CLOUD_BETA = CLOUD_ETC + "/reclaim-beta"
CLOUD_GATE_FAILED = CLOUD_ETC + "/gate-failed.sha256"   # the gate program and unit that did not stay up, root's 644
CLOUD_STATE = "/var/lib/founderizer-cloud"              # <hub user>:founderizer-gate 750: the hub writes revoked.txt
CLOUD_CA = CLOUD_STATE + "/ca"                          # cloud_hub's CA folder: the hub's user alone, 700
# The second CA (B-48): it signs the certificates of the fleet's servers alone (cloud_hub.issue_worker_cert), and
# CLOUD_CA those of the owner's devices and the gate. Each has its own folder, file names, key and CN, so no step that
# is given the wrong folder signs with the other CA. The gate does not read its certificate yet.
CLOUD_WORKER_CA = CLOUD_STATE + "/worker-ca"            # worker-ca.key and worker-ca.crt: the hub's user alone, 700
CLOUD_GATE_WORKER_CA = CLOUD_ETC + "/worker-ca.crt"     # its public certificate for the gate, root's 644
CLOUD_REVOKED = CLOUD_STATE + "/revoked.txt"            # the revoked certificates' digests, ending with `# end`
CLOUD_REVOKED_LOCK = CLOUD_STATE + "/revoked.lock"      # each writer of revoked.txt holds its flock: <hub user> 660
# Signed recovery statements that the hub hands on (one JSON file each, {statement, signatures}): the hub's user writes
# them, root's maintenance takes each one (cloud_recovery_inbox) and deletes it. They authenticate themselves.
CLOUD_RECOVERY_INBOX = CLOUD_STATE + "/recovery-inbox"
CLOUD_RUN = "/run/founderizer-cloud"                    # the hub socket's folder: <hub user>:founderizer-gate 2750
CLOUD_SOCKET = CLOUD_RUN + "/hub.sock"
CLOUD_ROOT_RUN = "/run/founderizer-cloud-root"          # root's alone, 700: nothing of the hub's user is in it
CLOUD_SETUP_LOCK = CLOUD_ROOT_RUN + "/cloud-setup.lock" # one first boot, reclaim or maintenance at a time
CLOUD_NO_REBOOT = CLOUD_ROOT_RUN + "/no-reboot-until"   # the end of the first hour's hold, in Unix seconds (C-S3), 600
CLOUD_GATE_USER = "founderizer-gate"                    # the gate's own user and group: no login, no home, not fleet-*
CLOUD_GATE_LIB = "/usr/local/lib/founderizer-cloud-gate"
CLOUD_GATE_PROGRAM = CLOUD_GATE_LIB + "/cloud_gate.py"  # root's 644, from root's own clone only
CLOUD_GATE_SERVICE = "founderizer-cloud-gate.service"
CLOUD_UNITS = "/etc/systemd/system"
CLOUD_TMPFILES = "/etc/tmpfiles.d/founderizer-cloud.conf"
CLOUD_CERT_SERVICE = "founderizer-cloud-cert.service"
CLOUD_CERT_TIMER = "founderizer-cloud-cert.timer"
CLOUD_MAINTAIN_SERVICE = "founderizer-cloud-maintain.service"     # root's maintenance (maintain_machine), C-M9
CLOUD_MAINTAIN_TIMER = "founderizer-cloud-maintain.timer"
CLOUD_REBOOT_HOLD = "/etc/apt/apt.conf.d/99founderizer-cloud-reboot-hold"
CLOUD_SSH_UNITS = ("ssh.socket", "ssh.service")      # sshd on Ubuntu and Debian: a cloud server has none (C-S5)
# What `systemctl is-enabled` says of an sshd unit that no start of the server and no package update starts (N5): masked
# by cloud_no_login, or never there (newer systemd says not-found, an older one prints nothing on standard output)
CLOUD_SSH_OFF = ("masked", "disabled", "not-found", "")
CLOUD_ROOT_LOCKED = ("L", "LK")      # `passwd -S root`'s second word for a locked password (shadow's, and RHEL's)
# A cloud hub's team.json (cloud_team): its owner is the certificate of the owner's device, never an address, as
# hub.py's cloud mode and verify.py name it (CLOUD_OWNER there; this file's CLOUD_OWNER is root's record of that owner)
CLOUD_TEAM_OWNER = "cloud-owner"
CLOUD_TEAM_COMMIT = ("The first team.json of this cloud hub: its manager with no server yet, and the owner by "
                     "certificate")
CLOUD_TEAM_STAND_IN = "192.0.2.1"   # an address of the documentation's range (RFC 5737), for a hub.py of before G2
CLOUD_HOLD = 3600                   # seconds with no restart after the first boot: the owner's launch window (C-S3)
CLOUD_PORT = 443                    # the gate's public port
CLOUD_HUB_PORT = 8765               # the hub's own port, on the private network only
CLOUD_SOCKET_MODE = 0o660           # the hub's socket: its user and the gate's group; an integer, as hub.py takes it
CLOUD_CA_NAME = "founderizer-hub-ca"    # cloud_hub.init_ca's CN and life
CLOUD_CA_DAYS = 3650
CLOUD_WORKER_CA_NAME = "founderizer-worker-ca"      # never the Hub CA's CN: OpenSSL finds an issuer by its name
# The two extensions that make a certificate one of the fleet's CAs, whole and in DER, critical both: it is a CA whose
# certificates sign no further one (CA:TRUE, pathlen:0), and its key signs certificates and lists of revoked ones alone.
CLOUD_CA_LIMITS = {"basicConstraints": bytes.fromhex("30120603551d130101ff040830060101ff020100"),
                   "keyUsage": bytes.fromhex("300e0603551d0f0101ff040403020106")}
CLOUD_OWNER_CN = "owner-1"          # the first owner device's certificate
CLOUD_OWNER_DAYS = 90               # cloud_hub.issue_device_cert's own default life
CLOUD_SERVER_DAYS = 365
CLOUD_SERVER_MOST = 397             # Apple's most days for a TLS server certificate
CLOUD_CLOCK_WAIT = 300              # seconds that the first boot waits for network time (C-S4)
CLOUD_CLOCK_SLACK = 300             # how far behind the owner's statement the clock may be: the vault's launch rule
# How far ahead of the owner's statement a clock with no network time may be: the platform's hour for the callback
# token, and an hour more for the provider to make the server and for its first boot (C2a-S2)
CLOUD_CLOCK_AHEAD = 7200
CLOUD_CALLBACK_WAIT = 2700          # seconds of posts to the platform, within its callback token's 60 minutes
CLOUD_CALLBACK_ANSWER = 20          # seconds for one answer of the platform
CLOUD_CALLBACK_PAUSE = 5            # seconds before the next post when the platform names no time
CLOUD_HEALTH_WAIT = 300             # seconds that the first boot waits for the hub's GET /health on its socket
CLOUD_HEALTH_PAUSE = 5              # seconds between two of those reads
CLOUD_LOCK_WAIT = 30                # seconds that root waits for revoked.txt's lock
CLOUD_SETUP_WAIT = 120              # seconds that the first boot tries the root steps' lock again (C2c-S2)
CLOUD_SETUP_PAUSE = 2               # seconds between two of those tries
CLOUD_SETTLE = 2                    # seconds before the gate's service is read after its start
CLOUD_LOOKS = 4                     # readings of a gate that no step just started, CLOUD_SETTLE apart
CLOUD_FILE_MOST = 65536             # bytes of a JSON file or a PEM file that these steps read
CLOUD_CSR_MOST = 16384              # characters of one CSR (cloud_hub.CSR_MAX_BYTES)
# first-boot.json's keys: cloud_control.render_first_boot_userdata's, which C3's userdata.ts writes byte for byte
CLOUD_PAYLOAD_KEYS = frozenset(("v", "fleet_id", "hub_hostname", "private_cidr", "hub_private_ip", "create_statement",
                                "create_signature", "owner_p256_pub", "first_owner_csr_pem", "callback_url",
                                "callback_token"))
CLOUD_CREATE_KEYS = frozenset(("v", "kind", "fleet", "csr_sha256", "owner_key_sha256", "region", "size", "at"))
CLOUD_SLUG = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")      # a region or a size of the platform
CLOUD_TIMES = (1577836800, 4102444800)                      # an `at` of 2020 to 2100, in whole Unix seconds
CLOUD_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
CLOUD_URL_PATH = re.compile(r"/[A-Za-z0-9._~/-]{1,2047}")
CLOUD_CN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")         # cloud_hub.DEVICE_CN
CLOUD_IFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")          # a network interface's name (IFNAMSIZ)
CLOUD_FILE_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,240}")    # a path that a unit's line names
CLOUD_HEX64 = re.compile(r"[0-9a-f]{64}")
CLOUD_REVOKED_END = "# end"
CLOUD_RFC1918 = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
# cloud_hub._OPENSSL_CANDIDATES, in its order; then the openssl of PATH
CLOUD_OPENSSL = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                 "/usr/bin/openssl", "/bin/openssl")
# The DER head of a P-256 public key: id-ecPublicKey, prime256v1, and a BIT STRING of 66 bytes (vault._P256_HEAD).
P256_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
CLOUD_HOLD_TEXT = ("// Founderizer Cloud (hubsetup.py cloud-first-boot): no restart after updates in the hub's\n"
                   "// first hour, while the owner's launch windows are open (C-S3). Root's maintenance and its\n"
                   "// daily certificate timer remove this file after that hour.\n"
                   "Unattended-Upgrade::Automatic-Reboot \"false\";\n")


def cloud_account(name):
    """(uid, gid) of an OS user: its own uid and the gid of its primary group. Stop when there is no such user."""
    try:
        info = pwd.getpwnam(name)
    except KeyError:
        raise Stop(f"there is no user {name} on this machine.") from None
    return info.pw_uid, info.pw_gid


def cloud_read(path, most=CLOUD_FILE_MOST):
    """The bytes of one regular file, read with no link followed and at most `most` of them: root reads files in
    folders of the hub's user here, and a link there must not lead it to a file of its own. OSError otherwise."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        data = b""
        while len(data) <= most:
            chunk = os.read(fd, most + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > most:
        raise OSError(errno.EFBIG, f"more than {most} bytes", path)
    return data


def cloud_openssl(candidates=CLOUD_OPENSSL, which=shutil.which):
    """The OpenSSL program of the Hub CA's steps: the first of cloud_hub.py's own places, then the openssl of PATH,
    whose `version` names OpenSSL 3 or later. LibreSSL and an OpenSSL before 3 are refused, as cloud_hub.py refuses
    them for each signature: their x509 has no `-copy_extensions none`, which keeps a CSR's own extensions out of a
    certificate. Stop when this machine has none."""
    places = list(candidates)
    found = which("openssl")
    if found and found not in places:
        places.append(found)
    for path in places:
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            continue
        try:
            done = subprocess.run([path, "version"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        lines = (done.stdout + done.stderr).decode("utf-8", "replace").strip().splitlines()
        line = lines[0] if done.returncode == 0 and lines else ""
        major = re.search(r"\bopenssl\s+(\d+)\.", line, re.IGNORECASE)
        if major and int(major.group(1)) >= 3 and "libressl" not in line.lower():
            return path
    raise Stop("this machine has no OpenSSL 3 or later (LibreSSL is not taken), so no certificate of the fleet can "
               "be made.")


def _ssl(openssl, *args, data=None, timeout=60):
    """What openssl prints for these arguments; Stop with its own words when it fails."""
    given = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
    try:
        done = subprocess.run([openssl, *args], capture_output=True, timeout=timeout, **given)
    except (OSError, subprocess.SubprocessError) as e:
        raise Stop(f"openssl {args[0]} could not run: {e}") from None
    if done.returncode != 0:
        raise Stop(f"openssl {args[0]} failed: {one_line(done.stderr.decode('utf-8', 'replace'), 300)}")
    return done.stdout


def _der(data, pos, tag=None):
    """One definite-length DER element at `pos`: (its tag, the start of its value, its end), as cloud_gate.py and
    cloud_hub.py read one. ValueError for anything else."""
    if pos + 2 > len(data):
        raise ValueError("truncated DER")
    if tag is not None and data[pos] != tag:
        raise ValueError(f"DER tag 0x{data[pos]:02x} where 0x{tag:02x} belongs")
    first = data[pos + 1]
    if first < 0x80:
        length, start = first, pos + 2
    elif first == 0x80:
        raise ValueError("indefinite DER length")
    else:
        size = first & 0x7F
        if size > 4 or pos + 2 + size > len(data):
            raise ValueError("invalid DER length")
        length, start = int.from_bytes(data[pos + 2:pos + 2 + size], "big"), pos + 2 + size
    if start + length > len(data):
        raise ValueError("truncated DER")
    return data[pos], start, start + length


def cloud_tbs_sha256(cert_der):
    """A certificate's name in revoked.txt, in the hub's records and in the gate's headers: the SHA-256 of its signed
    tbsCertificate, which an ECDSA signature's s -> n - s does not change (cloud_gate.tbs_sha256, byte for byte)."""
    _tag, outer, end = _der(cert_der, 0, 0x30)
    if end != len(cert_der):
        raise ValueError("bytes after the certificate")
    _tag, _start, tbs_end = _der(cert_der, outer, 0x30)
    return hashlib.sha256(cert_der[outer:tbs_end]).hexdigest()


def _tbs_fields(cert_der):
    """(validity, subject, subjectPublicKeyInfo) of a certificate, each as its whole DER element."""
    _tag, outer, end = _der(cert_der, 0, 0x30)
    if end != len(cert_der):
        raise ValueError("bytes after the certificate")
    _tag, pos, tbs_end = _der(cert_der, outer, 0x30)
    if pos < tbs_end and cert_der[pos] == 0xA0:     # [0] version
        pos = _der(cert_der, pos)[2]
    for _ in range(3):                              # serialNumber, signature, issuer
        pos = _der(cert_der, pos)[2]
    validity_end = _der(cert_der, pos, 0x30)[2]
    subject_end = _der(cert_der, validity_end, 0x30)[2]
    spki_end = _der(cert_der, subject_end, 0x30)[2]
    if spki_end > tbs_end:
        raise ValueError("a certificate's fields run past its tbsCertificate")
    return cert_der[pos:validity_end], cert_der[validity_end:subject_end], cert_der[subject_end:spki_end]


def _tbs_parts(cert_der):
    """(validity, subjectPublicKeyInfo) of a certificate, each as its whole DER element."""
    validity, _subject, spki = _tbs_fields(cert_der)
    return validity, spki


def _cert_cn(cert_der):
    """The CN of a certificate whose subject is that one CN alone, as each CA of the fleet has it; ValueError for any
    other subject."""
    subject = _tbs_fields(cert_der)[1]
    _tag, names, end = _der(subject, 0, 0x30)
    _tag, pair, names_end = _der(subject, names, 0x31)
    _tag, oid, pair_end = _der(subject, pair, 0x30)
    _tag, oid_start, oid_end = _der(subject, oid, 0x06)
    tag, start, stop = _der(subject, oid_end)
    if (not stop == pair_end == names_end == end or subject[oid_start:oid_end] != b"\x55\x04\x03"
            or tag not in (0x0C, 0x13)):
        raise ValueError("its subject is not one CN alone")
    return subject[start:stop].decode("ascii")


def _der_time(data, pos):
    """(Unix seconds, the end) of a UTCTime or a GeneralizedTime in its Z form at `pos`."""
    tag, start, end = _der(data, pos)
    text = data[start:end].decode("ascii")
    if tag == 0x17 and re.fullmatch(r"[0-9]{12}Z", text):
        year, rest = int(text[:2]), text[2:]
        year += 1900 if year >= 50 else 2000        # RFC 5280 4.1.2.5.1
    elif tag == 0x18 and re.fullmatch(r"[0-9]{14}Z", text):
        year, rest = int(text[:4]), text[4:]
    else:
        raise ValueError("not a time of a certificate")
    month, day, hour, minute, second = (int(rest[i:i + 2]) for i in range(0, 10, 2))
    moment = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    return int(moment.timestamp()), end


def cert_validity(cert_der):
    """(notBefore, notAfter) of a certificate, in Unix seconds."""
    validity, _spki = _tbs_parts(cert_der)
    _tag, start, end = _der(validity, 0, 0x30)
    not_before, pos = _der_time(validity, start)
    not_after, pos = _der_time(validity, pos)
    if pos != end:
        raise ValueError("more than two times in a certificate's validity")
    return not_before, not_after


def _ca_limits(cert_der):
    """ValueError unless a certificate is a CA as each one of the fleet is made (CLOUD_CA_LIMITS): its basicConstraints
    and its keyUsage are ours to the byte, critical, and there once."""
    _tag, outer, _end = _der(cert_der, 0, 0x30)
    _tag, pos, tbs_end = _der(cert_der, outer, 0x30)
    found = {name: [] for name in CLOUD_CA_LIMITS}
    while pos < tbs_end:
        tag, start, pos = _der(cert_der, pos)
        if tag != 0xA3:                             # [3] extensions
            continue
        _tag, one, end = _der(cert_der, start, 0x30)
        while one < end:
            _tag, oid, one_end = _der(cert_der, one, 0x30)
            for name, whole in CLOUD_CA_LIMITS.items():
                if cert_der[oid:_der(cert_der, oid, 0x06)[2]] == whole[2:7]:
                    found[name].append(cert_der[one:one_end])
            one = one_end
    for name, whole in CLOUD_CA_LIMITS.items():
        if found[name] != [whole]:
            raise ValueError(f"its {name} is not the one that a CA of this fleet has")


def _pem(text, label, most=CLOUD_FILE_MOST):
    """The DER bytes of a text that is exactly one PEM block of this label, with nothing else in it but blank space."""
    if not isinstance(text, str) or not text.isascii() or len(text) > most:
        raise ValueError(f"not one {label} in PEM")
    found = re.fullmatch(r"\s*-----BEGIN %s-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END %s-----\s*" % (label, label), text)
    if not found:
        raise ValueError(f"not one {label} in PEM")
    return base64.b64decode("".join(found.group(1).split()), validate=True)


def _pem_text(der, label):
    """DER bytes as one PEM block, in lines of 64 characters."""
    body = base64.b64encode(der).decode("ascii")
    return (f"-----BEGIN {label}-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
            + f"\n-----END {label}-----\n")


def p256_spki(spki):
    """A DER SubjectPublicKeyInfo that is one P-256 key as an uncompressed point of the curve (the rule of
    cloud_hub.verify_csr_p256_spki and of the platform for a CSR); ValueError for any other key."""
    head = len(P256_HEAD)
    if len(spki) != head + 65 or not spki.startswith(P256_HEAD) or spki[head] != 4:
        raise ValueError("not a P-256 public key")
    if not vault.on_curve((int.from_bytes(spki[head + 1:head + 33], "big"),
                           int.from_bytes(spki[head + 33:head + 65], "big"))):
        raise ValueError("a P-256 key that is not a point of the curve")
    return spki


def csr_spki(csr_der):
    """The DER SubjectPublicKeyInfo of a PKCS#10 request: the bytes whose SHA-256 the owner's create statement names
    (csr_sha256, CONTRACTS.md). ValueError unless it is one P-256 key (p256_spki)."""
    _tag, outer, end = _der(csr_der, 0, 0x30)
    if end != len(csr_der):
        raise ValueError("bytes after the CSR")
    _tag, info, info_end = _der(csr_der, outer, 0x30)
    pos = _der(csr_der, info, 0x02)[2]              # version
    pos = _der(csr_der, pos, 0x30)[2]               # subject
    spki_end = _der(csr_der, pos, 0x30)[2]          # subjectPKInfo
    if spki_end > info_end:
        raise ValueError("a CSR's key runs past its request info")
    return p256_spki(csr_der[pos:spki_end])


def cloud_csr(csr_pem, openssl):
    """(DER, the SHA-256 of its SubjectPublicKeyInfo) of a device's CSR, after its own checks: one PEM block of at most
    16 KiB, a P-256 key, and its signature by that key (`openssl req -verify`, read as cloud_hub._verify_csr_pop reads
    it). Stop for anything else."""
    try:
        der = _pem(csr_pem, "CERTIFICATE REQUEST", CLOUD_CSR_MOST)
        spki = csr_spki(der)
    except (ValueError, TypeError):
        raise Stop("the CSR is not one PEM certificate request of a P-256 key.") from None
    with tempfile.TemporaryDirectory(prefix="founderizer-cloud-csr-") as work:
        path = os.path.join(work, "device.csr")
        with open(path, "w", encoding="ascii") as f:
            f.write(_pem_text(der, "CERTIFICATE REQUEST"))
        try:
            done = subprocess.run([openssl, "req", "-in", path, "-verify", "-noout"], capture_output=True, timeout=30,
                                  stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            raise Stop(f"openssl req could not run: {e}") from None
    said = (done.stdout + b"\n" + done.stderr).decode("utf-8", "replace").lower()
    if done.returncode != 0 or "verify ok" not in said or any(w in said for w in ("does not match", "did not match",
                                                                                 "failure")):
        raise Stop("the CSR's own signature does not verify: the key in it did not sign it.")
    return der, hashlib.sha256(spki).hexdigest()


def _once(pairs):
    """json.loads' object_pairs_hook that refuses a key that comes twice."""
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("a key twice")
    return dict(pairs)


def cloud_statement(text, fleet):
    """The owner's create statement as a dict (CONTRACTS.md, "The owner's statements"): the canonical text
    (vault.canonical, the bytes that the owner's app signs) of exactly its eight keys, with v 1, its kind, this
    fleet, two SHA-256 values in lowercase hex, a region and a size, and an `at` in whole seconds between 2020 and
    2100. Stop for anything else."""
    try:
        statement = json.loads(text, object_pairs_hook=_once) if isinstance(text, str) and len(text) <= 4096 else None
    except (ValueError, RecursionError):
        statement = None
    if not isinstance(statement, dict) or set(statement) != CLOUD_CREATE_KEYS or vault.canonical(statement) != text:
        raise Stop("the owner's create statement is not the canonical text of its eight keys.")
    if type(statement["v"]) is not int or statement["v"] != 1 or statement["kind"] != "cloud-create" \
            or statement["fleet"] != fleet:
        raise Stop("the owner's create statement is not a cloud-create statement of version 1 for this fleet.")
    if not all(isinstance(statement[k], str) and CLOUD_HEX64.fullmatch(statement[k])
               for k in ("csr_sha256", "owner_key_sha256")):
        raise Stop("the owner's create statement names no SHA-256 in lowercase hex for csr_sha256 or owner_key_sha256.")
    if not all(isinstance(statement[k], str) and CLOUD_SLUG.fullmatch(statement[k]) for k in ("region", "size")):
        raise Stop("the owner's create statement names no region or no size of the platform.")
    if type(statement["at"]) is not int or not CLOUD_TIMES[0] <= statement["at"] <= CLOUD_TIMES[1]:
        raise Stop("the owner's create statement's time is no whole number of seconds between 2020 and 2100.")
    return statement


def cloud_signed(text, signature, owner_key):
    """Stop unless the owner's P-256 key signed exactly these bytes, by the central vault's own two checks
    (vault.owner_signed_twice): its ECDSA, and this machine's OpenSSL."""
    said = vault.owner_signed_twice({"owner_keys": [owner_key]}, text, signature)
    if said is None:
        raise Stop("this machine's OpenSSL could not be asked about the owner's signature: run this again.")
    if said is not True:
        raise Stop("the owner's key did not sign the create statement, so nothing was made.")


def cloud_name(value, what="hub_hostname"):
    """A full DNS name in lowercase, as the gate takes one for --name."""
    if not isinstance(value, str) or len(value) > 253 or "." not in value or not hub.HOST_NAME.fullmatch(value):
        raise Stop(f"{what} is not a full DNS name in lowercase: {value!r}.")
    return value


def cloud_range(cidr):
    """The fleet's private range: an IPv4 range of RFC 1918 from /16 to /28, in its one written form."""
    try:
        net = ipaddress.IPv4Network(cidr) if isinstance(cidr, str) else None
    except ValueError:
        net = None
    if net is None or str(net) != cidr or not 16 <= net.prefixlen <= 28 \
            or not any(net.subnet_of(one) for one in CLOUD_RFC1918):
        raise Stop(f"the fleet's private range is an IPv4 range of RFC 1918 from /16 to /28, not {cidr!r}.")
    return net


def cloud_private_ip(address, cidr=None):
    """A private address in its one dotted form: of RFC 1918, and a host of `cidr` when it is given."""
    try:
        ip = ipaddress.IPv4Address(address) if isinstance(address, str) else None
    except ValueError:
        ip = None
    net = cloud_range(cidr) if cidr is not None else None
    if ip is None or str(ip) != address or not any(ip in one for one in CLOUD_RFC1918) \
            or (net is not None and (ip not in net or ip in (net.network_address, net.broadcast_address))):
        raise Stop(f"{address!r} is not a private address in its one dotted form"
                   + (f" of a host in {cidr}." if cidr else "."))
    return address


def cloud_callback_url(url):
    """https://<a full DNS name>/<a path>, with no port, no user, no query and no fragment: the one place that the
    callback token goes to."""
    try:
        parts = urllib.parse.urlsplit(url) if isinstance(url, str) and url.isascii() and len(url) <= 2048 else None
    except ValueError:
        parts = None
    if parts is None or parts.scheme != "https" or parts.query or parts.fragment or "?" in url or "#" in url \
            or parts.netloc != parts.hostname or not CLOUD_URL_PATH.fullmatch(parts.path or ""):
        raise Stop("callback_url is https://<the platform's name>/<a path>, with no port, user, query or fragment.")
    cloud_name(parts.hostname, "callback_url's host")
    return url


def cloud_payload(raw):
    """The first boot's user data (first-boot.json), checked whole before anything is made: cloud_control's keys
    (C3's userdata.ts writes the same), each once and no other, v 1, the fleet's id, the hub's name, the private
    range and the hub's address in it, the owner's create statement for this fleet (cloud_statement), the signature's
    and the owner key's form, the CSR's text, the callback's address, and its token while the platform has not taken
    the certificates (the first boot takes the token out after that). The values in one form; Stop otherwise."""
    try:
        values = json.loads(raw, object_pairs_hook=_once)
    except (ValueError, RecursionError):
        values = None
    if not isinstance(values, dict):
        raise Stop("the first boot's file is not one JSON object.")
    unknown = sorted(set(values) - CLOUD_PAYLOAD_KEYS)
    if unknown:
        raise Stop(f"the first boot's file has a key that the first boot does not know: {unknown[0]!r}.")
    missing = sorted(CLOUD_PAYLOAD_KEYS - {"callback_token"} - set(values))
    if missing:
        raise Stop(f"the first boot's file has no {', '.join(missing)}.")
    if type(values["v"]) is not int or values["v"] != 1:
        raise Stop("the first boot's file is not of version 1.")
    fleet = values["fleet_id"]
    if not isinstance(fleet, str) or not FLEET_ID.fullmatch(fleet):
        raise Stop("the first boot's fleet_id is not 16 lowercase hex characters.")
    cloud_range(values["private_cidr"])
    cloud_private_ip(values["hub_private_ip"], values["private_cidr"])
    try:
        vault.owner_key(values["owner_p256_pub"])
    except (ValueError, TypeError):
        raise Stop("the first boot's owner key is not the base64 of a 65-byte P-256 point of the curve.") from None
    if not isinstance(values["create_signature"], str) or not values["create_signature"]:
        raise Stop("the first boot's file has no signature of the create statement.")
    token = values.get("callback_token")
    if token is not None and (not isinstance(token, str) or not CLOUD_TOKEN.fullmatch(token)):
        raise Stop("the first boot's callback token is not 32 to 128 URL-safe characters.")
    if not isinstance(values["first_owner_csr_pem"], str):
        raise Stop("the first boot's file has no CSR of the first owner device.")
    return {"fleet_id": fleet, "hub_hostname": cloud_name(values["hub_hostname"]),
            "private_cidr": values["private_cidr"], "hub_private_ip": values["hub_private_ip"],
            "statement_text": values["create_statement"],
            "statement": cloud_statement(values["create_statement"], fleet),
            "signature": values["create_signature"], "owner_p256_pub": values["owner_p256_pub"],
            "csr_pem": values["first_owner_csr_pem"], "callback_url": cloud_callback_url(values["callback_url"]),
            "callback_token": token}


def cloud_clock(at, *, synced=None, run=None, now=time.time, clock=time.monotonic, sleep=time.sleep,
                wait=CLOUD_CLOCK_WAIT):
    """The clock before the Hub CA (C-S4): the CA's certificates start at this clock's time, and the central vault
    refuses a launch statement that is more than 300 seconds ahead of it. So the first boot waits up to `wait` seconds
    for network time (timedatectl's NTPSynchronized); when that does not come, it goes on only with a clock in the
    window of the owner's statement: not behind it by more than CLOUD_CLOCK_SLACK seconds, and not ahead of it by more
    than CLOUD_CLOCK_AHEAD (C2a-S2), so a clock hours or years ahead never makes the 10-year CA. Returns how the clock
    was taken; Stop when neither holds, before any certificate, and a run again waits again."""
    run = run or _shell
    synced = synced or (lambda: run("timedatectl show -p NTPSynchronized --value", timeout=10)[1].strip() == "yes")
    start = clock()
    while True:
        if synced():
            return "it follows network time"
        if clock() - start >= wait:
            break
        sleep(2)
    if at - CLOUD_CLOCK_SLACK <= now() <= at + CLOUD_CLOCK_AHEAD:
        return f"no network time after {wait} seconds, and it is in the window of the owner's statement"
    side = "behind" if now() < at - CLOUD_CLOCK_SLACK else "ahead of"
    raise Stop(f"this server's clock is {side} the owner's statement by more than its window ({CLOUD_CLOCK_SLACK} "
               f"seconds behind to {CLOUD_CLOCK_AHEAD} ahead), and network time did not come in {wait} seconds: no "
               f"certificate is made with it. Run this again.")


def cloud_put(path, text, mode, owner=None, dir_fd=None):
    """The whole file at once, as root, also in a folder that the hub's user can write (C2a-S1): a new file beside it
    that this call alone made (O_CREAT, O_EXCL and O_NOFOLLOW), its mode and owner ((uid, gid)) set on its open
    descriptor, never by its name, and then renamed over the file. A link that the hub's user puts at the new name
    gets no mode and no owner of root's: at most it is renamed, a change that this user could make in its own folder
    anyway. With dir_fd, `path` is a name in the folder of that descriptor (N6): the file is made and renamed in that
    folder, and never through a path whose folders the hub's user can move."""
    if dir_fd is None:
        folder, name = os.path.split(path)
        temp = os.path.join(folder, f".{name}.{secrets.token_hex(8)}")
    elif "/" in path or path in ("", ".", ".."):
        raise ValueError(f"{path!r} is not one name in a folder")
    else:
        temp = f".{path}.{secrets.token_hex(8)}"
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
            if owner is not None:
                os.fchown(fd, owner[0], owner[1])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp, dir_fd=dir_fd)
        raise
    cloud_fsync_dir(os.path.dirname(path) or "." if dir_fd is None else None, dir_fd)


def cloud_fsync_dir(folder=None, dir_fd=None):
    """The folder's own entries on disk (fsync of the folder), after a rename in it: a rename that is not on disk can
    be lost by a crash after its caller said that it was done, and an old file is back (Hugo 2). With dir_fd, that
    folder's descriptor; else the folder, opened with no link followed."""
    if dir_fd is not None:
        os.fsync(dir_fd)
        return
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# The descriptor of CLOUD_SETUP_LOCK while this process holds it (cloud_setup_lock), for root's maintenance to give to
# its gate step (cloud_gate_from_clone, N2)
_CLOUD_SETUP_HELD = None


@contextlib.contextmanager
def cloud_setup_lock(root, owner, what, fd=None, wait=0, clock=time.monotonic, sleep=time.sleep):
    """One root step of a cloud hub at a time (C2a-M2, LOW 10): a first boot, a reclaim and root's maintenance each
    hold the flock of CLOUD_SETUP_LOCK, in root's own folder of /run (700), which the hub's user cannot open. A step
    that finds it held changes nothing and says so: the step that holds it finishes the work.

    `wait`: seconds that the step tries the lock again, every CLOUD_SETUP_PAUSE seconds, before it stops. The first
    boot waits (C2c-S2): root's maintenance can hold the lock when hub.sh --cloud runs it again after a stop, and a
    first boot that stopped at once costs the hub a failed pass.

    `fd`: the lock's descriptor that root's maintenance holds and gave to its gate step, a program of its own (N2,
    cloud_gate_from_clone). The step takes the lock through it: a flock is the open file's, so that take succeeds while
    the maintenance holds it, and no first boot or reclaim can run between the two. A descriptor of another file
    stops the step."""
    global _CLOUD_SETUP_HELD
    _folder(root + CLOUD_ROOT_RUN, 0o700, owner)
    if fd is None:
        held = mine = os.open(root + CLOUD_SETUP_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    else:
        try:
            same = os.path.samestat(os.fstat(fd), os.lstat(root + CLOUD_SETUP_LOCK))
        except OSError:
            same = False
        if not same:
            raise Stop(f"the descriptor {fd} is not the lock of this cloud hub's root steps, so {what} changed "
                       f"nothing.")
        held, mine = fd, None
    before = _CLOUD_SETUP_HELD
    try:
        end = clock() + wait
        while True:
            try:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= end:
                    raise Stop(f"another first boot, reclaim or maintenance of this cloud hub runs now"
                               f"{f' and held the lock for more than {wait} seconds' if wait else ''}, so {what} "
                               f"changed nothing. Run it again when that one has ended.") from None
                sleep(CLOUD_SETUP_PAUSE)
        _CLOUD_SETUP_HELD = held
        yield
    finally:
        _CLOUD_SETUP_HELD = before
        if mine is not None:
            os.close(mine)


@contextlib.contextmanager
def cloud_revoked_lock(path, owner=None, wait=CLOUD_LOCK_WAIT, clock=time.monotonic, sleep=time.sleep):
    """revoked.txt's shared lock (C2a-M2): an exclusive flock of CLOUD_REVOKED_LOCK around each read and write of
    revoked.txt, by root here and by the hub's writer (hub.py), so neither writes over the other's digests. The file
    is in the hub's user's folder, so it is opened with no link followed and must be a plain file with one name; root
    makes it as the hub's user's (`owner`, mode 660). Root waits `wait` seconds at most: a process of the hub's user
    that holds it for ever stops the step, which changed nothing."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o660)
    except OSError as e:
        raise Stop(f"the lock of revoked.txt ({path}) cannot be opened: {e}. Nothing was revoked.") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Stop(f"{path} is not a plain file of its own, so nothing was revoked.")
        if owner is not None and info.st_uid == 0 and (info.st_uid, info.st_gid) != tuple(owner):
            os.fchown(fd, owner[0], owner[1])           # made by this call: it is the hub's user's lock as well
            os.fchmod(fd, 0o660)
        end = clock() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= end:
                    raise Stop(f"another process holds the lock of revoked.txt ({path}) for more than {wait} "
                               f"seconds, so nothing was revoked. Run this again.") from None
                sleep(0.5)
        yield
    finally:
        os.close(fd)


def cloud_hold_until(root=""):
    """The end of the first hour's restart hold in Unix seconds, or None when there is no mark of one."""
    try:
        text = cloud_read(root + CLOUD_NO_REBOOT, 64).decode("ascii").strip()
    except (OSError, UnicodeError):
        return None
    return int(text) if re.fullmatch(r"[0-9]{1,12}", text) else None


def cloud_reboot_hold(root="", now=time.time, hold=CLOUD_HOLD, owner=None):
    """No restart of the hub after its updates in its first hour (C-S3): a restart closes each launch window that the
    owner's app opened for new servers. The mark (CLOUD_NO_REBOOT, in root's own folder of /run, 600: the hub's
    user can neither end the hold nor make it last) holds the hour's end, at most `hold` seconds from now (C2a-S8),
    and the apt file sets unattended-upgrades' own restart off, after every other file of apt (99), until root's
    maintenance or the daily certificate timer removes it (cloud_reboot_release). Only a first boot whose platform
    has not taken the certificates yet arms it. Returns the hold's end."""
    until = int(now()) + hold
    _folder(root + CLOUD_ROOT_RUN, 0o700, owner)
    cloud_put(root + CLOUD_NO_REBOOT, f"{until}\n", 0o600, owner)
    os.makedirs(os.path.dirname(root + CLOUD_REBOOT_HOLD), exist_ok=True)      # apt's, on each server
    cloud_put(root + CLOUD_REBOOT_HOLD, CLOUD_HOLD_TEXT, 0o644, owner)
    return until


def cloud_reboot_release(root="", now=time.time, hold=CLOUD_HOLD):
    """Root's maintenance (maintain_machine) and the daily certificate timer (cloud-renew-cert): the hold's apt file
    and its mark go once its hour has passed, once the mark is gone (/run is empty after a restart, so the hold has
    ended), and for a mark that is not one (more than `hold` seconds ahead). None when there is no hold here or it
    still holds."""
    until = cloud_hold_until(root)
    held = until is not None and now() < until <= now() + hold
    if held:
        return None
    if until is not None or os.path.lexists(root + CLOUD_NO_REBOOT):
        with contextlib.suppress(FileNotFoundError):
            os.remove(root + CLOUD_NO_REBOOT)
    if not os.path.lexists(root + CLOUD_REBOOT_HOLD):
        return None
    os.remove(root + CLOUD_REBOOT_HOLD)
    return "the hub restarts after its updates again, as its system's settings say: its first hour has passed"


def cloud_user_script(hub_user):
    """The gate's group and user (a system user with no login, no shell and no home, as the connect gate's), and the
    hub's own user where it is not there yet, as hub.sh makes it: a locked password, no sudo, and its services after
    logout. Each line is safe to run again."""
    return ("getent group %(g)s >/dev/null 2>&1 || groupadd --system %(g)s\n"
            "id -u %(g)s >/dev/null 2>&1 || useradd --system --gid %(g)s --no-create-home --home-dir /nonexistent "
            "--shell /usr/sbin/nologin %(g)s\n"
            "id -u %(h)s >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --user-group %(h)s\n"
            "passwd -l %(h)s >/dev/null\n"
            "chmod 700 \"$(getent passwd %(h)s | cut -d: -f6)\"\n"
            "for g in sudo admin wheel; do gpasswd -d %(h)s \"$g\" >/dev/null 2>&1 || true; done\n"
            "loginctl enable-linger %(h)s\n") % {"g": CLOUD_GATE_USER, "h": shlex.quote(hub_user)}


def _folder(path, mode, owner=None):
    """A folder at path that is a folder itself (never a link), with this mode and owner ((uid, gid)), each set on
    the folder's own descriptor (C2a-S1): a link that the hub's user puts in its place between a read and a change
    never leads root's change to another folder."""
    os.close(_folder_fd(path, mode, owner))


def _folder_fd(path, mode, owner=None):
    """_folder, and the folder's open descriptor, for the caller to close: each later step in it goes through that
    descriptor (N6), so a folder that the hub's user puts at the path afterwards gets none of them."""
    with contextlib.suppress(FileExistsError):      # a file or a link there: the open below refuses it
        os.makedirs(path, mode=mode, exist_ok=True)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise Stop(f"{path} is not a folder.") from None
    try:
        if owner is not None:
            os.fchown(fd, owner[0], owner[1])
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def render_cloud_tmpfiles(hub_user="fleet", group=CLOUD_GATE_USER):
    """systemd-tmpfiles' line of the hub's socket folder, made at each start of the server: the hub's user makes
    hub.sock in it, and the gate's group may only reach it; the setgid bit gives the socket that group."""
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", hub_user) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", group):
        raise Stop(f"{hub_user!r} or {group!r} is no name of an OS user.")
    return ("# Founderizer Cloud (hubsetup.py cloud-first-boot): the folder of the hub's socket\n"
            f"d {CLOUD_RUN} 2750 {hub_user} {group} -\n")


def render_cloud_gate_unit(*, hostname, cert_path, key_path, ca_path, revoked_path, listen_ip, port=CLOUD_PORT,
                           socket_path=CLOUD_SOCKET, gate_script=CLOUD_GATE_PROGRAM, user=CLOUD_GATE_USER,
                           group=CLOUD_GATE_USER):
    """The gate's service (C-M7), on the connect gate's pattern: its own user, never root; `python3 -I` on a program
    of root's; the one right to listen on port 443 (AmbientCapabilities, which a user that is not root needs, and the
    same in CapabilityBoundingSet, which only limits); the whole system read-only, no home and no devices; the system
    calls of a service alone, of this machine's own architecture, and no memory that is both written and run (C2a
    LOW 4); and every value as its own flag, with no file of settings (C-S14). The socket's folder and revoked.txt are
    under /run and /var/lib, because ProtectHome=yes hides /home from it."""
    cloud_name(hostname)
    for path in (cert_path, key_path, ca_path, revoked_path, socket_path, gate_script):
        if not isinstance(path, str) or not CLOUD_FILE_PATH.fullmatch(path) or "/../" in path + "/":
            raise Stop(f"{path!r} is not a plain absolute path for the gate's service.")
    try:
        ip = ipaddress.ip_address(listen_ip)
    except ValueError:
        raise Stop(f"the gate's address {listen_ip!r} is not an IP address.") from None
    if str(ip) != listen_ip or isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise Stop(f"the gate listens on one IP address in its one form and one port, not {listen_ip!r}:{port!r}.")
    if not all(isinstance(n, str) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", n) and n != "root"
               for n in (user, group)):
        raise Stop("the gate runs as a user of its own, never as root.")
    return f"""[Unit]
Description=Founderizer Cloud gate (TLS 1.3 with client certificates, to the hub's own socket)
After=network-online.target
Wants=network-online.target

[Service]
User={user}
Group={group}
ExecStart=/usr/bin/python3 -I {gate_script} --name {hostname} --cert {cert_path} --key {key_path} --ca {ca_path} \
--revoked {revoked_path} --listen {listen_ip} --port {port} --socket {socket_path}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictSUIDSGID=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ReadOnlyPaths={CLOUD_ETC} {CLOUD_STATE} {CLOUD_GATE_LIB}
LimitCORE=0
ProtectProc=invisible
ProcSubset=pid
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"""


def render_cloud_cert_renew_units(kit=ROOT_KIT):
    """(service, timer) of the server certificate's renewal (C-M10): once a day, as root, `cloud-renew-cert` from
    root's own clone, which renews at two thirds of the certificate's life and starts the gate again, and ends the
    first hour's restart hold (C2a-S8)."""
    cloud_kit_path(kit)
    service = f"""[Unit]
Description=Founderizer Cloud: renew the gate's server certificate at two thirds of its life
ConditionPathExists={CLOUD_HUB}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {kit}/hubsetup.py cloud-renew-cert
"""
    timer = """[Unit]
Description=Founderizer Cloud: renew the gate's server certificate, once a day

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


def render_cloud_maintain_units(kit=ROOT_KIT):
    """(service, timer) of root's maintenance of a cloud hub (C2a-M5, C-M9): a cloud hub has no door, so ops-root's
    timer never runs maintain_machine there. Every 15 minutes, as root, `cloud-maintain` from root's own clone:
    root's clone takes the hub's signed release, then the central vault, the gate (maintain_cloud_gate) and the end of
    the first hour's restart hold, as on every hub (maintain_machine)."""
    cloud_kit_path(kit)
    service = f"""[Unit]
Description=Founderizer Cloud: root's maintenance of the hub (its signed release, the central vault and the gate)
ConditionPathExists={CLOUD_HUB}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {kit}/hubsetup.py cloud-maintain
# above the central vault's two root steps of 15 minutes each (maintain_central_vault), as ops-root's timer
TimeoutStartSec=40min
"""
    timer = """[Unit]
Description=Founderizer Cloud: root's maintenance of the hub, every 15 minutes

[Timer]
OnBootSec=5min
OnUnitInactiveSec=15min

[Install]
WantedBy=timers.target
"""
    return service, timer


def cloud_kit_path(kit):
    """A clone's folder as a unit's line names it: a plain absolute path (CLOUD_FILE_PATH), never a word more."""
    if not isinstance(kit, str) or not CLOUD_FILE_PATH.fullmatch(kit) or "/../" in kit + "/" or "/./" in kit + "/":
        raise Stop(f"{kit!r} is not a plain absolute path of a clone of root's.")
    return kit


def cloud_own_tree(kit, alone=None):
    """Stop unless the tree that this program runs from is root's alone (roots_alone) and a plain path (C2a-S3): a
    cloud hub's root steps install vault.py and cloud_gate.py from it and import hub.py from it, so a tree that
    another user can change would give that user root. Asked before anything is read from it."""
    cloud_kit_path(kit)
    if not (alone or roots_alone)(kit):
        raise Stop(f"this program's tree {kit} is not root's alone (each file and each folder above it root's, with no "
                   f"write for anyone else and no link), so no root step runs from it.")
    return kit


def cloud_root_kit(kit, root_kit=ROOT_KIT, *, git=None, own=None, alone=None):
    """Root's own clone (ROOT_KIT) on a cloud hub (C2a-M5): its gate program, its renewal timer, its maintenance
    timer and the central vault's program come from there, and root's maintenance moves it to each signed release
    (maintain_central_vault, kit-clone). The first boot runs from the provisioner's clone of a signed release, so it
    makes root's clone from its own tree at that tree's commit (kit_first), with nothing from the network. A clone that
    is there stays, when it is root's alone. Returns "there" or "made"; Stop for a clone that is not root's alone."""
    alone = alone or roots_alone
    cloud_kit_path(root_kit)
    if os.path.realpath(kit) == os.path.realpath(root_kit) or os.path.lexists(root_kit):
        if not (_is_folder(os.path.join(root_kit, ".git")) and alone(root_kit)):
            raise Stop(f"root's own clone {root_kit} is not a clone that root alone can write: remove it, and run this "
                       f"again.")
        return "there"
    git = git or git_root
    commit = installer_commit(os.path.realpath(kit), git, alone)
    if not commit:
        raise Stop(f"this program's tree {kit} gives no clone of root's: it must be a git checkout with a commit that "
                   f"root alone can write.")
    kit_first(root_kit, os.path.realpath(kit), commit, releases.DEFAULT_UPSTREAM, git, own or give_to_root)
    return "made"


def cloud_ca(ca_dir, owner=None, openssl=None, *, stem="hub-ca", cn=CLOUD_CA_NAME):
    """The fleet's Hub CA in ca_dir, made once as cloud_hub.init_ca makes it: a P-256 key, CN founderizer-hub-ca,
    CA:TRUE with pathlen:0 and keyCertSign and cRLSign, 3650 days; hub-ca.key 600 and hub-ca.crt 644 in a folder of
    700, under init_ca's own lock. Then all of it is the hub's user's (owner: (uid, gid)), whose hub issues each
    device's certificate with it. A folder with both files is kept once the pair is checked (_cloud_ca_pair): a restore
    can put another CA's file there, or a key that others can read. A folder with only one of them stops, as init_ca
    stops: a new CA would leave every certificate of the fleet without its CA. Returns "made" or "there".

    The folder is the hub's user's, in a folder of that user, so each step in it goes through the folder's own
    descriptor (N6): the lock is opened, the files are found, made and renamed, and each owner and mode are set on the
    file's or the folder's own descriptor, never by a path that this user could move between two steps; a CA file that
    is no plain file of one name stops the step.

    `stem` and `cn`: the names of the two files and the CA's CN, for the worker CA (cloud_worker_ca), which is made by
    the same steps."""
    return _cloud_ca(ca_dir, owner, openssl, stem, cn)[0]


def _cloud_ca(ca_dir, owner, openssl, stem, cn, gate_copy=None):
    """cloud_ca, and the DER of the certificate that it checked: the gate gets these bytes, never a second read of a
    file that the hub's user can change.

    `gate_copy`: the path of the gate's copy of the certificate. While the gate has none, no certificate of this CA is
    out, so a key alone (a stop between the two files) gets its certificate, made again from that key ("repaired").
    Once the gate has one, a CA that lost a file, or both, is never made again: the step stops and says what to put
    back."""
    folder = _folder_fd(ca_dir, 0o700)
    try:
        try:
            lock = os.open(".ca-init.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600,
                           dir_fd=folder)
        except OSError as e:
            raise Stop(f"the CA's lock in {ca_dir} cannot be opened ({e.strerror}), so no CA is made.") from None
        try:
            return _cloud_ca_locked(ca_dir, folder, lock, f"{stem}.key", f"{stem}.crt", owner,
                                    openssl or cloud_openssl(), cn, gate_copy)
        finally:
            os.close(lock)
    finally:
        os.close(folder)


def _cloud_there(name, folder):
    """True when the folder of this descriptor holds something at that name, a link too."""
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _cloud_ca_file(name, folder, mode):
    """The open descriptor of one CA file in the folder of this descriptor, for the caller to close (N6): no link is
    followed, and a file that is not plain or has a second name (a hard link to a file of root's) stops. Its mode is
    set here, before anybody reads it: a restore can leave the key open to others."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except OSError as e:
        raise Stop(f"the CA's {name} cannot be opened ({e.strerror}).") from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        raise Stop(f"the CA's {name} is not a plain file of its own, so this CA is not used.")
    os.fchmod(fd, mode)
    return fd


def _cloud_ca_key(ca_dir, key, key_pem, openssl):
    """The DER SubjectPublicKeyInfo of a CA's key, once it is a P-256 key that can sign. OpenSSL checks the private
    number itself (`pkey -check`), because a key's file carries its public half beside it, which alone proves nothing.
    Stop for any other key; it goes to OpenSSL on its standard input."""
    try:
        checked = _ssl(openssl, "pkey", "-check", "-noout", "-passin", "pass:", data=key_pem)
        public = p256_spki(_ssl(openssl, "pkey", "-pubout", "-outform", "DER", "-passin", "pass:", data=key_pem))
        if b"Key is valid" not in checked:
            raise ValueError("OpenSSL does not call it valid")
    except (Stop, ValueError) as e:
        raise Stop(f"the CA's {key} in {ca_dir} is no P-256 key that can sign ({e}), so this CA is not "
                   f"used.") from None
    return public


def _cloud_ca_pair(ca_dir, key, crt, key_pem, crt_pem, openssl, cn):
    """The DER of a CA's certificate, once the pair is this CA: the certificate has the CN `cn` and the limits of a CA
    of the fleet (_ca_limits), this is its time by this server's clock, and the key's file holds its key, a P-256 key
    that can sign (_cloud_ca_key). Stop for any other pair."""
    try:
        der = _pem(crt_pem.decode("ascii"), "CERTIFICATE")
        name, public, (first, last) = _cert_cn(der), _tbs_parts(der)[1], cert_validity(der)
        _ca_limits(der)
    except (ValueError, UnicodeError) as e:
        raise Stop(f"the CA's {crt} in {ca_dir} is no certificate of a CA of this fleet ({e}), so it is not "
                   f"used.") from None
    if name != cn:
        raise Stop(f"the CA's {crt} in {ca_dir} has the name {name!r} and not {cn}, so it is not used.")
    now = int(time.time())
    if not first <= now <= last:
        said = [time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(when)) for when in (first, last, now)]
        raise Stop(f"the CA's {crt} in {ca_dir} is good from {said[0]} to {said[1]}, and this server's clock says "
                   f"{said[2]}, so it is not used.")
    if _cloud_ca_key(ca_dir, key, key_pem, openssl) != public:
        raise Stop(f"the CA's {key} in {ca_dir} is not the key of {crt}, so this CA is not used.")
    return der


def _cloud_ca_locked(ca_dir, folder, lock, key, crt, owner, openssl, cn, gate_copy):
    """_cloud_ca with the CA folder's descriptor `folder` and its lock's open descriptor `lock`."""
    if not stat.S_ISREG(os.fstat(lock).st_mode) or os.fstat(lock).st_nlink != 1:
        raise Stop(f"the CA's lock in {ca_dir} is not a plain file of its own, so no CA is made.")
    end = time.monotonic() + CLOUD_LOCK_WAIT     # the hub's user can hold it for ever (C2a LOW 10)
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= end:
                raise Stop(f"another process holds the CA's lock in {ca_dir} for more than "
                           f"{CLOUD_LOCK_WAIT} seconds. Run this again.") from None
            time.sleep(0.5)
    has_key, has_crt = _cloud_there(key, folder), _cloud_there(crt, folder)
    known = gate_copy is not None and os.path.lexists(gate_copy)
    if known and not has_crt:
        raise Stop(f"the gate has this CA's certificate ({gate_copy}), and the CA's folder {ca_dir} has no {crt}, so no "
                   f"CA is made again: a new CA would leave every certificate of the one before without its CA. Put "
                   + (f"the gate's copy back as {crt}" if has_key else f"{key} and {crt} back from a backup of this hub")
                   + ", and run this again.")
    if has_key != has_crt and (has_crt or gate_copy is None):
        raise Stop(f"the CA's folder {ca_dir} holds only one of {key} and {crt}, so no CA is made again: a new CA "
                   f"would leave every certificate of the one before without its CA. Put the other file back from a "
                   f"backup of this hub, and run this again.")
    state = "there" if has_crt else "repaired" if has_key else "made"
    if state != "there":
        # made in a folder of root's own, and only then written into the hub's user's folder (cloud_put)
        with tempfile.TemporaryDirectory(prefix="founderizer-cloud-ca-") as work:
            conf, new_key, new_crt = (os.path.join(work, n) for n in ("ca.cnf", key, crt))
            with open(conf, "w", encoding="ascii") as f:
                f.write(f"[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
                        f"[dn]\nCN = {cn}\n"
                        f"[ext]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
                        f"keyUsage = critical,keyCertSign,cRLSign\n")
            if state == "made":
                _ssl(openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", new_key)
            else:
                there = _cloud_ca_bytes(key, folder, 0o600)
                _cloud_ca_key(ca_dir, key, there, openssl)      # before root signs with it
                put_file(new_key, there, 0o600)
            _ssl(openssl, "req", "-x509", "-new", "-key", new_key, "-passin", "pass:", "-sha256", "-days",
                 str(CLOUD_CA_DAYS), "-config", conf, "-out", new_crt)
            pair = [pathlib.Path(path).read_bytes() for path in (new_key, new_crt)]
            _cloud_ca_pair(ca_dir, key, crt, *pair, openssl, cn)
            # the key first, then the certificate, under the lock: a stop between them leaves the key alone, which the
            # next run finishes
            if state == "made":
                cloud_put(key, pair[0], 0o600, owner, dir_fd=folder)
            cloud_put(crt, pair[1], 0o644, owner, dir_fd=folder)
    files = []
    try:
        for name, mode in ((key, 0o600), (crt, 0o644)):
            files.append(_cloud_ca_file(name, folder, mode))
        der = _cloud_ca_pair(ca_dir, key, crt, *(os.pread(fd, CLOUD_FILE_MOST + 1, 0) for fd in files), openssl, cn)
        if owner is not None:
            for fd in files:
                os.fchown(fd, owner[0], owner[1])
    finally:
        for fd in files:
            os.close(fd)
    if owner is not None:
        os.fchown(lock, owner[0], owner[1])
        os.fchown(folder, owner[0], owner[1])
    os.fchmod(folder, 0o700)
    return state, der


def _cloud_ca_bytes(name, folder, mode):
    """The bytes of one CA file (_cloud_ca_file)."""
    fd = _cloud_ca_file(name, folder, mode)
    try:
        return os.pread(fd, CLOUD_FILE_MOST + 1, 0)
    finally:
        os.close(fd)


def cloud_worker_ca(root, owner=None, root_owner=None, openssl=None):
    """The fleet's worker CA (CLOUD_WORKER_CA), made once by cloud_ca's own steps, and its public certificate for the
    gate (CLOUD_GATE_WORKER_CA). Root alone makes it: the hub signs with it and never makes one
    (cloud_hub.issue_worker_cert). Stop, with nothing given to the gate, when the pair is not this CA (_cloud_ca_pair)
    or has the Hub CA's key: each of the two CAs would then vouch for the other's certificates. A copy of the gate's
    that is there and is not this certificate stays, and stops too: the servers may have certificates of the CA that
    the gate knows, so a person chooses between the two. Returns "made", "repaired", "copied" (the CA was there, and
    the gate's copy was not, or had another owner or mode) or "there"."""
    state, ours = _cloud_ca(root + CLOUD_WORKER_CA, owner, openssl, "worker-ca", CLOUD_WORKER_CA_NAME,
                            root + CLOUD_GATE_WORKER_CA)
    try:
        same = _tbs_parts(ours)[1] == _tbs_parts(_pem(cloud_read(root + CLOUD_GATE_CA).decode("ascii"),
                                                      "CERTIFICATE"))[1]
    except (OSError, ValueError, UnicodeError) as e:
        raise Stop(f"the Hub CA's certificate cannot be read: {e}") from None
    if same:
        raise Stop(f"the worker CA in {CLOUD_WORKER_CA} has the Hub CA's key, so a server's certificate would be an "
                   f"owner device's too: the gate does not get it.")
    gates, pem = root + CLOUD_GATE_WORKER_CA, _pem_text(ours, "CERTIFICATE")
    if os.path.lexists(gates) and _cloud_bytes(gates) != pem.encode("ascii"):
        raise Stop(f"the gate's copy {CLOUD_GATE_WORKER_CA} is not the certificate of the worker CA in "
                   f"{CLOUD_WORKER_CA}, so the copy stays as it is. When the gate's copy is the right one, put its "
                   f"worker-ca.key and worker-ca.crt back from a backup of this hub. When the CA in the folder is the "
                   f"right one, remove {CLOUD_GATE_WORKER_CA}: a server's certificate of the other CA is refused from "
                   f"then on. Then run this again.")
    wrote = _put_if_other(gates, pem, 0o644, root_owner)
    return "copied" if wrote and state == "there" else state


def maintain_cloud_worker_ca(root="", *, root_owner=None, openssl=None):
    """**A cloud hub from before the worker CA gets it from root's maintenance** (B-48), with the gate's copy, before
    the gate's own step (maintain_cloud_gate): a gate whose unit names a file that is not there does not stay up, and
    is left alone until the next release. The hub's user is the owner of the Hub CA's folder, which the first boot
    gave it. No fault here stops the gate's step or changes the gate: it is a line, and each later pass tries again.
    Nothing on a machine with no cloud hub.

    Returns the line to say, or None when the CA and its copy were there. root and openssl are for the tests."""
    if not os.path.isfile(root + CLOUD_HUB):
        return None
    try:
        hubs = os.lstat(root + CLOUD_CA)
        if not stat.S_ISDIR(hubs.st_mode):
            raise Stop(f"{CLOUD_CA} is not a folder")
        state = cloud_worker_ca(root, (hubs.st_uid, hubs.st_gid), root_owner, openssl)
    except Stop as e:
        said = str(e)
    except Exception as e:      # noqa: BLE001 -- a fault of this step never stops the gate's own step after it
        said = f"{type(e).__name__}: {e}"
    else:
        return None if state == "there" else f"the worker CA: {state}"
    return f"the worker CA is not ready, and the gate stays as it is: {said}"


def _cloud_sign(ca_dir, openssl, work, csr_path, cn, ext_text, days, purpose):
    """The DER of a certificate of the Hub CA for this CSR, signed as cloud_hub.issue_device_cert signs one: a random
    128-bit serial, the subject CN given and none of the CSR's, none of its extensions (-copy_extensions none),
    SHA-256; then `openssl verify` for its purpose with the CA. The CA's two files are read into root's own folder
    `work` first (cloud_read), so nothing in the hub's user's folder is used as it may change."""
    ca_key, ca_crt, ext, out = (os.path.join(work, n) for n in ("ca.key", "ca.crt", "cert.ext", "cert.pem"))
    try:
        for source, target in (("hub-ca.key", ca_key), ("hub-ca.crt", ca_crt)):
            put_file(target, cloud_read(os.path.join(ca_dir, source)), 0o600)
    except OSError as e:
        raise Stop(f"the Hub CA in {ca_dir} could not be read: {e}") from None
    with open(ext, "w", encoding="ascii") as f:
        f.write(ext_text)
    _ssl(openssl, "x509", "-req", "-in", csr_path, "-CA", ca_crt, "-CAkey", ca_key,
         "-set_serial", "0x" + secrets.token_hex(16), "-copy_extensions", "none", "-subj", f"/CN={cn}",
         "-days", str(days), "-sha256", "-extfile", ext, "-out", out)
    _ssl(openssl, "verify", "-CAfile", ca_crt, "-purpose", purpose, out)
    try:
        return _pem(pathlib.Path(out).read_text(encoding="ascii"), "CERTIFICATE")
    except (OSError, ValueError, UnicodeError):
        raise Stop("openssl x509 printed no certificate.") from None


def issue_server_cert(ca_dir, hostname, out_cert, out_key, *, days=CLOUD_SERVER_DAYS, openssl=None, key_owner=None):
    """The gate's TLS server certificate (C-M10): a new P-256 key, and a certificate of the Hub CA for the hub's name
    with what Apple asks of each TLS server certificate, also of a private CA: the name in subjectAltName, the
    extended key usage serverAuth, and at most 397 days (CLOUD_SERVER_MOST); CA:FALSE and digitalSignature, so it signs
    nothing else. The key is written first and the certificate after it, each whole (put_file): the key with mode 640
    and key_owner ((uid, gid): root and the gate's group), the certificate 644. Returns {"cert_pem", "tbs_sha256",
    "not_after"}."""
    cloud_name(hostname)
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= CLOUD_SERVER_MOST:
        raise Stop(f"a server certificate lives 1 to {CLOUD_SERVER_MOST} days, not {days!r}.")
    openssl = openssl or cloud_openssl()
    with tempfile.TemporaryDirectory(prefix="founderizer-cloud-cert-") as work:
        key, csr = os.path.join(work, "server.key"), os.path.join(work, "server.csr")
        _ssl(openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
        _ssl(openssl, "req", "-new", "-key", key, "-subj", f"/CN={hostname}", "-out", csr)
        der = _cloud_sign(ca_dir, openssl, work, csr, hostname,
                          "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
                          f"extendedKeyUsage = serverAuth\nsubjectAltName = DNS:{hostname}\n", days, "sslserver")
        key_pem = pathlib.Path(key).read_bytes()
    cert_pem = _pem_text(der, "CERTIFICATE")
    cloud_put(out_key, key_pem, 0o640, key_owner)
    cloud_put(out_cert, cert_pem, 0o644)
    return {"cert_pem": cert_pem, "tbs_sha256": cloud_tbs_sha256(der), "not_after": cert_validity(der)[1]}


def cloud_owner_cert(ca_dir, csr_pem, cn, *, days=CLOUD_OWNER_DAYS, openssl=None):
    """A device certificate of the Hub CA for a CSR, as cloud_hub.issue_device_cert makes it: CA:FALSE,
    digitalSignature and clientAuth, each critical, the CN given and nothing of the CSR's own subject or extensions,
    after the CSR's own checks (cloud_csr). {"cert_pem", "tbs_sha256", "cn", "not_after", "spki_sha256"}."""
    if not isinstance(cn, str) or not CLOUD_CN.fullmatch(cn):
        raise Stop(f"{cn!r} is not a device certificate's CN.")
    openssl = openssl or cloud_openssl()
    der, spki_sha256 = cloud_csr(csr_pem, openssl)
    with tempfile.TemporaryDirectory(prefix="founderizer-cloud-owner-") as work:
        csr = os.path.join(work, "device.csr")
        with open(csr, "w", encoding="ascii") as f:
            f.write(_pem_text(der, "CERTIFICATE REQUEST"))
        cert = _cloud_sign(ca_dir, openssl, work, csr, cn,
                           "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
                           "extendedKeyUsage = critical,clientAuth\n", days, "sslclient")
    return {"cert_pem": _pem_text(cert, "CERTIFICATE"), "tbs_sha256": cloud_tbs_sha256(cert), "cn": cn,
            "not_after": cert_validity(cert)[1], "spki_sha256": hashlib.sha256(_tbs_parts(cert)[1]).hexdigest()}


def cert_needs_renewal(cert_pem_path, *, now_ts=None):
    """True when the certificate at this path is two thirds through its life or past it (C-M10), and when it cannot be
    read as one certificate with a life: a renewal then makes a good one."""
    now_ts = time.time() if now_ts is None else now_ts
    try:
        not_before, not_after = cert_validity(_pem(cloud_read(cert_pem_path).decode("ascii"), "CERTIFICATE"))
    except (OSError, ValueError, UnicodeError, OverflowError):
        return True
    if not_after <= not_before:
        return True
    return now_ts - not_before >= (not_after - not_before) * 2 / 3


def cloud_server_holds(root, hostname, openssl, now_ts=None):
    """True when the gate's server certificate needs nothing: not due (cert_needs_renewal), for the hub's name, of the
    Hub CA of now for serverAuth, and the pair of the key beside it."""
    cert, key = root + CLOUD_SERVER_CERT, root + CLOUD_SERVER_KEY
    if cert_needs_renewal(cert, now_ts=now_ts):
        return False
    try:
        der = _pem(cloud_read(cert).decode("ascii"), "CERTIFICATE")
        theirs = _ssl(openssl, "pkey", "-in", key, "-pubout", "-outform", "DER")
        _ssl(openssl, "verify", "-CAfile", root + CLOUD_GATE_CA, "-purpose", "sslserver", cert)
        said = _ssl(openssl, "x509", "-noout", "-checkhost", hostname, "-in", cert).decode("utf-8", "replace")
    except (OSError, ValueError, UnicodeError, Stop):
        return False
    return theirs == _tbs_parts(der)[1] and "does match" in said


def cloud_hub_settings(root=""):
    """hub.json as these steps read it again: None when this machine is no cloud hub; Stop when the file is there and
    is not the settings of a cloud hub."""
    try:
        conf = json.loads(cloud_read(root + CLOUD_HUB), object_pairs_hook=_once)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as e:
        raise Stop(f"{CLOUD_HUB} cannot be read: {e}") from None
    if not isinstance(conf, dict) or type(conf.get("v")) is not int or conf["v"] != 1 \
            or conf.get("cloud_mode") is not True or not isinstance(conf.get("fleet_id"), str) \
            or not FLEET_ID.fullmatch(conf["fleet_id"]):
        raise Stop(f"{CLOUD_HUB} is not the settings of a cloud hub.")
    cloud_name(conf.get("hub_hostname"))
    return conf


def cloud_hub_text(p, gate_uid, listen):
    """hub.json (C-M8), whose form is frozen in lanes/cloud-bootstrap.md: the hub reads its cloud settings from this
    file of root's at its start, so its own unit stays `python3 -m hub`, and `fleet.py service hub` or
    unit_follows_code never takes them away. socket_mode is an integer (0o660, 432), as hub.py takes it (C2a-S7);
    git_daemon false: the hub serves its code over its own port with a key only (C-S6). listen is the gate's public
    address, which root's maintenance reads to write the gate's unit again (C2a-S4); revoked_lock is the flock that
    each writer of revoked.txt holds, and bootstrap_owner the owner that the hub takes at its start."""
    return json.dumps({"v": 1, "cloud_mode": True, "fleet_id": p["fleet_id"], "hub_hostname": p["hub_hostname"],
                       "private_cidr": p["private_cidr"], "hub_private_ip": p["hub_private_ip"],
                       "socket": CLOUD_SOCKET, "socket_mode": CLOUD_SOCKET_MODE, "gate_uid": gate_uid,
                       "ca_dir": CLOUD_CA, "revoked": CLOUD_REVOKED, "revoked_lock": CLOUD_REVOKED_LOCK,
                       "bootstrap_owner": CLOUD_BOOTSTRAP, "hosts": [p["hub_hostname"]], "listen": listen,
                       "git_daemon": False}, indent=2, sort_keys=True) + "\n"


def cloud_owner_text(fleet, owner_key_sha256, cert, owner_key, *, reclaimed=False, revoke_before=0):
    """The owner as the hub takes it at its start (C-M1, C-M2), whose form is frozen in lanes/cloud-bootstrap.md:
    bootstrap-owner.json, and root's own record of it. The SHA-256 of the owner's bearer key goes to keep_owner_key
    there, the certificate's digest names the owner's device, and the P-256 key is the owner's signing key. After a
    reclaim (C2a-M2), reclaimed is true and revoke_before is the reclaim's time in Unix seconds: before the hub opens
    its socket, it revokes every owner and device certificate that it issued before that time, all but
    owner_cert_tbs_sha256, once for each value of revoke_before. A first boot writes false and 0."""
    return json.dumps({"v": 1, "fleet_id": fleet, "owner_key_sha256": owner_key_sha256,
                       "owner_cert_tbs_sha256": cert["tbs_sha256"], "owner_cert_cn": cert["cn"],
                       "owner_cert_not_after": int(cert["not_after"]), "owner_p256_pub": owner_key,
                       "reclaimed": bool(reclaimed), "revoke_before": int(revoke_before)},
                      indent=2, sort_keys=True) + "\n"


def _put_if_other(path, text, mode, owner=None):
    """cloud_put, only when the file does not hold this text already, or has another mode or owner. True when it
    wrote."""
    try:
        same = cloud_read(path) == (text if isinstance(text, bytes) else text.encode("utf-8"))
        info = os.lstat(path)
        same = same and stat.S_IMODE(info.st_mode) == mode and (owner is None or (info.st_uid, info.st_gid) == owner)
    except OSError:
        same = False
    if not same:
        cloud_put(path, text, mode, owner)
    return not same


def cloud_first_owner(root, p, openssl):
    """The first owner device's certificate (CN owner-1, 90 days), made once: a certificate in CLOUD_OWNER_CERT whose
    key is the statement's (csr_sha256) and that the Hub CA verifies is kept. One with another key was made by
    cloud-reclaim, so the first boot leaves the owner to it: None. Else {"cert_pem", "tbs_sha256", "cn",
    "not_after", "state": "made"|"there"}."""
    path, want = root + CLOUD_OWNER_CERT, p["statement"]["csr_sha256"]
    try:
        der = _pem(cloud_read(path).decode("ascii"), "CERTIFICATE")
    except FileNotFoundError:
        der = None
    except (OSError, ValueError, UnicodeError):
        der = None                      # not a certificate: made again below
    if der is not None:
        if hashlib.sha256(_tbs_parts(der)[1]).hexdigest() != want:
            return None
        try:
            _ssl(openssl, "verify", "-CAfile", root + CLOUD_GATE_CA, "-purpose", "sslclient", path)
            return {"cert_pem": _pem_text(der, "CERTIFICATE"), "tbs_sha256": cloud_tbs_sha256(der),
                    "cn": CLOUD_OWNER_CN, "not_after": cert_validity(der)[1], "state": "there"}
        except Stop:
            pass                        # of another CA or out of date: made again
    cert = cloud_owner_cert(root + CLOUD_CA, p["csr_pem"], CLOUD_OWNER_CN, openssl=openssl)
    if cert["spki_sha256"] != want:
        raise Stop("the owner's new certificate does not carry the key that the owner signed for.")
    cloud_put(path, cert["cert_pem"], 0o644)
    return dict(cert, state="made")


def cloud_git_off(hub_user, run, account):
    """No git service on a cloud hub (C-S6): git:// on port 9418 can check no key, so the fleet's code is served over
    the hub's own port with a key only. fleet-git is a user service of the hub's user, stopped and disabled here where
    it is there; hub.json's git_daemon false keeps the hub from starting it, and the firewall never opens 9418."""
    uid = account(hub_user)[0]
    user = f"runuser -u {shlex.quote(hub_user)} -- env XDG_RUNTIME_DIR=/run/user/{uid} systemctl --user"
    run(f"{user} disable --now fleet-git.service >/dev/null 2>&1 || true", timeout=60)
    _code, out, _err = run(f"{user} is-active fleet-git.service 2>/dev/null || true", timeout=60)
    if (out or "").strip() in ("active", "activating", "reloading"):
        raise Stop("the git service of the hub's user still runs, and a cloud hub serves no code on port 9418.")
    return "git's own port stays shut: the fleet's code comes over the hub's port, with a key"


def cloud_no_login(run):
    """No way in over the network to a cloud server (C2a-S5): sshd is stopped, disabled and masked, its socket too
    (Ubuntu 24.04 and later start it from ssh.socket), so no package update starts it again, and root's password is
    locked, as C3's provisioner says the first boot does (Hetzner answers a password for a server with no SSH key, and
    C3 drops it). The firewall refuses port 22 as well. Level 3 (the operator) comes in through the provider's console:
    the provider's own reset of root's password, or its rescue system, then `systemctl unmask` where SSH is needed.
    Stop while sshd still runs, while a unit of sshd is still one that a start of the server or a package update
    starts (`systemctl is-enabled`: CLOUD_SSH_OFF), and while root's password is not locked (`passwd -S root`), so the
    line says only what was read (N5). Safe to run again."""
    units = " ".join(CLOUD_SSH_UNITS)
    every = (*CLOUD_SSH_UNITS, "sshd.service")
    run(f"systemctl disable --now {units} >/dev/null 2>&1 || true\n"
        f"systemctl mask {units} sshd.service >/dev/null 2>&1 || true\n"
        "passwd -l root >/dev/null 2>&1 || true\n", timeout=120)
    _code, out, _err = run(f"systemctl is-active {units} 2>/dev/null || true", timeout=30)
    if any(word in ("active", "activating", "reloading") for word in (out or "").split()):
        raise Stop("sshd still runs on this server, and a Founderizer Cloud server has no SSH.")
    _code, out, _err = run("".join(f'echo "{unit}=$(systemctl is-enabled {unit} 2>/dev/null || true)"\n'
                                   for unit in every)
                           + "echo \"root=$(passwd -S root 2>/dev/null | cut -d' ' -f2)\"\n", timeout=30)
    said = kv(out)
    enabled = [f"{unit} {said.get(unit) or 'gave no answer'}" for unit in every
               if unit not in said or said[unit] not in CLOUD_SSH_OFF]
    if enabled:
        raise Stop(f"sshd could start again on this server ({', '.join(enabled)}), and a Founderizer Cloud server "
                   f"has no SSH.")
    if said.get("root") not in CLOUD_ROOT_LOCKED:
        raise Stop(f"root's password is not locked on this server (passwd -S root says "
                   f"{one_line(said.get('root'), 20) or 'nothing'}), and a Founderizer Cloud server takes no "
                   f"password.")
    return "no SSH: sshd is stopped and masked, and root's password is locked"


def hub_service_words(word):
    """The words of `systemctl --user <word>` for the hub's service: a start or a restart with --no-block. The hub's
    unit is Type=notify (lifecycle.HUB_WATCH), so a start that waits ends only at the hub's READY=1, after its
    migrations, for up to its TimeoutStartSec of 30 minutes, and fails when the first try ends before it, which the
    unit's own restart can fix 5 s later. With --no-block systemctl confirms only that systemd took the job.
    The installer and the claim check GET /health separately."""
    return [word, "--no-block"] if word in ("start", "restart") else [word]


def cloud_hub_service(word, hub_user, run, account):
    """(exit status, what it said) of `systemctl --user <word> fleet-hub.service` as the hub's user, from root: the hub
    is a user service of its own user (fleet.py `service hub`), as on every hub."""
    uid = account(hub_user)[0]
    code, out, err = run(f"runuser -u {shlex.quote(hub_user)} -- env XDG_RUNTIME_DIR=/run/user/{uid} "
                         f"systemctl --user {' '.join(hub_service_words(word))} {HUB_SERVICE} 2>&1", timeout=120)
    return code, " ".join(((out or "") + " " + (err or "")).split())


def cloud_hub_stop(hub_user, run, account):
    """The hub stopped for a reclaim (C2a-M2), as `claim --reclaim` stops it (HubPause): it writes revoked.txt from its
    own records and takes bootstrap-owner.json only at its start, so a hub that ran through the reclaim could write
    over root's digests and would serve the lost device until its next start. True when it ran and was stopped, False
    when it did not run; Stop when it still runs, and nothing was reclaimed.

    Only `inactive` and `failed` say that the hub does not run (N4): any other answer of systemd (a user manager or a
    bus that does not answer) stops the reclaim before it writes, because the hub may run. A hub that was stopped and
    then cannot be read is started again first, as after each reclaim that stops."""
    stopped = ("inactive", "failed")
    running = ("active", "activating", "deactivating", "reloading", "refreshing")
    found = cloud_hub_service("is-active", hub_user, run, account)[1]
    if found in stopped:
        return False
    if found not in running:
        raise Stop(f"systemd does not say whether the hub's service {HUB_SERVICE} runs "
                   f"({found[-200:] or 'no answer'}), so nothing was reclaimed.")
    code, said = cloud_hub_service("stop", hub_user, run, account)
    after = cloud_hub_service("is-active", hub_user, run, account)[1]
    if after in stopped:
        return True
    if after not in running:
        cloud_hub_service("start", hub_user, run, account)
    raise Stop(f"the hub's service {HUB_SERVICE} did not stop ({(after or said)[-200:] or code}), so nothing was "
               f"reclaimed.")


def cloud_iface(run, *, cidr=None, peer=None, own=None):
    """The private network's interface: the one whose IPv4 address is in `cidr` (the hub's), the one that holds `own`
    (a worker's own private address, from its join: C2a LOW 2), or, with neither, the one of the route to `peer` (a
    worker's way to the hub), which must hold no public address. Stop when there is no one interface: a rule of the
    private network never goes on the public interface."""
    _code, out, _err = run("ip -4 -o addr show", timeout=10)
    held = []
    for line in (out or "").splitlines():
        one = re.match(r"\s*[0-9]+:\s+(\S+)\s+inet\s+([0-9.]+)/", line)
        try:
            if one:
                held.append((one.group(1).split("@", 1)[0], ipaddress.IPv4Address(one.group(2))))
        except ValueError:
            continue
    if cidr is not None:
        net = cloud_range(cidr)
        found = {name for name, ip in held if ip in net}
    elif own is not None:
        found = {name for name, ip in held if str(ip) == cloud_private_ip(own)}
    else:
        _code, out, _err = run(f"ip -4 -o route get {cloud_private_ip(peer)}", timeout=10)
        found = set(re.findall(r"\bdev\s+(\S+)", out or ""))
        if any(ip.is_global for name, ip in held if name in found):
            raise Stop(f"the way to the hub at {peer} goes over this server's public interface "
                       f"({', '.join(sorted(found))}): give the private one with --private-iface.")
    if len(found) != 1 or not CLOUD_IFACE.fullmatch(next(iter(found))):
        raise Stop("this server has no one interface on the fleet's private network"
                   + (f" ({', '.join(sorted(found))})" if found else "") + ": give it with --private-iface.")
    return found.pop()


def cloud_public_ipv4(run):
    """This server's public IPv4 address, which the gate listens on: the source address of its route to the internet
    (`ip route get` asks the kernel and sends nothing)."""
    _code, out, _err = run("ip -4 -o route get 1.1.1.1", timeout=10)
    found = re.search(r"\bsrc\s+([0-9.]+)", out or "")
    try:
        ip = ipaddress.IPv4Address(found.group(1)) if found else None
    except ValueError:
        ip = None
    if ip is None or not ip.is_global:
        raise Stop("this server has no public IPv4 address for the gate: give it with --listen.")
    return str(ip)


def cloud_firewall_script(iface, *, cidr=None, hub_ip=None):
    """The shell of a cloud server's firewall, as root (C-M11, C-S1, C-S5): nothing comes in but what is named, all
    goes out (a worker installs its packages and reaches the model APIs over its public address), and SSH is
    refused from everywhere, the private network too. The hub lets in 443 for the gate from anywhere and its own port
    from the fleet's private range on the private interface alone; a worker lets in the hub's private address alone,
    on that interface. Each rule that lets SSH in is removed, from the highest number down."""
    if cidr is not None:
        allow = (f"ufw allow {CLOUD_PORT}/tcp comment 'fleet cloud gate' >/dev/null\n"
                 f"ufw allow in on {iface} from {cidr} to any port {CLOUD_HUB_PORT} proto tcp comment 'fleet cloud' "
                 f">/dev/null\n")
    else:
        allow = f"ufw allow in on {iface} from {hub_ip} comment 'fleet cloud hub' >/dev/null\n"
    ssh = r"(22|22/tcp|OpenSSH)( on [^ ]+)?( \(v6\))? +ALLOW"
    return ("set -eu\n"
            "ufw default deny incoming >/dev/null\n"
            "ufw default allow outgoing >/dev/null\n"
            "ufw deny 22/tcp comment 'fleet cloud: no SSH' >/dev/null\n"
            + allow +
            "ufw --force enable >/dev/null\n"
            "removed=0\n"
            f"for n in $(ufw status numbered | grep -E '^\\[ *[0-9]+\\] +{ssh}' | "
            "sed 's/^\\[ *\\([0-9]*\\)\\].*/\\1/' | sort -rn); do\n"
            '    ufw --force delete "$n" >/dev/null\n'
            "    removed=$((removed + 1))\n"
            "done\n"
            "ufw status | grep -q '^Status: active' || { echo 'the firewall did not turn on' >&2; exit 1; }\n"
            f"if ufw status | grep -Eq '^{ssh}'; then echo 'a rule still lets SSH in' >&2; exit 1; fi\n"
            'echo "removed=$removed"\n')


def cloud_firewall(*, cidr=None, hub_ip=None, iface=None, own_ip=None, check=False, run=None):
    """The firewall of a cloud server: the hub's with `cidr` (the fleet's private range), a worker's with `hub_ip`
    (the hub's private address) and `own_ip` (its own, from its join). It never asks Tailscale, which a cloud server
    does not have, and it keeps no public port of before: a cloud server is new. The private interface is found by
    its address (cloud_iface) unless it is given. Safe to run again. Returns "set" or "would set"."""
    run = run or _shell
    if (cidr is None) == (hub_ip is None):
        raise Stop("a cloud server's firewall is the hub's (--cloud-hub <private range>) or a worker's "
                   "(--cloud-worker <the hub's private address>).")
    if cidr is not None:
        cloud_range(cidr)
    else:
        cloud_private_ip(hub_ip)
    iface = iface or cloud_iface(run, cidr=cidr, peer=hub_ip, own=own_ip if cidr is None else None)
    if not CLOUD_IFACE.fullmatch(iface):
        raise Stop(f"{iface!r} is no name of a network interface.")
    what = (f"port {CLOUD_PORT} from anywhere for the gate and the hub's port {CLOUD_HUB_PORT} from {cidr} on {iface}"
            if cidr else f"the hub at {hub_ip} on {iface}")
    if check:
        say(f"  would refuse SSH and all other incoming traffic, let in {what}, and turn the firewall on")
        return "would set"
    code, out, err = run(cloud_firewall_script(iface, cidr=cidr, hub_ip=hub_ip), timeout=120)
    if code != 0:
        raise Stop(f"the firewall could not be set: {(err or out or 'no output').strip()[-300:]}")
    removed = kv(out).get("removed", "0")
    say(f"the firewall is on: in come only {what}; SSH comes in from nowhere"
        + (f" ({removed} rules that let SSH in were removed)" if removed != "0" else ""))
    return "set"


def cloud_gate_probe(staged, cert, run, python):
    """True when a gate program runs as the gate's own user and prints the tbsCertificate digest of the server
    certificate that this file computes itself (cloud_tbs_sha256): it compiles, it imports, and its digest is the
    hub's."""
    try:
        want = cloud_tbs_sha256(_pem(cloud_read(cert).decode("ascii"), "CERTIFICATE"))
    except (OSError, ValueError, UnicodeError):
        return False
    code, out, _err = run(f"runuser -u {CLOUD_GATE_USER} -- {shlex.quote(python)} -I {shlex.quote(staged)} "
                          f"--tbs-sha256 {shlex.quote(cert)}", timeout=60)
    return code == 0 and (out or "").strip() == want


def cloud_gate_put(source, *, run, lib, cert, python="/usr/bin/python3"):
    """A gate program in its folder `lib`, after it proved that it runs (C-M9): it compiles, and cloud_gate_probe takes
    it as the copy beside the installed one, with the server certificate `cert`, so the gate's user reads the very
    bytes that are then put in place (root's, 644, by a rename). Returns the bytes from before, or None when there
    were none. Stop when the program fails, and the installed one stays."""
    try:
        compile(source, "cloud_gate.py", "exec", dont_inherit=True)
    except (SyntaxError, ValueError) as e:
        raise Stop(f"the new gate program does not compile: {e}") from None
    _folder(lib, 0o755)
    target, staged = os.path.join(lib, "cloud_gate.py"), os.path.join(lib, ".cloud_gate.py.new")
    try:
        before = cloud_read(target, 4 << 20)
    except FileNotFoundError:
        before = None
    except OSError as e:
        raise Stop(f"{target} cannot be read: {e}") from None
    cloud_put(staged, source, 0o644)
    try:
        if not cloud_gate_probe(staged, cert, run, python):
            raise Stop("the new gate program did not run as its own user: it printed no digest of the server "
                       "certificate, or another one.")
        os.replace(staged, target)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(staged)
    return before


def cloud_gate_fresh(service=CLOUD_GATE_SERVICE):
    """The line before each start of the gate: systemd's count of its own restarts back to 0, so that what
    cloud_gate_up reads is this start's alone, as central_install zeroes the central vault's."""
    return f"systemctl reset-failed {service} >/dev/null 2>&1 || true\n"


def cloud_gate_reading(run, service=CLOUD_GATE_SERVICE):
    """What systemd says of the gate's service: `active` (is-active), `restarts` (its own starts of it, NRestarts) and
    `enabled` (is-enabled)."""
    return kv(run(f"echo active=$(systemctl is-active {service} 2>/dev/null)\n"
                  f"echo restarts=$(systemctl show -p NRestarts --value {service} 2>/dev/null)\n"
                  f"echo enabled=$(systemctl is-enabled {service} 2>/dev/null)\n", timeout=30)[1])


def cloud_gate_up(run, sleep=time.sleep, service=CLOUD_GATE_SERVICE):
    """True when the gate's service runs CLOUD_SETTLE seconds after its start, and systemd did not start it again in
    that time (N3): RestartSec is CLOUD_SETTLE as well, so a gate that ends at its start can read active on its second
    start, and only NRestarts, zeroed before the start (cloud_gate_fresh), tells it, as central_install reads it."""
    sleep(CLOUD_SETTLE)
    said = cloud_gate_reading(run, service)
    return said.get("active") == "active" and said.get("restarts") == "0"


def cloud_gate_started(service, run, sleep):
    """The gate that is down is started again by root's maintenance (B-1773), for a pass that leaves its program and
    its unit as they are: systemd itself starts it only after a failure (Restart=on-failure) and with the server.

    A gate that is starting, or that systemd or the certificate's renewal is starting again, is left alone: only a
    service that two readings in a row, CLOUD_SETTLE seconds apart, find down gets `start`, which does nothing to one
    that runs, and it gets it once in a pass. One that systemd starts again and again (it ends at each start) is said,
    and systemd stays the only one that starts it. One that somebody switched off (`systemctl disable`) stays off, and
    where systemd gives no word, nothing is started.
    It cures no bad program or unit on the disk: a gate that such a one ends is said in each pass.

    Returns the line to say, or None when the gate runs."""
    before, log = None, f"read `journalctl -u {service} -n 30` on this server"
    for look in range(CLOUD_LOOKS):
        if look:
            sleep(CLOUD_SETTLE)
        now = cloud_gate_reading(run, service)
        word = now.get("active")
        if word == "active" and (now.get("restarts") == "0" or now == before):
            return None
        if word in ("inactive", "failed") and now == before:
            break
        before = now
    else:
        if not word:
            return (f"systemd gave no word on the cloud gate, so root's maintenance leaves it alone: read "
                    f"`systemctl status {service}` on this server")
        return (f"the cloud gate does not stay up: systemd is at it by itself ({word}, "
                f"{now.get('restarts') or 'no'} starts of its own), so root's maintenance leaves it alone: {log}")
    if now.get("enabled") not in ("enabled", "enabled-runtime"):
        return f"the cloud gate is switched off on this server ({now.get('enabled') or 'not enabled'}) and stays down"
    run(cloud_gate_fresh(service) + f"systemctl start {service}", timeout=120)
    if cloud_gate_up(run, sleep, service):
        return "the cloud gate was down, and root's maintenance started it again"
    return f"the cloud gate was down, and it does not stay up after root's maintenance started it: {log}"


def cloud_gate_unit(hostname, listen):
    """The gate's unit for this hub's name and public address, with the files of this section."""
    return render_cloud_gate_unit(hostname=hostname, cert_path=CLOUD_SERVER_CERT, key_path=CLOUD_SERVER_KEY,
                                  ca_path=CLOUD_GATE_CA, revoked_path=CLOUD_REVOKED, listen_ip=listen)


def maintain_cloud_gate(kit=ROOT_KIT, *, installed_dir=CLOUD_GATE_LIB, service=CLOUD_GATE_SERVICE, run=None, root="",
                        owned=None, python="/usr/bin/python3", sleep=time.sleep):
    """**The cloud gate takes each signed release by itself** (C-M9), from root's maintenance timer, after the central
    vault's step moved root's own clone to the hub's signed release (maintain_central_vault, kit-clone). Root's clone
    and never the hub's checkout, which the hub's user can change: root runs the new program's probe and the gate's
    user runs the program itself. The program and its unit move together (C2a-S4): the unit is written again from
    hub.json (the hub's name and the gate's address, `listen`) by this release's render_cloud_gate_unit, so a release
    that changes a flag of the gate changes the unit with it. When either differs from the installed one, the program
    is compiled and probed (cloud_gate_put), both are put in place, and the gate starts again and is read; a gate that
    does not stay up gets the program and the unit from before back, starts again with them and is read again. A
    candidate that failed is kept by its digest (CLOUD_GATE_FAILED), so each later pass leaves the gate's program
    alone until the next release, and never restarts it twice for the same program. A pass that leaves the
    program as it is starts a gate that is down (cloud_gate_started). Nothing on a machine with no cloud hub.

    Returns the line to say, or None when there is nothing to say. run, owned, sleep and python are for the tests."""
    run, owned = run or _shell, owned or root_owned
    if not os.path.isfile(root + CLOUD_HUB):
        return None
    if not owned(kit):
        return f"the cloud gate keeps its program: root's own clone {kit} is not root's alone"
    try:
        conf = cloud_hub_settings(root)
        unit = cloud_gate_unit(conf["hub_hostname"], conf.get("listen")).encode("utf-8")
    except Stop as e:
        return f"the cloud gate keeps its program: hub.json names no gate that can be written again ({e})"
    try:
        source = pathlib.Path(kit, "cloud_gate.py").read_bytes()
    except OSError:
        return f"the cloud gate keeps its program: {os.path.join(kit, 'cloud_gate.py')} is not readable"
    lib, unit_path = root + installed_dir, root + CLOUD_UNITS + "/" + service
    program_path = os.path.join(lib, "cloud_gate.py")
    before, unit_before = (_cloud_bytes(path, 4 << 20) for path in (program_path, unit_path))
    down = ("the cloud gate", cloud_gate_started, service, run, sleep)
    if before == source and unit_before == unit:
        return harden_part(*down)
    candidate = hashlib.sha256(hashlib.sha256(source).digest() + hashlib.sha256(unit).digest()).hexdigest()
    if _cloud_bytes(root + CLOUD_GATE_FAILED, 128) == f"{candidate}\n".encode("ascii"):
        return "; ".join(filter(None, (f"the cloud gate keeps its program: this release's gate ({candidate[:12]}) "
                                       f"did not run on this hub before", harden_part(*down))))
    try:
        if before != source:
            cloud_gate_put(source, run=run, lib=lib, cert=root + CLOUD_SERVER_CERT, python=python)
    except Stop as e:
        cloud_put(root + CLOUD_GATE_FAILED, f"{candidate}\n", 0o644)
        return "; ".join(filter(None, ("the cloud gate keeps its program: " + str(e).rstrip("."), harden_part(*down))))
    if unit_before != unit:
        cloud_put(unit_path, unit, 0o644)
    run(("systemctl daemon-reload\n" if unit_before != unit else "") + cloud_gate_fresh(service)
        + f"systemctl restart {service}", timeout=120)
    if cloud_gate_up(run, sleep, service):
        with contextlib.suppress(FileNotFoundError):
            os.remove(root + CLOUD_GATE_FAILED)
        return "the cloud gate runs the program of the hub's release"
    cloud_put(root + CLOUD_GATE_FAILED, f"{candidate}\n", 0o644)
    if before is None or unit_before is None:
        return "the cloud gate's new program did not stay up, and there is no program from before"
    if before != source:
        cloud_put(program_path, before, 0o644)
    if unit_before != unit:
        cloud_put(unit_path, unit_before, 0o644)
    run(("systemctl daemon-reload\n" if unit_before != unit else "") + cloud_gate_fresh(service)
        + f"systemctl restart {service}", timeout=120)
    if cloud_gate_up(run, sleep, service):
        return "the cloud gate's new program did not stay up, so the gate runs the program from before again"
    return (f"the cloud gate's new program did not stay up, and the program from before does not run either: read "
            f"`journalctl -u {service} -n 30` on this server")


def cloud_gate_from_clone(kit=ROOT_KIT, *, run=None, root="", owned=None, python="/usr/bin/python3"):
    """Root's maintenance's gate step (maintain_machine) as a program of its own, `python3 -I <root's
    clone>/hubsetup.py cloud-gate-update`, as maintain_central_vault runs the central vault's step (N2): kit-clone
    moved root's clone to the hub's release a moment before, in a program of its own, and this process is still the
    release from before. So the release whose gate program goes in place also renders the gate's unit
    (maintain_cloud_gate), and a release that changes a flag of the gate starts with its own flags in the same pass.
    The step gets the descriptor of the root steps' lock that this pass holds (cloud_setup_lock), and takes the lock
    through it: no first boot or reclaim runs between the two programs. Nothing on a machine with no cloud hub.

    Returns the step's own lines as one, or None when it had nothing to say. run, owned and python are for the tests:
    root_program, root_owned and the system's Python."""
    run, owned = run or root_program, owned or root_owned
    if not os.path.isfile(root + CLOUD_HUB):
        return None
    if not os.path.isdir(os.path.join(kit, ".git")) or not owned(kit):
        return f"the cloud gate keeps its program: root's own clone {kit} is not root's alone"
    argv, held = [python, "-I", os.path.join(kit, "hubsetup.py"), "cloud-gate-update"], _CLOUD_SETUP_HELD
    if held is not None:
        argv += ["--setup-lock-fd", str(held)]
    code, out = run(argv, fds=() if held is None else (held,))
    lines = [line.removeprefix("Founderizer: ") for line in (out or "").splitlines() if line.strip()]
    if code:
        return "the cloud gate keeps its program: its step stopped: " + one_line(" ".join(lines))[-300:]
    return "; ".join(lines) or None


def _cloud_bytes(path, most=CLOUD_FILE_MOST):
    """cloud_read, or None for a file that is not there or cannot be read."""
    try:
        return cloud_read(path, most)
    except OSError:
        return None


def cloud_gate_install(root, p, *, listen, run, kit, python, sleep, with_maintenance=True):
    """The gate's program and its service (from root's own clone `kit`), the server certificate's renewal timer and
    root's maintenance timer (C2a-M5), each read first, then the gate started (again when its program or its service
    changed) and read: Stop when it does not stay up, so the platform gets no certificate of a hub that the owner's
    devices cannot reach. The script ends at its first command that fails (N7): an `enable` or a timer that does not
    start stops the step with systemctl's own words, and nothing after it runs.

    with_maintenance=False (the first boot's run before the hub, C2c-S2): the maintenance timer's units are written,
    and the timer is not enabled or started yet, so no maintenance holds the root steps' lock when hub.sh --cloud runs
    the first boot again after the hub's start."""
    try:
        source = pathlib.Path(kit, "cloud_gate.py").read_bytes()
    except OSError:
        raise Stop(f"{os.path.join(kit, 'cloud_gate.py')} is not readable, so the gate cannot be installed.") from None
    changed = _cloud_bytes(root + CLOUD_GATE_PROGRAM, 4 << 20) != source
    if changed:
        cloud_gate_put(source, run=run, lib=root + CLOUD_GATE_LIB, cert=root + CLOUD_SERVER_CERT, python=python)
    unit = cloud_gate_unit(p["hub_hostname"], listen)
    renew, renew_timer = render_cloud_cert_renew_units(kit)
    maintain, maintain_timer = render_cloud_maintain_units(kit)
    os.makedirs(root + CLOUD_UNITS, exist_ok=True)
    written = [_put_if_other(root + CLOUD_UNITS + "/" + name, text, 0o644)
               for name, text in ((CLOUD_GATE_SERVICE, unit), (CLOUD_CERT_SERVICE, renew),
                                  (CLOUD_CERT_TIMER, renew_timer), (CLOUD_MAINTAIN_SERVICE, maintain),
                                  (CLOUD_MAINTAIN_TIMER, maintain_timer))]
    timers = f"{CLOUD_CERT_TIMER} {CLOUD_MAINTAIN_TIMER}" if with_maintenance else CLOUD_CERT_TIMER
    code, out, err = run("set -e\n" + ("systemctl daemon-reload\n" if any(written) else "")
                         + f"systemctl enable {CLOUD_GATE_SERVICE} {timers} >/dev/null\n"
                         + f"systemctl start {timers}\n" + cloud_gate_fresh()
                         + (f"systemctl restart {CLOUD_GATE_SERVICE}\n" if changed or written[0]
                            else f"systemctl start {CLOUD_GATE_SERVICE}\n"), timeout=120)
    if code != 0:
        raise Stop(f"the gate's service could not be started: {(err or out or 'no output').strip()[-300:]}")
    if not cloud_gate_up(run, sleep):
        raise Stop(f"the gate is not running {CLOUD_SETTLE} seconds after its start. Read `journalctl -u "
                   f"{CLOUD_GATE_SERVICE} -n 30` on this server.")
    return "made" if changed or written[0] else "there"


# The hub's own name in each post to the platform: Cloudflare's edge on platform.founderizer.com refuses Python's
# default "Python-urllib/3.x" with 403 error 1010 before the platform sees it, so a first boot that sent no name of its
# own was refused for every Cloud hub. It is the word that releases.HUB_AGENT sends to the same platform.
CLOUD_AGENT = "founderizer-hub"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never a second request: the callback token goes to its one address alone."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def cloud_post(url, data, timeout=CLOUD_CALLBACK_ANSWER):
    """(status, the answer's JSON object or None, its Retry-After in seconds or None) of one POST of these JSON bytes,
    with this machine's own CAs, no proxy and no redirect; status 0 when no answer came."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": CLOUD_AGENT})
    try:
        with opener.open(request, timeout=timeout) as answer:
            status, body, headers = answer.status, answer.read(CLOUD_FILE_MOST), answer.headers
    except urllib.error.HTTPError as e:
        with e:
            status, body, headers = e.code, e.read(CLOUD_FILE_MOST), e.headers
    except (urllib.error.URLError, OSError, ValueError):
        return 0, None, None
    try:
        said = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        said = None
    later = (headers.get("Retry-After") or "").strip() if headers is not None else ""
    return status, said if isinstance(said, dict) else None, int(later) if later.isdigit() else None


def cloud_callback(url, body, *, post=None, clock=time.monotonic, sleep=time.sleep, wait=CLOUD_CALLBACK_WAIT):
    """The public Hub CA and the owner's certificate to the platform (C-M2, CONTRACTS.md "The hub's first boot"):
    posted until the platform takes them (200 with ok, also as a repeat, which is safe at any time). A 503 or a 429 is
    posted again after its Retry-After (dns_pending: the hub's A record is not made yet, C-S12), and no answer after
    CLOUD_CALLBACK_PAUSE seconds, until `wait` seconds have passed. Any other refusal stops at once with the
    platform's own code. Returns the platform's answer."""
    post = post or cloud_post
    data = json.dumps(body, sort_keys=True).encode("utf-8")
    end = clock() + wait
    while True:
        status, said, later = post(url, data)
        if status == 200 and isinstance(said, dict) and said.get("ok") is True:
            return said
        if 400 <= status < 500 and status != 429:
            why = said.get("error") if isinstance(said, dict) and isinstance(said.get("error"), str) else "no code"
            raise Stop(f"the platform refused the hub's certificates ({status}, {one_line(why, 80)}).")
        pause = min(max(later or CLOUD_CALLBACK_PAUSE, 1), 60) if status in (429, 503) else CLOUD_CALLBACK_PAUSE
        if clock() + pause > end:
            raise Stop(f"the platform did not take the hub's certificates in {wait} seconds (its last answer: "
                       f"{status or 'none'}). Run this again: a post of the same certificates is safe.")
        sleep(pause)


def cloud_scrub_token(path, raw):
    """first-boot.json again, without its callback token, once the platform took the certificates: the token can do
    nothing more, and nothing keeps a credential that it does not need. Each other value stays as it was."""
    data = json.loads(raw, object_pairs_hook=_once)
    data.pop("callback_token", None)
    cloud_put(path, json.dumps(data, indent=2, sort_keys=True) + "\n", 0o600)


# One GET /health on the hub's cloud socket, as the gate sends it: the hub answers there only to the gate's own uid
# (hub.py's cloud socket, gate_uid) and only for its own name (hosts), so it runs as the gate's user, with that name.
# It prints the status line of the answer.
CLOUD_HEALTH_PROBE = r'''import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sys.argv[1])
s.sendall(b"GET /health HTTP/1.1\r\nHost: " + sys.argv[2].encode("ascii") + b"\r\nConnection: close\r\n\r\n")
head = b""
while b"\r\n" not in head and len(head) < 256:
    chunk = s.recv(256)
    if not chunk:
        break
    head += chunk
print(head.split(b"\r\n", 1)[0].decode("latin-1"))
'''


def cloud_hub_answers(run, *, socket_path, hostname, python="/usr/bin/python3"):
    """True when the hub answers 200 to one GET /health on its cloud socket (CLOUD_HEALTH_PROBE), as the gate reaches
    it: the owner's devices reach the hub only that way."""
    code, out, _err = run(f"runuser -u {CLOUD_GATE_USER} -- {shlex.quote(python)} -I -c "
                          f"{shlex.quote(CLOUD_HEALTH_PROBE)} {shlex.quote(socket_path)} {shlex.quote(hostname)}",
                          timeout=30)
    return code == 0 and re.fullmatch(r"HTTP/1\.[01] 200(?: .*)?", (out or "").strip()) is not None


def cloud_hub_up(health, *, clock=time.monotonic, sleep=time.sleep, wait=CLOUD_HEALTH_WAIT):
    """True when `health` answers True within `wait` seconds, read every CLOUD_HEALTH_PAUSE seconds."""
    end = clock() + wait
    while True:
        if health():
            return True
        if clock() + CLOUD_HEALTH_PAUSE > end:
            return False
        sleep(CLOUD_HEALTH_PAUSE)


def cloud_reclaimed(root=""):
    """True when cloud-reclaim gave this hub another owner: its mark (CLOUD_RECLAIMED) or root's own record of the
    owner says so, each in root's folder. A first boot then leaves the owner as the reclaim made it (C2a-M1)."""
    if os.path.lexists(root + CLOUD_RECLAIMED):
        return True
    try:
        record = json.loads(cloud_read(root + CLOUD_OWNER), object_pairs_hook=_once)
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(record, dict) and record.get("reclaimed") is True


def cloud_first_boot(payload=CLOUD_FIRST_BOOT, *, hub_user="fleet", root="", run=None, account=None, openssl=None,
                     now=time.time, clock=time.monotonic, sleep=time.sleep, synced=None, central=None, post=None,
                     kit=KIT, root_kit=ROOT_KIT, alone=None, own=None, git=None, listen=None,
                     python="/usr/bin/python3", clock_wait=CLOUD_CLOCK_WAIT, callback_wait=CLOUD_CALLBACK_WAIT,
                     health=None, health_wait=CLOUD_HEALTH_WAIT, skip_hub_health=False, post_callback=True,
                     lock_wait=CLOUD_SETUP_WAIT):
    """`cloud-first-boot`, as root on a new cloud hub (C-M1, C-M2, C-M7 to C-M11, C-S3, C-S4, C-S6, and C2a's audit):
    every root step of the hub, each one read first, so a run again after any stop finishes the work and changes
    nothing that is done. One run at a time (cloud_setup_lock, which it tries again for `lock_wait` seconds before it
    stops, C2c-S2), and only from a tree that is root's alone (cloud_own_tree).

    1. The user data: its form (cloud_payload), the owner's signature of the create statement (cloud_signed), and the
       first owner device's CSR: its own signature, and its key's SHA-256 is the statement's csr_sha256.
    2. The clock (cloud_clock), then the users, the folders and, while the platform has not taken the certificates,
       the first hour's restart hold (cloud_reboot_hold).
    3. The firewall: 443 and the hub's port from the private range, no SSH (cloud_firewall); no sshd and root's
       password locked (cloud_no_login); root's own clone (cloud_root_kit).
    4. The Hub CA (cloud_ca), its public certificate for the gate, the worker CA and its own (cloud_worker_ca), the
       server certificate (issue_server_cert) where the one there does not hold, and revoked.txt with `# end`.
    5. The owner, only while it is the first boot's own (C2a-M1): the first owner certificate (cloud_first_owner),
       bootstrap-owner.json, root's own record beside it, and the owner's P-256 key in the central vault
       (central_install). A first-boot.json with no token (the platform took the certificates: the owner is the
       hub's now) or a reclaimed hub (cloud_reclaimed) gets none of them.
    6. hub.json, no git service (cloud_git_off), the gate, the renewal timer and root's maintenance timer
       (cloud_gate_install), all from root's clone; the maintenance timer only in a run that may post (C2c-S2).
    7. The public Hub CA and the owner's certificate to the platform (cloud_callback), once the hub answers GET
       /health on its socket (C2a-M5; skip_hub_health posts with no read), and then the token goes from the first
       boot's file. A file with no token was taken already: nothing is posted.

    post_callback=False (`--no-callback`, hub.sh --cloud's first run of it, G1): steps 1 to 6 alone, on a server
    whose hub is not installed yet, so no GET /health is read, nothing is posted, and the token stays. Root's
    maintenance timer is not started yet (C2c-S2): a maintenance pass would hold the root steps' lock when hub.sh runs
    the first boot again. hub.sh then installs the hub and runs it again with the post, which starts the timer: each
    step that is done stays done.

    Returns what each step found or made. run, account, openssl, now, clock, sleep, synced, central, post, alone,
    own, git and health are for the tests: the system's shell, its users, its OpenSSL, its clocks, timedatectl,
    central_install, the platform, roots_alone, give_to_root, git_root and the hub's GET /health."""
    run, account = run or _shell, account or cloud_account
    cloud_own_tree(kit, alone)
    central = central or (lambda key, user, fleet: central_install(key, hub_user=user, fleet=fleet, kit=root_kit))
    with cloud_setup_lock(root, account("root"), "the first boot", wait=lock_wait, clock=clock, sleep=sleep):
        path = root + payload
        try:
            raw = cloud_read(path)
        except OSError as e:
            raise Stop(f"the first boot's file {payload} cannot be read: {e}") from None
        p = cloud_payload(raw)
        openssl = openssl or cloud_openssl()
        cloud_signed(p["statement_text"], p["signature"], p["owner_p256_pub"])
        if cloud_csr(p["csr_pem"], openssl)[1] != p["statement"]["csr_sha256"]:
            raise Stop("the first owner device's CSR is not the one the owner signed for: the SHA-256 of its key is "
                       "not the statement's csr_sha256.")
        fleet, done = p["fleet_id"], {"fleet_id": p["fleet_id"]}
        taken, reclaimed = p["callback_token"] is None, cloud_reclaimed(root)
        done["clock"] = cloud_clock(p["statement"]["at"], synced=synced, run=run, now=now, clock=clock, sleep=sleep,
                                    wait=clock_wait)
        say(f"the clock: {done['clock']}")
        code, out, err = run(cloud_user_script(hub_user), timeout=120)
        if code != 0:
            raise Stop(f"the users {CLOUD_GATE_USER} and {hub_user} could not be made: {(err or out).strip()[-300:]}")
        hub_ids, gate_ids, root_ids = account(hub_user), account(CLOUD_GATE_USER), account("root")
        _folder(root + CLOUD_ETC, 0o755, root_ids)
        _folder(root + CLOUD_STATE, 0o750, (hub_ids[0], gate_ids[1]))
        os.makedirs(os.path.dirname(root + CLOUD_TMPFILES), exist_ok=True)
        _put_if_other(root + CLOUD_TMPFILES, render_cloud_tmpfiles(hub_user), 0o644)
        code, out, err = run(f"systemd-tmpfiles --create {CLOUD_TMPFILES}", timeout=60)
        if code != 0:
            raise Stop(f"the folder of the hub's socket could not be made: {(err or out).strip()[-300:]}")
        if taken:
            done["hold"] = "not armed"          # the owner's launch windows of the first hour were before (C2a-S8)
        else:
            done["hold"] = cloud_reboot_hold(root, now, owner=root_ids)
            say(f"this hub does not restart after its updates until "
                f"{time.strftime('%H:%M UTC', time.gmtime(done['hold']))}")
        done["firewall"] = firewall(cloud_hub=p["private_cidr"], run=run)
        done["ssh"] = cloud_no_login(run)
        say(done["ssh"])
        done["kit"] = cloud_root_kit(kit, root_kit, git=git, own=own, alone=alone)
        say(f"root's own clone {root_kit}: {done['kit']}")
        done["ca"], ca_der = _cloud_ca(root + CLOUD_CA, hub_ids, openssl, "hub-ca", CLOUD_CA_NAME, root + CLOUD_GATE_CA)
        ca_pem = _pem_text(ca_der, "CERTIFICATE")
        _put_if_other(root + CLOUD_GATE_CA, ca_pem, 0o644, root_ids)
        say(f"the Hub CA: {done['ca']}")
        done["worker_ca"] = cloud_worker_ca(root, hub_ids, root_ids, openssl)
        say(f"the worker CA: {done['worker_ca']}")
        if cloud_server_holds(root, p["hub_hostname"], openssl, now_ts=now()):
            done["server"] = "there"
        else:
            issue_server_cert(root + CLOUD_CA, p["hub_hostname"], root + CLOUD_SERVER_CERT, root + CLOUD_SERVER_KEY,
                              openssl=openssl, key_owner=(root_ids[0], gate_ids[1]))
            done["server"] = "made"
        say(f"the server certificate for {p['hub_hostname']}: {done['server']}")
        with cloud_revoked_lock(root + CLOUD_REVOKED_LOCK, hub_ids):
            if not os.path.lexists(root + CLOUD_REVOKED):
                cloud_put(root + CLOUD_REVOKED, CLOUD_REVOKED_END + "\n", 0o644, (hub_ids[0], gate_ids[1]))
        listen = listen or cloud_public_ipv4(run)
        # 644 (N8): it holds no secret, and fleet.py verify reads it as an agent's own user too
        _put_if_other(root + CLOUD_HUB, cloud_hub_text(p, gate_ids[0], listen), 0o644, (root_ids[0], hub_ids[1]))
        owner = None if taken or reclaimed else cloud_first_owner(root, p, openssl)
        if owner:
            text = cloud_owner_text(fleet, p["statement"]["owner_key_sha256"], owner, p["owner_p256_pub"])
            _put_if_other(root + CLOUD_OWNER, text, 0o600, root_ids)
            _put_if_other(root + CLOUD_BOOTSTRAP, text, 0o640, (root_ids[0], hub_ids[1]))
            central(p["owner_p256_pub"], hub_user, fleet)
            done["owner"] = owner["state"]
            say(f"the first owner device's certificate: {owner['state']}; the hub takes the owner at its start")
        elif taken and not reclaimed:
            done["owner"] = "taken before"
            say("the platform took the first owner's certificate before: the owner is the hub's, and the first boot "
                "leaves it as it is")
        else:
            done["owner"] = "reclaimed"
            say("the owner was reclaimed on this hub (cloud-reclaim): the first boot leaves that owner as it is")
        done["git"] = cloud_git_off(hub_user, run, account)
        say(done["git"])
        done["gate"] = cloud_gate_install(root, p, listen=listen, run=run, kit=root_kit, python=python, sleep=sleep,
                                          with_maintenance=post_callback)
        say(f"the gate on port {CLOUD_PORT}: {done['gate']}, as {CLOUD_GATE_USER}")
        if taken:
            done["callback"] = "taken before"
            say("the platform took the hub's certificates before: nothing is posted again")
            return done
        if not owner:
            done["callback"] = "not posted"
            say("the hub's certificates are not posted: the owner of now was reclaimed, and the platform waits for "
                "the first owner's")
            return done
        if not post_callback:
            done["callback"] = "later"
            say("the hub's certificates go to the platform in the next run, once the hub runs (--no-callback): the "
                "callback token stays until then")
            return done
        if skip_hub_health:
            done["hub"] = "not read"
            say("the hub's GET /health is not read (--skip-hub-health): the platform is told that this hub runs")
        else:
            health = health or (lambda: cloud_hub_answers(run, socket_path=root + CLOUD_SOCKET,
                                                          hostname=p["hub_hostname"], python=python))
            if not cloud_hub_up(health, clock=clock, sleep=sleep, wait=health_wait):
                raise Stop(f"the hub does not answer GET /health on its socket {CLOUD_SOCKET} after {health_wait} "
                           f"seconds, so the platform is not told that this hub runs. Run this again once the hub "
                           f"runs: each step that is done stays done.")
            done["hub"] = "answers"
            say("the hub answers on its socket, as the gate reaches it")
        said = cloud_callback(p["callback_url"], {"fleet_id": fleet, "token": p["callback_token"],
                                                  "hub_ca_pem": ca_pem, "owner_cert_pem": owner["cert_pem"]},
                              post=post, clock=clock, sleep=sleep, wait=callback_wait)
        cloud_scrub_token(path, raw)
        done["callback"] = "repeat" if said.get("repeat") is True else "taken"
        say("the platform took the hub's certificates, and the callback token is gone from this server")
        return done


def cloud_revoke(path, digests, *, lock, owner=None, lock_owner=None):
    """revoked.txt with these digests added, written whole (cloud_put) in its writer's form (cloud_hub
    .write_revocation_list: one digest a line, sorted, then `# end`), under revoked.txt's shared lock
    (cloud_revoked_lock: `lock`, the hub's user's lock_owner) from its read to its write. A file that is there and is
    not in that form stops the step: the gate refuses each device while it is broken, and a guess here could let a
    revoked one in."""
    with cloud_revoked_lock(lock, lock_owner):
        return cloud_revoke_locked(path, digests, owner)[0]


def cloud_revoke_locked(path, digests, owner=None):
    """cloud_revoke's read and write, while its caller holds revoked.txt's lock. Returns (the digests that this added,
    every digest that the file holds now)."""
    try:
        text = cloud_read(path, 4 << 20).decode("ascii")
    except FileNotFoundError:
        text = CLOUD_REVOKED_END + "\n"
    except (OSError, UnicodeError) as e:
        raise Stop(f"{path} cannot be read: {e}") from None
    kept, ended = set(), False
    for line in text.splitlines():
        line = line.strip()
        if ended and line:
            raise Stop(f"{path} has lines after its `# end`: nothing was revoked.")
        if line == CLOUD_REVOKED_END:
            ended = True
            continue
        digest = line.split("#", 1)[0].strip().lower()
        if digest and not CLOUD_HEX64.fullmatch(digest):
            raise Stop(f"{path} has a line that is no digest: nothing was revoked.")
        if digest:
            kept.add(digest)
    if not ended:
        raise Stop(f"{path} has no `# end`: it may be cut short, so nothing was revoked.")
    cloud_put(path, "".join(f"{d}\n" for d in sorted(kept | set(digests))) + CLOUD_REVOKED_END + "\n", 0o644, owner)
    return sorted(set(digests) - kept), kept | set(digests)


def cloud_reclaim(csr_pem, *, owner_key=None, owner_key_sha256=None, revoke=(), hub_user="fleet", root="", run=None,
                  account=None, openssl=None, now=time.time, central=None, kit=KIT, root_kit=ROOT_KIT, alone=None,
                  lock_fd=None, cert=None, issued=None):
    """`cloud-reclaim`, the operator's Level 3 recovery (C-M10), as root on a cloud hub through the provider's
    console, on the first boot's code: the owner lost every device. The new owner's P-256 key and the SHA-256 of
    their new bearer key are both required (C2a-M2): no key of the lost owner stays. The CSR is checked first; then,
    with the hub stopped (cloud_hub_stop, as `claim --reclaim` stops it) and under the first boot's lock:
    a new owner certificate (CN owner-reclaim-<time>); root's last owner certificate and the digests given revoked in
    revoked.txt (cloud_revoke, under its shared lock); the reclaim's mark (CLOUD_RECLAIMED), so no first boot takes
    the owner back; root's record and bootstrap-owner.json of the new owner, with reclaimed true and revoke_before:
    the hub revokes every owner and device certificate that it issued before it, the phones' and the lost device's
    renewals too, before it opens its socket; and the central vault's owner key (central_config writes this key alone,
    so the lost owner's key goes). Then the hub starts again, also when a step stopped. Returns {fleet_id, hub_ca_pem,
    owner_cert_pem, owner_cert_tbs_sha256}: public values only, for the operator to give to the owner.

    This runs the reclaim. The operator's command asks cloud_reclaim_request first, which runs it only as the fleet's
    reclaim_policy allows (cloud_recovery). lock_fd: the root steps' lock that the caller holds already (root's
    maintenance, when a delayed reclaim is due).

    Level 3 takes a new key alone (Hugo 9): a key that the central vault holds already stops a reclaim that issued no
    certificate yet (cloud_reclaim_fresh), and the central vault is installed with this key exactly (central_install's
    exact form), so no key of the lost owner signs after it. cert: the certificate that a run of the record's journal
    issued already, used again so that a retry issues no second one; issued(cert): called once the new certificate is
    issued, before anything else, so the journal keeps it (cloud_recovery_commit)."""
    run, account = run or _shell, account or cloud_account
    cloud_own_tree(kit, alone)
    central = central or (lambda key, user, fleet: central_install(key, hub_user=user, fleet=fleet, kit=root_kit,
                                                                   exact=[key], lock=central_lock_arg()))
    with cloud_setup_lock(root, account("root"), "the reclaim", fd=lock_fd):
        conf = cloud_hub_settings(root)
        if conf is None:
            raise Stop(f"this server is no cloud hub ({CLOUD_HUB} is not there), so nothing was reclaimed.")
        if owner_key is None or owner_key_sha256 is None:
            raise Stop("a reclaim names the new owner's own keys, --owner-p256-pub and --owner-key-sha256: no key of "
                       "the lost owner stays. Nothing was reclaimed.")
        owner_public_key(owner_key, "--owner-p256-pub")
        if not isinstance(owner_key_sha256, str) or not CLOUD_HEX64.fullmatch(owner_key_sha256):
            raise Stop("--owner-key-sha256 is the SHA-256 of the owner's bearer key, in lowercase hex.")
        revoke = sorted({d.strip().lower() for d in revoke if d.strip()})
        if not all(CLOUD_HEX64.fullmatch(d) for d in revoke):
            raise Stop("--revoke-tbs names certificates by their tbsCertificate SHA-256, in hex, with commas.")
        openssl = openssl or cloud_openssl()
        cloud_csr(csr_pem, openssl)             # the new device's CSR, before anything stops
        if cert is None:
            cloud_reclaim_fresh(root, conf["fleet_id"], owner_key)
        try:
            before = cloud_tbs_sha256(_pem(cloud_read(root + CLOUD_OWNER_CERT).decode("ascii"), "CERTIFICATE"))
        except FileNotFoundError:
            before = None
        except (OSError, ValueError, UnicodeError) as e:
            raise Stop(f"the owner certificate before ({CLOUD_OWNER_CERT}) cannot be read: {e}") from None
        try:
            ca_pem = _pem_text(_pem(cloud_read(root + CLOUD_GATE_CA).decode("ascii"), "CERTIFICATE"), "CERTIFICATE")
        except (OSError, ValueError, UnicodeError) as e:
            raise Stop(f"the Hub CA's certificate cannot be read: {e}") from None
        root_ids, hub_ids, gate_ids = account("root"), account(hub_user), account(CLOUD_GATE_USER)
        revoke_before = int(now())
        stopped = cloud_hub_stop(hub_user, run, account)
        try:
            if cert is None:
                cert = cloud_owner_cert(root + CLOUD_CA, csr_pem, f"owner-reclaim-{revoke_before}", openssl=openssl)
                cert = {k: cert[k] for k in ("cert_pem", "tbs_sha256", "cn", "not_after")}
                if issued is not None:
                    issued(cert)
            digests = {*revoke, *([before] if before else [])} - {cert["tbs_sha256"]}
            revoked = cloud_revoke(root + CLOUD_REVOKED, digests, lock=root + CLOUD_REVOKED_LOCK,
                                   owner=(hub_ids[0], gate_ids[1]), lock_owner=hub_ids)
            cloud_put(root + CLOUD_RECLAIMED, f"{revoke_before}\n", 0o644, root_ids)
            text = cloud_owner_text(conf["fleet_id"], owner_key_sha256, cert, owner_key, reclaimed=True,
                                    revoke_before=revoke_before)
            cloud_put(root + CLOUD_OWNER_CERT, cert["cert_pem"], 0o644, root_ids)
            cloud_put(root + CLOUD_OWNER, text, 0o600, root_ids)
            cloud_put(root + CLOUD_BOOTSTRAP, text, 0o640, (root_ids[0], hub_ids[1]))
            central(owner_key, hub_user, conf["fleet_id"])
            say(f"revoked {len(revoked)} certificates; the new owner certificate {cert['cn']} is the hub's owner at "
                f"its next start, which revokes each certificate that the hub issued before {revoke_before}")
        finally:
            if stopped:
                code, said = cloud_hub_service("start", hub_user, run, account)
                say("systemd accepted the start request. The hub takes the new owner at startup." if code == 0 else
                    f"the hub's service did not start again ({said[-200:] or code}): start it with `runuser -u "
                    f"{hub_user} -- systemctl --user start {HUB_SERVICE}`")
    return {"fleet_id": conf["fleet_id"], "hub_ca_pem": ca_pem, "owner_cert_pem": cert["cert_pem"],
            "owner_cert_tbs_sha256": cert["tbs_sha256"]}


# ---------------------------------------------------------------- the owner's recovery and the reclaim policy (B-50)
#
# cloud_recovery holds the rules; these steps read and write its record (CLOUD_RECOVERY) as root, under the root steps'
# lock, and carry out what it decides: a reclaim (cloud_reclaim), a new owner key set or a new recovery key in the
# central vault. The countdown moves at each run of root's maintenance (every 15 minutes), by the boot's id and its
# monotonic clock, and is on disk after each run, so a restart keeps what was counted and the time off counts nothing.

def cloud_boot_id(root=""):
    """This boot's id (the kernel's random boot_id), which tells cloud_recovery.tick that the machine started again."""
    try:
        return cloud_read(root + "/proc/sys/kernel/random/boot_id", 64).decode("ascii").strip()
    except (OSError, UnicodeError):
        raise Stop("this machine's boot id cannot be read, so no countdown of a recovery moves.") from None


def cloud_beta(root=""):
    """True when the platform marked this hub as one of the beta (CLOUD_BETA, a plain file of root's alone)."""
    try:
        info = os.lstat(root + CLOUD_BETA)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def cloud_recovery_texts(root):
    """(record text, anchor text, staged text) as they are on disk, None for one that is not there; Stop when one
    cannot be read."""
    found = []
    for path in (CLOUD_RECOVERY, CENTRAL_RECOVERY_ANCHOR, CENTRAL_RECOVERY_STAGED):
        try:
            found.append(cloud_read(root + path).decode("utf-8"))
        except FileNotFoundError:
            found.append(None)
        except (OSError, UnicodeError) as e:
            raise Stop(f"{path} cannot be read: {e}") from None
    return found


def cloud_recovery_read(root, fleet, account=None, hub_user="fleet"):
    """The recovery record (cloud_recovery.parse_state), checked against its anchor (cloud_recovery.anchored): the
    defaults on a first start, when neither is there; Stop when the record is broken, lost or not the anchor's, so
    that no step goes on from a record that it cannot trust (fail closed). With `account` (root's steps under their
    lock), a write that stopped before its commit is finished first from its staged copy (cloud_recovery.unfinished):
    the anchor named that text as the next one before the record changed, so it is the write that root began."""
    text, anchor, staged = cloud_recovery_texts(root)
    try:
        if account is not None:
            forward = cloud_recovery.unfinished(text, anchor, staged, fleet)
            if forward is not None:
                cloud_recovery.parse_state(forward, fleet)
                cloud_recovery_commit_text(root, fleet, forward, account, hub_user)
                text, anchor, staged = cloud_recovery_texts(root)
        cloud_recovery.anchored(text, anchor, fleet)
        return cloud_recovery.parse_state(text, fleet)
    except cloud_recovery.Refused as e:
        raise Stop(f"the recovery record {CLOUD_RECOVERY}: {e}. No recovery step runs until root puts it right.") \
            from None


def cloud_recovery_commit_text(root, fleet, text, account, hub_user):
    """The last three steps of a write whose staged copy is `text` and whose anchor names it as next: the record, the
    anchor that names it alone (committed), and the staged copy gone. Each file is written whole, fsynced, and its
    folder fsynced (cloud_put), in this order, so no crash leaves a state that names two texts once it is committed."""
    cloud_put(root + CLOUD_RECOVERY, text, 0o640, (account("root")[0], account(hub_user)[1]))
    cloud_put(root + CENTRAL_RECOVERY_ANCHOR, cloud_recovery.anchor_text(fleet, text), 0o644, account("root"))
    with contextlib.suppress(FileNotFoundError):
        os.unlink(root + CENTRAL_RECOVERY_STAGED)
    cloud_fsync_dir(os.path.dirname(root + CENTRAL_RECOVERY_STAGED))


def cloud_recovery_write(root, state, account, hub_user):
    """The record, under a commit of its own (Hugo 2): the new text staged (CENTRAL_RECOVERY_STAGED); the anchor names
    the committed text and the new one as next; the record; the anchor names the new text alone; the staged copy
    gone. Only then is the write done. A write that stops before the anchor's commit is finished by root's next step
    from the staged copy (cloud_recovery_read), and while it is not, every reader refuses the record: no old text
    passes again, also not the record of before a cancel."""
    try:
        text = cloud_recovery.state_text(state)
    except cloud_recovery.Refused as e:
        raise Stop(str(e)) from None
    before, anchor, _ = cloud_recovery_texts(root)
    try:
        cloud_recovery.anchored(before, anchor, state["fleet"])
    except cloud_recovery.Refused as e:
        raise Stop(f"the recovery record {CLOUD_RECOVERY}: {e}. It was not written.") from None
    cloud_put(root + CENTRAL_RECOVERY_STAGED, text, 0o600, account("root"))
    cloud_put(root + CENTRAL_RECOVERY_ANCHOR, cloud_recovery.anchor_text(state["fleet"], before, text), 0o644,
              account("root"))
    cloud_recovery_commit_text(root, state["fleet"], text, account, hub_user)


def central_owner_keys_now(root="", fleet=None):
    """The central vault's owner keys of now, from its configuration: the owner key set that signs. With `fleet`, the
    configuration must name exactly this hub's fleet: a configuration of another fleet verifies nothing."""
    try:
        conf = json.loads(cloud_read(root + CENTRAL_CONF).decode("utf-8"))
        keys = cloud_recovery.owner_key_set(conf["owner_keys"])
        named = conf["fleet"]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, RecursionError) as e:
        raise Stop(f"the central vault's owner keys ({CENTRAL_CONF}) cannot be read: {e}") from None
    if fleet is not None and named != fleet:
        raise Stop(f"the central vault's configuration ({CENTRAL_CONF}) names another fleet than this hub's, so no "
                   f"recovery statement is checked against it")
    return keys


def central_recovery_pub(root, fleet):
    """The central vault's copy of recovery_sign_p256_pub, or None when it has none. A copy of another fleet, or one
    that is not a key, is none."""
    try:
        said = json.loads(cloud_read(root + CENTRAL_RECOVERY_SIGN).decode("utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError, RecursionError) as e:
        raise Stop(f"the central vault's recovery key copy ({CENTRAL_RECOVERY_SIGN}) cannot be read: {e}") from None
    if not isinstance(said, dict) or set(said) != {"v", "fleet", "recovery_sign_p256_pub"} or said["v"] != 1 or \
            said["fleet"] != fleet:
        return None
    return said["recovery_sign_p256_pub"]


def central_recovery_put(root, fleet, pub, account):
    if pub is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(root + CENTRAL_RECOVERY_SIGN)
        return
    cloud_put(root + CENTRAL_RECOVERY_SIGN, json.dumps({"v": 1, "fleet": fleet, "recovery_sign_p256_pub": pub},
                                                       sort_keys=True) + "\n", 0o644, account("root"))


def central_owner_keys_set(keys, hub_user, fleet, kit=ROOT_KIT, install=None):
    """The central vault's owner keys made exactly `keys`, in one run of central_install's exact form: one write and
    one start of the vault, so no removed key signs after it and no list of 8 keys stops half way. Inside a recovery
    step, which holds the central vault's lock already (central_lock), the run takes none of its own. A run that is
    cut short is run again whole from the record's journal (cloud_recovery_resume)."""
    (install or central_install)(keys[0], hub_user=hub_user, fleet=fleet, kit=kit, exact=list(keys),
                                 lock=central_lock_arg())


def cloud_owner_inventory(root, hub_user):
    """Each owner certificate that the hub issued and has not revoked, from its own records (cloud_device_certs), read
    only: {tbsCertificate SHA-256: {"renewed_from", "not_after", "owner_key_sha256"}}: owner_key_sha256 is the hash of
    the owner key that the certificate is bound to (B4), or None for one bound to none. The hub's home is the hub user's own
    (hub_account), never the ownership callback of the root steps, which gives (uid, gid) (cloud_account). Stop when
    they cannot be read: a recovery revokes what it does not know of, so it does not go on without them."""
    home = hub_account(hub_user)["home"]
    try:
        db = os.path.join(root + home, ".fleet", "pilot.db")
        if not os.path.exists(db):
            raise OSError(errno.ENOENT, "no records", db)
        con = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            columns = {r[1] for r in con.execute("PRAGMA table_info(cloud_device_certs)").fetchall()}
            parent = "renewed_from" if "renewed_from" in columns else "NULL"
            bound = "owner_key_sha256" if "owner_key_sha256" in columns else "NULL"
            rows = con.execute(f"SELECT tbs_sha256, {parent}, not_after, {bound} FROM cloud_device_certs WHERE "
                               "role='owner' AND revoked_at IS NULL").fetchall()
        finally:
            con.close()
    except (sqlite3.Error, OSError, KeyError, TypeError) as e:
        raise Stop(f"the hub's owner certificates cannot be read, so no recovery revokes and none is done: {e}") \
            from None
    found = {}
    for tbs, renewed_from, not_after, key in rows:
        tbs = str(tbs).lower()
        if not CLOUD_HEX64.fullmatch(tbs) or renewed_from is not None and not CLOUD_HEX64.fullmatch(str(renewed_from)) \
                or not isinstance(not_after, (int, float)):
            raise Stop("the hub's records name an owner certificate that is no SHA-256, so no recovery is done")
        found[tbs] = {"renewed_from": None if renewed_from is None else str(renewed_from).lower(),
                      "not_after": float(not_after),
                      # a value that is no SHA-256 binds the certificate to no key, so it is never kept
                      "owner_key_sha256": key if isinstance(key, str) and CLOUD_HEX64.fullmatch(key) else None}
    return found


def cloud_revoked_read(path):
    """The digests of revoked.txt, as the gate reads them (cloud_hub.read_revocation_list), each request; Stop when it
    is there and broken."""
    try:
        return hub.cloud_hub.read_revocation_list(path)
    except (OSError, ValueError) as e:
        raise Stop(f"{path} cannot be read: {e}") from None


def cloud_owner_live(inventory, revoked, at):
    """The owner certificates of `inventory` that the gate lets in at `at`: not ended, and not in revoked.txt, also
    when the hub's records have not taken that revocation yet."""
    return {d for d, row in inventory.items() if row["not_after"] > at and d not in revoked}


def cloud_kept(keep, inventory, live, keys=None):
    """What a recovery keeps (Hugo 7): each certificate of keep_tbs that is live, and each live certificate that one of
    those renewed into, and so on. A device renews before its certificate ends, so the device that the statement kept
    keeps its renewals, and every other owner certificate goes. keys (the hashes of the new owner key set, B4): only a
    certificate bound to one of them is kept (inventory's owner_key_sha256), so a journal decided before the binding
    existed never keeps the lost device's certificate, nor one bound to no key."""
    live = {d for d in live if keys is None or inventory[d].get("owner_key_sha256") in keys}
    kept = set(keep) & live
    while True:
        more = {d for d in live - kept if inventory[d]["renewed_from"] in kept}
        if not more:
            return kept
        kept |= more


def cloud_recovery_revoke(keep, *, root, hub_user, account, owner_certs, now, put_kept, keys=None, signer=None):
    """Every owner certificate that the hub issued, but those that it keeps (cloud_kept), revoked in revoked.txt, which
    the gate reads at each request (Hugo 7). Under revoked.txt's lock from the read of the hub's records to the check
    after the write: a renewal registers under that lock too (ui_cloud_cert_renew), so none comes in between that this
    does not see. The record names what it kept first (put_kept: the record's kept), so the hub's cascade from a
    revoked parent spares those (auth.cloud_cert_descendants_revoked). Superseded, with nothing more revoked, before
    any renewal is counted, unless every certificate of keep_tbs is live now and bound to a key of the new owner key
    set (keys, B4), and one of them to the Level 1 signer's key (signer), as at the take and the completion
    (cloud_recovery.live_keep): a certificate that ended during an interruption never lets the change run without
    it, and above all not without the signer's device. After the write, revoked.txt is read again as the gate reads
    it: no kept certificate in it, and every other one."""
    hub_ids, gate_ids = account(hub_user), account(CLOUD_GATE_USER)
    path = root + CLOUD_REVOKED
    with cloud_revoked_lock(root + CLOUD_REVOKED_LOCK, hub_ids):
        inventory = owner_certs()
        live = cloud_owner_live(inventory, cloud_revoked_read(path), now())
        lost = [d for d in keep if d not in live or
                keys is not None and inventory[d].get("owner_key_sha256") not in keys]
        if lost:
            raise Superseded(f"{len(lost)} certificate(s) that the recovery keeps (keep_tbs) are no longer live owner "
                             f"certificates bound to a key of the new owner key set: it is not carried out without "
                             f"them, and nothing more was revoked. An owner device signs a new recovery, or the "
                             f"operator's reclaim (Level 3) is the way back.")
        if signer is not None and not any(inventory[d].get("owner_key_sha256") == signer for d in keep):
            raise Superseded("no certificate that the recovery keeps is of the owner device that signed it: nothing "
                             "more was revoked. An owner device signs a new recovery.")
        kept = cloud_kept(keep, inventory, live, keys)
        if not kept:
            raise Superseded("no certificate that the recovery keeps (keep_tbs) is a live owner certificate bound to a "
                             "key of the new owner key set now, so it would leave the owner with no device: nothing "
                             "more was revoked. An owner device signs a new recovery, or the operator's reclaim "
                             "(Level 3) is the way back.")
        if len(kept) > cloud_recovery.KEPT_MOST:
            raise Superseded(f"the recovery would keep {len(kept)} certificates, more than {cloud_recovery.KEPT_MOST}: "
                       f"nothing was revoked.")
        put_kept(sorted(kept))
        gone = sorted(set(inventory) - kept)
        cloud_revoke_locked(path, gone, (hub_ids[0], gate_ids[1]))
        listed = cloud_revoked_read(path)
        if listed & kept or not set(gone) <= listed:
            raise Stop("revoked.txt does not hold what the recovery wrote: it is run again from the journal.")
    return gone


class Superseded(Stop):
    """An effect of the record's journal that can never pass any more (Vera NEW-3): the central vault's owner keys
    are neither the ones that it was decided on nor the ones that it installs, a certificate of its keep_tbs is no
    longer live and bound to a key of the new set, none is the Level 1 signer's, or it does not name its signer.
    cloud_recovery_commit ends the journal then as recovery_superseded (state: the record that it wrote), and a
    statement that led to it is not taken again."""
    state = None


def cloud_recovery_effect(effect, *, root, fleet, hub_user, account, central_keys, reclaim, lock_fd, owner_certs,
                          now, put_kept, issued, put_revoked, **_):
    """Carry out what the record decided. Each form is safe to carry out again: the record's journal (applying) does
    so after a step that stopped half way. An owner key change checks first that the central vault holds the key set
    that it was decided on, or the one that it puts in place (a run that stopped after the install): a key set that a
    Mac changed since then is no source of this change (Hugo 4). A recovery's journal of an older hub, which does not
    name its signer (by), ends as superseded: its Level 1 signer cannot be checked again. A recovery whose journal
    says that its revocation was read back (revoked, F5-1) and whose new key set is installed already revoked everything
    before the install, so only the install runs again: the change took effect, and a kept certificate that ended since
    then does not undo it. A key set that is the new one without that mark (a Mac or an operator put it in place after
    the journal was written, before the revocation) is no sign of a revocation: the whole check and revocation run."""
    if effect is None:
        return
    if "owner_keys" in effect:
        found = cloud_recovery.key_set_sha256(central_owner_keys_now(root, fleet))
        new = cloud_recovery.key_set_sha256(effect["owner_keys"])
        if found not in {effect["basis"], new}:
            raise Superseded("the central vault's owner keys changed since the recovery was decided, so it is not "
                             "carried out: an owner device signs it again")
        if effect.get("revoked") is not True or found != new:
            if "by" not in effect:
                raise Superseded("the journal is of an older hub and does not name the owner device that signed the "
                                 "recovery, so it is not carried out: nothing more was revoked. An owner device signs "
                                 "it again.")
            cloud_recovery_revoke(effect["keep_tbs"], root=root, hub_user=hub_user, account=account,
                                  owner_certs=owner_certs, now=now, put_kept=put_kept,  # before the keys: done = revoked
                                  keys={cloud_recovery.key_hash(k) for k in effect["owner_keys"]}, signer=effect["by"])
            put_revoked()           # revoked.txt was read back: only now may a run again skip the revocation
        central_keys(effect["owner_keys"], hub_user, fleet)
    elif "policy" in effect:
        central_recovery_put(root, fleet, effect["recovery_sign_p256_pub"], account)
    elif "reclaim" in effect:
        p = effect["reclaim"]
        reclaim(p["csr_pem"], owner_key=p["owner_key"], owner_key_sha256=p["owner_key_sha256"], revoke=p["revoke"],
                hub_user=hub_user, root=root, lock_fd=lock_fd, cert=effect["cert"], issued=issued)
        central_recovery_put(root, fleet, None, account)        # N6: the owner before's recovery key goes too


def cloud_recovery_commit(state, effect, *, after=None, **steps):
    """Keep `state` with `effect` carried out: the record with the effect in its journal (applying) first, then the
    effect, then the record without it (after(state) when given: the immediate reclaim's record of after). A step that
    stops after the first write leaves the journal, and the next run carries it out again before anything else
    (cloud_recovery_resume). What the effect learns on the way goes into the journal at once: the certificates that a
    recovery kept (kept), and the certificate that a reclaim issued (cert), so a second run issues none. An effect
    that can never pass (Superseded) ends the journal as recovery_superseded, with the record and its anchor written
    whole, and the Stop goes on to the caller."""
    root, account, hub_user = steps["root"], steps["account"], steps["hub_user"]
    if effect is not None:
        held = {"state": dict(state, applying=effect)}
        cloud_recovery_write(root, held["state"], account, hub_user)

        def put_kept(kept):
            held["state"] = dict(held["state"], kept=kept)
            cloud_recovery_write(root, held["state"], account, hub_user)

        def put_revoked():
            held["state"] = dict(held["state"], applying=dict(held["state"]["applying"], revoked=True))
            cloud_recovery_write(root, held["state"], account, hub_user)

        def issued(cert):
            held["state"] = dict(held["state"], applying=dict(held["state"]["applying"], cert=cert))
            cloud_recovery_write(root, held["state"], account, hub_user)
        try:
            cloud_recovery_effect(held["state"]["applying"], put_kept=put_kept, issued=issued, put_revoked=put_revoked,
                                  **steps)
        except Superseded as e:     # it can never pass: the journal ends, and what it revoked already stays
            e.state = cloud_recovery.abandoned(dict(held["state"], applying=None), now=int(steps["now"]()),
                                               reason=str(e))
            cloud_recovery_write(root, e.state, account, hub_user)
            raise
        state = dict(held["state"], applying=None)
    if after is not None:
        state = after(state)
    cloud_recovery_write(root, state, account, hub_user)
    return state


def cloud_recovery_resume(state, **steps):
    """The record with an effect that a step left in its journal carried out and the journal ended. An immediate
    reclaim that issued no certificate yet is asked again first (Hugo 7): a hub that left the beta, or whose policy is
    no longer immediate, runs none, and the record says so (cloud_recovery.withdrawn). An effect that can never pass
    any more (Superseded: the owner keys moved, a kept certificate is no longer live and bound, the Level 1 signer's
    is not among them, or the journal does not name its signer) ends as recovery_superseded, and the step goes on with
    that record, so a tick, a new statement and Level 3 still run (Vera NEW-3)."""
    e = state["applying"]
    if e is None:
        return state
    at = int(steps["now"]())
    if "reclaim" in e and e["immediate"]:
        if e["cert"] is None:
            try:
                cloud_recovery.reclaim_decision(state["reclaim_policy"], steps["beta"])
            except cloud_recovery.Refused as why:
                state = cloud_recovery.withdrawn(dict(state, applying=None), now=at, reason=str(why))
                cloud_recovery_write(steps["root"], state, steps["account"], steps["hub_user"])
                return state
        return cloud_recovery_commit(dict(state, applying=None), e,
                                     after=lambda s: cloud_recovery.reclaimed(s, now=at), **steps)
    try:
        return cloud_recovery_commit(dict(state, applying=None), e, **steps)
    except Superseded as why:
        say(f"the recovery that the journal held ended as superseded: {why}")
        return why.state


def cloud_recovery_steps(root, fleet, hub_user, account, *, central_keys, reclaim, owner_certs, now, beta):
    """What the record's journal needs to carry an effect out, for cloud_recovery_commit and cloud_recovery_resume."""
    return dict(root=root, fleet=fleet, hub_user=hub_user, account=account,
                central_keys=central_keys or central_owner_keys_set, reclaim=reclaim or cloud_reclaim,
                lock_fd=_CLOUD_SETUP_HELD, now=now, beta=beta,
                owner_certs=owner_certs or (lambda: cloud_owner_inventory(root, hub_user)))


def cloud_live_certs(steps):
    """The live owner certificates of now (cloud_owner_live), each with the hash of the owner key that it is bound to
    or None ({tbs: owner_key_sha256}, B4), for the checks of a take and a completion: a function that reads them when
    it is called, so that only a recovery's checks read the hub's records (cloud_recovery.live_keep), and a cancel, a
    policy change or a reclaim never needs them."""
    def read():
        inventory = steps["owner_certs"]()
        live = cloud_owner_live(inventory, cloud_revoked_read(steps["root"] + CLOUD_REVOKED), steps["now"]())
        return {d: inventory[d].get("owner_key_sha256") for d in live}
    return read


def cloud_reclaim_request(csr_pem, *, owner_key=None, owner_key_sha256=None, revoke=(), hub_user="fleet", root="",
                          account=None, openssl=None, now=time.time, monotonic=time.monotonic, beta=None,
                          reclaim=None, owner_certs=None):
    """`cloud-reclaim` as the fleet's reclaim_policy allows it (cloud_recovery.reclaim_decision): "immediate" on a hub
    of the beta runs the reclaim now (cloud_reclaim); "delayed_7d" checks what it can and keeps the reclaim pending for
    7 days of counted time, which root's maintenance runs when no owner device cancelled it and the policy still
    allows it; "disabled", and "immediate" elsewhere, Stop with nothing changed. The CSR and the new owner key's
    freshness are checked under every policy before the record changes (Hugo 7). Returns cloud_reclaim's answer, or
    {"pending": {id, required_seconds}}."""
    account = account or cloud_account
    conf = cloud_hub_settings(root)
    if conf is None:
        raise Stop(f"this server is no cloud hub ({CLOUD_HUB} is not there), so nothing was reclaimed.")
    if owner_key is None or owner_key_sha256 is None:
        raise Stop("a reclaim names the new owner's own keys, --owner-p256-pub and --owner-key-sha256: no key of "
                   "the lost owner stays. Nothing was reclaimed.")
    owner_public_key(owner_key, "--owner-p256-pub")
    if not isinstance(owner_key_sha256, str) or not CLOUD_HEX64.fullmatch(owner_key_sha256):
        raise Stop("--owner-key-sha256 is the SHA-256 of the owner's bearer key, in lowercase hex.")
    revoke = sorted({d.strip().lower() for d in revoke if d.strip()})
    if not all(CLOUD_HEX64.fullmatch(d) for d in revoke):
        raise Stop("--revoke-tbs names certificates by their tbsCertificate SHA-256, in hex, with commas.")
    beta = cloud_beta(root) if beta is None else beta
    fleet = conf["fleet_id"]
    with cloud_setup_lock(root, account("root"), "the reclaim's request"), central_lock(root):
        steps = cloud_recovery_steps(root, fleet, hub_user, account, central_keys=None, reclaim=reclaim,
                                     owner_certs=owner_certs, now=now, beta=beta)
        state = cloud_recovery_resume(cloud_recovery_read(root, fleet, account, hub_user), **steps)
        payload = {"csr_pem": csr_pem, "owner_key": owner_key, "owner_key_sha256": owner_key_sha256,
                   "revoke": revoke}
        try:
            cloud_recovery.reclaim_decision(state["reclaim_policy"], beta)
            cloud_recovery.reclaim_payload(payload)
        except cloud_recovery.Refused as e:
            raise Stop(f"{e}. Nothing was reclaimed.") from None
        cloud_csr(csr_pem, openssl or cloud_openssl())          # a CSR that would fail later fails now, also at once
        cloud_reclaim_fresh(root, fleet, owner_key)
        try:
            decision, state = cloud_recovery.request_reclaim(state, payload, beta=beta, now=int(now()),
                                                             boot=cloud_boot_id(root), mono=monotonic())
        except cloud_recovery.Refused as e:
            raise Stop(f"{e}. Nothing was reclaimed.") from None
        if decision == "now":
            answer = {}

            def run_now(*args, **kwargs):
                answer.update(steps["reclaim"](*args, **kwargs))
            at = int(now())
            cloud_recovery_commit(state, {"reclaim": payload, "immediate": True, "cert": None},
                                  after=lambda s: cloud_recovery.reclaimed(s, now=at), **dict(steps, reclaim=run_now))
            return answer
        cloud_recovery_write(root, state, account, hub_user)
        p = state["pending"]
        say(f"the reclaim is pending ({p['id']}): it runs after {p['required'] // 86400} days of counted time, unless "
            f"an owner device cancels it; every owner device sees its countdown")
        return {"pending": {"id": p["id"], "required_seconds": p["required"]}}


def cloud_reclaim_fresh(root, fleet, owner_key):
    """Stop when the reclaim's new owner key is an owner key of the central vault already (Hugo 9): a reclaim installs
    one key alone, and a key that the lost owner enrolled is no new owner. No central configuration is no key."""
    try:
        keys = central_owner_keys_now(root, fleet) if os.path.lexists(root + CENTRAL_CONF) else []
    except Stop:
        raise Stop("the central vault's owner keys cannot be read, so the reclaim's key is not known to be new: "
                   "nothing was reclaimed.") from None
    if cloud_recovery.key_hash(owner_key) in {cloud_recovery.key_hash(k) for k in keys}:
        raise Stop("--owner-p256-pub is an owner key of this hub already: a reclaim takes a new key that no device "
                   "of the lost owner holds. Nothing was reclaimed.")


def cloud_recovery_take(text, signatures, *, root="", hub_user="fleet", account=None, now=time.time,
                        monotonic=time.monotonic, beta=None, central_keys=None, reclaim=None, lock_fd=None,
                        owner_certs=None):
    """One signed statement (cloud_recovery.take): a cancel, a Level 1 or 2 recovery, or a policy or recovery-key
    change. The owner keys are the central vault's of now, whose configuration must name this hub's fleet, and the
    recovery key the central vault's copy, never the statement's, read under the central vault's lock, which this
    step holds until the change is installed (central_lock, Hugo 4). What it decides is carried out under the record's
    journal (cloud_recovery_commit). Returns {"outcome", "pending"}."""
    account = account or cloud_account
    conf = cloud_hub_settings(root)
    if conf is None:
        raise Stop(f"this server is no cloud hub ({CLOUD_HUB} is not there): it takes no recovery statement.")
    fleet = conf["fleet_id"]
    beta = cloud_beta(root) if beta is None else beta
    with cloud_setup_lock(root, account("root"), "the recovery statement", fd=lock_fd), central_lock(root):
        steps = cloud_recovery_steps(root, fleet, hub_user, account, central_keys=central_keys, reclaim=reclaim,
                                     owner_certs=owner_certs, now=now, beta=beta)
        state = cloud_recovery_resume(cloud_recovery_read(root, fleet, account, hub_user), **steps)
        try:
            outcome, state, effect = cloud_recovery.take(
                state, text, signatures, owner_keys=central_owner_keys_now(root, fleet),
                recovery_pub=central_recovery_pub(root, fleet), beta=beta, now=int(now()),
                boot=cloud_boot_id(root), mono=monotonic(), owner_certs=cloud_live_certs(steps))
        except cloud_recovery.Refused as e:
            raise Stop(f"the recovery statement was not taken: {e}") from e
        state = cloud_recovery_commit(state, effect, **steps)
        return {"outcome": outcome, "pending": (state["pending"] or {}).get("id")}


def cloud_recovery_tick(*, root="", hub_user="fleet", account=None, now=time.time, monotonic=time.monotonic,
                        beta=None, central_keys=None, reclaim=None, lock_fd=None, owner_certs=None):
    """Root's maintenance's step of the recovery, under the root steps' lock and the central vault's lock from its
    first read to its last write: an effect that a step left in the journal carried out; then the moment of this run
    fixed, before the inbox is read (Hugo 3); then every statement that the hub handed on before it
    (cloud_recovery_inbox), so that a cancel that came in time wins over the countdown; then the countdown moved on to
    that moment and kept on disk, and a pending change whose counted time is over carried out after the checks of
    this moment (cloud_recovery.complete), never in a run that kept a statement of the inbox for later. Returns its
    words."""
    account = account or cloud_account
    conf = cloud_hub_settings(root)
    if conf is None:
        return None
    fleet = conf["fleet_id"]
    beta = cloud_beta(root) if beta is None else beta
    with cloud_setup_lock(root, account("root"), "the recovery's countdown", fd=lock_fd), central_lock(root):
        held = _CLOUD_SETUP_HELD
        steps = cloud_recovery_steps(root, fleet, hub_user, account, central_keys=central_keys, reclaim=reclaim,
                                     owner_certs=owner_certs, now=now, beta=beta)
        cloud_recovery_resume(cloud_recovery_read(root, fleet, account, hub_user), **steps)
        said, hold, at, mono = cloud_recovery_inbox(
            root=root, hub_user=hub_user, account=account, now=now, monotonic=monotonic, beta=beta,
            central_keys=central_keys, reclaim=reclaim, lock_fd=held, owner_certs=owner_certs)
        state = cloud_recovery_read(root, fleet, account, hub_user)
        if state["pending"] is None:
            return "; ".join(said) or None
        state = cloud_recovery.tick(state, now=at, boot=cloud_boot_id(root), mono=mono)
        effect = None
        if cloud_recovery.due(state) is not None:
            if hold:
                said.append("the pending change is due, and waits for the statements that the inbox still holds")
            else:
                kind = state["pending"]["kind"]
                try:
                    state, effect = cloud_recovery.complete(
                        state, now=at, owner_keys=central_owner_keys_now(root, fleet), beta=beta,
                        owner_certs=cloud_live_certs(steps))
                except cloud_recovery.Refused as e:
                    raise Stop(f"the pending {kind} cannot be decided: {e}") from None
                said.append(f"the pending {kind} was due, and is {'done' if effect else 'superseded'}")
        cloud_recovery_commit(state, effect, **steps)
        return "; ".join(said) or None


INBOX_MOST = 64             # statements that one run of root's maintenance reads from the inbox
# The inbox's intake lock, in CLOUD_STATE beside the inbox: a writer of the hub's user holds it shared while it puts a
# statement in (no hub code writes the inbox in this version: the route that adds one provisions the folder and this
# lock for the hub's user), root holds it exclusive while it fixes the moment of its run, lists the folder and moves
# out what is no statement, so each statement is in the list of that moment or came in after it, and never half of one.
CLOUD_RECOVERY_INTAKE = CLOUD_STATE + "/recovery-inbox.lock"
# Root's own folder beside the inbox, mode 0700: each inbox entry that is no plain file of a statement (a folder, a
# link, a device, a hidden name that no writer holds open) is renamed into it under the intake lock (Hugo 5, Vera
# NEW-5), so it leaves the inbox whatever it is, and each run reads new names. Root then removes what it can there.
CLOUD_RECOVERY_QUARANTINE = CLOUD_STATE + "/recovery-quarantine"
INBOX_LOCK_WAIT = 30
# What an entry that cannot be read at all says (Hugo 3): a link, a loop of links, a device, a folder. It is no
# statement and never will be one, so it goes, and holds nothing.
INBOX_FOR_GOOD = {errno.ELOOP, errno.ENXIO, errno.EISDIR, errno.ENOTDIR, errno.EINVAL, errno.ENODEV,
                  errno.EOPNOTSUPP}


def cloud_recovery_intake(root, wait=INBOX_LOCK_WAIT, clock=time.monotonic, sleep=time.sleep):
    """The intake lock's descriptor, taken exclusive: no statement is half written into the inbox while root fixes
    the moment of its run and lists it. Stop when it cannot be opened or stays held: the run holds every due change."""
    path = root + CLOUD_RECOVERY_INTAKE
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o660)
    except OSError as e:
        raise Stop(f"the inbox's lock ({path}) cannot be opened: {e}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Stop(f"{path} is not a plain file")
        end = clock() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if clock() >= end:
                    raise Stop(f"the hub's user holds the inbox's lock ({path}) for more than {wait} seconds") \
                        from None
                sleep(0.2)
    except BaseException:
        os.close(fd)
        raise


def cloud_recovery_quarantine(root, folder, names, owner, at):
    """Each of `names` in the inbox (the descriptor `folder`) renamed into root's quarantine folder, under the intake
    lock that the caller holds, then removed there where it can be (a file, a link, an empty folder): None when all
    left the inbox, else the words of what did not, which hold the run. The quarantine folder must be root's own
    (`owner`), mode 0700, opened with no link followed."""
    path = root + CLOUD_RECOVERY_QUARANTINE
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(path, 0o700)
        box = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        return f"{CLOUD_RECOVERY_QUARANTINE} cannot be opened ({e.strerror}), so {len(names)} inbox entries stay"
    try:
        info = os.fstat(box)
        if info.st_uid != owner or info.st_mode & 0o077:
            return f"{CLOUD_RECOVERY_QUARANTINE} is not root's own folder, so {len(names)} inbox entries stay"
        stuck = []
        for name in names:
            new = f"{at}-{secrets.token_hex(8)}"
            try:
                os.rename(name, new, src_dir_fd=folder, dst_dir_fd=box)
            except FileNotFoundError:
                continue
            except OSError:
                stuck.append(name)
                continue
            with contextlib.suppress(OSError):
                if stat.S_ISDIR(os.lstat(new, dir_fd=box).st_mode):
                    os.rmdir(new, dir_fd=box)       # a folder with files in it stays there, out of the inbox
                else:
                    os.unlink(new, dir_fd=box)
        return f"{len(stuck)} inbox entries that are no statement could not be moved out" if stuck else None
    finally:
        os.close(box)


def cloud_recovery_inbox(*, root="", hub_user="fleet", account=None, lock_fd=None, now=time.time,
                         monotonic=time.monotonic, **given):
    """Each statement that the hub's user put in CLOUD_RECOVERY_INBOX before this run's moment, taken
    (cloud_recovery_take), with the root steps' lock that the caller holds. Returns (its words, hold, now, mono):
    the moment of this run, fixed under the inbox's intake lock before the folder is listed (Hugo 3), for the
    countdown and its checks; and hold True when no due change may run in this run, so that none runs before every
    statement that came in time was decided:

    - the folder cannot be opened or listed for any reason but its absence (fail closed): hold;
    - it holds more than INBOX_MOST entries, of any name (hidden ones count): at most INBOX_MOST + 1 names are read
      (os.scandir, never the whole list), the plain files of them taken now, by name, and hold;
    - an entry that is no plain file (a link, a device, a folder) or has a hidden name is moved out under the intake
      lock (cloud_recovery_quarantine), so the next run reads new names; one that cannot be moved holds;
    - a file that cannot be opened for good (INBOX_FOR_GOOD) is deleted and holds nothing; one that cannot be read
      now (another error) is kept and holds;
    - a statement that the record refused (cloud_recovery.Refused), or a file that is no statement at all (too long,
      too deep, not {statement, signatures}), is deleted; one that may pass later (OpenSSL not asked, a file or the
      lock not read, an effect that stopped) is kept and holds."""
    path = root + CLOUD_RECOVERY_INBOX
    said = []
    try:
        intake = cloud_recovery_intake(root)
    except Stop as e:
        return [f"no recovery statement was taken: {e}"], True, int(now()), monotonic()
    try:
        at, mono = int(now()), monotonic()
        try:    # the hub's user owns CLOUD_STATE: the folder is taken by its descriptor, never through a link
            folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return [], False, at, mono
        except OSError as e:
            return [f"{CLOUD_RECOVERY_INBOX} cannot be opened as a folder ({e.strerror}), so no recovery statement was "
                    f"taken from it and no due change runs"], True, at, mono
        try:
            listed = []
            with os.scandir(folder) as entries:
                for entry in entries:           # every name counts, hidden ones too: at most INBOX_MOST + 1
                    listed.append(entry.name)
                    if len(listed) > INBOX_MOST:
                        break
        except OSError as e:
            os.close(folder)
            return [f"{CLOUD_RECOVERY_INBOX} cannot be listed ({e.strerror}), so no recovery statement was taken from "
                    f"it and no due change runs"], True, at, mono
        names, odd = [], []
        for name in listed:
            try:
                info = os.lstat(name, dir_fd=folder)
            except FileNotFoundError:
                continue
            except OSError:
                odd.append(name)
                continue
            (names if stat.S_ISREG(info.st_mode) and not name.startswith(".") else odd).append(name)
        moved = cloud_recovery_quarantine(root, folder, odd, (account or cloud_account)("root")[0], at) if odd else None
    finally:
        os.close(intake)
    if moved:
        said.append(moved)
    hold = len(listed) > INBOX_MOST or bool(moved)
    if len(listed) > INBOX_MOST:
        said.append(f"the inbox holds more than {INBOX_MOST} entries: {INBOX_MOST + 1} are read in this run, the rest "
                    f"in the next")
    try:
        for name in sorted(names)[:INBOX_MOST]:
            drop = True
            try:
                info = os.lstat(name, dir_fd=folder)
                if not stat.S_ISREG(info.st_mode):
                    continue                        # it changed since the list: the next run moves it out
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise ValueError("no plain file")
                    data = os.read(fd, 16385)
                finally:
                    os.close(fd)
                if len(data) > 16384:
                    raise ValueError("too long")
                data = cloud_recovery.loads(data.decode("utf-8"), "the inbox file")
                text, sigs = data["statement"], data["signatures"]
                answer = cloud_recovery_take(text, sigs, root=root, hub_user=hub_user, account=account,
                                             lock_fd=lock_fd, now=lambda: at, monotonic=lambda: mono, **given)
                said.append(f"a recovery statement was taken: {answer['outcome']}")
            except Stop as e:
                if not isinstance(e, Superseded) and (not isinstance(e.__cause__, cloud_recovery.Refused) or
                                                      isinstance(e.__cause__, cloud_recovery.Unchecked)):
                    drop, hold = False, True        # it may pass at the next run: kept, and nothing due runs now
                said.append(str(e))
            except (UnicodeError, ValueError, KeyError, TypeError, IndexError):
                said.append(f"the inbox file {name} is not a recovery statement")
            except FileNotFoundError:
                drop = False                        # gone since the list: nothing to take
            except OSError as e:
                if e.errno not in INBOX_FOR_GOOD:
                    drop, hold = False, True
                said.append(f"the inbox file {name} cannot be read{'' if drop else ' now'}: {e.strerror}")
            if drop:
                try:
                    os.unlink(name, dir_fd=folder)
                except FileNotFoundError:
                    pass
                except OSError as e:
                    said.append(f"the inbox file {name} cannot be deleted: {e.strerror}")
    finally:
        os.close(folder)
    return said, hold, at, mono


def renew_server_cert_if_due(*, root="", run=None, account=None, openssl=None, now_ts=None):
    """`cloud-renew-cert`, root's daily timer on a cloud hub (C-M10): a new server key and certificate when the one
    there does not hold (cloud_server_holds: two thirds through its life, past it, unreadable, for another name, of
    another CA or not the pair of its key), and then the gate starts again, because it reads them only at its start.
    It also ends the first hour's restart hold once that hour has passed (cloud_reboot_release, C2a-S8). Under the
    first boot's lock. Returns "renewed", "kept", or None on a machine with no cloud hub."""
    run, account = run or _shell, account or cloud_account
    conf = cloud_hub_settings(root)
    if conf is None:
        return None
    with cloud_setup_lock(root, account("root"), "the certificate's renewal"):
        released = cloud_reboot_release(root, now=time.time if now_ts is None else (lambda: now_ts))
        if released:
            say(released)
        openssl = openssl or cloud_openssl()
        if cloud_server_holds(root, conf["hub_hostname"], openssl, now_ts=now_ts):
            return "kept"
        issue_server_cert(root + CLOUD_CA, conf["hub_hostname"], root + CLOUD_SERVER_CERT, root + CLOUD_SERVER_KEY,
                          openssl=openssl, key_owner=(account("root")[0], account(CLOUD_GATE_USER)[1]))
        code, out, err = run(f"systemctl try-restart {CLOUD_GATE_SERVICE}", timeout=120)
        if code != 0:
            raise Stop(f"the gate did not start again with its new certificate: {(err or out or '').strip()[-300:]}")
        return "renewed"


def cloud_hub_info(root=""):
    """hub.sh --cloud's read of hub.json, as root from its own tree: (the hub's private address, the fleet's id, the
    hub's name), each checked here (cloud_hub_settings, cloud_private_ip), so the shell parses no JSON."""
    conf = cloud_hub_settings(root)
    if conf is None:
        raise Stop(f"{CLOUD_HUB} is not there: cloud-first-boot writes it first.")
    return cloud_private_ip(conf.get("hub_private_ip"), conf.get("private_cidr")), conf["fleet_id"], \
        conf["hub_hostname"]


def cloud_team_valid(team):
    """hub.validate_team of a cloud hub's team.json as the hub takes it at its start, in cloud mode (hub.json's
    cloud_mode, hub.CFG): its rule takes the owner CLOUD_TEAM_OWNER there. A hub.py of before that rule (G2) refuses
    that one value of the file, so each other rule is read with an address of the documentation's range in its
    place, and the hub of the release that knows cloud mode takes the file. ValueError with the hub's own words."""
    had, kept = "cloud_mode" in hub.CFG, hub.CFG.get("cloud_mode")
    hub.CFG["cloud_mode"] = True
    try:
        try:
            hub.validate_team(team)
            return team
        except ValueError:
            if getattr(hub, "CLOUD_OWNER", None) == CLOUD_TEAM_OWNER:
                raise                       # a hub.py that knows cloud mode: its refusal stands
        addresses = team.get("addresses") if isinstance(team, dict) else None
        if not isinstance(addresses, dict) or addresses.get("owner") != CLOUD_TEAM_OWNER:
            hub.validate_team(team)         # no cloud owner to stand in for: the hub's own words
            return team
        hub.validate_team(dict(team, addresses=dict(addresses, owner=CLOUD_TEAM_STAND_IN)))
        return team
    finally:
        if had:
            hub.CFG["cloud_mode"] = kept
        else:
            hub.CFG.pop("cloud_mode", None)


def cloud_team_of(team, hub_ip, port):
    """True when this team.json is a cloud hub's own: its owner is CLOUD_TEAM_OWNER and its hub machine has this
    address and port. The published repository's team.json, which the hub's checkout carries, is another fleet's."""
    if not isinstance(team, dict):
        return False
    addresses, hub_conf = team.get("addresses"), team.get("hub")
    if not isinstance(addresses, dict) or not isinstance(hub_conf, dict):
        return False
    return addresses.get("owner") == CLOUD_TEAM_OWNER and addresses.get(hub_conf.get("machine")) == hub_ip \
        and type(hub_conf.get("port")) is int and hub_conf["port"] == port


def cloud_team(out, *, port=CLOUD_HUB_PORT, runtime="claude", timezone=None, manager=None, shape=None,
               commit=False, root=""):
    """`cloud-team`, as the hub's user from its own checkout in hub.sh --cloud's step of the first team.json (G1):
    a cloud hub's team.json with no claim, because no address is the owner's on a cloud hub. The owner is the
    certificate of the owner's device (CLOUD_TEAM_OWNER, as hub.py's cloud mode takes it), the hub machine is at the
    fleet's private address from hub.json (root's file, which the hub's user reads), and the manager has no server yet
    (`"placed": false`, as with FLEET_MANAGER_SERVER=later): no agent runs on a cloud hub's server, whose central vault
    holds every key. Its runtime is the one that its setup offers first, `"vault": "none"`, no credential, and no
    `access`: a cloud hub has no SSH.

    A team.json that is this hub's own cloud team already (cloud_team_of) stays as it is, with each agent and server
    that the fleet has now: a run again (the first boot's unit after a stop, or a person) never writes a first
    team.json over a fleet; one that the hub cannot run stops the step, and nothing is written over it, as a file that
    cannot be read or parsed as JSON. Any other file (the published repository's own) is replaced. With commit,
    team.json (and the profile of a manager with a name of its own, manager_profile) is committed on the configuration
    ref and pushed to the hub's own repository, as the claim does, and the commit of an earlier run that its push did
    not take goes there too (push_left). Returns "made" or "there"."""
    conf = cloud_hub_settings(root)
    if conf is None:
        raise Stop(f"{CLOUD_HUB} is not there: cloud-first-boot writes it first, as root.")
    hub_ip = address(cloud_private_ip(conf.get("hub_private_ip"), conf.get("private_cidr")), "the hub's address")
    kit = os.path.dirname(os.path.abspath(out))
    try:
        with open(out, encoding="utf-8") as f:
            found = json.load(f)
    except FileNotFoundError:
        found = None
    except (OSError, ValueError) as e:          # a write that a power loss cut can be the fleet's own team.json
        raise Stop(f"{out} is there and cannot be read as JSON ({e}): nothing was written over it. Mend it or move it "
                   f"away, and run this again.") from None
    if cloud_team_of(found, hub_ip, port):
        try:
            cloud_team_valid(found)
        except ValueError as e:
            raise Stop(f"{out} is this cloud hub's own team.json, and the hub cannot run it ({e}): nothing was written "
                       f"over it.") from None
        team, state = found, "there"
        say(f"{out} is this cloud hub's own team.json already: it stays as it is")
    else:
        team = template(hub_ip, port, timezone or machine_timezone(), runtime=runtime, placed=False, manager=manager,
                        shape=shape)
        team.pop("access")              # no SSH on a cloud server
        team["addresses"]["owner"] = CLOUD_TEAM_OWNER
        write_team(out, team, valid=cloud_team_valid)
        state = "made"
        say(f"{out} is this cloud hub's first team.json: the hub at {hub_ip}:{port}, the owner by certificate, and "
            f"the manager {manager_of(team)} with no server yet")
    if manager and manager_of(team) not in (None, manager):
        say(f"this hub's manager has the name {manager_of(team)} already, so the name {manager} is not used.")
    more = manager_profile(kit, team, manager)
    if commit:
        commit_team(kit, CLOUD_TEAM_COMMIT, more=more)
    return state


def write_team(path, team, valid=None):
    """Write team.json, after hub.validate_team (or `valid`, a cloud hub's: cloud_team_valid) has taken it. Atomic: a
    run that stops leaves the old file."""
    try:
        (valid or hub.validate_team)(team)
    except ValueError as e:
        raise Stop(f"the first team.json is not one the hub can run: {e}") from None
    new = path + ".new"
    with open(new, "w", encoding="utf-8") as f:
        json.dump(team, f, indent=2)
        f.write("\n")
    os.replace(new, path)
    return path


def read_team(path):
    """The team.json that is there, or None when it is absent or not a team.json the hub can run."""
    try:
        with open(path, encoding="utf-8") as f:
            team = json.load(f)
        hub.validate_team(team)
    except (OSError, ValueError):
        return None
    return team


def own_team(path, hub_ip, port):
    """The team.json that is there when it is this hub's own - the same hub address and the same port - and else
    None.

    The installer runs from a checkout of the Founderizer repository, and that checkout carries a team.json of its own:
    the fleet it was published from, with that fleet's hub address, machines and agents. A new hub must take none
    of it. It would otherwise start as that fleet: its git daemon listens on the address team.json gives the hub
    (fleet.py `service git`), which this machine does not have, and `agent-users` makes the users of another
    fleet's agents. So the file counts as this hub's own only when it names this machine's address and port, which
    is what a second run of the installer finds and what the first run writes."""
    team = read_team(path)
    if not team:
        return None
    hub = team.get("hub") or {}         # the hub's machine by its name in team.json: its name in Tailscale since
    same = ((team.get("addresses") or {}).get(hub.get("machine")) == hub_ip      # the hub follows that (rename_machine)
            and int(hub.get("port") or 0) == int(port))
    return team if same else None


def claimed_by(path, hub_ip, port):
    """The owner address of a hub that is set up already, for this address and port; else None. The one check that
    makes a second run of the installer change nothing."""
    owner = ((own_team(path, hub_ip, port) or {}).get("addresses") or {}).get("owner")
    return owner or None


def git(*args, folder=None, identity=False):
    """One git command. identity: a name and an address for a commit, so the machine needs no git settings of its
    own, the way the hub makes its own commits (hub.commit_kit_file).

    `safe.directory`, for this one command and no file: the installer runs as root, and from its second run on, the
    hub's bare repository and its checkout belong to the service user. Without this, git refuses them as dubious
    ownership, and a refusal reads like "there is no checkout here" - so the installer would try to clone over a
    checkout that is there and stop. The repositories are the machine's own and root may read them anyway."""
    who = ["-c", "user.name=Founderizer install", "-c", "user.email=install@fleet.invalid"] if identity else []
    done = subprocess.run(["git", "-c", "safe.directory=*", *(["-C", folder] if folder else []), *who, *args],
                          capture_output=True, text=True, stdin=subprocess.DEVNULL)
    return done.returncode, (done.stdout or "").strip(), (done.stderr or "").strip()


# The program that takes root's push in the hub's bare repository (repository, C2c-S3), run by the shell as git runs
# a local receive-pack. git takes the caller's -c settings away from it, so it gets its own: the bare repository
# belongs to the hub's user from the second run on, and none of its hooks (core.hooksPath) and no
# core.alternateRefsCommand of its config runs as root; safe.directory, as in git above, or git refuses it.
ROOT_RECEIVE_PACK = ("git -c 'safe.directory=*' -c core.hooksPath=/dev/null -c core.alternateRefsCommand=true "
                     "receive-pack")


def repository(tree, bare, kit):
    """This hub's own repository, from the copy of Founderizer that the installer runs from.

    `bare` is the origin of the whole fleet: the hub serves it read-only over git:// (fleet-git), and every worker and
    joined server fetches its code from it. `kit` is the hub's own checkout, and it stands on the configuration ref,
    because the hub writes the owner's changes to that ref and no other (hub.CONFIG_BRANCH). Both refs start at the
    commit the installer's copy is at, so the code the hub serves is the code it runs.

    Safe to run again: a bare repository that holds both refs, or a checkout that is there, is left as it is, and
    the checkout's branch is checked either way. A bare repository without them, as a failed first push leaves it,
    is filled, by one push that writes both refs or none."""
    code, commit, err = git("rev-parse", "HEAD", folder=tree)
    if code != 0:
        raise Stop(f"{tree} is not a git checkout with a commit, so the hub's repository cannot be made from it: {err}")
    if all(git(f"--git-dir={bare}", "rev-parse", "--verify", "--quiet", f"refs/heads/{ref}")[0] == 0
           for ref in (hub.CODE_BRANCH, hub.CONFIG_BRANCH)):
        say(f"the bare repository is in {bare}")
    else:
        if git("init", "-q", "--bare", bare)[0] != 0:
            raise Stop(f"could not make the bare repository {bare}.")
        # From the second run on, the bare repository is the hub's user's (C2c-S3): its hooks, and a command that its
        # config names, never run as root. The -c of a push does not reach the receive-pack that git starts for a
        # local repository, so that program gets them itself (ROOT_RECEIVE_PACK).
        code, _, err = git("push", "-q", "--atomic", f"--receive-pack={ROOT_RECEIVE_PACK}", bare,
                           f"{commit}:refs/heads/{hub.CODE_BRANCH}", f"{commit}:refs/heads/{hub.CONFIG_BRANCH}",
                           folder=tree)
        if code != 0:
            raise Stop(f"could not put the Founderizer code in {bare}: {err}")
        git("-c", "core.hooksPath=/dev/null", "symbolic-ref", "HEAD", f"refs/heads/{hub.CODE_BRANCH}", folder=bare)
        say(f"{bare} carries {hub.CODE_BRANCH} and {hub.CONFIG_BRANCH} at {commit[:7]}")
    # `git daemon` serves a repository only when it is marked exported, and fleet.py runs it without
    # --export-all, so every machine of this fleet would be refused its clone over git:// without this one
    # empty file. It is written on a second run too, which is how a hub made before this line is repaired.
    marker = os.path.join(bare, EXPORT_OK)
    if not os.path.exists(marker):
        try:
            pathlib.Path(marker).touch()
        except OSError as e:
            raise Stop(f"could not mark {bare} as served over git://: {e}. Every machine of this fleet fetches "
                       f"its code from there.") from None
        say(f"{bare} is marked as served over git://, which is how every machine of this fleet fetches its code")
    if git("rev-parse", "--git-dir", folder=kit)[0] == 0:
        say(f"the hub's checkout is in {kit}")
    else:
        code, _, err = git("clone", "-q", "-b", hub.CONFIG_BRANCH, bare, kit)
        if code != 0:
            raise Stop(f"could not make the hub's checkout {kit}: {err}")
    on = git("symbolic-ref", "--quiet", "HEAD", folder=kit)[1]           # in full: lifecycle.checkout_branch says why
    on = on[len("refs/heads/"):] if on.startswith("refs/heads/") else ""
    if on != hub.CONFIG_BRANCH:
        raise Stop(f"the hub's checkout {kit} is on {on or 'no branch'}, not the configuration ref "
                   f"{hub.CONFIG_BRANCH}. Put it on that ref with: sh {kit}/config-ref.sh {kit}")
    say(f"the hub's checkout stands on {hub.CONFIG_BRANCH}, the ref the hub writes")
    return commit


def manager_of(team):
    """The name of the manager of this team.json, by its role; None for a file with no manager."""
    return next((n for n, a in ((team or {}).get("agents") or {}).items()
                 if isinstance(a, dict) and a.get("role") == "manager"), None)


def manager_profile(kit, team, named, first=True):
    """The profile of a manager whose name is not `manager`, in the hub's checkout: the published profile
    `profiles/manager.md` under the manager's own name, with that name in its title line, as a rename moves a profile
    (hub.renamed_profile). The hub and the manager's helper read `profiles/<agent>.md`, so without this file a manager
    with its own name starts with no profile. Returns the paths that the commit takes with team.json: the two files'
    paths while the move is in no commit yet, and else none.

    **It moves the file only for the first team.json of a hub**: when this run named the team's manager (`named`,
    its --manager-name), or when team.json is itself in no commit yet, which is the mark of a first run that stopped
    before its commit. A fleet that is there keeps its files, and a second owner claim (`first=False`) never moves
    one: when the profile is then still missing, it says so, with the line that makes it. **It finishes a move that
    a stopped run left in every case**, whatever this run was given: the new file is in no commit (git calls it
    untracked, or added when the run stopped between its `git add` and its commit), so the commit takes both paths,
    and a published file that is still there beside its own copy is removed. Else a run with another line would
    commit team.json alone and leave the checkout with a change that the hub refuses each owner write for
    (hub.commit_kit_file).

    A profile that is there under the manager's name and is in a commit is the owner's own file: nothing touches it.
    A checkout with no published profile gets none. A claim that commits nothing (no --commit) leaves the two files
    changed and not committed, as it leaves team.json."""
    name = manager_of(team)
    if name in (None, MANAGER):
        return ()
    paths = (f"profiles/{name}.md", f"profiles/{MANAGER}.md")
    new, old = (os.path.join(kit, path) for path in paths)

    def pending(path):
        return git("status", "--porcelain", "--untracked-files=all", "--", path, folder=kit)[1]

    def new_here():
        """True while the profile under the manager's name is in no commit: untracked (??), or added (A)."""
        return pending(paths[0]).startswith(("??", "A"))
    moved = False
    try:
        data = None
        if os.path.isfile(old):
            with open(old, "rb") as f:
                data = hub.renamed_profile(f.read(), MANAGER, name)
        if data is not None and not os.path.exists(new):
            if first and (named == name or pending("team.json")):
                with open(new + ".new", "wb") as f:
                    f.write(data)
                os.replace(new + ".new", new)
                os.remove(old)
                moved = True
        elif data is not None and new_here():
            with open(new, "rb") as f:
                copied = f.read() == data
            if copied:                  # the run before stopped between its write and its remove
                os.remove(old)
    except OSError as e:
        raise Stop(f"the manager's profile could not move from profiles/{MANAGER}.md to profiles/{name}.md in {kit}: "
                   f"{e}. Run the line again.") from None
    try:                                # a terminal that is gone does not undo the move, and the commit comes next
        if moved:
            say(f"the manager's profile is profiles/{name}.md: the manager's name is {name}")
        elif not os.path.exists(new) and os.path.isfile(old):
            say(f"the manager {name} has no profile under its name yet: the published profile is still "
                f"profiles/{MANAGER}.md. Run the line again with --manager-name {name}, and the installer moves it.")
    except OSError:
        pass
    return paths if moved or new_here() else ()


def push_left(kit, nothing):
    """A run that finds nothing to commit: the commit of an earlier run that its push did not take to the ref goes
    there now, and its hash is the answer; with no such commit, the words `nothing` and None, as before.

    Until 15 November 2026 a first run whose push failed (the hub's own repository did not answer, a disk that was
    full) left its commit in the hub's checkout only. The same line again then found team.json as it was, said
    "nothing to commit" and went on: the ref never got the first team.json, each machine cloned a repository with no
    team of this fleet, and the hub refused each write, because its checkout held a commit that its ref lacks
    (hub.commit_kit_file). The hub pushes each write of its own to the ref before it moves its checkout, so a checkout
    that is ahead of the ref holds only what an install committed, and only that is pushed: each commit that the ref
    lacks must have the subject of an install's own commit (FIRST_COMMIT, OWNER_COMMIT, CLOUD_TEAM_COMMIT). A commit
    of anybody else in the hub's checkout is left where it is. So are a ref that cannot be read, a ref that the
    checkout is behind (ref_ahead: the hub is in the middle of a write) and a ref on another line."""
    head, tip = git("rev-parse", "HEAD", folder=kit)[1], ref_tip(kit)
    if not head or not tip or tip == head or git("merge-base", "--is-ancestor", tip, head, folder=kit)[0] != 0:
        say(nothing)
        return None
    code, subjects, _ = git("log", "--format=%s", f"{tip}..{head}", folder=kit)
    if code != 0 or not subjects or set(subjects.splitlines()) - {FIRST_COMMIT, OWNER_COMMIT, CLOUD_TEAM_COMMIT}:
        say(nothing)
        return None
    code, _, err = git("push", "-q", "origin", f"HEAD:refs/heads/{hub.CONFIG_BRANCH}", folder=kit)
    if code != 0:
        raise Stop(f"could not push the commit {head[:7]} of an earlier run to this hub's own repository: {err}")
    say(f"an earlier run committed {head[:7]} on {hub.CONFIG_BRANCH} and could not push it: it is pushed to the "
        f"hub's own repository now")
    return head


def commit_team(kit, message, more=()):
    """Commit team.json on the configuration ref and push it to this hub's own bare repository. Nothing to commit is
    no failure: that is what a second run of the installer finds. `more`: the paths of a named manager's profile
    (manager_profile), each committed with team.json when it changed; with none, this is the body of before 14
    November 2026, command for command, but for the commit that an earlier run left (push_left)."""
    if not more:
        if git("status", "--porcelain", "--", "team.json", folder=kit)[1] == "":
            return push_left(kit, "team.json is as it was; nothing to commit")
        code, _, err = git("commit", "-q", "-m", message, "--", "team.json", folder=kit, identity=True)
        if code != 0:
            raise Stop(f"could not commit team.json in {kit}: {err}")
        what = "team.json"
    else:
        # One reading for each path: a new file, a changed one and a removed one all give a line, and a path that is
        # neither in the checkout nor in its history gives none, where `git add` of it would fail.
        changed = [path for path in ("team.json", *more)
                   if git("status", "--porcelain", "--untracked-files=all", "--", path, folder=kit)[1]]
        if not changed:
            return push_left(kit, "team.json and the manager's profile are as they were; nothing to commit")
        what = " and ".join(changed)
        # A path that is neither in the checkout nor in git's index is a removal that a stopped run added already:
        # `git add` of it would fail, and the commit takes it as it is.
        add = [path for path in changed if os.path.lexists(os.path.join(kit, path))
               or git("ls-files", "--error-unmatch", "--", path, folder=kit)[0] == 0]
        code, _, err = git("add", "-A", "--", *add, folder=kit) if add else (0, "", "")
        if code == 0:
            code, _, err = git("commit", "-q", "-m", message, "--", *changed, folder=kit, identity=True)
        if code != 0:
            raise Stop(f"could not commit {what} in {kit}: {err}")
    code, _, err = git("push", "-q", "origin", f"HEAD:refs/heads/{hub.CONFIG_BRANCH}", folder=kit)
    if code != 0:
        raise Stop(f"could not push {what} to this hub's own repository: {err}")
    commit = git("rev-parse", "HEAD", folder=kit)[1]
    if more:
        say(f"committed on {hub.CONFIG_BRANCH} as {commit[:7]} and pushed to the hub's own repository: {what}")
    else:
        say(f"team.json is committed on {hub.CONFIG_BRANCH} as {commit[:7]} and pushed to the hub's own repository")
    return commit


def new_code():
    """A one-time claim code: 12 characters of hub.LINK_ALPHABET, written as three groups of four."""
    raw = "".join(secrets.choice(hub.LINK_ALPHABET) for _ in range(CODE_LENGTH))
    return raw, "-".join(raw[i:i + 4] for i in range(0, CODE_LENGTH, 4))


def normalise(text):
    """A code as the owner can have pasted it: without spaces or dashes, in capitals."""
    return re.sub(r"[\s-]", "", str(text or "")).upper()


def claim_script(hub_ip, port):
    """The script that GET /claim serves and the owner's Mac runs: it makes this Mac's own key for the hub, sends the
    code on standard input with the key's SHA-256 in a header, then waits for the hub itself on the same port and
    prints the address to paste in Founderizer, whose first-run window connects to it at once. The code is in the
    environment of that line and goes to curl's standard input, never in an argument and never in a URL. The key
    never leaves this Mac but as the bearer of a call to this hub: it goes to curl through its configuration on
    standard input, never in an argument, and it stays in a file that only this user reads, where Founderizer and
    the owner's other programs find it (hub.py, owner feature owner_key). On a second claim of a hub whose key this
    Mac holds, the new key waits beside that key (`.pending`), and the app or the owner tools make it the key when the
    hub takes a call with it, by their rule of the keys of before (owner_mcp.py `previous_after`)."""
    base = f"http://{hub_ip}:{port}"
    return f"""#!/bin/sh
# Claim a new Founderizer hub for this Mac. The hub printed the line that runs this script; FLEET_CLAIM holds the one-time
# code. The code goes to the hub on standard input, never in an argument or a URL.
set -eu
[ -n "${{FLEET_CLAIM:-}}" ] || {{ echo "Founderizer: no claim code. Copy the whole line from the hub's installer." >&2; exit 1; }}
code=$FLEET_CLAIM
unset FLEET_CLAIM
# This Mac's own key for this hub: 32 random bytes that are made here. The hub gets only their SHA-256.
umask 077
folder="$HOME/.founderizer/owner-keys"
mkdir -p "$folder"
chmod 700 "$HOME/.founderizer" "$folder"
file="$folder/{hub_ip}_{port}"
# The key waits in a file of its own until the hub says that it keeps the SHA-256. A claim whose answer was lost left
# such a file, and the hub can hold its SHA-256: so that key goes again, and a claim that fails takes none away.
key=
[ -f "$file.pending" ] && key=$(cat "$file.pending")
# Only a whole key goes again: 32 to 128 letters, as this Mac's other programs read one. Anything else in that file
# (a write that broke off) makes way for a new key.
case "$key" in *[!A-Za-z0-9_-]*) key= ;; esac
[ "${{#key}}" -ge 32 ] && [ "${{#key}}" -le 128 ] || key=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\\n')
if command -v shasum >/dev/null 2>&1; then sum=$(printf '%s' "$key" | shasum -a 256); else sum=$(printf '%s' "$key" | sha256sum); fi
sum=${{sum%% *}}
[ "${{#key}}" -ge 32 ] && [ "${{#sum}}" -eq 64 ] || {{ echo "Founderizer: this Mac could not make its key for the hub. Nothing was sent, and the code is not used." >&2; exit 1; }}
# A second claim of a hub whose key this Mac holds keeps that key, and the new key waits beside it, as owner_mcp.py's
# claim keeps it: the app and the owner tools make it the key when the hub takes a call with it, by their rule of the
# keys of before (owner_mcp.py previous_after). This line writes no "$file.previous".
old=
[ -f "$file" ] && old=$(head -c 257 "$file" | tr -d ' \\t\\r\\n')
case "$old" in *[!A-Za-z0-9_-]*) old= ;; esac
[ "${{#old}}" -ge 32 ] && [ "${{#old}}" -le 128 ] || old=
# A folder where the keys of before go makes the later promotion of the new key fail (a link or a pipe there is
# replaced): so nothing is written and nothing is sent, as owner_mcp.py's claim_hub refuses it (the Door area's NIT of
# bind-tools round 16).
if [ -n "$old" ] && [ -d "$file.previous" ] && [ ! -L "$file.previous" ]; then
    said="Founderizer: $file.previous is a folder, so this Mac cannot keep the key of before of this hub."
    echo "$said Nothing was sent, and the code is not used. Remove that folder, then run this line again." >&2
    exit 1
fi
printf '%s\\n' "$key" > "$file.pending"
said="$folder/.claim.$$"
trap 'rm -f "$said"' EXIT
printf '%s' "$code" | curl -fsS -m 20 -D "$said" -X POST -H "{OWNER_KEY_HEADER}: $sum" --data-binary @- {base}/claim || {{
    echo "Founderizer: this Mac could not claim the hub. Check the code and the Tailscale access rules for port {port}." >&2
    exit 1
}}
unset code
if grep -qi '^{OWNER_KEY_KEPT}: kept' "$said"; then
    # a first claim: the key is this Mac's key; a second one: it waits beside the key that works
    [ -n "$old" ] && [ "$old" != "$key" ] || mv -f "$file.pending" "$file"
else
    rm -f "$file.pending"
    key=
fi
i=0
while [ "$i" -lt 60 ]; do
    if [ -n "$key" ]; then
        printf 'header = "Authorization: Bearer %s"\\n' "$key" | curl -fsS -m 5 -o /dev/null -K - "{base}/ui/state?head=1" && ok=1 || ok=0
    else
        curl -fsS -m 5 -o /dev/null "{base}/ui/state?head=1" && ok=1 || ok=0
    fi
    if [ "$ok" = 1 ]; then
        echo "Founderizer: this Mac reads the hub. Paste this address in Founderizer: {base}"
        exit 0
    fi
    sleep 5
    i=$((i + 1))
done
echo "Founderizer: the hub does not answer yet. When its install is done, paste this address in Founderizer: \
{base}" >&2
exit 1
"""


class ClaimServer(http.server.HTTPServer):
    """One request at a time, on purpose: the claim takes one code once, and handle_request must have written the
    answer before the listener closes, because the owner's script waits for it."""

    def __init__(self, where, hub_ip, port, digest, away=False):
        self.hub_ip, self.hub_port, self.digest, self.away = hub_ip, port, digest, away
        self.owner, self.wrong = None, {}
        self.owner_key = None       # the SHA-256 of the key that the owner's computer made, when its claim sent one
        super().__init__(where, ClaimHandler)

    def handle_error(self, request, client_address):
        """A caller that went away, or that the listener cut off (ClaimHandler.cut), is no error of the claim's. Any
        other error prints as before."""
        if isinstance(sys.exc_info()[1], OSError):
            return
        super().handle_error(request, client_address)


class ClaimHandler(http.server.BaseHTTPRequestHandler):
    """GET /claim gives the owner's script; POST /claim takes the code on the request body. Nothing else is served,
    and the code is never written to the output."""
    server_version = "fleet-hubsetup/1"
    protocol_version = "HTTP/1.0"
    timeout = 20                # a connection cannot hold the claim for longer, whatever it sends or does not send

    def setup(self):
        """One connection gets `timeout` seconds in all, and not only for each read. The listener takes one request at
        a time, so a caller that sent one byte now and then held it for as long as it liked: past the time of the
        claim, which is read between two requests, and with it a hub that the claim stopped (HubPause). Each machine
        of the private network can open that connection, a lost Mac too."""
        super().setup()
        self.limit = threading.Timer(self.timeout, self.cut)
        self.limit.daemon = True
        self.limit.start()

    def cut(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)      # a read that waits ends at once, and the request with it
        except OSError:
            pass

    def finish(self):
        self.limit.cancel()
        try:
            super().finish()
        except OSError:
            pass                # the caller is gone, or cut off: there is nobody to answer

    def log_message(self, *_args):
        return          # a request line can hold a code: this listener writes none

    def text(self, status, body, headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def elsewhere(self):
        """A request that is not the claim. On a new hub nothing else comes, and it gets 404. A second claim stands
        on the port of a hub that has a fleet (`away`), and every machine and agent of that fleet calls it meanwhile.
        They read 404 as a hub that does not have this route yet, or as a thing that is gone: a session then starts
        without its credential or its tokens and says nothing, a server's job is given up, a record is dropped
        (fleet.py `session_credential` and `session_env`, server.py `Gone`). 503 is to them a hub that does not
        answer: a helper tries again, a session does not start or says what it did not get, and a server's job that
        needs the hub fails with its reason after three tries."""
        if self.server.away:
            return self.text(503, "Founderizer: the hub is away for an owner claim on its own server. It answers "
                                  "again when the claim ends.\n")
        self.text(404, "Founderizer: this is the hub installer, and it serves only the claim.\n")

    def do_GET(self):
        if self.path.split("?")[0] != "/claim":
            return self.elsewhere()
        self.text(200, claim_script(self.server.hub_ip, self.server.hub_port))

    def do_POST(self):
        src = self.client_address[0]
        if self.path.split("?")[0] != "/claim":
            return self.elsewhere()
        if self.server.owner is not None:
            return self.text(410, "Founderizer: this claim code was used. The hub has its owner.\n")
        if src == self.server.hub_ip:
            return self.text(403, "Founderizer: this address is the hub itself. Claim the hub from the Mac that will own it.\n")
        if self.server.wrong.get(src, 0) >= CLAIM_TRIES:
            return self.text(429, "Founderizer: too many wrong codes from this address.\n")
        # The key of the owner's computer (hub.py, owner feature owner_key): the computer makes it and sends its
        # SHA-256 beside the code, never the key. Checked before the code, so that a wrong one uses no code and no try.
        key = self.headers.get(OWNER_KEY_HEADER)
        if key is not None and not hub.OWNER_KEY_SHA.fullmatch(key.strip()):
            return self.text(400, f"Founderizer: {OWNER_KEY_HEADER} is the SHA-256 of this computer's key, as 64 "
                                  f"lowercase hex characters.\n")
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = 0
        given = normalise(self.rfile.read(size)[:200].decode("utf-8", "replace")) if 0 < size <= 200 else ""
        if not given or hashlib.sha256(given.encode()).hexdigest() != self.server.digest:
            self.server.wrong[src] = self.server.wrong.get(src, 0) + 1
            return self.text(403, "Founderizer: this is not the claim code. Copy the whole line from the installer again.\n")
        self.server.owner, self.server.owner_key = src, key.strip() if key is not None else None
        # OWNER_KEY_KEPT tells the computer that this installer keeps the SHA-256: only then does it keep its key file
        # (an installer from before the key says nothing, and the computer then sends no key to that hub).
        self.text(200, f"Founderizer: this Mac ({src}) is now the owner of the hub at "
                       f"http://{self.server.hub_ip}:{self.server.hub_port}\n",
                  ((OWNER_KEY_KEPT, "kept"),) if key is not None else ())


def claim(hub_ip, port, wait=CLAIM_LIFE, where=None, away=False, sent=None):
    """Make a one-time code, print the line for the owner's Mac, and serve the claim until that Mac sends the code
    back. Returns the address of the call that sent it. The code is kept only as its SHA-256. away: this is a second
    claim, on the port of a hub that has a fleet, and that fleet's calls get 503 meanwhile (ClaimHandler.elsewhere).
    sent: a dict that gets "owner_key", the SHA-256 of the key that the owner's computer made, or None when its claim
    sent none (a program from before the key)."""
    raw, code = new_code()
    server = ClaimServer(where or (hub_ip, int(port)), hub_ip, int(port), hashlib.sha256(raw.encode()).hexdigest(),
                         away)
    del raw
    try:
        bound = server.hub_port = server.server_address[1]      # in a test the listener takes a free port
        say(f"the owner claim is open on http://{hub_ip}:{bound} for {int(wait / 60)} minutes.")
        print(f"""
    Paste this line in Terminal on the Mac that will own this fleet:

        FLEET_CLAIM={code} sh -c "$(curl -fsS http://{hub_ip}:{bound}/claim)"

    That Mac must be on this fleet's private network (Tailscale). The line proves its address, so the hub serves the
    owner's pages to it and to nothing else. Waiting.
""", flush=True)
        server.timeout = 1
        deadline = time.monotonic() + wait
        while server.owner is None and time.monotonic() < deadline:
            server.handle_request()
    finally:
        # However the claim ends, also when it is ended from outside: a hub that this claim stopped (HubPause) starts
        # on this address and port next, and a listener that is still open here would refuse it its port.
        server.server_close()
    owner = server.owner
    if owner is None:
        raise Stop(f"no Mac claimed this hub in {int(wait / 60)} minutes, so nothing was written. Run the installer "
                   f"again; it makes a new code.")
    if sent is not None:
        sent["owner_key"] = server.owner_key
    if not PRIVATE.match(owner):
        say(f"the claim came from {owner}, which is not a Tailscale address (100.64.0.0/10). It is taken as the "
            f"owner, but check that the app reaches the hub over the private network.")
    say(f"the owner of this hub is the Mac at {owner}.")
    return owner


def own_user():
    """The name of the user that runs this program, or its number when the system has no name for it."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def service_call(word):
    """The command `systemctl --user <word> fleet-hub.service` and its environment, for the user that runs this
    program. The hub is a user service of the hub's own user (fleet.py `service hub`), and XDG_RUNTIME_DIR is how
    systemctl finds that user's service manager. It is this user's own folder in every case, as hub.sh's as_user
    gives it: `runuser -u fleet --` from a root login keeps root's value, /run/user/0, which this user cannot open,
    and the hub's service then reads as not active."""
    return (["systemctl", "--user", *hub_service_words(word), HUB_SERVICE],
            dict(os.environ, XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}"))


def hub_service(word, wait=60):
    """`systemctl --user <word> fleet-hub.service` (service_call): (exit code, what it said)."""
    argv, env = service_call(word)
    try:
        done = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=wait, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return done.returncode, " ".join(((done.stdout or "") + " " + (done.stderr or "")).split())


def port_taken(hub_ip, port):
    """True when a listener holds this address and port, so that the claim's own listener cannot open there."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)     # as the claim's own listener binds
        probe.bind((hub_ip, int(port)))
    except OSError as e:
        return e.errno == errno.EADDRINUSE
    finally:
        probe.close()
    return False


def ref_tip(kit):
    """The commit at the tip of the configuration ref in the hub's own repository, read there and not from the
    checkout's copy of it; "" when it cannot be read."""
    code, out, _err = git("ls-remote", "origin", f"refs/heads/{hub.CONFIG_BRANCH}", folder=kit)
    return out.split()[0] if code == 0 and out.split() else ""


def ref_ahead(kit):
    """True when the configuration ref of the hub's own repository holds a commit that the hub's checkout `kit` does
    not have. The hub pushes each write of its own, and each release, to that ref before it moves its checkout, so
    this is a hub in the middle of one. A commit of team.json on such a checkout cannot be pushed, and the hub then
    refuses every write (hub.commit_kit_file: "lacks commits that the hub has"). False when the ref cannot be read:
    a folder that is no checkout says so at its commit."""
    tip = ref_tip(kit)
    return bool(tip) and git("merge-base", "--is-ancestor", tip, "HEAD", folder=kit)[0] != 0


def team_fault(path):
    """Why the team.json at `path` is not one the hub can run, for the line that says so; "" when it is one."""
    try:
        with open(path, encoding="utf-8") as f:
            hub.validate_team(json.load(f))
    except (OSError, ValueError) as e:
        return str(e)
    return ""


def take_back(kit, head):
    """A second claim that failed between its write of team.json and its push leaves the hub's checkout as it found
    it, at the commit `head`: a commit that it made and could not push comes off the branch, and team.json is the
    file of `head` again. The hub then starts on what it ran before, and it can write. With team.json changed and not
    committed, or with a commit that its ref does not have, it refuses every write from then on (hub.commit_kit_file).
    Nothing but team.json is touched. A commit that did reach the ref stays: that write is whole, and what failed
    came after it. True when team.json is the file of `head` again."""
    now, fault = git("rev-parse", "HEAD", folder=kit)[1], ""
    if now != head:
        if ref_tip(kit) == now:
            return False
        code, _out, err = git("reset", "-q", "--soft", head, folder=kit)
        if code != 0:
            fault = (f"the commit that the claim made and could not push is still on the branch of {kit} "
                     f"({err[-200:]}), and the hub refuses its writes until it is gone: git -C {kit} reset --soft "
                     f"{head[:12]}")
    code, _out, err = git("checkout", "-q", head, "--", "team.json", folder=kit)
    if code != 0:
        fault = fault or f"team.json could not be put back as it was before the claim: {err[-200:]}"
    try:
        say(fault or "team.json is as it was before the claim.")
    except OSError:
        pass
    return code == 0


# The program of a claim's guard (HubPause.watch), which runs in a session of its own. It waits for one byte on its
# standard input. The claim writes that byte when it has started the hub's service again itself. An end of the input
# with no byte means that the claim's program is gone while the hub was stopped for it: a SIGKILL, the kernel's
# out-of-memory kill, a signal in the one moment that the claim cannot catch. The guard then starts the service. It
# ignores what ends a claim, and it gives back the signals that the claim held while it started the guard.
GUARD = ("import signal, subprocess, sys\n"
         "for one in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):\n"
         "    signal.signal(one, signal.SIG_IGN)\n"
         "signal.pthread_sigmask(signal.SIG_SETMASK, set())\n"
         "if not sys.stdin.buffer.read(1):\n"
         "    subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
         "                   stderr=subprocess.DEVNULL)\n")


class HubPause:
    """The hub's own service, stopped for the time of a claim that needs the address and port it holds, and started
    again in every case.

    The claim listens on the hub's own address and port (the top of this file). On a hub that runs, the hub listens
    there, and the claim's listener could not open: `OSError: [Errno 98] Address already in use` (10 November 2026).
    That is every second claim, `--reclaim` on a hub whose owner's Mac is lost or has a new address, so the one
    documented way to give a hub a new owner did not work on a hub that runs. Another port is no way out: the fleet's
    Tailscale access rules can name the hub's port alone, and the claim proves exactly that port.

    So the claim stops `fleet-hub`, the service of this user, serves the claim, and starts the service when the claim
    has ended: after team.json is written and committed, so that the hub reads the new owner at its start and refuses
    the address from before; and as well when no Mac claimed in time, when a step failed, and when the claim was ended
    from outside (Ctrl-C, a terminal that closed, a kill). When the claim's own program is gone before it could do
    that (a SIGKILL), its guard starts the service (GUARD). The hub is away for the time of the claim only. The start
    is a restart, so that a hub which something else started meanwhile reads team.json again too.

    It stops nothing when the address and port are free: a first claim, and a claim on a hub that somebody stopped
    before it, run as they always did, and it starts no hub that it did not stop. And it stops nothing that it should
    not: not when this user's `fleet-hub` does not run, so that another program holds the port; not when team.json is
    not this hub's own, because the claim would then write a new first team.json over the team of a fleet that runs;
    not without `--commit`, because the hub refuses every write while its checkout has a change that is not
    committed; and not in the middle of a write or a release of the hub's own (ref_ahead), read again after the stop.

    before: the owner's address that team.json has before the claim, or None for a first claim."""

    def __init__(self, hub_ip, port, out, commit, before=None):
        self.hub_ip, self.port, self.out, self.commit, self.before = hub_ip, int(port), out, commit, before
        self.kit, self.where = os.path.dirname(os.path.abspath(out)), f"{hub_ip}:{int(port)}"
        self.stopped, self.handlers, self.guard = False, {}, None
        self.sent = {}          # what the claim's call sent beside the code (claim: "owner_key")

    def __enter__(self):
        return self

    def claim(self, wait):
        """The owner claim. When a hub that runs holds its address and port: with that hub's service stopped. A hub
        that has an owner has a fleet, whose calls to this port get 503 while the claim holds it, and no 404."""
        try:
            return claim(self.hub_ip, self.port, wait, away=bool(self.before), sent=self.sent)
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
        self.stop()
        try:
            owner = claim(self.hub_ip, self.port, wait, away=True, sent=self.sent)
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
            raise Stop(f"the hub's service {HUB_SERVICE} stopped, and another program took {self.where} before the "
                       f"claim could: the claim has no port. Nothing was written.") from None
        self.hold()             # the owner is known: what is left takes seconds, and nothing ends it half done
        return owner

    def stop(self):
        """Stop the hub's own service, or say why this claim cannot have the port. Every refusal before the stop
        leaves the machine as it was."""
        code, said = hub_service("is-active")
        if code != 0:
            raise Stop(f"{self.where} is in use, so the owner claim cannot listen there, and the service fleet-hub of "
                       f"the user {own_user()} does not run, so it is another program that holds it (systemctl --user "
                       f"is-active {HUB_SERVICE}: {said[-200:] or 'no answer'}). Run this as the user that runs the "
                       f"hub, or stop the program that listens on that port. Nothing changed.")
        if own_team(self.out, self.hub_ip, self.port) is None:
            raise Stop(f"a hub runs at {self.where}, and {self.out} is not a team.json of that hub that the hub can "
                       f"run ({team_fault(self.out) or 'it names another hub address or port'}). The claim would "
                       f"write a new first team.json over it, so nothing was stopped and nothing changed.")
        if not self.commit:
            raise Stop(f"a hub runs at {self.where}, and a hub refuses every write while its checkout has a change "
                       f"that is not committed. Run the claim with --commit. Nothing was stopped and nothing changed.")
        if ref_ahead(self.kit):
            raise Stop(f"the hub at {self.where} is in the middle of a write or an update of its own: its "
                       f"configuration ref holds a commit that its checkout does not have yet. Nothing was stopped "
                       f"and nothing changed. Run this again in a few minutes.")
        # A signal in the middle of the guard's start would leave a guard that nobody can tell to end, and it would
        # restart a hub that was never stopped. So the signals wait for these two lines.
        ends = {getattr(signal, name) for name in (*CLAIM_ENDS, "SIGINT")}
        held = signal.pthread_sigmask(signal.SIG_BLOCK, ends)
        try:
            self.watch()
            self.catch()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        self.stopped = True
        code, said = hub_service("stop")
        if code != 0:
            raise Stop(f"the hub's service {HUB_SERVICE} did not stop for the claim ({said[-200:] or 'no answer'}), "
                       f"so the claim has no port. Nothing was written.")
        tries = 0
        while port_taken(self.hub_ip, self.port):
            tries += 1
            if tries >= PORT_TRIES:
                raise Stop(f"the hub's service {HUB_SERVICE} stopped, and {self.where} is still in use: another "
                           f"program listens there, so the claim has no port. Nothing was written.")
            time.sleep(1)
        if ref_ahead(self.kit):
            raise Stop(f"the hub at {self.where} was stopped in the middle of a write or an update of its own: its "
                       f"configuration ref holds a commit that its checkout does not have. Nothing was written. The "
                       f"hub runs again now, and it takes that commit back or in by itself: a write of team.json or "
                       f"of a profile at its start, another one at its next write. Run this again after that.")
        say(f"the hub's service {HUB_SERVICE} is stopped for the time of the claim, because the claim listens on the "
            f"hub's own address and port. It starts again when the claim ends, also when no Mac claims.")

    def catch(self):
        """From here on, what would end this program from outside ends the claim instead, so that __exit__ runs and
        the hub starts again. A thread that is not the main one sets nothing: no signal reaches Python code there."""
        def ended(number, _frame):
            self.hold()         # one end is enough: a second signal must not end the start of the hub
            sys.exit(f"Founderizer install stopped: the owner claim was ended from outside "
                     f"({signal.Signals(number).name}), so nothing was written.")
        for name in CLAIM_ENDS:
            try:
                self.handlers[name] = signal.signal(getattr(signal, name), ended)
            except ValueError:
                return

    def watch(self):
        """Start the guard of this claim (GUARD). A claim that cannot have one stops nothing. -I: the guard takes
        no module from the folder that the claim was started in."""
        argv, env = service_call("restart")
        try:
            self.guard = subprocess.Popen([sys.executable, "-I", "-c", GUARD, *argv], stdin=subprocess.PIPE,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
                                          start_new_session=True)
        except OSError as e:
            raise Stop(f"the claim could not start its guard, which starts the hub's service again when the claim's "
                       f"own program is killed ({e}). Nothing was stopped and nothing changed.") from None

    def release(self):
        """Tell the guard that the hub's service is started again, or was never stopped: it ends and starts nothing."""
        guard, self.guard = self.guard, None
        if guard is None:
            return
        try:
            guard.stdin.write(b"k")
            guard.stdin.close()
            guard.wait(10)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass

    def hold(self):
        """Nothing ends this program from here to the hub's start: a commit of team.json that stops half done, or a
        hub that stays stopped, costs more than the seconds that are left."""
        for name in (*CLAIM_ENDS, "SIGINT"):
            try:
                before = signal.signal(getattr(signal, name), signal.SIG_IGN)
            except ValueError:
                return
            self.handlers.setdefault(name, before)     # the first one read is the one to give back

    def give_back(self):
        for name, before in self.handlers.items():
            if before is not None:
                signal.signal(getattr(signal, name), before)
        self.handlers = {}

    def __exit__(self, kind, _error, _trace):
        if not self.stopped:
            self.release()
            self.give_back()
            return False
        self.hold()
        code, said = hub_service("restart")     # first, and before any word: the terminal can be gone
        self.release()
        self.give_back()
        ended, fault = kind is not None and not issubclass(kind, Exception), ""
        if code != 0:
            fault = (f"the hub's service {HUB_SERVICE} did not start again ({said[-200:] or 'no answer'}). Start it "
                     f"as the user {own_user()}: systemctl --user start {HUB_SERVICE}")
        elif not ended:         # a claim that was ended from outside does not wait for the hub's answer
            for _ in range(BACK_TRIES):
                if health(self.hub_ip, self.port, timeout=3)[0]:
                    break
                time.sleep(1)
            else:
                fault = (f"the hub's service {HUB_SERVICE} was started again, and the hub does not answer at "
                         f"http://{self.where}/health yet. Look at: systemctl --user status {HUB_SERVICE}")
        if fault and kind is None:
            raise Stop(fault)
        try:
            if fault:
                print("Founderizer: " + fault, file=sys.stderr, flush=True)
            elif ended:
                say(f"systemd accepted the restart request for {HUB_SERVICE}.")
            elif kind is None:
                owner = claimed_by(self.out, self.hub_ip, self.port)
                say(f"the hub's service {HUB_SERVICE} runs again and answers at http://{self.where}. It read "
                    f"team.json at its start: the owner is the Mac at {owner}"
                    + (", as before." if owner == self.before else ", and the address from before is refused."))
            else:
                say(f"the hub's service {HUB_SERVICE} runs again and answers at http://{self.where}.")
        except (OSError, ValueError):
            pass                # a terminal that is gone takes no word, and the hub runs all the same
        return False


def selftest(kit=KIT):
    """python3 selftest.py in the checkout: its last line, and whether it ended with 0."""
    done = subprocess.run([sys.executable, os.path.join(kit, "selftest.py")], cwd=kit, capture_output=True, text=True)
    lines = [line for line in (done.stdout or "").splitlines() if line.strip()]
    return done.returncode == 0, (lines[-1] if lines else (done.stderr or "").strip()[-300:] or "no output")


def health(hub_ip, port, timeout=10):
    """GET /health of the running hub: (True, the agents it lists) or (False, why not)."""
    request = urllib.request.Request(f"http://{hub_ip}:{port}/health", headers={"Accept": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as answer:
            body = json.loads(answer.read() or b"{}")
        return bool(body.get("ok")), ", ".join(body.get("agents") or []) or "no agent"
    except (urllib.error.URLError, OSError, ValueError) as e:
        return False, str(e)


def first_health(hub_ip, port, tries=START_TRIES, pause=1):
    """**GET /health of a hub whose service the install started a moment before: its first answer that is in order,
    within `tries` readings, `pause` seconds apart; else the last reading.** A hub listens only at the end of its
    start, and its first start makes its database. hub.sh's `services` step ends when systemd calls the service
    active, which is when its process started, not when it listens.

    Until 14 November 2026 `check` read /health one time. A hub that also installs the manager spends minutes on that
    step between the two, so the one reading came late enough. With FLEET_MANAGER_SERVER=later, which the app sets, no
    agent is installed there, and since 12 November 2026 the step runs no self-test before the reading
    (`--no-selftest`). So the reading came some tenths of a second after the start of the service. On a test server
    with a slow disk (13 November 2026) the new hub listened 8 seconds after its start: the first install stopped with
    "the hub is installed but it does not answer", over a hub that answered some seconds later, and the same install
    run again passed, because the database was there.

    The wait ends at the hub's answer, or at the count: no time ends it. One line says that it waits, at the first
    reading with no answer. A reading waits 3 seconds for the hub, as the claim's readings do (BACK_TRIES), so a hub
    that takes a connection and says nothing holds the step for 8 minutes at most."""
    live, agents = False, "no reading"
    for reading in range(max(1, tries)):
        if reading:
            time.sleep(pause)
        live, agents = health(hub_ip, port, timeout=3)
        if live:
            break
        if not reading and tries > 1:
            apart = "a second" if pause == 1 else f"{pause} seconds"
            say(f"the hub does not answer yet ({agents}): a hub listens only at the end of its start, so /health is "
                f"read up to {tries} times, {apart} apart")
    return live, agents


def cmd_template(args):
    print(json.dumps(template(args.address, args.port, args.timezone or machine_timezone(), args.owner,
                              args.runtime, args.ssh_user, args.ssh_port, placed=not args.manager_later,
                              manager=getattr(args, "manager_name", None),
                              shared=getattr(args, "shared", False),
                              shape=getattr(args, "shape_step", None)), indent=2))


def cmd_repository(args):
    repository(args.tree, args.bare, args.kit)


def cmd_claim(args):
    here = address(args.address, "the hub's address")
    named = getattr(args, "manager_name", None)     # a caller from before the option gives none: `manager`
    manager_name(named)                 # a name that the manager cannot have stops the claim before its code
    shape_step(getattr(args, "shape_step", None), getattr(args, "shared", False))       # and so does a step that
    # does not go with one server for all
    if getattr(args, "shared", False) and args.manager_later:       # and so do two layouts at one time (template)
        raise Stop("one server for all puts the manager on the hub's server, so it does not go with a manager that "
                   "has no server yet: give --shared or --manager-later, not both.")
    already = claimed_by(args.out, here, args.port)
    if already and not args.reclaim:
        say(f"this hub belongs to the Mac at {already} already, so no code was made and nothing changed.")
        team, kit = read_team(args.out), os.path.dirname(os.path.abspath(args.out))
        if named and manager_of(team) not in (None, named):     # a hub that is there keeps its fleet
            say(f"this hub's manager has the name {manager_of(team)} already, so the name {named} is not used.")
        # A first run that stopped before its commit left its work for this run, whatever this line names: the
        # profile of a named manager is finished and committed with team.json (manager_profile).
        more = manager_profile(kit, team, named)
        if args.commit:
            commit_team(kit, FIRST_COMMIT, more=more)
        return
    if args.reclaim and not already:
        # --reclaim is the word for a hub that has an owner. Without this, a claim on a port that is free took the
        # file for no team of this hub and wrote the first team.json over it: the team of a fleet, when the port or
        # the address that was given is not the hub's own (`hub.sh --reclaim` without the --port of the install).
        raise Stop(f"--reclaim gives a new owner to a hub that has one, and {args.out} is not the team.json of a hub "
                   f"at {here}:{args.port} that has an owner "
                   f"({team_fault(args.out) or 'it names another hub address or port'}). A claim would write a new "
                   f"first team.json over it, so no code was made and nothing changed. Give the hub's own address "
                   f"and port, as its team.json has them.")
    # A hub that runs holds the claim's address and port: its service makes way for the time of the claim, and it
    # starts again when this block ends, whatever ended it (HubPause). On a port that is free, nothing is stopped.
    with HubPause(here, args.port, args.out, args.commit, before=already) as pause:
        owner = pause.claim(args.wait)
        team = own_team(args.out, here, args.port) or template(args.address, args.port,
                                                               args.timezone or machine_timezone(),
                                                               runtime=args.runtime, ssh_user=args.ssh_user,
                                                               ssh_port=args.ssh_port, placed=not args.manager_later,
                                                               manager=named, shared=getattr(args, "shared", False),
                                                               shape=getattr(args, "shape_step", None))
        team.setdefault("addresses", {})["owner"] = owner
        # The owner's other computer, a device of the team, that claims the hub now is the owner's computer, and
        # no device any more: team.json allows no device at a machine's address (hub.devices_off_machines)
        for device in hub.devices_off_machines(team):     # told: a terminal that is gone stops no claim
            told(f"the owner device {device} has the address of the owner's computer now, so it is that computer, "
                 f"and no owner device any more")
        kit = os.path.dirname(os.path.abspath(args.out))
        if named and manager_of(team) not in (None, named):     # a team.json that is this hub's own keeps its fleet
            say(f"this hub's manager has the name {manager_of(team)} already, so the name {named} is not used.")
        # A second claim changes the team.json of a fleet. When its write, its commit or its push fails, the checkout
        # goes back to this commit (take_back), and the hub starts on what it ran before.
        head = git("rev-parse", "HEAD", folder=kit)[1] if already and args.commit else ""
        # A claim that brings a key: the key first, before team.json names that computer, so that a claim which
        # stops between the two leaves a hub that asks for the key, never a hub that has an owner and knows it by its
        # address alone. The key from before gets a second name first (a hard link), so that a claim which fails can
        # put it back with a rename, also on a disk that is full, and so that the path holds a key at each moment:
        # a hub that starts after a kill in the middle reads one. A claim that brings no key (a program from before
        # the key) takes an earlier key away only after team.json names its computer: until then nothing of the key
        # changed.
        # A claim with no records named keeps no key: argparse always names them (--db), a test's own args do not.
        db, sent = getattr(args, "db", None), (getattr(pause, "sent", None) or {}).get("owner_key")
        aside = False
        if db and sent:
            aside = set_owner_key_aside(db)
            try:
                keep_owner_key(db, sent, not already)
            except BaseException:
                put_owner_key_back(db, aside, quiet=True)
                raise
        written = False
        try:
            write_team(args.out, team)
            written = True
            try:
                say(f"{args.out} names {owner} as the owner.")
            except OSError:
                pass            # a terminal that is gone does not undo a claim that the Mac made
            # The profile of a named manager moves with the first team.json only. A second claim moves no file: it
            # changes the owner, and take_back puts back team.json alone when it fails. It still takes a move that a
            # stopped first run left into its commit, so that the checkout is whole after it.
            more = manager_profile(kit, team, named, first=not already)
            if args.commit:     # the record says which of the two it was: a second claim is not the first team.json
                commit_team(kit, OWNER_COMMIT if already else FIRST_COMMIT, more=more)
        except BaseException:
            # A second claim that failed: when team.json names the owner from before again (it was put back, or it
            # was never written), that owner's key comes back with it, so the hub is as it was. One case keeps the
            # new key: the same computer claimed again and sent a key. The listener told it that the key is kept,
            # and it keeps that key from that answer on, so with the key from before it would lose the hub that it
            # had. A first claim keeps its key: a hub that asks for a key and has no owner yet lets nobody in.
            took = take_back(kit, head) if head else False
            if db and sent:
                if already and (took or not written) and owner != already:
                    put_owner_key_back(db, aside)
                else:
                    drop_owner_key_aside(db)
            raise
        if db and sent:
            drop_owner_key_aside(db)
        elif db:
            keep_owner_key(db, None)


def set_owner_key_aside(db):
    """The key's file as a claim found it gets a second name, `<file>.before`, by a hard link: the path itself keeps
    its key until the claim's own key takes its place in one step. True when there was one. Where a hard link is
    refused (a file system with none), the file is copied instead. When neither works, the claim stops here with
    the key in its place: without what was there, a claim that fails later could not put it back."""
    path = owner_key_file(db)
    with contextlib.suppress(OSError):
        os.remove(path + ".before")             # of a claim that ended before its last line
    try:
        os.link(path, path + ".before")
        return True
    except (FileNotFoundError, NotADirectoryError):     # no key, or no folder for one yet (keep_owner_key says more)
        if os.path.lexists(path):       # a link whose file is gone: a damaged key file, never "no earlier key"
            raise Stop(f"what stands at {path} is no key file (a link whose file is gone), so the key of the owner's "
                       f"computer could not be set aside for the time of the claim. Nothing was written, and the hub "
                       f"is as it was. Remove what is there and run the installer again: it makes a new "
                       f"code.") from None
        return False
    except OSError:
        pass
    try:
        with open(path, "rb") as f:
            data = f.read(4096)
        fd = os.open(path + ".before", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return True
    except OSError as e:
        with contextlib.suppress(OSError):
            os.remove(path + ".before")
        raise Stop(f"the key of the owner's computer in {path} could not be set aside for the time of the claim: {e}. "
                   f"Nothing was written, and the hub is as it was. If {path} is no file, remove what is there and "
                   f"run the installer again: it makes a new code.") from None


def put_owner_key_back(db, aside, quiet=False):
    """The key's file as the claim found it, after a second claim that failed: the file from before by a rename, or
    no file. Neither needs room on the disk. A file that cannot be put back stays as the claim left it, and the line
    says so."""
    path = owner_key_file(db)
    try:
        if aside:
            os.replace(path + ".before", path)
            # A rename between two names of one file does nothing (the claim wrote no key of its own): the second
            # name goes then.
            with contextlib.suppress(OSError):
                os.remove(path + ".before")
        else:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)
    except OSError as e:
        told(f"the key of the owner's computer could not be put back as it was before the claim ({e}): {path} holds "
             f"what this claim wrote. A second claim that goes through puts it right.")
        return
    if not quiet:
        told("the key of the owner's computer is as it was before the claim.")


def drop_owner_key_aside(db):
    """The key from before the claim goes: the claim's key is the key."""
    with contextlib.suppress(OSError):
        os.remove(owner_key_file(db) + ".before")


def owner_key_file(db):
    """Where the hub of these records keeps the SHA-256 of the key of the owner's computer: beside the records, as
    hub.py reads it (hub.owner_key_path)."""
    return os.path.join(os.path.dirname(os.path.abspath(os.path.expanduser(db))), hub.OWNER_KEY_FILE)


def keep_owner_key(db, digest, first=True):
    """What a claim leaves of the key of the owner's computer (hub.py, owner feature owner_key), for the hub that
    starts next. first: the hub has no owner yet, for the words of a key that cannot be kept. The claim proved the computer by the one-time code, so its key takes the place of any earlier one:
    the hub then asks each call from the owner's address for that key, and a VM or a container on that computer,
    which has the address and no key, is refused. A claim that sent no SHA-256 came from a program from before the
    key, whose computer has none: the file of an earlier owner goes, and the hub knows the new owner by its address
    until its computer registers a key (POST /ui/owner/key)."""
    path = owner_key_file(db)
    if digest is None:      # after team.json names the new owner (cmd_claim)
        try:
            with contextlib.suppress(FileNotFoundError, NotADirectoryError):
                os.remove(path)
        except OSError as e:
            told(f"the key of the owner from before could not be taken away ({e}): {path}. The hub asks the new "
                 f"owner's computer for that key until the file is gone. Remove the file, then start the hub again.")
            return
        told("the owner's computer sent no key with its claim, so the hub knows it by its address until that "
             "computer registers one: Founderizer does that by itself.")
        return
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = f"{path}.{os.getpid()}.new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps({"sha256": digest, "since": time.time()}) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise
    except OSError as e:
        raise Stop(f"the key of the owner's computer could not be kept in {path}: {e}. Nothing else was written, so "
                   + ("this hub has no owner yet" if first else "this hub is as it was before the claim, with its owner")
                   + ". Put that right, then run the installer again: it makes a new code.") from None
    told(f"the hub keeps the SHA-256 of the key of the owner's computer in {path}, and asks each call from that "
         f"computer's address for the key.")


def told(text):
    """say(), for a line after a step that is done: a terminal that is gone does not undo the step."""
    try:
        say(text)
    except OSError:
        pass


def cmd_runtime(args):
    install_runtime(args.runtime)


def cmd_agent_users(args):
    team = read_team(args.team)
    if team is None:
        raise Stop(f"{args.team} is not a team.json the hub can run, so this machine's agents are not known yet.")
    agent_users(team, args.machine or (team.get("hub") or {}).get("machine"), check=args.check)


def cmd_agent_helper(args):
    agent_helper(service_user=args.user, repo=args.repo, check=args.check)


def cmd_vault(args):
    if bool(args.owner_key) != bool(args.fleet) or (args.fleet and not FLEET_ID.fullmatch(args.fleet)):
        raise Stop("--owner-key and --fleet go together: the owner's public keys and the fleet's 16-character ID")
    vault_install(kit=args.kit or KIT, hub_address=args.hub, check=args.check, system=platform.system(),
                  owner_keys=args.owner_key, fleet=args.fleet)
    if args.swap and platform.system() == "Linux":      # only with --swap: without it this step switches none on
        swap_install(check=args.check)
    elif args.swap:
        say("the key swap is for a Linux server: nothing was switched on for it on this machine")


def cmd_key_swap(args):
    """key-swap: this machine's key swap on, alone (swap_install). join.sh and hub.sh run it after the vault step, and
    an install goes on when it stops: so a stop is not the install's stop, and its line says only that the key swap
    is not switched on, and why (exit 1). The machine then gives each key as a value."""
    if platform.system() != "Linux":
        say("the key swap is for a Linux server: nothing was switched on for it on this machine")
        return
    try:
        swap_install(check=args.check)
    except Stop as e:
        say(f"the key swap is not switched on: {e}")
        raise SystemExit(1) from None


def cmd_vault_source(args):
    """vault-source: the source of this machine's vault program, alone (vault_source_install). join.sh runs it with
    keyed and hub.sh with local, after the vault; an install goes on when it stops, and its line says why (exit 1)."""
    if platform.system() != "Linux":
        say("the vault program is for a Linux server: nothing changed on this machine")
        return
    try:
        vault_source_install(args.source, check=args.check)
    except Stop as e:
        say(f"this machine's vault program keeps its source: {e}")
        raise SystemExit(1) from None
    finally:
        if not args.check:
            first_floor(KIT)


def cmd_egress(args):
    """egress: this machine's outgoing gate on, alone (egress_install). join.sh and hub.sh run it after the key swap,
    and an install goes on when it stops: its line says only that the gate is not switched on, and why (exit 1)."""
    if platform.system() != "Linux":
        say("the outgoing gate is for a Linux server: nothing was switched on for it on this machine")
        return
    try:
        egress_install(check=args.check)
    except Stop as e:
        say(f"the outgoing gate is not switched on: {e}")
        raise SystemExit(1) from None


def cmd_ports(args):
    """ports: the hub's ports for their own users (ports_install). hub.sh runs it as root in its firewall step."""
    if platform.system() != "Linux":
        raise Stop("the hub's ports have a kernel rule on a Linux server, and this machine is not one.")
    if args.keep:
        if args.check:
            raise Stop("--keep reads, installs where it must and reads again, so it takes no --check.")
        if args.hub_port is not None:
            raise Stop("--keep takes the hub's port from its team.json, so it takes no --hub-port.")
        ports_keep(hub_user=args.hub_user)
        return
    done = ports_install(hub_user=args.hub_user, check=args.check,
                         hub_port=8765 if args.hub_port is None else args.hub_port)
    if args.check and not done.get("ok"):
        raise Stop("the hub's ports are not kept for their own users: the lines above say what is missing.")


def cmd_firewall(args):
    firewall(check=args.check, cloud_hub=args.cloud_hub, cloud_worker=args.cloud_worker,
             private_iface=args.private_iface, private_ip=args.private_ip)


def as_root(what):
    """Stop unless this runs as root: a cloud hub's root steps write root's own files."""
    if os.geteuid() != 0:
        raise Stop(f"{what} runs as root.")


def cmd_cloud_first_boot(args):
    as_root("cloud-first-boot")
    cloud_own_tree(KIT)         # before anything is read from this tree (C2a-S3); cloud_first_boot asks it again
    cloud_first_boot(args.payload, hub_user=args.hub_user, listen=args.listen, skip_hub_health=args.skip_hub_health,
                     post_callback=not args.no_callback)


def cmd_cloud_hub_info(args):
    """address=, fleet= and name= lines of hub.json's checked values (cloud_hub_info), for hub.sh --cloud."""
    as_root("cloud-hub-info")
    hub_ip, fleet, name = cloud_hub_info()
    print(f"address={hub_ip}\nfleet={fleet}\nname={name}", flush=True)


def cmd_cloud_team(args):
    cloud_team(args.out, port=args.port, runtime=args.runtime, timezone=args.timezone, manager=args.manager_name,
               shape=args.shape_step, commit=args.commit)


def cmd_cloud_gate_update(args):
    """Root's maintenance's gate step (cloud_gate_from_clone), as root from root's own clone alone, so the release
    whose program it installs renders its unit (N2): maintain_cloud_gate under the root steps' lock, taken through the
    descriptor that the maintenance gave (--setup-lock-fd), or taken here when it is run by hand. The worker CA comes
    first (maintain_cloud_worker_ca), so a gate whose unit names its certificate finds it there."""
    as_root("cloud-gate-update")
    cloud_own_tree(KIT)
    if os.path.realpath(KIT) != ROOT_KIT:
        raise Stop(f"the gate's step runs only from root's own clone, {ROOT_KIT}, whose gate program it installs.")
    root_ids = cloud_account("root")
    with cloud_setup_lock("", root_ids, "the gate's update", fd=args.setup_lock_fd):
        lines = [maintain_cloud_worker_ca(root_owner=root_ids), maintain_cloud_gate()]
    for said in filter(None, lines):
        say(said)


def cmd_cloud_reclaim(args):
    """The new owner's public values on standard output, as JSON, and each line of the steps on standard error."""
    as_root("cloud-reclaim")
    cloud_own_tree(KIT)
    try:
        csr = pathlib.Path(args.csr_pem).read_text(encoding="ascii")
        key = pathlib.Path(args.owner_p256_pub).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as e:
        raise Stop(f"a file of the reclaim cannot be read: {e}") from None
    with contextlib.redirect_stdout(sys.stderr):
        answer = cloud_reclaim_request(csr, owner_key=key, owner_key_sha256=args.owner_key_sha256,
                                       revoke=args.revoke_tbs.split(","), hub_user=args.hub_user)
    print(json.dumps(answer, indent=2, sort_keys=True))


def cmd_cloud_recovery(args):
    """A signed recovery statement that the operator relays from the owner's mailbox (cloud_recovery_take)."""
    as_root("cloud-recovery")
    cloud_own_tree(KIT)
    try:
        text = pathlib.Path(args.statement).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as e:
        raise Stop(f"the statement's file cannot be read: {e}") from None
    with contextlib.redirect_stdout(sys.stderr):
        answer = cloud_recovery_take(text, args.signature, hub_user=args.hub_user)
    print(json.dumps(answer, indent=2, sort_keys=True))


def cmd_cloud_maintain(args):
    """Root's maintenance timer of a cloud hub (C2a-M5): maintain_machine, as ops-root's timer runs it on every other
    hub, under the first boot's lock."""
    as_root("cloud-maintain")
    cloud_own_tree(KIT)
    with cloud_setup_lock("", cloud_account("root"), "root's maintenance"):
        maintain_machine(hub=True)
        try:
            said = cloud_recovery_tick(lock_fd=_CLOUD_SETUP_HELD)
        except Stop as e:
            said = f"the recovery step stopped: {e}"
        except Exception as e:      # noqa: BLE001 -- the step's fault stops neither the maintenance nor its words
            said = f"the recovery step failed: {type(e).__name__}: {e}"
        if said:
            say(said)


def cmd_cloud_ssh_off(args):
    as_root("cloud-ssh-off")
    say(cloud_no_login(_shell))


def cmd_cloud_renew_cert(args):
    as_root("cloud-renew-cert")
    cloud_own_tree(KIT)
    said = renew_server_cert_if_due()
    say({None: "this server is no cloud hub: nothing to renew", "kept": "the gate's server certificate holds",
         "renewed": "the gate has a new server certificate, and runs with it"}[said])


def cmd_harden(args):
    harden(service_user=args.user, check=args.check)
    if not args.check:
        import door_targets
        missing = not os.path.lexists(SSHD_HARDENING)
        door_targets.OPS_ROOT.install_ssh_timer(root_key_login=missing and ssh_login(_shell) == ("publickey", "root"))


def cmd_tcp(args):
    hub_tcp(check=args.check)


def cmd_owner_access(args):
    owner_access(args.line)


def cmd_agent_list(args):
    """One line for each agent of this machine: its name, its runtime and its OS user. The installers read it, so
    it prints nothing else."""
    team = read_team(args.team)
    if team is None:
        raise Stop(f"{args.team} is not a team.json the hub can run, so this machine's agents are not known yet.")
    for agent in agents_of(team, args.machine or (team.get("hub") or {}).get("machine")):
        conf = team["agents"][agent]
        print(f"{agent} {conf.get('runtime') or 'claude'} {agent_user(agent, conf)}")


def cmd_fleet_id(args):
    keep_fleet_id(args.db, fleet=args.fleet)


def cmd_hub_server(args):
    hub_server(args.team, args.db, args.repo)


def cmd_central_vault(args):
    """central-vault, as root on the hub's machine. The owner's app runs it over his SSH and reads its last line on
    standard output, which is always one JSON object: {"ok": true, "recipient", "store_recipient", "fleet"}, or
    {"ok": false, "error": "<one sentence>"} with a non-zero exit. Every line before it is progress. The app pins that
    recipient, so it is the key that root read in the vault's own key file, never a word of a process of the hub's
    user (central_status)."""
    try:
        if platform.system() != "Linux":
            raise Stop("the central vault runs on the hub's Linux server, and this machine is not one.")
        if os.geteuid() != 0:
            raise Stop(f"run it as root on the hub's machine: sudo python3 {ROOT_KIT}/hubsetup.py central-vault "
                       f"--owner-key <key>")
        if os.path.realpath(KIT) != ROOT_KIT or not root_owned(ROOT_KIT):
            raise Stop(f"the central vault is installed only from root's own clone, {ROOT_KIT}, which kit-clone makes: "
                       f"never from a folder that the hub's user can change")
        done = central_install(args.owner_key, hub_user=args.hub_user, fleet=args.fleet, keep_owner=args.keep_owner,
                               add=args.add_owner_key, remove=args.remove_owner_key)
    except OtherOwner as e:             # the app's own install reads this line and changes nothing
        print(json.dumps({"ok": False, "owner": "other", "error": str(e)}), flush=True)
        raise
    except Stop as e:
        print(json.dumps({"ok": False, "error": str(e)}), flush=True)
        raise
    except Exception as e:          # never a trace on the last line: the app reads it as the answer
        print(json.dumps({"ok": False, "error": f"the central vault could not be installed ({type(e).__name__})."}),
              flush=True)
        raise Stop(f"the central vault could not be installed ({type(e).__name__}).") from None
    print(json.dumps({"ok": True, "recipient": done["recipient"], "store_recipient": done["store_recipient"],
                      "fleet": done["fleet"]}), flush=True)


def cmd_review_poster(args):
    """review-poster on|off, as root on the hub's Linux machine, from root's own clone. Its last line on standard
    output is always one JSON object: {"ok": true, "state", ...}, or {"ok": false, "error": "<one sentence>"} with a
    non-zero exit. Every line before it is progress. With --key-stdin the review App's key is read from standard
    input, at most REVIEW_KEY_MOST bytes, and no line of this command holds a byte of it. One `on` or `off` runs at a
    time (REVIEW_LOCK): a second one changes nothing and says why."""
    try:
        if platform.system() != "Linux":
            raise Stop("the review poster runs on the hub's Linux server, and this machine is not one.")
        if os.geteuid() != 0:
            raise Stop(f"run it as root on the hub's machine: sudo python3 {ROOT_KIT}/hubsetup.py review-poster "
                       f"{args.turn}")
        if os.path.realpath(KIT) != ROOT_KIT or not root_owned(ROOT_KIT):
            raise Stop(f"the review poster is set up only from root's own clone, {ROOT_KIT}, which kit-clone makes: "
                       f"never from a folder that the hub's user can change")
        if args.turn == "off":
            if args.key_stdin or args.app_id is not None:
                raise Stop("review-poster off takes no key. Nothing was changed.")
            with one_run(REVIEW_LOCK, REVIEW_BUSY):
                done = review_off()
        else:
            key = sys.stdin.buffer.read(REVIEW_KEY_MOST + 1) if args.key_stdin else None
            with one_run(REVIEW_LOCK, REVIEW_BUSY):
                done = review_on(hub_user=args.hub_user, key=key, app_id=args.app_id)
    except Stop as e:
        print(json.dumps({"ok": False, "error": str(e)}), flush=True)
        raise
    except Exception as e:          # never a trace on the last line, and never a value of the failing frame
        print(json.dumps({"ok": False, "error": f"review-poster {args.turn} stopped ({type(e).__name__})."}),
              flush=True)
        raise Stop(f"review-poster {args.turn} stopped ({type(e).__name__}).") from None
    print(json.dumps(dict({"ok": True}, **done)), flush=True)


def cmd_connect(args):
    """connect on|off, as root on the hub's Linux machine, from root's own clone. The owner's app reads its last line
    on standard output, which is always one JSON object: {"ok": true, "state", ...}, or {"ok": false, "error": "<one
    sentence>"} with a non-zero exit. Every line before it is progress."""
    try:
        if platform.system() == "Darwin":
            raise Stop("a hub on a Mac keeps the remote MCP address off in this build: Funnel on macOS needs another "
                       "Tailscale client.")
        if platform.system() != "Linux":
            raise Stop("the remote MCP address runs on the hub's Linux server, and this machine is not one.")
        if os.geteuid() != 0:
            raise Stop(f"run it as root on the hub's machine: sudo python3 {ROOT_KIT}/hubsetup.py connect {args.turn}")
        if os.path.realpath(KIT) != ROOT_KIT or not root_owned(ROOT_KIT):
            raise Stop(f"the connect gate is installed only from root's own clone, {ROOT_KIT}, which kit-clone makes: "
                       f"never from a folder that the hub's user can change")
        done = connect_on(hub_user=args.hub_user) if args.turn == "on" else connect_off()
    except Stop as e:
        print(json.dumps({"ok": False, "error": str(e)}), flush=True)
        raise
    except Exception as e:          # never a trace on the last line: the app reads it as the answer
        print(json.dumps({"ok": False, "error": f"connect {args.turn} stopped ({type(e).__name__})."}), flush=True)
        raise Stop(f"connect {args.turn} stopped ({type(e).__name__}).") from None
    print(json.dumps(dict({"ok": True}, **done)), flush=True)


ONE_RUN_BUSY = "this step runs on this server already, from another Mac: try again when it has ended. Nothing changed."


@contextlib.contextmanager
def one_run(path, busy=ONE_RUN_BUSY):
    """One run of a step at a time on this machine: an exclusive lock of `path`, which a second run does not wait for:
    it stops with `busy`. The lock ends with the process, so a run that was killed leaves none. A symbolic link at
    `path` is refused (O_NOFOLLOW): root opens no file that another user chose."""
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as e:
        raise Stop(f"the lock of this step, {path}, could not be opened as root's own file ({e.strerror}). Nothing "
                   f"changed.") from None
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop(busy) from None
        yield
    finally:
        os.close(descriptor)


def cmd_one_server(args):
    """one-server, as root on the hub's Linux machine, from root's own clone. The owner's app runs it over its root
    connection and reads its last line on standard output, which is always one JSON object: {"ok": true, "server",
    "vault", "service", "swap", "egress"}, or {"ok": false, "error": "<one sentence>"} with a non-zero exit. Every line
    before it is progress."""
    try:
        if platform.system() != "Linux":
            raise Stop("one server for all is for a hub on a Linux server, and this machine is not one.")
        if os.geteuid() != 0:
            raise Stop(f"run it as root on the hub's machine: sudo python3 {ROOT_KIT}/hubsetup.py one-server")
        if os.path.realpath(KIT) != ROOT_KIT or not root_owned(ROOT_KIT):
            raise Stop(f"this step runs only from root's own clone, {ROOT_KIT}, which kit-clone makes: never from a "
                       f"folder that the hub's user can change")
        with one_run(ONE_SERVER_LOCK):
            done = one_server(hub_user=args.hub_user)
    except Stop as e:
        print(json.dumps({"ok": False, "error": str(e)}), flush=True)
        raise
    except Exception as e:          # never a trace on the last line: the app reads it as the answer
        print(json.dumps({"ok": False, "error": f"one-server stopped ({type(e).__name__})."}), flush=True)
        raise Stop(f"one-server stopped ({type(e).__name__}).") from None
    print(json.dumps(dict({"ok": True}, **done)), flush=True)


# ---------------------------------------------------------------- reviewer-setup and reviewer-readback (M10)

# The root command that sets up one reviewer of release_server/reviewers/DUTY.md on its hub (hub.reviewer_setup says
# what it does and why), and its read-back of the hub alone: run by root on the hub's own Linux host, from root's own
# clone (ROOT_KIT), one run at a time. Root checks the role's program on this host here (reviewer_program_refusal,
# Door's need 2), and runs the hub's own code as the hub's user, never as root: root runs no code and no git in a
# folder that the hub's user can write. The reviewers' own outside read-back is release_server/reviewers/
# reviewer_readback.py, a root command of the review host's install.
REVIEWER_HUB_USER = "fleet"                             # hub.sh's HUB_USER, the user that the review hub runs as
REVIEWER_BIN = "/usr/local/bin"                         # where install-review-host.sh writes each role's program
REVIEWER_LIB = "/usr/local/lib/founderizer-reviewers"   # and the programs that it runs (its $programs)
REVIEWER_PYTHON = "/usr/bin/python3"                    # the interpreter of each program, as it writes it
REVIEWER_LOCK = "/run/founderizer-reviewer-setup.lock"
REVIEWER_TIPS = "/var/lib/founderizer-reviewer-setup"   # root's own folder: the config commit of its last read-back
REVIEWER_WAIT = 600             # seconds that the hub's part of one run may take
REVIEWER_OUT_MOST = 4 << 20     # bytes of its output that root keeps at most: the hub's user writes that output
REVIEWER_BUSY = "reviewer-setup or reviewer-readback runs on this host already: try again when it has ended. Nothing " \
                "changed."
REVIEWER_RUNNING = ("active", "activating", "deactivating", "reloading", "refreshing")
REVIEWER_STOPPED = ("inactive", "failed")
REVIEWER_KEY_STEP = 60          # seconds for each of root's commands of the key step (systemctl, fleet.py key)
REVIEWER_KEY_OUT_MOST = 4096    # bytes of fleet.py key's output that root reads at most: the agent's user writes it
REVIEWER_MARK = "helper-stopped-"   # + role: root's mark in REVIEWER_TIPS that it stopped the helper of that role
REVIEWER_KEY_READ = ("import hashlib, sys\nwith open(sys.argv[1], encoding='utf-8') as f:\n    key = f.read().strip()\n"
                     "sys.exit('it holds no key') if not key else print(hashlib.sha256(key.encode()).hexdigest())\n")


def reviewer_program_text(role, lib=REVIEWER_LIB):
    """The one text of the role's program, as install-review-host.sh's write_mcp_command writes it: the host's GitHub
    owner (its --owner, a GitHub name) is its one free part."""
    return re.compile(rf"#!/bin/sh\nexec {re.escape(REVIEWER_PYTHON)} -I {re.escape(lib)}/reviewer_mcp\.py --role "
                      rf"{re.escape(role)} --repository [A-Za-z0-9](?:[A-Za-z0-9-]{{0,37}}[A-Za-z0-9])?"
                      rf"/founderizer-source\n")


def reviewer_held(path, owners=(0,), top="/"):
    """None when `path` and each folder above it, up to `top`, is owned by one of `owners` and writable by no group and
    no other user, and none of them is a link; else the first path that is not. Taken by realpath, with no link
    (Door's need 2): a path whose realpath is another path is refused as it is."""
    path = os.path.abspath(path)
    if os.path.realpath(path) != path:
        return path
    while True:
        try:
            info = os.lstat(path)
        except OSError:
            return path
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
            return path
        if path == top or os.path.dirname(path) == path:
            return None
        path = os.path.dirname(path)


def reviewer_folder_held(folder, owners=(0,), top="/"):
    """reviewer_held of `folder`, and of each file and folder in it, with no link among them: the program runs
    reviewer_mcp.py, which imports its neighbours from there."""
    held = reviewer_held(folder, owners, top)
    if held or not os.path.isdir(folder):
        return held or folder
    for base, folders, files in os.walk(folder):
        for name in folders + files:
            one = os.path.join(base, name)
            info = os.lstat(one)
            if stat.S_ISLNK(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
                return one
    return None


def reviewer_program_refusal(role, bin_dir=REVIEWER_BIN, lib=REVIEWER_LIB, python=REVIEWER_PYTHON, home=None,
                             shadows=("/opt/homebrew/bin",), owners=(0,), top="/"):
    """None, or why the role's program is not the one that root alone holds (Door's need 2; DUTY.md, apply steps 2 and
    3): `<bin_dir>/founderizer-<role>-mcp` must be a plain file, root's, writable by no group and no other user, with
    each folder above it so, and with the one text of install-review-host.sh for that role; the folder of the
    programs that it runs (reviewer_mcp.py and its neighbours) and each folder above it root's alone, with no link
    anywhere, by realpath; its interpreter too; and no program of the same name in a folder that the agent's sessions
    find first on their PATH: ~/.local/bin of the agent's OS user fleet-<role>, which that user writes, and
    `shadows`. The other arguments are for the tests: the folders, the agent's home, the owners and the top."""
    name = f"founderizer-{role}-mcp"
    program = os.path.join(bin_dir, name)
    try:
        info = os.lstat(program)
    except OSError:
        return f"{program} is not there: install-review-host.sh writes it (DUTY.md, apply step 2)"
    if not stat.S_ISREG(info.st_mode):
        return f"{program} is no plain file"
    held = reviewer_held(program, owners, top)
    if held:
        return f"{held} is not root's alone: another owner, a write for its group or others, or a link"
    try:
        text = cloud_read(program, 4096).decode("ascii")
    except (OSError, UnicodeError) as e:
        return f"{program} cannot be read ({type(e).__name__})"
    if not reviewer_program_text(role, lib).fullmatch(text):
        return f"{program} runs another command than the one that install-review-host.sh writes for {role}"
    held = reviewer_folder_held(lib, owners, top)
    if held:
        return f"{held}, which {program} runs, is not root's alone: another owner, a write for its group or others, " \
               f"or a link"
    if not os.path.isfile(os.path.join(lib, "reviewer_mcp.py")):
        return f"{lib}/reviewer_mcp.py is not there: install-review-host.sh puts it there"
    held = reviewer_held(os.path.realpath(python), owners, top)
    if held:
        return f"{held}, the interpreter of {program}, is not root's alone"
    if home is None:
        try:
            home = pwd.getpwnam(f"fleet-{role}").pw_dir
        except KeyError:
            return f"this host has no OS user fleet-{role}: the install job of the agent {role} makes it (DUTY.md, " \
                   f"apply step 1)"
    for folder in (os.path.join(home, ".local", "bin"), *shadows):
        if os.path.lexists(os.path.join(folder, name)):
            return f"{os.path.join(folder, name)} is there, and the sessions of {role} would run it in the place of " \
                   f"{program}: root takes it away first"
    return None


def reviewer_root(what):
    """Stop unless this runs as root on a Linux host from root's own clone, as each root step of the hub does."""
    if platform.system() != "Linux":
        raise Stop(f"{what} is for a hub on a Linux server, and this machine is not one.")
    if os.geteuid() != 0:
        raise Stop(f"run it as root on the hub's host: python3 {ROOT_KIT}/hubsetup.py {what}")
    if os.path.realpath(KIT) != ROOT_KIT or not root_owned(ROOT_KIT):
        raise Stop(f"{what} runs only from root's own clone, {ROOT_KIT}, which kit-clone makes: never from a folder "
                   f"that the hub's user can change")


def reviewer_service(word, hub_user=REVIEWER_HUB_USER):
    """(exit status, what it said) of `systemctl --user <word> fleet-hub.service` as the hub's user, with no control
    character: a unit's text comes from the hub user's service manager. A systemctl that gives no answer in its time,
    or that cannot start, is (1, why), never an exception, as hub_service gives it."""
    try:
        code, said = cloud_hub_service(word, hub_user, _shell, cloud_account)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, f"no answer ({type(e).__name__})"
    return code, hub.readback_text(said, 400)


# The agent key of a reviewer (Door's D214): the hub's part asks for it after its own checks of the role
# (hub.reviewer_key), and root answers with one line, the SHA-256 or "- <why>" (ReviewerKey). Root makes the key as the
# agent's own OS user, never as root, and reads no byte of it: `fleet.py key` of root's own clone prints only its
# SHA-256 (fleet.make_key: 256 random bits in ~/.fleet/agent-<role>.key, mode 600). The helper is stopped before the
# key file exists, and it starts again only after the hub holds that key (reviewer_helper_after), so that no request
# of it carries a key that the hub does not know (K4).

def reviewer_helper(role, word):
    """(exit status, what it said) of `systemctl --user <word> fleet-<role>.service` as fleet-<role>: the agent's
    helper, a service of that user's own service manager (server.py's service step). It runs with only XDG_RUNTIME_DIR,
    PATH and LANG of its own, so that nothing of root's environment goes to the agent's user, and in bounds of time and
    size (reviewer_bounded: that user's own service manager says what it prints), with no control character. A
    systemctl that gives no answer in its time or its size, or a user that is not there, is (1, why), never an
    exception."""
    user = f"fleet-{role}"
    try:
        uid = cloud_account(user)[0]
        code, out = reviewer_bounded(["runuser", "-u", user, "--", "env", "-i", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                                      "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "systemctl", "--user", word,
                                      f"fleet-{role}.service"], REVIEWER_KEY_STEP, REVIEWER_KEY_OUT_MOST)
    except (OSError, Stop) as e:
        return 1, f"no answer ({type(e).__name__})"
    if code is None:
        return 1, f"no answer in {REVIEWER_KEY_STEP} seconds and {REVIEWER_KEY_OUT_MOST} bytes"
    return code, hub.readback_text(" ".join(out.decode("utf-8", "replace").split()), 400)


def reviewer_key_file(role, info):
    """("yes", "mode 600"), ("no", why) or ("other", why): the key file of the role's helper, ~/.fleet/agent-<role>.key
    in the home of fleet-<role> (`info`, its pwd entry; fleet.key_file), by lstat of the home, its .fleet and the file,
    so that no link of that user leads root anywhere. Root takes only a key file as fleet.py makes it (K1): a plain
    file of the agent's own user, not empty, mode 600, in a .fleet of that user that no other user can write. Any other
    file is "other": root does not take it, and makes no key over it. Root reads no byte of it."""
    folder = os.path.join(info.pw_dir, ".fleet")
    for path in (info.pw_dir, folder, os.path.join(folder, f"agent-{role}.key")):
        try:
            found = os.lstat(path)
        except FileNotFoundError:
            return "no", f"{path} is not there"
        except OSError as e:
            return "other", f"{path} cannot be read ({type(e).__name__})"
        if stat.S_ISLNK(found.st_mode):
            return "other", f"{path} is a link"
        if path != info.pw_dir and found.st_uid != info.pw_uid:
            return "other", f"{path} is not of {info.pw_name}"
        if path != os.path.join(folder, f"agent-{role}.key"):
            if not stat.S_ISDIR(found.st_mode):
                return "other", f"{path} is no folder"
            if path == folder and found.st_mode & 0o022:
                return "other", f"{path} can be written by another user (mode {stat.S_IMODE(found.st_mode):03o})"
            continue
        if not stat.S_ISREG(found.st_mode):
            return "other", f"{path} is no plain file"
        if not found.st_size:
            return "other", f"{path} is empty"
        if stat.S_IMODE(found.st_mode) != 0o600:
            return "other", f"{path} has mode {stat.S_IMODE(found.st_mode):03o}, not 600"
        return "yes", "mode 600"


def reviewer_mark(role, folder=REVIEWER_TIPS):
    """Root's mark that it stopped the helper of `role`, and starts it again when the hub holds its key."""
    return os.path.join(folder, REVIEWER_MARK + role)


def reviewer_helper_stop(role, folder=REVIEWER_TIPS):
    """None when the helper of `role` does not run now; else why it was not stopped. Root's mark comes before the stop,
    so that a run that ends at any point after it leaves the mark for the next run (reviewer_helper_after)."""
    found = reviewer_helper(role, "is-active")[1]
    if found in REVIEWER_STOPPED:
        return None
    if found not in REVIEWER_RUNNING:
        return f"systemd does not say whether the helper of {role} runs ({found[-200:] or 'no answer'})"
    os.makedirs(folder, mode=0o700, exist_ok=True)
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        return f"{folder} is not a folder of root's alone, so root keeps no mark of the helper there"
    os.close(os.open(reviewer_mark(role, folder), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
    said = reviewer_helper(role, "stop")[1]
    after = reviewer_helper(role, "is-active")[1]
    if after not in REVIEWER_STOPPED:
        return f"the helper of {role} did not stop ({(after or said)[-200:] or 'no answer'})"
    return None


def reviewer_bounded(argv, wait, most):
    """(exit status, at most `most` bytes of its output) of `argv`, which runs as another user: in a session of its
    own, with no terminal of root's, and stopped after `wait` seconds or `most` bytes (exit status None then)."""
    child = subprocess.Popen(argv, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
    out, deadline = bytearray(), time.monotonic() + wait
    try:
        while len(out) <= most:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([child.stdout], [], [], left)[0]:
                break
            part = os.read(child.stdout.fileno(), 4096)
            if not part:
                child.wait(max(0.1, deadline - time.monotonic()))
                return child.returncode, bytes(out)
            out += part
        return None, bytes(out[:most])
    except subprocess.TimeoutExpired:
        return None, bytes(out[:most])
    finally:
        if child.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        child.stdout.close()


def reviewer_key_sha(role, info, what, argv, wait):
    """The SHA-256 of the key of `role` that `argv` prints as its last line, run as the agent's own OS user (`info`,
    its pwd entry) in bounds of time and size, or "- <why>", which holds no SHA-256."""
    try:
        code, out = reviewer_bounded(argv, wait, REVIEWER_KEY_OUT_MOST)
    except OSError as e:
        return f"- {what} did not start as {info.pw_name} ({e.strerror})"
    lines = [line.strip() for line in out.decode("utf-8", "replace").splitlines() if line.strip()]
    last = lines[-1] if lines else ""
    if code == 0 and re.fullmatch(r"[0-9a-f]{64}", last):
        return last
    shown = "" if re.search(r"[0-9a-f]{64}", last) else hub.readback_text(last, 160)
    return f"- {what} did not give the key of {role} as {info.pw_name} (exit " \
           f"{'none, stopped' if code is None else code}{': ' + shown if shown else ''})"


def reviewer_key_make(role, info, kit=KIT, wait=REVIEWER_KEY_STEP):
    """The SHA-256 of the key of `role`, from `fleet.py key <role>` of root's own clone `kit`, run as the agent's own
    OS user (`info`, its pwd entry) with only HOME, PATH and LANG of its own: it makes the key in that user's home when
    it has none, and keeps a key file that is there. Or "- <why>", which holds no SHA-256."""
    return reviewer_key_sha(role, info, "fleet.py key", [
        "runuser", "-u", info.pw_name, "--", "env", "-i", f"HOME={info.pw_dir}", "PATH=/usr/local/bin:/usr/bin:/bin",
        "LANG=C.UTF-8", REVIEWER_PYTHON, "-B", "-E", "-s", os.path.join(kit, "fleet.py"), "key", role], wait)


def reviewer_key_read(role, info, wait=REVIEWER_KEY_STEP):
    """The SHA-256 of the key in the key file of `role` as fleet.py reads it (fleet.load_agent_key: its text, with no
    blank at its ends), read as the agent's own OS user by REVIEWER_KEY_READ, which writes nothing: "check" makes no
    key and writes over no file (K2). Or "- <why>", which holds no SHA-256."""
    return reviewer_key_sha(role, info, "the read of its key file", [
        "runuser", "-u", info.pw_name, "--", "env", "-i", f"HOME={info.pw_dir}", "PATH=/usr/bin:/bin", "LANG=C.UTF-8",
        REVIEWER_PYTHON, "-I", "-c", REVIEWER_KEY_READ, os.path.join(info.pw_dir, ".fleet", f"agent-{role}.key")], wait)


def reviewer_key_answer(role, mode, folder=REVIEWER_TIPS, kit=KIT):
    """Root's answer for the key of `role`, the SHA-256 or "- <why>": "new" (the hub holds no key of it) stops the
    helper, then makes the first key as fleet-<role>, or takes the key file that is there; "check" (the hub holds one)
    reads the SHA-256 of the key file that is there (reviewer_key_read): it makes no key, writes nothing and stops
    nothing. A key file that is not one as fleet.py makes it is taken by neither (reviewer_key_file)."""
    user = f"fleet-{role}"
    try:
        info = pwd.getpwnam(user)
    except KeyError:
        return f"- this host has no OS user {user}"
    state, said = reviewer_key_file(role, info)
    if state == "other":
        return f"- the key file of {user} is not one that root takes: {said}"
    if mode == "check":
        if state != "yes":
            return f"- {user} has no key file ({said}), and root makes no key for an agent that the hub holds a key of"
        return reviewer_key_read(role, info)
    try:
        stopped = reviewer_helper_stop(role, folder)
    except OSError as e:
        stopped = f"root could not keep its mark of the helper of {role} ({e.strerror})"
    if stopped:
        return f"- {stopped}, so root made no key"
    return reviewer_key_make(role, info, kit)


class ReviewerKey:
    """Root's side of the key step in one run of `reviewer-setup <role>`, as the hub's part prints its lines: one
    answer, to the first REVIEWER_KEY_WANTED line, and only for the role of root's own argument, never for a role that
    a line names (reviewer_key_answer); `held` when the hub's part then says that it holds that key."""

    def __init__(self, role, folder=REVIEWER_TIPS, kit=KIT):
        self.role, self.folder, self.kit = role, folder, kit
        self.asked = self.given = self.held = False

    def answer(self, line):
        """The line to give the hub's part for its line `line`, or None."""
        if line.startswith(hub.REVIEWER_KEY_WANTED) and not self.asked:
            self.asked = True
            asked = line[len(hub.REVIEWER_KEY_WANTED):]
            if asked not in (f"{self.role} new", f"{self.role} check"):
                return f"- root answers only for {self.role}, new or check"
            reply = hub.readback_text(reviewer_key_answer(self.role, asked.split(" ")[1], self.folder, self.kit), 600)
            self.given = bool(re.fullmatch(r"[0-9a-f]{64}", reply))
            return reply
        if self.given and line == hub.REVIEWER_KEY_HELD + self.role:
            self.held = True
        return None


def reviewer_helper_after(role, held, folder=REVIEWER_TIPS):
    """After the hub's part, and after its service started again: the helper of `role` that root stopped (its mark)
    starts again when the hub said that it holds the key of the key file (held), or when there is no key file; a key
    file that the hub may not hold keeps it stopped, with the mark, so that no request of it carries a key that the hub
    does not know (K4), and the next run registers that key and starts it. One line says which."""
    mark = reviewer_mark(role, folder)
    if not os.path.lexists(mark):
        return
    user = f"fleet-{role}"
    try:
        info = pwd.getpwnam(user)
    except KeyError:
        return
    if not held and reviewer_key_file(role, info)[0] != "no":
        say(f"root does not start the helper of {role}: the home of {user} has a key file that the hub may not hold. "
            f"Run this command again: it registers that key, then it starts the helper")
        return
    code, said = reviewer_helper(role, "start")
    if code != 0:
        say(f"the helper of {role} did not start again ({said[-200:] or code}): start it as {user} with systemctl "
            f"--user start fleet-{role}.service")
        return
    with contextlib.suppress(FileNotFoundError):
        os.remove(mark)
    say(f"the helper of {role} runs again, " + ("with the key that the hub holds" if held else
                                                 "as before: no key file was made"))


def reviewer_key_lines(folder=REVIEWER_TIPS, roles=None):
    """Root's read-back of each reviewer's key on this host (Door's D214, K6): for each role of DUTY.md's table whose
    OS user is here, whether its key file is there, with its mode, whether its helper runs, and root's mark of a helper
    that it stopped. Never a byte or a hash of a key. The hub's read-back says whether the hub holds its key."""
    for role in roles or hub.REVIEWER_ROLES:
        user = f"fleet-{role}"
        try:
            info = pwd.getpwnam(user)
        except KeyError:
            continue
        state, said = reviewer_key_file(role, info)
        found = reviewer_helper(role, "is-active")[1]
        runs = "runs" if found in REVIEWER_RUNNING else "does not run" if found in REVIEWER_STOPPED else \
            f"unknown ({found[-100:]})"
        mark = "; root stopped it in a run of reviewer-setup, and starts it when the hub holds its key" if \
            os.path.lexists(reviewer_mark(role, folder)) else ""
        say(f"{role} on this host: key file " + ("yes, " + said if state == "yes" else "no" if state == "no" else
                                                 "not usable: " + said) + f"; its helper {runs}{mark}")


class ReviewerPause(HubPause):
    """The hub's service, stopped by root for the time of the hub's part of reviewer-setup (which takes the records'
    lock that the service holds while it runs: hub.reviewer_hub_open), and started again in every case, in HubPause's
    form (Release's answer of 7 December 2026):
    - the signals that end this program wait while its guard starts (GUARD: it restarts the service when this program
      is gone, a SIGKILL or the kernel's out-of-memory kill), and from then on a SIGHUP or a SIGTERM ends the run as an
      error does (catch), and so does a Ctrl-C (KeyboardInterrupt);
    - the mark `stopped` comes before the stop, so that a stop that is ended, or a systemd that gives no answer after
      it, still starts the service again;
    - the start holds every such signal (hold), and it is a restart, so that a hub that something started meanwhile
      (it waited for the records' lock with the team.json of before) reads team.json again. A restart that failed
      leaves the guard its turn: it tries once more.
    It starts no service that it did not stop: a service that did not run stays as it was."""

    def __init__(self, hub_user=REVIEWER_HUB_USER):
        self.hub_user, self.stopped, self.handlers, self.guard = hub_user, False, {}, None

    def stop(self):
        """True when the service ran and is stopped now; False when it did not run; Stop when systemd does not say
        whether it runs (nothing was stopped), or when it did not stop (__exit__ starts it again)."""
        found = reviewer_service("is-active", self.hub_user)[1]
        if found in REVIEWER_STOPPED:
            return False
        if found not in REVIEWER_RUNNING:
            raise Stop(f"systemd does not say whether the hub's service {HUB_SERVICE} runs "
                       f"({found[-200:] or 'no answer'}). Nothing changed.")
        ends = {getattr(signal, name) for name in (*CLAIM_ENDS, "SIGINT")}
        held = signal.pthread_sigmask(signal.SIG_BLOCK, ends)
        try:
            self.watch()
            self.catch()
            self.stopped = True         # from here on __exit__ starts the service again, after any end of the stop
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        code, said = reviewer_service("stop", self.hub_user)
        after = reviewer_service("is-active", self.hub_user)[1]
        if after not in REVIEWER_STOPPED:
            raise Stop(f"the hub's service {HUB_SERVICE} did not stop ({(after or said)[-200:] or code}). Nothing "
                       f"changed.")
        return True

    def watch(self):
        """The guard (GUARD), with `systemctl --user restart` as the hub's user: a run that cannot have one stops
        nothing. -I: the guard takes no module from any folder; its own session: no signal of root's terminal."""
        uid = cloud_account(self.hub_user)[0]
        argv = ["runuser", "-u", self.hub_user, "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", "systemctl",
                "--user", "restart", HUB_SERVICE]
        try:
            self.guard = subprocess.Popen([sys.executable, "-I", "-c", GUARD, *argv], stdin=subprocess.PIPE,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/",
                                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
                                          start_new_session=True)
        except OSError as e:
            raise Stop(f"reviewer-setup could not start its guard, which starts the hub's service again when this "
                       f"program is killed ({e.strerror}). Nothing was stopped and nothing changed.") from None

    def catch(self):
        """From here on, a SIGHUP or a SIGTERM ends the run as an error does, so that __exit__ starts the service."""
        def ended(number, _frame):
            self.hold()             # one end is enough: a second signal must not end the start of the hub
            sys.exit(f"Founderizer install stopped: reviewer-setup was ended from outside "
                     f"({signal.Signals(number).name}); the hub's service starts again.")
        for name in CLAIM_ENDS:
            self.handlers[name] = signal.signal(getattr(signal, name), ended)

    def __exit__(self, kind, _error, _trace):
        if not self.stopped:
            self.release()
            self.give_back()
            return False
        self.hold()
        code, said = reviewer_service("restart", self.hub_user)    # first, before any word: the terminal can be gone
        if code == 0:
            self.release()
        else:                       # the guard tries once more: the end of its input with no byte
            guard, self.guard = self.guard, None
            with contextlib.suppress(OSError, ValueError):
                guard.stdin.close()
        self.give_back()
        with contextlib.suppress(OSError):
            say("systemd accepted the restart request for the hub's service" if code == 0 else
                f"the hub's service did not start again ({said[-200:] or code}): start it as {self.hub_user} with "
                f"systemctl --user restart {HUB_SERVICE}")
        return False


def reviewer_hub_run(args, hub_user=REVIEWER_HUB_USER, wait=REVIEWER_WAIT, answer=None):
    """(exit status, its lines, the config commit of its last line or None) of `python3 -m hub <args>` in the hub's
    checkout, as the hub's user (runuser), with only HOME, XDG_RUNTIME_DIR, PATH and LANG of its own: the hub's own
    code, as its service runs it (no argument but these), never root's. It runs in a session of its own, with no
    terminal of root's that it could write into, and each line comes with no control character (hub.readback_text),
    so that nothing that the hub's user wrote acts on root's terminal. A run that is stopped (its time, or a signal to
    root's command) ends its part too, so that the hub's lock is free when its service starts again. `answer(line)`,
    for each whole line as it comes, to the end of the run (also each line after its answer, which says what the hub
    did with it): a line to give the hub's part on its standard input, or None; only the first such line goes, and
    then that input closes. With no `answer` its input is empty."""
    try:
        info = pwd.getpwnam(hub_user)
    except KeyError:
        raise Stop(f"this host has no user {hub_user}, which runs the hub. Nothing changed.") from None
    checkout = hub_checkout(info.pw_dir)
    argv = ["runuser", "-u", hub_user, "--", "env", "-i", f"HOME={info.pw_dir}",
            f"XDG_RUNTIME_DIR=/run/user/{info.pw_uid}", f"PATH={info.pw_dir}/.local/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8", "sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", checkout, REVIEWER_PYTHON, "-m", "hub",
            *args]
    try:
        child = subprocess.Popen(argv, cwd="/", stdin=subprocess.PIPE if answer else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    except OSError as e:
        raise Stop(f"the hub's part did not start ({e.strerror}).") from None
    out, deadline, seen = bytearray(), time.monotonic() + wait, 0
    try:
        while True:             # at most REVIEWER_OUT_MOST bytes in root's memory, and only for `wait` seconds
            left = deadline - time.monotonic()
            if left <= 0:
                raise Stop(f"the hub's part did not end in {wait} seconds, and it is stopped now.")
            if not select.select([child.stdout], [], [], left)[0]:
                continue
            part = os.read(child.stdout.fileno(), 65536)
            if not part:
                break
            out += part
            if len(out) > REVIEWER_OUT_MOST:
                raise Stop(f"the hub's part wrote more than {REVIEWER_OUT_MOST} bytes, and it is stopped now.")
            while answer and out.find(b"\n", seen) >= 0:      # each whole line, as it comes, to the end of the run
                end = out.find(b"\n", seen)
                line, seen = hub.readback_text(out[seen:end].decode("utf-8", "replace"), 4000), end + 1
                reply = answer(line)
                if reply is not None and child.stdin:       # one answer only: then its input ends
                    stdin, child.stdin = child.stdin, None
                    with contextlib.suppress(OSError):
                        stdin.write(reply.encode() + b"\n")
                    with contextlib.suppress(OSError):
                        stdin.close()
        child.wait(max(1.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise Stop(f"the hub's part did not end in {wait} seconds, and it is stopped now.") from None
    finally:
        if child.poll() is None:            # runuser passes the signal on to the hub's part, which it waits for
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(30)
        child.stdout.close()
        if child.stdin:
            with contextlib.suppress(OSError):
                child.stdin.close()
    lines = [hub.readback_text(line, 4000) for line in out.decode("utf-8", "replace").split("\n") if line.strip()]
    # the tip of a run that ended with 0 only, from its last tip line: a warning at its exit can follow that line
    tips = [line[len(hub.REVIEWER_TIP):] for line in lines if line.startswith(hub.REVIEWER_TIP)]
    tip = tips[-1] if tips and child.returncode == 0 else None
    return child.returncode, lines, tip if tip and re.fullmatch(r"[0-9a-f]{40}", tip) else None


def reviewer_tip(folder=REVIEWER_TIPS):
    """The config commit of root's last read-back, from root's own file, or None before the first."""
    try:
        text = cloud_read(os.path.join(folder, "config-tip"), 100).decode("ascii").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as e:
        raise Stop(f"root's record of its last read-back, {folder}/config-tip, cannot be read "
                   f"({type(e).__name__}). Nothing changed.") from None
    return text if re.fullmatch(r"[0-9a-f]{40}", text) else None


def reviewer_tip_keep(tip, folder=REVIEWER_TIPS):
    """Keep `tip` as the commit of root's last read-back: a file of root's alone, in a folder of root's alone."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise Stop(f"{folder} is not a folder of root's alone, so this read-back's commit was not kept there.")
    path = os.path.join(folder, "config-tip")
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(tip + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)


def cmd_reviewer_setup(args):
    """reviewer-setup <role>, as root on the hub's Linux host, from root's own clone: the role's program is checked
    here (reviewer_program_refusal); then the hub's service stops, the hub's own part runs as the hub's user under the
    hub's lock (hub.reviewer_setup: the read-back, DUTY.md's apply steps 1, 3, 4, the agent key and step 5, the
    read-back again), and the service starts again in every case in which this run stopped it. The agent key: root
    answers the hub's part (ReviewerKey), and after the service starts again it starts the helper that it stopped
    (reviewer_helper_after). Root keeps the config commit of the read-back for the next one. Nothing on the owner's
    screen calls it."""
    reviewer_root(f"reviewer-setup {args.role}")
    with one_run(REVIEWER_LOCK, busy=REVIEWER_BUSY):
        refused = reviewer_program_refusal(args.role)
        if refused:
            raise Stop(f"{refused}. Nothing changed.")
        say(f"the program {REVIEWER_BIN}/founderizer-{args.role}-mcp and what it runs are root's alone")
        since, key = reviewer_tip(), ReviewerKey(args.role)
        try:
            with ReviewerPause() as pause:
                if pause.stop():
                    say("the hub's service is stopped for the time of this command; it starts again at its end")
                code, lines, tip = reviewer_hub_run([hub.REVIEWER_SETUP_FLAG, args.role, since or "-"],
                                                    answer=key.answer)
                for line in lines:
                    print(line, flush=True)
        finally:
            reviewer_helper_after(args.role, key.held)
        reviewer_key_lines(roles=(args.role,))
        if tip:
            reviewer_tip_keep(tip)
        if code != 0 or tip is None:
            raise Stop("the hub's part refused or stopped: its line above says why.")


def cmd_reviewer_readback(args):
    """reviewer-readback, as root on the hub's Linux host, from root's own clone: the hub's read-back alone
    (hub.reviewer_readback), as the hub's user, beside the hub that runs; root keeps its config commit for the next
    one. Then root's own lines of each reviewer's key file and helper on this host (reviewer_key_lines). It changes
    nothing of the hub's."""
    reviewer_root("reviewer-readback")
    with one_run(REVIEWER_LOCK, busy=REVIEWER_BUSY):
        code, lines, tip = reviewer_hub_run([hub.REVIEWER_READBACK_FLAG, reviewer_tip() or "-"])
        for line in lines:
            print(line, flush=True)
        reviewer_key_lines()
        if tip:
            reviewer_tip_keep(tip)
        if code != 0 or tip is None:
            raise Stop("the hub's part refused or stopped: its line above says why.")


def cmd_kit_clone(args):
    """kit-clone, as root on the hub's machine (kit_clone), one run at a time (KIT_CLONE_LOCK): root's timer
    (maintain_central_vault) and a Mac's root step never move the clone at once."""
    if platform.system() != "Linux":
        raise Stop("root's own clone is for the hub's Linux server, and this machine is not one.")
    if os.geteuid() != 0:
        raise Stop("run it as root on the hub's machine: sudo python3 hubsetup.py kit-clone")
    with one_run(KIT_CLONE_LOCK, busy="root's own clone takes a release now, from this server's timer or another Mac: "
                                      "try again when it has ended. Nothing changed."):
        kit_clone(hub_user=args.hub_user, source=args.source, first=args.first)


def cmd_check(args):
    """check: selftest.py and GET /health. With --no-selftest only GET /health, for a caller whose own last step is
    `fleet.py verify` (hub.sh): verify runs the self-test itself, so the install ran the same minute two times. The
    hub's service can have started a moment before, so /health is read until the hub's first answer (first_health)."""
    ok, last = (True, None) if args.no_selftest else selftest(args.kit)
    if last is not None:
        say(f"selftest.py: {last}")
    live, agents = first_health(address(args.address, "the hub's address"), args.port)
    say(f"the hub answers /health: {agents}" if live else f"the hub does not answer /health: {agents}")
    if not live:
        raise Stop("the hub is not serving. Look at: systemctl --user status fleet-hub")
    if not ok:
        say("selftest.py reports failures. The hub runs; tell the operator what the line above says.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="The first team.json, the owner claim and the end checks of a new hub")
    sub = ap.add_subparsers(dest="what", required=True)
    rt = sub.add_parser("runtime")
    rt.add_argument("--runtime", default="claude", choices=sorted(STARTS))
    rt.set_defaults(fn=cmd_runtime)
    au = sub.add_parser("agent-users")
    au.add_argument("--team", required=True, help="the team.json that names this fleet's agents")
    au.add_argument("--machine", help="the machine of team.json whose agents get a user here; the hub's own machine "
                                      "when it is left out")
    au.add_argument("--check", action="store_true", help="say what it would make, change nothing")
    au.set_defaults(fn=cmd_agent_users)
    va = sub.add_parser("vault")
    va.add_argument("--hub", required=True, help="the hub's address, for example http://100.80.1.2:8765")
    va.add_argument("--kit", help="the checkout whose vault.py is installed; default: this one")
    va.add_argument("--owner-key", action="append", help="one public key of the owner (base64 of 65 bytes, as the "
                                                         "app shows it), added to the broker's keys and never in their "
                                                         "place; with --fleet, a handover goes only to a key that the "
                                                         "owner signed a pin for")
    va.add_argument("--fleet", help="the fleet's ID, 16 lowercase hex characters")
    va.add_argument("--check", action="store_true")
    va.add_argument("--swap", action="store_true",
                    help="also switch this machine's key swap on (VAULT.md): an API key that an agent reads and that "
                         "has a site then stays out of its sessions. Without it, the step is as it was")
    va.set_defaults(fn=cmd_vault)
    ks = sub.add_parser("key-swap", help="this machine's key swap on, from the installed vault program (vault.py "
                                         "configure --swap on); an install goes on when it stops")
    ks.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    ks.set_defaults(fn=cmd_key_swap)
    vs = sub.add_parser("vault-source", help="the source of this machine's vault program, from the installed vault "
                                             "program (vault.py configure --source); an install goes on when it stops")
    vs.add_argument("--source", choices=("keyed", "local"), required=True,
                    help="keyed on a joined server, local on the hub's own machine")
    vs.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    vs.set_defaults(fn=cmd_vault_source)
    eg = sub.add_parser("egress", help="this machine's outgoing gate on, from the installed vault program (vault.py "
                                       "configure --egress on); an install goes on when it stops")
    eg.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    eg.set_defaults(fn=cmd_egress)
    po = sub.add_parser("ports", help="as root: only the hub's user and root answer on the hub's ports (ports.py)")
    po.add_argument("--hub-user", default="fleet", help="the user the hub and its git service run as")
    po.add_argument("--hub-port", type=int, default=None, help="the hub's own port (hub.sh --port; 8765)")
    po.add_argument("--check", action="store_true", help="change nothing; say whether the rule holds")
    po.add_argument("--keep", action="store_true", help="on a hub that runs: read the rule, install it when it does "
                                                        "not hold, and read it again, with the hub's port from its "
                                                        "team.json (the owner's Mac app's step, ports_keep)")
    po.set_defaults(fn=cmd_ports)
    fw = sub.add_parser("firewall")
    fw.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    cloud = fw.add_mutually_exclusive_group()
    cloud.add_argument("--cloud-hub", metavar="PRIVATE_CIDR", help="a Founderizer Cloud hub: 443 from anywhere, the "
                                                                   "hub's port from this private range, no SSH")
    cloud.add_argument("--cloud-worker", metavar="HUB_PRIVATE_IP", help="a Founderizer Cloud worker: everything from "
                                                                        "the hub's private address, no SSH")
    fw.add_argument("--private-iface", help="the private network's interface; default: found by its address")
    fw.add_argument("--private-ip", help="a cloud worker's own private address, whose interface is the private one")
    fw.set_defaults(fn=cmd_firewall)
    cf = sub.add_parser("cloud-first-boot", help="as root on a new cloud hub: every root step, from the provisioner's "
                                                 "user data; safe to run again")
    cf.add_argument("--payload", default=CLOUD_FIRST_BOOT, help="the user data's file; default: " + CLOUD_FIRST_BOOT)
    cf.add_argument("--hub-user", default="fleet", help="the user the hub runs as")
    cf.add_argument("--listen", help="the gate's public IPv4 address; default: this server's own on its way out")
    after = cf.add_mutually_exclusive_group()
    after.add_argument("--skip-hub-health", action="store_true",
                       help="post the certificates to the platform with no read of the hub's GET /health on its socket")
    after.add_argument("--no-callback", action="store_true",
                       help="the root steps alone, before the hub is installed (hub.sh --cloud): no read of the hub "
                            "and no post; a run without it posts")
    cf.set_defaults(fn=cmd_cloud_first_boot)
    ci = sub.add_parser("cloud-hub-info", help="as root on a cloud hub (hub.sh --cloud): hub.json's private address, "
                                               "fleet id and name, as address=, fleet= and name= lines")
    ci.set_defaults(fn=cmd_cloud_hub_info)
    ct = sub.add_parser("cloud-team", help="as the hub's user on a cloud hub (hub.sh --cloud): its first team.json, "
                                           "with the owner by certificate; a cloud team.json of this hub stays")
    ct.add_argument("--out", required=True, help="where team.json goes: the hub's own checkout")
    ct.add_argument("--port", type=int, default=CLOUD_HUB_PORT)
    ct.add_argument("--runtime", default="claude", choices=sorted(STARTS))
    ct.add_argument("--timezone")
    ct.add_argument("--manager-name", help="the manager's own name, by the hub's rule for an agent's name; "
                                           f"{MANAGER} when it is left out")
    ct.add_argument("--shape-step", choices=hub.SHAPE_STEPS, help="the step of the fleet's servers that the owner "
                                                                  "chose (not one: a cloud hub takes no agent)")
    ct.add_argument("--commit", action="store_true", help="commit team.json on the configuration ref and push it")
    ct.set_defaults(fn=cmd_cloud_team)
    cg = sub.add_parser("cloud-gate-update", help="as root on a cloud hub, root's maintenance's own step: the gate's "
                                                  "program and unit from root's clone, rendered by that clone")
    cg.add_argument("--setup-lock-fd", type=int, help="the descriptor of the root steps' lock that root's maintenance "
                                                      "holds and gives this step")
    cg.set_defaults(fn=cmd_cloud_gate_update)
    cr = sub.add_parser("cloud-reclaim", help="as root on a cloud hub, by its operator: a new owner certificate for a "
                                              "new device's CSR, and the one before it revoked (Level 3 recovery)")
    cr.add_argument("--csr-pem", required=True, help="the file of the new owner device's CSR")
    cr.add_argument("--owner-p256-pub", required=True, help="the file of the new owner key (base64 of 65 bytes)")
    cr.add_argument("--owner-key-sha256", required=True, help="the SHA-256 of the new owner's bearer key")
    cr.add_argument("--revoke-tbs", default="", help="more certificates to revoke, by their tbsCertificate SHA-256, "
                                                     "with commas")
    cr.add_argument("--hub-user", default="fleet", help="the user the hub runs as")
    cr.set_defaults(fn=cmd_cloud_reclaim)
    cv = sub.add_parser("cloud-recovery", help="as root on a cloud hub: a signed recovery statement of the owner (a "
                                               "cancel, a Level 1 or 2 recovery, a reclaim policy change)")
    cv.add_argument("--statement", required=True, help="the file of the statement's canonical JSON")
    cv.add_argument("--signature", required=True, action="append", help="a signature, the base64 of its DER form; "
                                                                         "twice for a second owner device")
    cv.add_argument("--hub-user", default="fleet", help="the user the hub runs as")
    cv.set_defaults(fn=cmd_cloud_recovery)
    rc = sub.add_parser("cloud-renew-cert", help="as root on a cloud hub (its daily timer): a new server certificate "
                                                 "for the gate at two thirds of its life")
    rc.set_defaults(fn=cmd_cloud_renew_cert)
    cm = sub.add_parser("cloud-maintain", help="as root on a cloud hub (its maintenance timer): root's clone, the "
                                               "central vault and the gate take the hub's signed release")
    cm.set_defaults(fn=cmd_cloud_maintain)
    co = sub.add_parser("cloud-ssh-off", help="as root on a cloud worker (join.sh --cloud): no sshd, and root's "
                                              "password locked")
    co.set_defaults(fn=cmd_cloud_ssh_off)
    hd = sub.add_parser("harden")
    hd.add_argument("--user", default="fleet", help="the user that runs this machine's Founderizer services")
    hd.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    hd.set_defaults(fn=cmd_harden)
    oa = sub.add_parser("owner-access", help="as root: the fleet's owner access key in root's authorized_keys, where "
                                             "it is not there (hub.sh's word FLEET_OWNER_ACCESS)")
    oa.add_argument("--line", required=True, help="the key's public line: 'ssh-ed25519 <base64> [comment]'")
    oa.set_defaults(fn=cmd_owner_access)
    tc = sub.add_parser("tcp")
    tc.add_argument("--check", action="store_true", help="say what it would do, change nothing")
    tc.set_defaults(fn=cmd_tcp)
    ah = sub.add_parser("agent-helper")
    ah.add_argument("--user", default="fleet", help="the user that runs this machine's Founderizer services")
    ah.add_argument("--repo", help="the address of the fleet's configuration ref, which the vault helper fetches "
                                   "the broker's program from, for example git://100.80.1.2/founderizer.git")
    ah.add_argument("--check", action="store_true", help="say what it would write, change nothing")
    ah.set_defaults(fn=cmd_agent_helper)
    al = sub.add_parser("agent-list")
    al.add_argument("--team", required=True, help="the team.json that names this fleet's agents")
    al.add_argument("--machine", help="the machine of team.json whose agents are listed; the hub's own machine when "
                                      "it is left out")
    al.set_defaults(fn=cmd_agent_list)


    fid = sub.add_parser("fleet-id")
    fid.add_argument("--db", default=DB_PATH, help="the hub's own records; the default is where hub.py keeps them")
    fid.add_argument("--fleet", help="the id that this fleet has already (a cloud hub's, from hub.json): kept where "
                                     "the records have none, and records of another fleet stop the step")
    fid.set_defaults(fn=cmd_fleet_id)
    hs = sub.add_parser("hub-server")
    hs.add_argument("--team", required=True, help="the hub's own team.json, which says that its server takes agents")
    hs.add_argument("--repo", required=True, help="the git:// address that this fleet's machines clone from")
    hs.add_argument("--db", default=DB_PATH, help="the hub's own records; the default is where hub.py keeps them")
    hs.set_defaults(fn=cmd_hub_server)
    osv = sub.add_parser("one-server")
    osv.add_argument("--hub-user", default="fleet", help="the user the hub runs as: its server service runs as it")
    osv.set_defaults(fn=cmd_one_server)
    rs = sub.add_parser("reviewer-setup", help="as root on the hub's host: one reviewer of release_server/reviewers/"
                                             "DUTY.md, its apply steps 1, 3, 4 and 5, through the hub's own writes")
    rs.add_argument("role", choices=hub.REVIEWER_ROLES,
                    help="the role of DUTY.md's table, which is the agent's name. Only a role whose agent runs on the "
                         "hub's own machine passes: on the review hub reviewer-2 and reviewer-security; reviewer-first "
                         "runs on a server of its own, and the hub refuses it")
    rs.set_defaults(fn=cmd_reviewer_setup)
    rr = sub.add_parser("reviewer-readback", help="as root on the hub's host: the hub's read-back of Door's ruling, "
                                                  "beside the hub that runs; it changes nothing")
    rr.set_defaults(fn=cmd_reviewer_readback)
    kc = sub.add_parser("kit-clone")
    kc.add_argument("--hub-user", default="fleet", help="the user the hub runs as: its checkout holds release.json")
    kc.add_argument("--source", help="the published repository; default: " + releases.DEFAULT_UPSTREAM)
    kc.add_argument("--first", action="store_true", help="hub.sh's own word, in the run that makes the hub: with no "
                    "clone and no release.json, make the clone from the tree that this runs from, at its commit")
    kc.set_defaults(fn=cmd_kit_clone)
    cv = sub.add_parser("central-vault")
    cv.add_argument("--owner-key", required=True, help="the owner's public key, as their app gives it (base64)")
    cv.add_argument("--hub-user", default="fleet", help="the user the hub runs as: the one the central vault answers")
    cv.add_argument("--fleet", help="this fleet's id; default: the one in the hub's own records")
    cv.add_argument("--keep-owner", action="store_true", help="leave a central vault that another owner key holds as "
                                                               "it is: the app's own install, which takes nothing over")
    form = cv.add_mutually_exclusive_group()
    form.add_argument("--add-owner-key", metavar="KEY", help="add one more public key of the owner to the vault's "
                                                             "owner keys, at the end of their list; only for a vault "
                                                             "whose keys hold --owner-key")
    form.add_argument("--remove-owner-key", metavar="KEY", help="take one key out of the vault's owner keys; only for "
                                                                "a vault whose keys hold --owner-key, and never the "
                                                                "last key")
    cv.set_defaults(fn=cmd_central_vault)
    cn = sub.add_parser("connect")
    cn.add_argument("turn", choices=("on", "off"), help="on: the gate, its service and Funnel; off: Funnel and the "
                                                        "service")
    cn.add_argument("--hub-user", default="fleet", help="the user the hub runs as: it makes the hub's socket")
    cn.set_defaults(fn=cmd_connect)
    rp = sub.add_parser("review-poster", help="as root on the hub's host, from root's own clone: the review poster's "
                                              "own user, its folders, the review App's key and its service")
    rp.add_argument("turn", choices=("on", "off"), help="on: the user, the folders, the key that comes with "
                                                        "--key-stdin, and the service; off: all of them removed")
    rp.add_argument("--hub-user", default="fleet", help="the user the hub runs as: it makes the verdict socket")
    rp.add_argument("--key-stdin", action="store_true", help="read the review App's .pem key from standard input")
    rp.add_argument("--app-id", type=int, help="with --key-stdin: the review App's id, a number")
    rp.set_defaults(fn=cmd_review_poster)
    one = sub.add_parser("repository")
    for what, why in (("tree", "the copy of Founderizer that this installer runs from"),
                      ("bare", "the bare repository that every machine of this fleet fetches from"),
                      ("kit", "the hub's own checkout")):
        one.add_argument("--" + what, required=True, help=why)
    one.set_defaults(fn=cmd_repository)
    for name, fn in (("template", cmd_template), ("claim", cmd_claim), ("check", cmd_check)):
        p = sub.add_parser(name)
        p.add_argument("--address", required=True, help="this machine's address on the private network")
        p.add_argument("--port", type=int, default=8765)
        p.set_defaults(fn=fn)
        if name == "check":
            p.add_argument("--kit", default=KIT)
            p.add_argument("--no-selftest", action="store_true", help="only GET /health: the caller runs verify next")
            continue
        p.add_argument("--timezone")
        p.add_argument("--runtime", default="claude", choices=sorted(STARTS))
        p.add_argument("--ssh-user", default="fleet")
        p.add_argument("--ssh-port", type=int, default=22)
        p.add_argument("--manager-later", action="store_true",
                       help="the manager has no server yet: the app that installs this hub gives it one")
        p.add_argument("--manager-name", help="the manager's own name, by the hub's rule for an agent's name; "
                                              f"{MANAGER} when it is left out")
        p.add_argument("--shared", action="store_true",
                       help="one server for all: this hub's own server takes agents (not with --manager-later)")
        p.add_argument("--shape-step", choices=hub.SHAPE_STEPS,
                       help="the step of the fleet's servers that the owner chose, which the first team.json keeps; "
                            "one goes with --shared, and --shared alone keeps one")
        if name == "template":
            p.add_argument("--owner")
        else:
            p.add_argument("--out", required=True, help="where team.json goes")
            p.add_argument("--wait", type=float, default=CLAIM_LIFE)
            p.add_argument("--reclaim", action="store_true",
                           help="a new claim although this hub has an owner; a hub that runs is stopped for the "
                                "time of the claim and started again (with --commit, as the hub's own user)")
            p.add_argument("--commit", action="store_true", help="commit team.json on the configuration ref too")
            p.add_argument("--db", default=DB_PATH, help="the hub's own records: the key of the owner's computer is "
                                                         "kept beside them; the default is where hub.py keeps them")
    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except Stop as e:
        print("Founderizer install stopped: " + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
