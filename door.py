#!/usr/bin/env python3
"""The door (DevOps plan version 44, section 2, "The door"): one small Fleet service on a server of its own. Every
write of an Operator and every read of a host passes through it. Standard library only.

    python3 door.py serve           the service, as the OS user `door` (door.sh installs it)
    python3 door.py access [--was <sha256>]
                                    root: the access file, one JSON object on stdin (the owner's app writes it); with
                                    --was, only while the file is the one that the app read
    python3 door.py update          root: a signed release manifest on stdin; the code of that release, never an
                                    older one, cloned from the public repository at that revision
    python3 door.py hub-secrets     root: the hub's two secrets, made here; their SHA-256 stays, the secrets go once
                                    to stdout for the hub's own file
    python3 door.py render-check    what the render box can reach, as one JSON line; status 0 when it is closed
    python3 door.py status          one line

Who may ask. The door knows a caller by its tailnet address, which Tailscale proves, and only by that: the access file
names each agent's address and what it holds, and each business's repository pool. Only root writes that file,
through `door.py access`, and it refuses an address that two agents share, so the hub can name no agent and add no
grant or pool. The hub has two rights of its own, each with its own secret: ask for a GitHub token (POST /github/token)
for a grant that it names, which the door makes inside the agent's business pool or its own grants only, with the
reading of what the door's App reaches (GET /github/reach) and the state of one App key (POST /github/key: its
fingerprint and whether GitHub takes it, never the key) for the same secret, and read the record (GET /record). With
the same secret it asks what one secret store in an agent's GitOps repository is (POST /store): fixed words and ids,
never a text of the manifest; and whether a repository, by its id, is in an installation of the door's Apps (POST
/github/repo-reach): ids, counts and fixed words, never a token or a repository's name.

What it does. A call is a rule call (code passes it at once), the agent's own call (code does not list it as a rule,
but the agent's grant covers it: it runs, and the agent answers for it), a call that the next mode allows (a host's
`run`, a root script with no box), or a refusal (door_targets.py). The door calls no model. A delete of what no agent
made through the door, every AWS delete, and a call that the next mode allows are the owner's: his signed yes lets that
exact call through once, and the refusal gives the call's hash for it. His signed Full access on a host (a mode
statement, which the hub carries as it carries his yeses) lets every such call on that host through, and Auto is the
default. Every refusal names its route (ROUTES). Writes on
one host wait for each other, one reboot-class call runs at a time in each business, and inside a window of the access
file a deploy, a restart, a script or a reboot is refused. A script or a run arms the host's rollback timer first, and
the door ends the countdown when the host answers it after the call. Each host takes the host parts of the release that
the door runs (update_hosts, by ops-root's self-update), within a minute of the door's start on that release.
A commit on a GitOps repository is decided on what it makes a cluster apply: a box with no network and no key of the
door renders each chart and each Kustomize folder that the commit touches (door_render.py, ensure_render), and a door
that has no box keeps the rules that need no render.
Every call leaves one numbered line in the record, which the hub reads each minute; if the hub is down, the door
still works. No value reaches an agent: the door's tokens and keys are secrets of the central vault with the door as
their holder, sealed to the door's own key, and only this OS user opens them. Where a provider has an API that makes
keys, the key that the owner saves once can be one that only makes keys: the door then makes its own work key from it,
with the rights that its rules need, which the provider ends after a day, and the door ends it when the grant ends
(door_providers.cloudflare_work_key, end_keys).
"""
import argparse
import base64
import calendar
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # python3 -I leaves the code's own folder out
import atrest               # noqa: E402  ChaCha20-Poly1305 sealing of SECRETS_DIR on disk
import door_providers       # noqa: E402
import door_render          # noqa: E402  the helper of the render box, and the pins of its two programs
import door_targets         # noqa: E402
import vault                # noqa: E402  the central vault's own check of an owner's signed statement

DOOR_PORT = 8766            # the door's service on the private network (the tailnet policy opens it, plan 2.7)
SSHD_PORT = 2244            # the second sshd on every managed host (host/install.sh; the policy opens it to tag:door)
ETC = "/etc/fleet-door"
STATE = "/var/lib/fleet-door"
CODE = "/opt/fleet-door"
ACCESS_FILE = ETC + "/access.json"          # root writes it; the door's user reads it
ACCESS_LOCK = ETC + "/access.lock"          # root's lock of a write of the access file (door.py access --was)
CONF_FILE = ETC + "/door.json"              # door.sh writes it: the address and the port
HUB_FILE = ETC + "/hub.json"                # the SHA-256 of the hub's two secrets
SECRETS_KEY = ETC + "/secrets.key"          # 32 random bytes, mode 400, for sealing SECRETS_DIR at rest
STATE_SECRETS_KEY = STATE + "/secrets.key"  # fallback key when the service starts before root wrote SECRETS_KEY
SECRETS_KEY_LOCK = ETC + "/secrets.key.lock"    # root's (root:door, 640) in root's folder: flock of root and the door
                                            # around the key's creation and promotion (door.sh makes it)
CENTRAL_SIGN_FILE = STATE + "/central-sign.json"  # TOFU-pinned central_vault door_sign public key + secrets.key HMAC
SEALED_MAGIC = b"founderizer-door-atrest\x00\x01\x00"
KEY_FILE = ETC + "/release-key.pub"         # the release keys, pinned at install
EARLY_FILE = ETC + "/early-key.pub"         # and the early ones (releases.every_key), when the install had them
FLOOR_FILE = ETC + "/floor"                 # the revision the door runs; update never moves below it
RELEASE_JSON = ETC + "/release.json"        # the signed manifest of that release, which root keeps for the hosts
HOSTS_FILE = STATE + "/hosts.json"          # each host's self-update: the release that it was sent, and how it ended
HOST_FILES = ("ops-root", "ops-read", "inventory", "app-release")     # what self-update takes (host/ops-root)
HELP_LINE = r"ops-root [0-9]{1,6}, mode [a-z-]+(?:, release ([0-9a-f]{40}|none))?"     # the first line of its help
LACKS_KEYS = "no release key of this host signed this release"      # verify_bundle's refusal, in each ops-root's words
HOST_RETRY = 3600                           # seconds before a host that did not answer is asked again for a release
RECORD_FILE = STATE + "/record.jsonl"
MINTED_FILE = STATE + "/minted.json"        # ids of the keys this door minted (never their values)
MADE_FILE = STATE + "/made.json"            # names of what writes through the door made, by provider account (D25)
REMOVED_FILE = STATE + "/removed.json"      # objects that GitOps commits through the door removed, for a prune (X3)
REMOVED_DAYS = 30                           # a removal older than this is no longer the door's own for a prune
REPOS_FILE = STATE + "/repos.json"          # the repositories that the door made, and a repo-new that is pending (N3)
REPO_APPS_FILE = STATE + "/repo-apps.json"  # the GitHub Apps of one repository each (M2): ids and facts, no key
REPO_APPS_DIR = STATE + "/repo-apps"         # their keys, one file each, mode 400, this user only
ACCOUNTS_FILE = STATE + "/accounts.json"    # the Cloudflare account of a token whose credential names none (plan N1)
KEYS_FILE = STATE + "/keys.json"            # what each saved Cloudflare key is, and the work keys that the door made
WIDGETS_FILE = STATE + "/widgets.json"      # the Turnstile widgets of turnstile-new: whose each is, and no secret
KEY_SAID_AGAIN = 600                        # seconds before the same failure of a work key gets a second record line
NAMES_FILE = STATE + "/names.json"          # the first name of each reference, and the marks of provider and db keys
NAMES_ENTRIES_CAP = 65536                   # generous overflow guard on new entries; existing entries keep working
NAME_KEPT = 120                             # characters of a name in it: an app's setting has at most 93, and is whole
SECRETS_DIR = STATE + "/secrets"            # sealed values, one file each, mode 600, this user only
VAULT_KEY = STATE + "/vault.key"            # the door's own age identity (its recipient is pinned in the vault)
SSH_KEY = STATE + "/ssh/id_ed25519"         # the door's SSH key to the second sshd of each host
AWS_TOKEN_FILE = "/opt/machine-id/jwt_svid"  # the door's own Teleport bot writes its JWT-SVID here (plan 5.4)
RENDERED_FILE = STATE + "/rendered.json"    # the GitOps repositories whose commits this door has rendered
SOURCES_FILE = STATE + "/sources.json"      # the Applications whose source a fix typed, until their apply passed
OFF_ON_FILE = STATE + "/off-on.json"        # the server of each project that a power-off-on has not brought back yet
APPROVALS_FILE = STATE + "/approvals.json"  # the owner's signed yeses for exact calls that are his, from the hub
APPROVED_FILE = STATE + "/approved.json"    # the yeses that were used: each lets its one call through once
APPROVAL_DAYS = 7                           # a signed yes older than this lets nothing through
BACKUP_YES_FILE = STATE + "/backup-yes.json"  # the backup script and the lists that the owner said yes to, by SHA-256
TASK = re.compile(r"T-[1-9][0-9]{0,17}")    # a task's code, as a caller names the task that it works in
YES_READ_EVERY = 2                          # seconds between two reads of the hub's signed statements that a call
                                            # asks for (Door.yes_read): a caller that repeats a refused call asks the
                                            # hub no more often than this
YES_READ_SLOW = 5                           # a read that took longer than this found a hub that hardly answers:
YES_READ_LATER = 60                         # then, and while a read runs, no call asks before the sweep's next read
DEVICES_FILE = STATE + "/devices.json"      # the owner's phones whose signing key his owner key certified
PEERS_FILE = STATE + "/peers.json"          # the last round's reading of the tailnet (kept_peers)
MODES_FILE = STATE + "/modes.json"          # the owner's signed mode of each host: the newest statement of each
MODES = ("auto", "full")                    # door-modes proposal, step 4: Auto, the default, and Full access
# Why the door does not honour a kept Full access, or reset a host to Auto (Door.full_refusal, Door.mode_word): words
# only, which the door says to the hub with its modes and in door:self modes. owner-key-unknown: no owner key of the
# access file signed the kept statement (the keys changed under it); reset: settle_modes saw the host with a new host
# key, or leave its view of the access file and come back (also the door-start reset before 5 December 2026), so the
# door set it to Auto and takes no statement from before then.
MODE_WHY = ("host-not-fix", "never-list", "holder-not-fix", "no-holder", "not-full", "host-key-changed",
            "statement-form", "no-owner-keys", "owner-key-unknown", "statement-mismatch", "reset")
MODES_READ = 2000                           # statements that the door reads of one answer of the hub: the hub serves
                                            # the newest of every server first, the held ones before the others,
                                            # then the older ones; a signed Auto past the cut would leave Full
                                            # access standing (it was 200)
MODE_CHECKS = 8                             # signature checks of one host's statements in one refresh: the hub serves
                                            # its newest 5 of each host (hub.DOOR_MODES_KEPT)
MODE_SKEW = 300                             # seconds that the clock of the owner's Mac may be behind the door's
UPSTREAM = "https://github.com/founderizer/founderizer.git"
SYSTEMD = "/etc/systemd/system"
FOLLOW_UNIT = "fleet-door-follow"           # the root timer by which the door takes each signed release (plan 13.2)
FOLLOW_SERVICE = """[Unit]
Description=The door takes the hub's signed release (Founderizer)
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/fleet-door/current/door.py follow
ProtectHome=yes
PrivateTmp=yes
"""
FOLLOW_TIMER = """[Unit]
Description=The door asks the hub for its release every 10 minutes (Founderizer)

[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
"""
# The render box (door_render.py): systemd starts one instance of the service for each connection to the socket, as a
# user of its own that exists for that run, with no network, no socket of any family and no path of the door's keys.
# The door's own service has no capability, so it can start no unit: it only connects.
RENDER_UNIT = "fleet-door-render"
RENDER_SOCKET = "/run/fleet-door-render.sock"
RENDER_SOCKET_UNIT = """[Unit]
Description=The render box of the door: one instance for each GitOps commit (Founderizer)

[Socket]
ListenStream=/run/fleet-door-render.sock
SocketUser=root
SocketGroup=door
SocketMode=0660
Accept=yes
MaxConnections=4

[Install]
WantedBy=sockets.target
"""
RENDER_SERVICE = """[Unit]
Description=One render of a chart or a Kustomize folder, with no network and no key (Founderizer)
CollectMode=inactive-or-failed

[Service]
ExecStart=/usr/bin/python3 -I /opt/fleet-door/current/door_render.py box
StandardInput=socket
StandardOutput=socket
StandardError=journal
DynamicUser=yes
PrivateNetwork=yes
RestrictAddressFamilies=none
IPAddressDeny=any
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=yes
PrivateIPC=yes
InaccessiblePaths=-/etc/fleet-door -/var/lib/fleet-door -/opt/machine-id -/dev/shm -/run/tailscale -/var/lib/tailscale
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
KeyringMode=private
UMask=0077
RuntimeMaxSec=150
TimeoutStopSec=5
MemoryMax=1G
TasksMax=256
LimitNOFILE=4096
LimitCORE=0
"""
RENDER_WAIT = 170           # seconds that the door waits for the box, which systemd stops after 150
RENDER_ANSWER_MAX = 32 * 1024 * 1024
TOOL_MAX = 128 * 1024 * 1024    # bytes of one archive of a pinned program
REBOOT_BACK = 900           # seconds a reboot-class call holds its business while the host comes back
BODY_MAX = 512 * 1024
RECORD_PAGE = 500
RECORD_CHUNK = 65536        # bytes per tail chunk or binary-search window in Record (avoids scanning the whole file)
RECORD_TEXT = 300           # characters of one field of a record line: a caller's own words are cut to it
DRAIN_WAIT = 5.0            # seconds serve() waits for open requests after SIGTERM before the process ends
# Bytes that the door reads of one host's answer. ops-read cuts its own at 256 KiB of text and ops-root at 64 KiB, so
# no form needs more, and a host that writes more is stopped.
HOST_OUT_MAX = 2 * 1024 * 1024
HELP_WAIT = 60              # seconds for a host's help, which the host sweep asks of each host in turn
PEER_READ_WAIT = 20         # seconds for one operator box's read of its OS user (peer_sweep), its connection included
PEER_SWEEP_BUDGET = 120     # seconds of those reads in one round: the round's view lasts 300, and a slow box waits
PEERS_LAST = 300            # seconds that a round's reading of the tailnet counts (Door.peer_read)
NO_PEERS = ((), {}, None, 0)    # the reading of a door that has none
GITHUB_REACH_PAGES = 30     # pages of 100 repositories that the door reads of one installation, at most
# POST /github/repo-reach (github_repo_reach): pages of 100 that the read by repository id reads at most, of one
# installation's repositories and of one App's installations; the Apps that one ask names, and the ids of known
# repositories of each App, at most; the seconds of one read, after which the answer is "unknown" (out_of_time): a
# caller waits 100 seconds more, for the GitHub call that runs at that time (30 s at most) and the end of its token; and
# the words of an installation or an App that the door cannot read in full
REACH_ID_PAGES = 100
REACH_APPS_MOST = 10
REACH_KNOWN_MOST = 20
REACH_BUDGET = 300
REACH_CLOCK = time.monotonic
REACH_WORDS = ("no_key", "no_list", "no_token", "no_page", "short_page", "count_changed", "list_changed", "too_many",
               "out_of_time", "failed")
# The permissions of an agent's token at each grant level. A read or write token also gets actions: read where the
# installation holds Actions, and a token of each level gets issues where the installation holds Issues: read at read,
# write at write and deploy (token_permissions).
GITHUB_ACCESS = {"read": {"contents": "read", "pull_requests": "read", "metadata": "read"},
                 "write": {"contents": "write", "pull_requests": "write", "metadata": "read"},
                 "deploy": {"contents": "write", "pull_requests": "write", "metadata": "read",
                            "workflows": "write", "actions": "write"}}
# The words of a token that the door refuses for one of the product's own repositories (door_targets.vendor): no grant
# and no pool opens one in any fleet. Until 20 November 2026 it got the words of a missing grant, so an agent that held
# the grant asked its manager for it, and the manager answered that it held it already.
VENDOR_TOKEN_WORDS = ("it is one of the product's own repositories, and the door makes no token for those in any "
                      "fleet: no grant of it works, so do not ask for its access")
NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")
# An agent's OS user on a Linux server (team.json "user"), the shape of hub.AGENT_OS_USER: fleet-<the name that the
# agent had when it was installed>.
AGENT_OS_USER = re.compile(r"fleet-[a-z][a-z0-9-]{1,25}")
REF = re.compile(r"bws://[0-9a-f-]{36}", re.I)


def same_ref(a, b):
    """True when two secret references name one value. REF takes either case and secret() opens the reference in
    lower case, so a comparison of the exact text would let one value pass under two names: a hub that is broken into
    could write a provider's key as an app's setting by its reference in capitals (a read of 22 November 2026)."""
    return isinstance(a, str) and isinstance(b, str) and a.lower() == b.lower()


# The review App's key as its saved value has it (review-poster-key): "pem:" and base64, as the app saves an App key,
# or the .pem file's own text, whose line ends a key card may have turned into other white space. One run of the body's
# characters between the two lines, so that no value makes the match go back over it: three runs of white space
# around the body took the cube of a long value's length, 179 seconds of the door for 8000 spaces (T-14401, F1).
REVIEW_KEY_TEXT = re.compile(r"-----BEGIN (RSA |)PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END \1PRIVATE KEY-----",
                             re.ASCII)


def review_pem(value):
    """The bytes of the one PEM that `value` holds, as hubsetup.py review-poster takes a key on its stdin: its lines
    of 64 characters, each ended by a line feed. None for any other value, and for one longer than four keys, which
    is not read. Only white space changes."""
    if not isinstance(value, str) or len(value) > 4 * door_targets.OPS_ROOT.REVIEW_KEY_MAX:
        return None
    try:
        found = REVIEW_KEY_TEXT.fullmatch(door_providers.app_pem(value).strip())
    except (door_providers.Stop, ValueError):
        return None
    if not found or not (found.group(2)[0].isspace() and found.group(2)[-1].isspace()):
        return None             # as a .pem file has it: white space after its first line and before its last
    body = "".join(found.group(2).split())
    lines = [body[at:at + 64] for at in range(0, len(body), 64)]
    pem = "\n".join([f"-----BEGIN {found.group(1)}PRIVATE KEY-----", *lines,
                     f"-----END {found.group(1)}PRIVATE KEY-----", ""]).encode("ascii")
    ops_root = door_targets.OPS_ROOT
    return pem if len(pem) <= ops_root.REVIEW_KEY_MAX and ops_root.REVIEW_PEM.fullmatch(pem) else None


# The GitHub App of one repository (the order of `main` on GitHub, M2, row 6: the developer agents' App of the
# product's source): GitHub makes it from the owner's press on its manifest page, and the door makes its key from the
# one-time code, so that the key passes neither the owner's Mac nor the hub. It holds exactly these permissions, as
# Release and the order's two readers settled them on 27 November 2026 (checks and actions at read, so that an agent
# reads why the gate or CI refused its pull request); nothing else (never checks or actions at write, workflows,
# administration or secrets), and no event.
REPO_APP_PERMISSIONS = {"metadata": "read", "contents": "write", "pull_requests": "write", "checks": "read",
                        "actions": "read"}
MANIFEST_CODE = re.compile(r"[A-Za-z0-9]{1,100}")     # GitHub's one-time code of the manifest flow
APP_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")


def repo_app_fault(made, repo):
    """Why GitHub's answer to a code's conversion is no App of one repository for `repo`, in words, or None: an App
    with its id, slug and key, owned by the repository's owner, with exactly REPO_APP_PERMISSIONS, and no event."""
    if not isinstance(made, dict) or isinstance(made.get("id"), bool) or not isinstance(made.get("id"), int) or \
            made["id"] <= 0:
        return "GitHub's answer names no App"
    if not isinstance(made.get("pem"), str) or "PRIVATE KEY" not in made["pem"]:
        return "GitHub's answer holds no key"
    if not isinstance(made.get("slug"), str) or not APP_SLUG.fullmatch(made["slug"]):
        return "GitHub's answer names the App in another form"
    owner = made.get("owner") if isinstance(made.get("owner"), dict) else {}
    if not isinstance(owner.get("login"), str) or owner["login"].lower() != repo.split("/")[0]:
        return f"the App is not of {repo.split('/')[0]}, the repository's owner"
    if made.get("permissions") != REPO_APP_PERMISSIONS:
        return ("the App holds other permissions than contents and pull requests at write and checks, actions and "
                "metadata at read")
    if made.get("events") not in ([], None):
        return "the App takes events, and an App of one repository takes none"
    return None


def repo_app_page(made):
    """The page of an App on GitHub, where its owner deletes it."""
    owner = made.get("owner") if isinstance(made.get("owner"), dict) else {}
    slug = made.get("slug") if isinstance(made.get("slug"), str) and APP_SLUG.fullmatch(made["slug"]) else None
    if not slug:
        return "the account's Apps page on GitHub"
    if owner.get("type") == "Organization" and isinstance(owner.get("login"), str):
        return f"https://github.com/organizations/{owner['login']}/settings/apps/{slug}"
    return f"https://github.com/settings/apps/{slug}"


def repo_apps():
    """The door's Apps of one repository each, {repository in lower case: {app_id, slug, owner, permissions, made,
    key_sha256}}: {} with no file, None when the file is there and does not read as such a record (fail closed: the
    door then makes no token for a repository that may have an App of its own)."""
    if not os.path.lexists(P(REPO_APPS_FILE)):
        return {}
    got = read_json(REPO_APPS_FILE, None)
    if not isinstance(got, dict) or not all(isinstance(k, str) and door_targets.REPO.fullmatch(k) and k == k.lower()
                                            and isinstance(v, dict) and isinstance(v.get("app_id"), int)
                                            and not isinstance(v.get("app_id"), bool) for k, v in got.items()):
        return None
    return got


def repo_app_path(app_id):
    """The file of one App of a repository's key, checked: a regular file of this user's, mode 400, in a folder of
    mode 700 of this user's. The key is never read into the door's memory: openssl signs from this file."""
    folder = P(REPO_APPS_DIR)
    path = os.path.join(folder, f"{int(app_id)}.pem")
    try:
        held = os.lstat(folder)
        info = os.lstat(path)
    except OSError:
        raise Refused(f"the door holds no key of the App {app_id}") from None
    if not stat.S_ISDIR(held.st_mode) or stat.S_IMODE(held.st_mode) != 0o700 or held.st_uid != os.getuid() or \
            not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o400 or info.st_uid != os.getuid():
        raise Refused(f"the door's file of the App {app_id}'s key is not its own, with mode 400")
    return path


def repo_app_jwt(app_id):
    """A JWT of one App of a repository, signed by openssl from the key's own file (repo_app_path), with no copy of
    the key in a temporary file."""
    path = repo_app_path(app_id)

    def sign(text, _pem):
        signed = subprocess.run(["openssl", "dgst", "-sha256", "-sign", path], input=text.encode(),
                                capture_output=True, timeout=20)
        if signed.returncode != 0 or not signed.stdout:
            raise door_providers.Stop(f"openssl could not sign with the App {app_id}'s key")
        return signed.stdout
    return door_providers.app_jwt(app_id, "", sign)


def repo_app_installation_fault(inst, listed, repo):
    """Why an installation of a repository's own App is not that one repository's alone, or None: it must hold
    selected repositories, and exactly `repo` (the order's rows 6 and 8: the agents' App is on the source only, and no
    other repository of the gate is in an App). listed: its repositories in lower case (Door.selected)."""
    if inst.get("repository_selection") != "selected" or listed != {repo}:
        return (f"the App of {repo} is installed on more than {repo}: on its installation's page the owner chooses "
                f"\"Only select repositories\" and that one repository")
    return None


door_providers.OWN_APP_REPOS = lambda: (lambda own: None if own is None else set(own))(repo_apps())


def value_file(ref):
    """The file of the value that the door opened under this reference: one file for a reference in either case."""
    return os.path.join(P(SECRETS_DIR), hashlib.sha256(ref.lower().encode()).hexdigest())


DOOR_TARGET = vault.DOOR_TARGET
DOOR_DIAG_AT = {}
DOOR_DIAG_LOCK = threading.Lock()


def door_diag(topic, words, every=300):
    """Rate-limited diagnostic line to the journal with zero secret or key material."""
    at = time.monotonic()
    with DOOR_DIAG_LOCK:
        if at - DOOR_DIAG_AT.get(topic, -every - 1) < every:
            return
        DOOR_DIAG_AT[topic] = at
    print(f"door [{topic}]: {words}", flush=True)


@contextlib.contextmanager
def _secrets_key_lock():
    """Serialize secrets.key creation and promotion across root and the door service: a flock of SECRETS_KEY_LOCK,
    root's file in root's folder ETC, which the door's user can open to read and can neither make nor replace there.
    It is opened with no link followed, and taken only when it is a regular file with one name, of root's (or, for a
    test, of this user's): so root never changes the owner or the mode of a file that the door's user put in its
    place. Root makes it (door.sh, and ensure_secrets_key), of group door and mode 640. Any fault raises (OSError): no
    key is made or promoted without the lock."""
    lock_path = P(SECRETS_KEY_LOCK)
    root = os.geteuid() == 0
    with contextlib.suppress(OSError):
        os.makedirs(os.path.dirname(lock_path), mode=0o750, exist_ok=True)
    fd = os.open(lock_path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                 0o640)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != (0 if root else info.st_uid) \
                or info.st_uid not in (0, os.geteuid()):
            raise OSError(f"{SECRETS_KEY_LOCK} must be a regular file of root's")
        if root:
            import grp
            try:
                group = grp.getgrnam("door").gr_gid
            except KeyError:
                group = 0
            os.fchown(fd, 0, group)
            os.fchmod(fd, 0o640)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _read_secrets_key(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o400:
        raise OSError(f"{path} must be a regular file of mode 0400")
    with open(path, "rb") as f:
        raw = f.read(atrest.KEY_BYTES + 1)
    if len(raw) != atrest.KEY_BYTES:
        raise OSError(f"{path} must hold {atrest.KEY_BYTES} bytes")
    return raw


def _link_secrets_key(path, key_bytes, owner=None):
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as f:
            os.fchmod(f.fileno(), 0o400)
            if owner is not None:
                os.fchown(f.fileno(), owner[0], owner[1])
            f.write(key_bytes)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(FileExistsError):
            os.link(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    return _read_secrets_key(path)


def door_secrets_key():
    """The 32-byte local key that seals SECRETS_DIR on disk (/etc/fleet-door/secrets.key, mode 0400, with a locked
    fallback in STATE before root runs follow, update or access)."""
    primary, fallback = P(SECRETS_KEY), P(STATE_SECRETS_KEY)
    if os.path.lexists(primary):
        return _read_secrets_key(primary)
    with _secrets_key_lock():
        if os.path.lexists(primary):
            return _read_secrets_key(primary)
        if os.path.lexists(fallback):
            try:
                return _read_secrets_key(fallback)
            except FileNotFoundError:
                return _read_secrets_key(primary)
        raw = atrest.new_key()
        try:
            return _link_secrets_key(primary, raw)
        except OSError:
            if os.path.lexists(primary):
                return _read_secrets_key(primary)
            return _link_secrets_key(fallback, raw)


def ensure_secrets_key():
    """root: ensure /etc/fleet-door/secrets.key (mode 0400, owned by door when that OS user exists), promoting any
    fallback key from STATE under flock before unlinking STATE_SECRETS_KEY so keys never diverge."""
    primary, fallback = P(SECRETS_KEY), P(STATE_SECRETS_KEY)
    owner = None
    if os.geteuid() == 0:
        with contextlib.suppress(KeyError, ImportError):
            import pwd
            pw = pwd.getpwnam("door")
            owner = (pw.pw_uid, pw.pw_gid)
    with _secrets_key_lock():
        if os.path.lexists(primary):
            key = _read_secrets_key(primary)
            if owner is not None:
                os.chown(primary, owner[0], owner[1], follow_symlinks=False)
            if os.path.lexists(fallback) and _read_secrets_key(fallback) == key:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(fallback)
            return key
        raw = _read_secrets_key(fallback) if os.path.lexists(fallback) else atrest.new_key()
        key = _link_secrets_key(primary, raw, owner=owner)
        if os.path.lexists(fallback) and _read_secrets_key(fallback) == key:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(fallback)
        return key


def _secret_aad(path):
    return b"door-secret\x00" + os.path.basename(path).encode("utf-8")


def write_secret_file(path, value, target=None, app=True):
    """Seal `value` (and optional central-vault `target`) with SECRETS_KEY and replace `path` whole at mode 0600.
    app=False: the value goes into no app's setting (open_door_copy). app=None: a value from before R06, whose kind
    nothing classified (migrate_plaintext_secrets): it goes into no app's setting until a new copy classifies it."""
    key = door_secrets_key()
    body = {"v": 1, "value": value}
    if target is not None:
        body["target"] = target
    if app is not True:
        body["app"] = None if app is None else False
    plain = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sealed = SEALED_MAGIC + atrest.encrypt(key, plain, aad=_secret_aad(path))
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.new.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(sealed)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp)


def read_secret_record(path):
    """(value, target, app) from a sealed secret file, or (plain_text, None, None) for a pre-upgrade plaintext file in
    SECRETS_DIR. app: False when the value goes into no app's setting, None when nothing classified its kind yet
    (write_secret_file). A file with SEALED_MAGIC that fails AEAD authentication or schema validation raises
    ValueError (fail-closed)."""
    with open(path, "rb") as f:
        raw = f.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("secret file exceeds 1 MiB")
    if not raw.startswith(SEALED_MAGIC):
        return raw.decode("utf-8"), None, None
    plain = atrest.decrypt(door_secrets_key(), raw[len(SEALED_MAGIC):], aad=_secret_aad(path))
    rec = json.loads(plain.decode("utf-8"))
    if not isinstance(rec, dict) or rec.get("v") != 1 or not isinstance(rec.get("value"), str):
        raise ValueError("invalid sealed secret record")
    target = rec.get("target")
    if target is not None and (not isinstance(target, str) or not DOOR_TARGET.fullmatch(target)):
        raise ValueError("invalid sealed secret target")
    if rec.get("app", True) not in (True, False, None) or type(rec.get("app", True)) not in (bool, type(None)):
        raise ValueError("invalid sealed secret kind")
    return rec["value"], target, rec.get("app", True)


def keyed_mark(text):
    """HMAC-SHA256 of `text` keyed with SECRETS_KEY, so a database password's mark in NAMES_FILE cannot be guessed."""
    return hmac.new(door_secrets_key(), b"door-mark\x00" + text.strip().encode("utf-8"), hashlib.sha256).hexdigest()


# new-projects plan N4: a key that the owner saved for one setting of one app, app:<app>:<NAME>
APP_KEY = re.compile(r"app:" + door_targets.OPS_ROOT.APP_NAME.pattern + ":" + door_targets.OPS_ROOT.ENV_NAME.pattern)
ROLE = re.compile(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}")
HOST_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/=]{60,100}")
WINDOW_CLASSES = ("upgrade", "restart", "reboot", "deploy", "tailscale")
APPROVAL_NOTE = (" Its call hash is {sha}: a Needs-you item that names it (raise_needs_you door_call) lets this exact "
                 "call through once, when the owner answers yes.")
FULL_NOTE = (" Its second answer, Full access on {host} (raise_needs_you door_host), lets it and every later root script "
             "on {host} through.")
# The route of a refusal, in the door's answer (door-modes proposal, step 1: "a door refusal names its route"); ops
# prints it. yes: the owner's signed yes to the call hash that the answer gives lets that exact call through once.
# holder: the agent lacks the grant, and the agent that holds it does that part (needs names it as ask_my_requester's
# needs_access takes it, with its level). window: the owner's window refuses it now, and it runs outside the window.
# again: the door could not check it now. none: no grant and no yes lets this call through: the call or the plan
# changes. ask: the host is rule-only, and the door's file does not say why: it is no server of the fleet's own keys,
# and agents of two businesses do not hold it at Fix, so the manager's hold, the host's own install or a second
# business tag made it so; the hub knows the hold (needs names the host as needs_access takes it).
ROUTES = ("yes", "holder", "window", "again", "none", "ask", "key")
TIMER_TRIES = 6             # times that the door asks a host to end its rollback countdown after a script or a run
TIMER_PAUSE = 10            # seconds between them, while the host does not answer
RUN_WAIT = 50 * 60          # how long a GitOps sync's call waits for its run to end: less than an agent's ops call waits
RUN_POLL = 15               # seconds between two reads of that run
RUN_FIND = 60               # seconds in which the run of a dispatch whose answer gave no run id must show up
LOG_MOST = 1024 * 1024      # bytes of a job's log that the door reads: a listing run prints one line
LOG_TRIES = 3               # reads of a job's log that GitHub does not give yet, when its job just ended
LOG_PAUSE = 5               # seconds between them
# list and find of the GitOps repository (the owner's yes of 25 November 2026): the files that a read gives, from one
# tarball of the head (GitHub.head_files)
# bytes of a file that GitHub's contents API gives, and so a read: its limit is "1 MB", which may mean 1 MiB, and
# 1,000,000 is the safe side (a file between the two that read gives is only counted)
CONTENTS_MOST = 1000 * 1000
LIST_MOST = 2000            # paths that a listing names; it counts the rest
FIND_MOST = 200             # lines that a search gives; it counts the rest
FIND_LINE = 200             # characters of each line that it gives
HEAD_FILES_SECONDS = 120    # one listing or search: a repository that takes longer is searched by its folders
TAR_HEADER_MOST = 1024 * 1024   # bytes of one long name or pax header of the tarball that the door reads
# the tarball's bytes after gzip: its files (door_render.TREE_BYTES) and their headers
TAR_STREAM_MOST = door_render.TREE_BYTES + 256 * 1024 * 1024
# The log lines of a failed check or run (error_lines, GitHub.error_log): the agent holds no token of the repository,
# so without them it reads only a step's name, and it guessed a cause from one (20 November 2026).
ERR_RUNS = 2                # failed runs of one answer whose log lines the door gives
ERR_JOBS = 2                # failed jobs of one such run
ERR_OUT = 8                 # lines that the failed step printed before its first error line
ERR_MARKED = 4              # error lines of that step
ERR_LINE = 300              # characters of one line
ERR_TOTAL = 3000            # characters of all the lines of one answer
ERR_LOG_MOST = 4 * 1024 * 1024  # bytes of a failed job's log that the door reads, from its start
ERR_LOG_TIMEOUT = 10        # seconds for each request of that read
ERR_BUDGET = 30             # seconds that a failed call waits for all of those lines, at most
HELD_LEAST = 4              # characters of a held file's line, or of a part of it, that such a line never says
CHECKS_FIND = 45            # seconds after a GitOps commit in which its push's runs show up, the late ones too
CHECKS_WAIT = 20 * 60       # how long the commit's call waits for those runs to end


class ReachLate(Exception):
    "The read by repository id (POST /github/repo-reach) passed REACH_BUDGET: its answer is unknown."


class Refused(Exception):
    pass


class CutTree(door_providers.Stop):
    "A tree that GitHub gives cut (more than 100,000 entries or 7 MB): GitHub.head_entries."


class NoFolder(door_providers.Stop):
    """A listing or a search below a folder that the tree at the head does not have. The folder may be a word of a
    search that had no quotes (find redis host searches redis below host), so the record keeps `recorded`, which names
    no folder, in place of the decision's words."""

    def __init__(self, words, recorded):
        super().__init__(words)
        self.recorded = recorded


def P(path):
    return os.environ.get("FLEET_DOOR_ROOT", "") + path


def now():
    return time.time()


def read_json(path, default):
    try:
        with open(P(path), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


@contextlib.contextmanager
def backup_note_first(kept):
    "A change of the door's note of the owner's yes that comes before the act itself: with a full disk, no act at all."
    try:
        yield
    except OSError as e:
        raise Refused(f"the door could not write its note of the owner's yes ({e.strerror}), so {kept}") from None


def write_json(path, data, mode=0o600, group=None, sync=False, named=False):
    """The file, replaced whole. group: root's file for that group, set before the replace, so that no reader of the
    group finds a file that it cannot read yet. sync: its bytes are on the disk before the replace, and its name after
    it, for a file that a power cut must not leave empty or old. The file is whole and in place by then, so a folder
    that does not sync fails no write, unless the caller goes on only with the name on the disk too (named)."""
    folder = os.path.dirname(P(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=folder, prefix=".door-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, sort_keys=True)
            if group is not None:
                with contextlib.suppress(OSError):
                    os.fchown(f.fileno(), 0, group)
            if sync:
                f.flush()
                os.fsync(f.fileno())
        os.chmod(temp, mode)
        os.replace(temp, P(path))
        if sync:
            try:
                fd = os.open(folder, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                if named:
                    raise
    finally:
        with contextlib.suppress(OSError):
            os.remove(temp)


# ---------------------------------------------------------------- the access file

def tailnet_address(text):
    """True for an address of the private network: 100.64.0.0/10 or Tailscale's IPv6 range. An IPv6 address with a
    scope id (`%...`) is none: Python takes almost any text there, a line end included, and the address goes as it is
    into a known_hosts line and a path of the door's state (Door's reader B, 3 December 2026)."""
    if not isinstance(text, str) or "%" in text or any(c.isspace() for c in text):
        return False
    try:
        a = ipaddress.ip_address(text)
    except ValueError:
        return False
    if getattr(a, "scope_id", None) is not None:
        return False
    return a in ipaddress.ip_network("100.64.0.0/10") or a in ipaddress.ip_network("fd7a:115c:a1e0::/48")


def own_servers(data):
    """{address: "hub" or "door"}: the hub's server and the door's own, by address, however an IPv6 address is
    written. The door reads its own address from the file that door.sh wrote; a test has none, and then only the hub's
    counts. On such a server an agent's own call, a file install or a script, would reach the central vault or the
    door's keys, so a host at one of these addresses is rule-only (own_server)."""
    out, hub = {}, data.get("hub") if isinstance(data.get("hub"), dict) else {}
    for who, text in (("door", read_json(CONF_FILE, {}).get("address")), ("hub", hub.get("address"))):
        with contextlib.suppress(ValueError):
            if isinstance(text, str):
                out[ipaddress.ip_address(text)] = who
    return out


def own_server(own, host):
    """"hub" or "door" for a host at one of the addresses of own_servers, "fleet" for a host that the file marks as a
    machine of the fleet (kind fleet: a server where agents run, the owner, 17 November 2026), or None. Root on each of
    them opens keys of the whole fleet, so each is rule-only, never fix: validate_access refuses a file that says fix
    there, and Door.access reads such a file with the host at rule-only."""
    try:
        found = own.get(ipaddress.ip_address(host.get("address"))) if isinstance(host.get("address"), str) else None
    except ValueError:
        found = None
    return found or ("fleet" if host.get("kind") == "fleet" else None)


def validate_calls(calls):
    """The owner's fixed calls of an app (`calls`): only billing-ops, one entry for each project, keyed by the
    project's name: {project: {host, unit, environment, port, notices, callers: {action: [agent, ...]}}}, each value
    checked as ops-root checks the call. The first release's one entry, with its own `project`, is that one project
    (door_targets.billing_projects). No entry for a project: nobody calls it. An entry may name a host that the file
    does not hold now (the owner's Mac takes a host out while it does not answer): the door refuses each call there,
    and the entry stays for the host's return."""
    if calls is None:
        return
    if not isinstance(calls, dict) or set(calls) - {"billing-ops"}:
        raise ValueError("calls is {billing-ops: {...}}: no other call is known")
    given = calls.get("billing-ops")
    if not isinstance(given, dict):
        raise ValueError("calls.billing-ops is {project: {...}}")
    projects = door_targets.billing_projects(calls)
    if len(projects) > door_targets.BILLING_PROJECTS_MAX:
        raise ValueError(f"calls.billing-ops holds at most {door_targets.BILLING_PROJECTS_MAX} projects")
    keys, seen = set(door_targets.BILLING_FIELDS), {}
    for project, entry in projects.items():
        where = f"calls.billing-ops.{project}"
        if not isinstance(project, str) or not door_targets.OPS_ROOT.BILLING_WORD.fullmatch(project) or \
                project in keys | {"project"}:
            raise ValueError(f"calls.billing-ops: {project!r} is not a project's name")
        if not isinstance(entry, dict) or set(entry) != keys:
            raise ValueError(f"{where} is {{{', '.join(sorted(keys))}}}")
        if not isinstance(entry["host"], str) or not HOST.fullmatch(entry["host"]):
            raise ValueError(f"{where}: {entry['host']!r} is not a host name")
        try:
            call = door_targets.OPS_ROOT.check_billing_call(door_targets.billing_call(project, entry))
        except door_targets.OPS_ROOT.Refused as e:
            raise ValueError(f"{where}: {e}") from None
        callers = entry["callers"]
        if not isinstance(entry["notices"], bool) or not isinstance(callers, dict) or \
                any(a not in door_targets.OPS_ROOT.BILLING_ACTIONS or not isinstance(c, list) or
                    any(not isinstance(x, str) or not NAME.fullmatch(x) for x in c) for a, c in callers.items()):
            raise ValueError(f"{where}: notices is true or false, and callers lists agents for each action of "
                             + ", ".join(door_targets.OPS_ROOT.BILLING_ACTIONS))
        # two projects on one host are two apps: each its own unit and its own port, so no call reaches another's
        for mark in (("unit", call["unit"]), ("port", call["port"])):
            other = seen.setdefault((entry["host"],) + mark, project)
            if other != project:
                raise ValueError(f"{where}: {other} has the same {mark[0]} on {entry['host']}")


def validate_access(data):
    """The access file, checked whole: ValueError with the first thing wrong. An address that two agents share, or
    the hub's address on an agent, is refused, because the door tells callers apart by address alone."""
    if not isinstance(data, dict) or data.get("v") != 1:
        raise ValueError("the access file is {v: 1, ...}")
    known = {"v", "hub", "agents", "hosts", "credentials", "windows", "never", "workflows", "exposure", "pools",
             "images", "owner_keys", "fleet", "databases", "central_sign_public", "calls"}
    if set(data) - known:
        raise ValueError(f"unknown field {sorted(set(data) - known)[0]}")
    if data.get("central_sign_public") is not None:
        try:
            vault.owner_key(data["central_sign_public"])
        except ValueError:
            raise ValueError("central_sign_public is the base64 of an uncompressed P-256 public key") from None
    hub = data.get("hub") or {}
    if not tailnet_address(hub.get("address", "")) or not isinstance(hub.get("port", 8765), int):
        raise ValueError("hub is {address, port}: the hub's address on the private network")
    keys = data.get("owner_keys")       # the owner's public keys, which sign his yes to an exact call (approval)
    if keys is not None and (not isinstance(keys, list) or not 1 <= len(keys) <= vault.OWNER_KEYS):
        raise ValueError(f"owner_keys lists 1 to {vault.OWNER_KEYS} public keys of the owner")
    for key in keys or []:
        try:
            vault.owner_key(key)
        except ValueError:
            raise ValueError("each of owner_keys is the base64 of an uncompressed P-256 public key") from None
    if "fleet" in data and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", str(data["fleet"])):
        raise ValueError("fleet is the fleet's id, which the owner's signed statements name")
    hosts, own = data.get("hosts") or {}, own_servers(data)
    validate_calls(data.get("calls"))
    for name, h in hosts.items():
        if not HOST.fullmatch(name) or not isinstance(h, dict):
            raise ValueError(f"host {name!r} is not a host name")
        if not tailnet_address(h.get("address", "")) or not HOST_KEY.fullmatch(h.get("host_key", "")):
            raise ValueError(f"host {name} needs its address on the private network and its second sshd's host key")
        if h.get("mode") not in ("fix", "rule-only") or not NAME.fullmatch(h.get("business", "")):
            raise ValueError(f"host {name} needs a mode, fix or rule-only, and a business")
        if h["mode"] == "fix" and own_server(own, h):
            raise ValueError(f"host {name} is the {own_server(own, h)}'s own server: its mode is rule-only, never fix")
        if not isinstance(h.get("port", SSHD_PORT), int):
            raise ValueError(f"host {name}: the port is a number")
    credentials = data.get("credentials") or {}
    # Incident intake, part 4: a database by its name, with its engine and its business. Its one credential,
    # db:<name>, is the login that makes logins, which the owner saved with the door as its holder: the door makes
    # the read login and the data login from it, and no agent's session gets one.
    databases = data.get("databases") or {}
    if not isinstance(databases, dict):
        raise ValueError("databases is {<name>: {engine, business}}")
    for name, d in databases.items():
        if not door_targets.DB_NAME.fullmatch(str(name)) or not isinstance(d, dict) or set(d) != {"engine", "business"}:
            raise ValueError(f"database {name!r} is a name like shop-db with {{engine, business}}")
        if d["engine"] not in door_targets.DB_ENGINES or not NAME.fullmatch(str(d["business"])):
            raise ValueError(f"database {name}: its engine is one of {', '.join(door_targets.DB_ENGINES)}, and it "
                             f"names its business")
        if f"db:{name}" not in credentials:
            raise ValueError(f"database {name} has no credential db:{name} in this file")
    for key, c in credentials.items():
        kind, _, name = key.partition(":")
        if kind == "db":        # the login that makes a database's logins
            if name not in databases or not isinstance(c, dict) or set(c) != {"secret"} or \
                    not REF.fullmatch(str(c["secret"])):
                raise ValueError(f"credential {key!r} is db:<a database of this file> and names its secret by "
                                 f"bws://<uuid>")
            continue
        if kind == "app":       # new-projects plan N4: a key that the owner saved for one setting of one app
            if not APP_KEY.fullmatch(key) or not isinstance(c, dict) or set(c) != {"secret"} or \
                    not REF.fullmatch(str(c["secret"])):
                raise ValueError(f"credential {key!r} is app:<app>:<NAME> and names its secret by bws://<uuid>")
            continue
        if kind not in door_providers.PROVIDERS or not name:
            raise ValueError(f"credential {key!r} is not <provider>:<account>")
        if kind == "aws":       # no AWS key is stored: the door assumes the account's role with its bot's token
            if not isinstance(c, dict) or "secret" in c or not ROLE.fullmatch(str(c.get("role", ""))):
                raise ValueError(f"credential {key} names its role (arn:aws:iam::<account>:role/<name>) and no secret")
        elif not isinstance(c, dict) or not REF.fullmatch(str(c.get("secret", ""))):
            raise ValueError(f"credential {key} names its secret by bws://<uuid>")
    seen = {hub["address"]: "the hub"}
    for name, a in (data.get("agents") or {}).items():
        if not NAME.fullmatch(name) or not isinstance(a, dict):
            raise ValueError(f"agent {name!r} is not an agent name")
        # An agent with no address calls nothing: the hub asks for its GitHub tokens, inside its business pool. One
        # that shares its box with another agent's user has none, because the door tells callers apart by address.
        address = a.get("address")
        if address is not None:
            if not tailnet_address(address):
                raise ValueError(f"agent {name}: its address is not one of the private network")
            if address in seen:
                raise ValueError(f"{name} and {seen[address]} share the address {address}: the door refuses it")
            seen[address] = name
        # The agent's OS user on its box, as the owner's Mac read it there: peer_access takes it as the agent's own. It
        # needs no address, because an older Mac clears the address and keeps a field that it does not know, and two
        # agents on two boxes can have the same user, because the door tells callers apart by address.
        if "user" in a and not (isinstance(a["user"], str) and AGENT_OS_USER.fullmatch(a["user"])):
            raise ValueError(f"agent {name}: its user is its OS user on its box, fleet-<a name>")
        # An agent that only gets its GitHub tokens from the door, through the hub (plan 13, item 4), names no
        # business: it has no address, no server, no provider and no repository of its own forms here.
        tokens_only = address is None and not any(a.get(k) for k in ("servers", "providers", "repos", "databases"))
        if not (tokens_only and "business" not in a) and not NAME.fullmatch(a.get("business", "")):
            raise ValueError(f"agent {name} needs its business")
        for host, level in (a.get("servers") or {}).items():
            if host not in hosts or level not in ("read", "fix"):
                raise ValueError(f"agent {name}: {host} is no host of this file, or {level!r} is not read or fix")
            if level == "fix" and hosts[host]["business"] != a["business"] and hosts[host]["mode"] != "rule-only":
                raise ValueError(f"agent {name}: Fix on {host} of another business is rule-only or nothing")
        for target in a.get("providers") or []:
            if target not in credentials or target.startswith("db:"):
                raise ValueError(f"agent {name}: {target} has no credential in this file")
        held = a.get("databases") or {}
        if not isinstance(held, dict):
            raise ValueError(f"agent {name}: databases is {{<name>: read or data}}")
        # A grant to an agent with no address, or of another business's database, is no fault of the file: the
        # first calls nothing, and the decision gives the second the words of a name that is no database
        # (decide_db). An app of an earlier version rewrites this file without a look at `databases` (it moves an
        # address to another agent, or changes a business), and a file that the door refused for that would hold
        # every later change of the owner's back.
        for db, level in held.items():
            if db not in databases or level not in door_targets.DB_LEVELS:
                raise ValueError(f"agent {name}: {db} is no database of this file, or {level!r} is not read or data")
        for repo, entry in (a.get("repos") or {}).items():
            if not door_targets.REPO.fullmatch(repo) or not isinstance(entry, dict) or \
                    entry.get("kind") not in ("devops", "app", "gitops"):
                raise ValueError(f"agent {name}: repos[{repo!r}] needs a kind, devops, app or gitops")
            # the sync caller goes into a dispatch's path, so it is one file name of a GitOps target, nothing else
            if "sync" in entry and (entry["kind"] != "gitops" or not isinstance(entry["sync"], str) or
                                    not door_targets.WORKFLOW_FILE.fullmatch(entry["sync"])):
                raise ValueError(f"agent {name}: repos[{repo!r}].sync is the file name of a GitOps target's caller "
                                 f"workflow")
        for repo, level in (a.get("github") or {}).items():
            if not door_targets.REPO.fullmatch(repo) or level not in GITHUB_ACCESS:
                raise ValueError(f"agent {name}: github[{repo!r}] is read, write or deploy")
    for business, pool in (data.get("pools") or {}).items():
        if not NAME.fullmatch(business) or not isinstance(pool, dict):
            raise ValueError(f"pools[{business!r}] is one business's repositories, each with its highest level")
        for repo, level in pool.items():
            if not door_targets.REPO.fullmatch(repo) or level not in GITHUB_ACCESS or door_targets.vendor(repo):
                raise ValueError(f"pools[{business}][{repo!r}] is read, write or deploy, on no product repository")
    for image, repo in (data.get("images") or {}).items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9._/:-]{0,199}", image) or not door_targets.REPO.fullmatch(str(repo)):
            raise ValueError(f"images[{image!r}] names the repository that builds that image, as owner/name")
    for w in data.get("windows") or []:
        if not isinstance(w, dict) or set(w) - {"hosts", "forms", "deny", "only"} or \
                not set(w.get("forms") or []) <= set(WINDOW_CLASSES) or bool(w.get("deny")) == bool(w.get("only")):
            raise ValueError("a window is {hosts, forms, deny or only: [[HH:MM, HH:MM], ...]} in UTC")
        for start, end in w.get("deny") or w.get("only"):
            for t in (start, end):
                if not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", t):
                    raise ValueError(f"{t!r} is not HH:MM")
    return data


# The owner's "OpenSSL as a second check" (20 November 2026; the central vault since a7ff7da18): a statement of his
# counts at the door only when our own ECDSA and this machine's OpenSSL both take its signature
# (vault.owner_signed_twice). The door checks the same statements again at each fetch (fetch_approvals), at each call
# (approved, under the door's lock; full_access), so each one's answer is kept for this process, by the hash of the
# keys, the statement and the signature, and OpenSSL runs once for each. An answer that OpenSSL could not give is
# kept for none: the statement does not count this time, and the next fetch or call asks again.
SIGNED, SIGNED_MOST = {}, 4096


def owner_signed(keys, statement, signature):
    """True when one of these keys signed the statement, by our own ECDSA and by this machine's OpenSSL."""
    if not keys or not isinstance(statement, str) or not isinstance(signature, str):
        return False
    key = hashlib.sha256(json.dumps([sorted(keys), statement, signature]).encode()).hexdigest()
    said = SIGNED.get(key)
    if said is None:
        said = vault.owner_signed_twice({"owner_keys": list(keys)}, statement, signature)
        if said is not None:
            if len(SIGNED) >= SIGNED_MOST:
                SIGNED.clear()
            SIGNED[key] = said
    return said is True


def device_keys(access, items):
    """{device: key} of the owner's phones whose signing key his owner key certified: {v: 1, kind: "owner-device",
    fleet, device, key, at} in its canonical form, signed by one of the owner keys of the access file. The hub serves
    the phones of now, so a removed phone's certificate goes with it: the hub can hold one back and forge none."""
    keys, fleet, out = access.get("owner_keys"), access.get("fleet"), {}
    for item in (items or [])[:20] if keys and fleet else []:
        statement = item.get("statement") if isinstance(item, dict) else None
        try:
            said = json.loads(statement) if isinstance(statement, str) else None
        except (ValueError, RecursionError):
            said = None
        if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "device", "key", "at"} or \
                vault.canonical(said) != statement or said["kind"] != "owner-device" or said["fleet"] != fleet or \
                type(said["v"]) is not int or said["v"] != 1 or not NAME.fullmatch(str(said["device"])) or \
                type(said["at"]) is not int:
            continue
        try:
            vault.owner_key(said["key"])
        except ValueError:
            continue
        if owner_signed(keys, statement, item.get("signature")):
            out[said["device"]] = said["key"]
    return out


def approval(access, statement, signature, devices=None):
    """(call, need) of the owner's signed yes to one exact call, or None. The statement is {v: 1, kind: "door-call",
    fleet, need, call, at} in its canonical form: of this fleet, at most APPROVAL_DAYS old, and signed by one of the
    owner keys of the access file, with the central vault's own check, or by one of his phones' certified keys
    (device_keys). call is the call's hash, which the door gave with its refusal; need is the Needs-you item that took
    it to him."""
    keys, fleet = access.get("owner_keys"), access.get("fleet")
    if not keys or not fleet or not isinstance(statement, str) or not isinstance(signature, str):
        return None
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "need", "call", "at"} or \
            vault.canonical(said) != statement:
        return None
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "door-call" or said["fleet"] != fleet or \
            not re.fullmatch(r"[0-9a-f]{64}", str(said["call"])) or type(said["need"]) is not int or \
            said["need"] < 1 or type(said["at"]) is not int or \
            not now() - APPROVAL_DAYS * 86400 <= said["at"] <= now() + 300:
        return None
    if not owner_signed(keys, statement, signature) and \
            not (devices and owner_signed(sorted(devices.values()), statement, signature)):
        return None
    return said["call"], said["need"]


# ---------------------------------------------------------------- the owner's key records (stage B, piece D2)
#
# The owner's Mac writes a key into a cluster's store and signs a record of the item: {v: 1, kind: "store-key", fleet,
# need, agent, repo, store_kind, store, namespace, name, remote, at} in its canonical form (the Mac's
# OwnerStatement.storeKey). Its door round writes the record into the GitOps target of that agent, in this door's
# access file: agents.<agent>.repos.<repo>.store_keys, a list of the Mac's StoreKeyRecord, ten fields each. The pass of
# door_targets (store_key_of) lets through a new ExternalSecret that is exactly a record's object, so each record is
# checked here, at each call, against the owner keys of the access file, with nothing taken on the file's word: a
# record that fails is no record, and its object stays refused. The Mac reads this file for the text store_keys to
# learn that this door checks records. No key's value is in a record, and the door reads no store.
STORE_KEY_FIELDS = ("repo", "store_kind", "store", "remote", "namespace", "name", "agent", "need")
STORE_KEY_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?-[a-z0-9]{6}")       # StoreForm.secretName
STORE_KEY_STATEMENT, STORE_KEY_SIGNATURE = 4096, 256        # StoreForm.statement, .signature: characters at most
STORE_KEYS_MOST = 100       # records of one target that a call checks: each new one is a check of a signature


def store_key(access, agent, repo, record):
    """The eight fields of one key record of this agent's GitOps target, or None: the record has its ten fields and
    no other, each in the Mac's form; it names this agent and this repository; its statement is the owner's statement
    of exactly these fields for this fleet, with nothing more; and an owner key of the access file signed it."""
    keys, fleet = access.get("owner_keys"), access.get("fleet")
    if not keys or not fleet or not isinstance(record, dict) or \
            set(record) != set(STORE_KEY_FIELDS) | {"statement", "signature"}:
        return None
    statement, signature = record["statement"], record["signature"]
    fields = {k: record[k] for k in STORE_KEY_FIELDS}
    if type(statement) is not str or type(signature) is not str or len(statement) > STORE_KEY_STATEMENT or \
            "\n" in statement or not 0 < len(signature) <= STORE_KEY_SIGNATURE or type(fields["need"]) is not int or \
            fields["need"] < 1 or any(type(v) is not str for k, v in fields.items() if k != "need"):
        return None
    if fields["agent"] != agent or fields["repo"] != repo or not STORE_AGENT.fullmatch(fields["agent"]) or \
            not door_targets.REPO.fullmatch(fields["repo"]) or fields["store_kind"] not in STORE_KINDS or \
            not KUBE_NAME.fullmatch(fields["store"]) or not KUBE_NAME.fullmatch(fields["namespace"]) or \
            not STORE_KEY_NAME.fullmatch(fields["name"]) or not STORE_UUID.fullmatch(fields["remote"]):
        return None
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or set(said) != set(STORE_KEY_FIELDS) | {"v", "kind", "fleet", "at"} or \
            type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "store-key" or said["fleet"] != fleet or \
            type(said["at"]) is not int or not 0 <= said["at"] <= now() + 86400 or \
            any(type(said[k]) is not type(v) or said[k] != v for k, v in fields.items()) or \
            vault.canonical(said) != statement:
        return None
    return fields if owner_signed(keys, statement, signature) else None


def store_keys(access, agent, repo):
    "The key records of this agent's GitOps target that pass store_key, the first STORE_KEYS_MOST of its list."
    entry = (((access.get("agents") or {}).get(agent) or {}).get("repos") or {}).get(repo) \
        if isinstance(agent, str) and isinstance(repo, str) else None
    listed = entry.get("store_keys") if isinstance(entry, dict) and entry.get("kind") == "gitops" else None
    found = (store_key(access, agent, repo, record) for record in (listed if isinstance(listed, list) else [])[
        :STORE_KEYS_MOST])
    return [record for record in found if record]


def door_grant_statement(access, grant, ref, devices=None):
    """True when `grant` in a sealed door envelope is a valid owner grant statement for `ref` on `door`."""
    keys, fleet = access.get("owner_keys"), access.get("fleet")
    if not keys or not fleet or not isinstance(grant, dict) or set(grant) != {"statement", "signature"}:
        return False
    statement, signature = grant.get("statement"), grant.get("signature")
    if not isinstance(statement, str) or not isinstance(signature, str):
        return False
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        return False
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "login", "agent", "machine", "at"} \
            or vault.canonical(said) != statement:
        return False
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "grant" or said["machine"] != "door" \
            or said["fleet"] != fleet or said["login"] != ref.lower() or not NAME.fullmatch(str(said["agent"])) \
            or type(said["at"]) is not int or not 0 <= said["at"] <= now() + 86400:
        return False
    if not owner_signed(keys, statement, signature) \
            and not (devices and owner_signed(sorted(devices.values()), statement, signature)):
        return False
    return True


class RunFailed(door_providers.Stop):
    """A run that the door waited for ended badly. Its words are the door's own (run_word, the run's address), so
    they go in the record too, where a provider's answer never goes. `log` is what the failed steps printed, in
    GitHub's log (GitHub.error_log): it is the repository's text and not the door's words, so it goes in the caller's
    answer only and never in the record. None: the door read no log (the run did not end)."""

    def __init__(self, words, log=None):
        super().__init__(words)
        self.log = log


def run_word(value):
    "A name that GitHub gives for a run, a job or a step, as an answer prints it: 80 plain characters at most."
    return re.sub(r"[^\w .:/()-]", "?", str(value))[:80]


LOG_STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z ?")      # the time at the start of a log line
LOG_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b")
# A second guard after GitHub's own mask (it prints each registered secret of the repository as ***): a token, a user
# and a password in an address, the value after Bearer or Basic, and a private key, in a form that a script printed.
ERR_SECRET = re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"
                        r"|(?i:(?<=bearer )|(?<=basic ))[A-Za-z0-9._~+/=-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----.*")


def log_line(line, known=()):
    """One line of a job's log as the door gives it to the caller: each value of `known` and each token-shaped value
    as ***, a tab and every other space as a space, each control, format, bidi or invisible character as ?, no space
    at its end, and ERR_LINE characters at most. Both kinds are found on the line as the step printed it, and what
    overlaps or touches is one ***: ERR_SECRET knows a value by the word before it (Basic, Bearer, ://), so a value of
    `known` that took that word away first left the other one in clear."""
    hide = bytearray(len(line))
    for found in ERR_SECRET.finditer(line):
        hide[found.start():found.end()] = b"\1" * len(found.group())
    for value in known:
        at = line.find(value) if value else -1
        while at >= 0:
            hide[at:at + len(value)] = b"\1" * len(value)
            at = line.find(value, at + 1)
    said, end = [], 0
    for found in re.finditer(rb"\x01+", hide):
        said += [line[end:found.start()], "***"]
        end = found.end()
    line = "".join(said) + line[end:]
    line = "".join(" " if c == "\t" or unicodedata.category(c) == "Zs" else
                   "?" if unicodedata.category(c)[0] in "CZ" else c for c in line).rstrip()
    return line if len(line) <= ERR_LINE else line[:ERR_LINE] + "..."


def error_lines(text, started=None, known=()):
    """The lines of one job's log that say why its failed step failed, made clean (log_line): the last ERR_OUT lines
    that the step printed before its first error line, then its error lines, ERR_MARKED in all. [] when the log shows
    no error line. `started`: the start of the failed step in epoch seconds, or None; `known`: secret values that the
    door holds.

    A downloaded log names no step. Each step opens with `##[group]Run <its first line>`, and GitHub echoes the whole
    script up to `##[endgroup]`, with `shell:` and `env:`: those lines are no output, and an `echo "::error::..."` of
    the script stands there too, so only a line that starts with `##[error]` is an error line. GitHub gives a step's
    start to the second, and several steps share one second, so `started` only keeps out the error lines of a step
    before the failed one (a linter that marks errors and passes): those more than one second before it. A group that
    a script opens itself with a name that starts with "Run " and closes before the step fails reads as a step's
    header, so its lines are not given: the error line alone is, as no line was before."""
    out, held, marked, header, stamp = [], None, [], False, None
    for raw in text.lstrip("\ufeff").split("\n"):
        found = LOG_STAMP.match(raw)
        if found:
            stamp = found.group(1)          # a line with no time has the time of the line before it
        line = LOG_ANSI.sub("", raw[found.end():] if found else raw).rstrip("\r")
        if line.startswith("##[error]"):
            if started is not None and stamp is not None and not marked:
                try:
                    at = calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%S"))
                except ValueError:
                    at = None
                if at is not None and at < started - 1:
                    continue                # an error line of a step before the failed one
            if header:                      # no step's header holds an error line: it was the step's own group
                out, header = held, False
            marked.append(line)
            if len(marked) == ERR_MARKED:
                break
            continue
        if line.startswith("##[group]Run "):
            if marked:
                break                       # the next step
            header, held, out = True, [], []
            continue
        if line.startswith("##[endgroup]"):
            if header:
                header, held = False, None
            continue
        if line.startswith("##[group]") or not line.strip() or marked:
            continue
        (held if header else out).append(line)
    if not marked:
        return []
    return [log_line(x, known) for x in out[-ERR_OUT:] + marked]


def recorded_args(target, op, args):
    """The arguments of a call as the door's record hashes them (call_hash): all of them, but none of a search of the
    GitOps repository (find), whose words never go into the record: a person may search for a name, and the hash of a
    short name is found by trying names. Its decision's words name its folder."""
    if isinstance(target, str) and target.startswith("gitops:") and op == "find":
        return []
    return args


def call_hash(target, op, args, content=None):
    """The hash of one call, which the door gives with a refusal that the owner's yes lifts, and which his yes names:
    SHA-256 of the JSON of [target, action, arguments], as json.dumps writes it (", " between the items, and every
    character outside the printable ASCII ones as \\uXXXX), then the content's bytes. One changed byte is another
    hash. The owner's Mac computes the same hash from the server and the script that its card shows, and signs only
    when the two agree (DoorCall.hash in the app; test_door.CallHash holds the examples that both sides are tested
    with)."""
    return hashlib.sha256(json.dumps([target, op, args], sort_keys=True).encode() + (content or b"")).hexdigest()


def mode_form(access, statement):
    """(host, mode, at) of a mode statement by its form alone, or None: the checks of mode_statement without the
    signature. The refresh reads the form first, so that a statement that is not newer than the kept one costs no
    signature check."""
    fleet = access.get("fleet")
    if not fleet or not isinstance(statement, str):
        return None
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "host", "mode", "at"} or \
            vault.canonical(said) != statement:
        return None
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "door-mode" or said["fleet"] != fleet or \
            not isinstance(said["host"], str) or said["host"] not in (access.get("hosts") or {}) or \
            said["mode"] not in MODES or type(said["at"]) is not int or said["at"] > now() + 300:
        return None
    return said["host"], said["mode"], said["at"]


def mode_statement(access, statement, signature):
    """(host, mode, at) of the owner's signed mode of one server, or None (door-modes proposal, step 4: the card's
    second answer, Full access on <host>; and the server's own row, Auto or Full access). The statement is {v: 1,
    kind: "door-mode", fleet, host, mode, at} in its canonical form: of this fleet, a host of the access file, a mode
    of MODES, not from the future (mode_form), and signed by one of the owner keys of the access file, his Mac, with
    the central vault's own check. A phone's key signs no mode: the owner's decision 3, whether the phone sets one,
    is open. A mode has no age limit, as a yes has: it stands until a newer statement of the same host, or until the
    host of that name is another server, and the door takes none from before it first saw the server
    (settle_modes)."""
    keys = access.get("owner_keys")
    if not keys or not isinstance(signature, str):
        return None
    found = mode_form(access, statement)
    if found is None or not owner_signed(keys, statement, signature):
        return None
    return found


def mode_time(entry, field="at"):
    value = entry.get(field)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def mode_signed(entry):
    """{"after": time} of the last statement that the door took for a name, as its entry says it, or {}: the time of
    the statement that the entry holds, or the `after` that it carries. An ended entry of an older release has no
    `after`, and its time is that of the statement that it ended."""
    older = entry.get("mode") == "ended" and "after" not in entry
    signed = mode_time(entry) if "statement" in entry or older else mode_time(entry, "after")
    return {} if signed is None else {"after": signed}


def settle_modes(access, modes):
    """The kept modes against the access file of now; True when one changed. A statement names its host by name only
    and has no age limit, so the door keeps, for every host of the access file, the host key that the name stands for
    and when it first saw the name with that key: a host with no entry gets Auto with the time of now, and so does a
    name that stands for a server with another key, or that left the file and came back. A statement from before
    that time is never taken (mode_floor), so no old Full access reaches a new server: not one that the door has
    kept, and not one that the hub held back, or serves to a door that is new or lost its file. `after` is the time
    of the last statement that the door took for the name, which the same statement and every older one never pass.
    A name that left the file keeps only its times ("ended"), and what is no entry is dropped, so the file holds one
    entry for each name that the access file ever had. An entry that the code before this wrote has no key: the door
    cannot know which server it was signed for, and binds it to the key that the host has now, with its time."""
    hosts, changed, t = access.get("hosts") or {}, False, round(now())
    for name, entry in list(modes.items()):
        if not isinstance(entry, dict):
            del modes[name]
        elif name not in hosts and entry.get("mode") != "ended":
            modes[name] = dict({"mode": "ended", "at": mode_time(entry)}, **mode_signed(entry))
        else:
            continue
        changed = True
    for name, host in hosts.items():
        key, entry = host.get("host_key"), modes.get(name)
        if entry is None:
            modes[name] = {"mode": "auto", "at": t, "host_key": key}
        elif entry.get("mode") == "ended" or entry.get("host_key", key) != key:
            modes[name] = dict({"mode": "auto", "at": t, "host_key": key}, **mode_signed(entry))
        elif "host_key" not in entry:
            modes[name] = dict(entry, host_key=key)
        else:
            continue
        changed = True
    return changed


def mode_floor(entry):
    """The time that a statement is newer than, to take the place of this entry: the time of the statement that the
    entry holds, so that only a newer one changes it; or, for an entry that the door made when it first saw the server,
    that time less MODE_SKEW, by which the clock of the owner's Mac may be behind the door's; and never the time of
    the last statement that the door took for the name before (settle_modes)."""
    at, after = mode_time(entry), mode_time(entry, "after")
    floor = -1 if at is None else at if "statement" in entry else at - MODE_SKEW
    return floor if after is None else max(floor, after)


def in_window(spans, t):
    minute = t.hour * 60 + t.minute
    for start, end in spans:
        a, b = (int(x[:2]) * 60 + int(x[3:]) for x in (start, end))
        if (a <= minute < b) if a <= b else (minute >= a or minute < b):
            return True
    return False


def window_refusal(access, host, window, t=None):
    """The reason a write of this window class is refused on this host now, or None."""
    if not window:
        return None
    t = t or datetime.datetime.now(datetime.timezone.utc)
    for w in access.get("windows") or []:
        if window not in (w.get("forms") or []) or (w.get("hosts") and host not in w["hosts"]):
            continue
        if w.get("deny") and in_window(w["deny"], t):
            return f"a {window} on {host} is not allowed now, inside a window of the owner's policy " \
                   f"({', '.join('-'.join(s) for s in w['deny'])} UTC)"
        if w.get("only") and not in_window(w["only"], t):
            return f"a {window} on {host} runs only inside its window ({', '.join('-'.join(s) for s in w['only'])} " \
                   f"UTC)"
    return None


# ---------------------------------------------------------------- the store of a key for a cluster (POST /store)
#
# Before the hub asks the owner for a key that goes into a cluster's secret store, it asks the door what that store
# is: the Vault area's design of 22 November 2026, "The door's stage B", section 3, piece D1. The agent names the file
# of the store's manifest in its GitOps repository. The door checks the body's form and the agent's GitOps target
# first, so a name that no target gives makes it read nothing of GitHub. Then it reads that one file at the head of
# the target's branch, with its own readers of a manifest, and answers two fixed words and two lower-case UUIDs, or
# one word of STORE_ERRORS. No text of the manifest goes into an answer, so no text of the repository reaches an
# address that the owner's Mac calls, or a card.

# The forms of the body and of the answer are the owner's Mac's own (app/Sources/FleetCore/StoreKeys.swift:
# StoreForm.agent, .repo, .path, .kubernetes, .kinds, .provider, .regions, and StoreUUID.valid), so that the hub, the
# Mac and the door take the same fields. A test reads that file and holds the two sides equal.
STORE_FIELDS = ("agent", "repo", "path", "store_kind", "store", "namespace")
STORE_KINDS = ("ClusterSecretStore", "SecretStore")                     # StoreForm.kinds
STORE_PROVIDER = "bitwardensecretsmanager"      # StoreForm.provider: the operator's own name of the provider, too
STORE_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")                     # StoreForm.agent
STORE_PATH = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.(?:yaml|yml|json)")    # StoreForm.path,
STORE_PATH_MOST = 200       # with no ".." in it and this many characters at most
KUBE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")         # StoreForm.kubernetes: a store, a namespace
STORE_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")     # StoreUUID.valid
STORE_ERRORS = ("no_target", "no_file", "not_one", "rendered", "other_provider", "not_own_address", "no_namespace")
# Bitwarden's own two clouds, (apiURL, identityURL) by the region (StoreForm.regions)
BITWARDEN = {"us": ("https://api.bitwarden.com", "https://identity.bitwarden.com"),
             "eu": ("https://api.bitwarden.eu", "https://identity.bitwarden.eu")}
FOLDER_MARKS = ("Chart.yaml",) + door_render.KUSTOMIZATIONS     # a folder whose files Helm or Kustomize make objects of
GITHUB_LISTED = 1000        # entries of one folder that GitHub's contents API lists, at most
# YAML's null, which the block reader gives as its text, and JSON's. A quoted "null" (and a JSON text "null") reads as
# null too: a cluster refuses a store with a text in the place of its conditions, so it makes no store that serves more.
YAML_NULL = (None, "null", "Null", "NULL", "~")


def github_id(value):
    "Whether a value of GitHub's JSON is an id of GitHub: a whole number from 1, and no boolean."
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 2 ** 53


def reach_form(data):
    """The two fields of a POST /github/repo-reach body, or Refused: repo_id, the id of the repository that the hub asks
    about, and known: for each App that the hub expects the door to read (its id, as a string), the ids of 1 to
    REACH_KNOWN_MOST other private repositories that the hub knows that App reaches. Each one that both readings find
    is the control that the reads cover that App's installations."""
    if set(data) != {"repo_id", "known"}:
        raise Refused("the body is {repo_id, known}, and nothing else")
    repo_id, known = data["repo_id"], data["known"]
    if not github_id(repo_id):
        raise Refused("repo_id is the repository's id of GitHub, a whole number")
    if not isinstance(known, dict) or not 1 <= len(known) <= REACH_APPS_MOST:
        raise Refused(f"known is an object of 1 to {REACH_APPS_MOST} Apps, by their ids")
    for app_id, ids in known.items():
        if not re.fullmatch(r"[1-9][0-9]{0,11}", app_id):
            raise Refused("each key of known is an App's id")
        if not isinstance(ids, list) or not 1 <= len(ids) <= REACH_KNOWN_MOST or \
                not all(github_id(k) for k in ids) or len(set(ids)) != len(ids) or repo_id in ids:
            raise Refused(f"each App of known has a list of 1 to {REACH_KNOWN_MOST} ids of other repositories, each "
                          f"one once")
    return repo_id, known


def store_form(data):
    """The six fields of a POST /store body, each in its form, or Refused. The hub checks the same form before it
    asks, so this refusal is a fault of the hub's, and no word of STORE_ERRORS."""
    if set(data) != set(STORE_FIELDS):
        raise Refused("the body is {agent, repo, path, store_kind, store, namespace}, and nothing else")
    agent, repo, path, kind, store, namespace = (data[k] for k in STORE_FIELDS)
    # door_targets.REPO is StoreForm.repo
    for field, value, pattern in (("agent", agent, STORE_AGENT), ("repo", repo, door_targets.REPO),
                                  ("path", path, STORE_PATH), ("store", store, KUBE_NAME),
                                  ("namespace", namespace, KUBE_NAME)):
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise Refused(f"{field} is not in its form")
    if len(path) > STORE_PATH_MOST or ".." in path:
        raise Refused(f"path is a file of the repository: at most {STORE_PATH_MOST} characters, with no ..")
    if kind not in STORE_KINDS:
        raise Refused("store_kind is ClusterSecretStore or SecretStore")
    return agent, repo, path, kind, store, namespace


# The operator's own versions of a store: only these answer. The door counts an object of each version of the group
# (external-secrets.io/<any>): a cluster whose operator serves another one (v1alpha1) applies it too, as the same
# object, so a decoy of that version beside the store is not_one and names no project. An apiVersion with no version
# ("external-secrets.io") makes no object of the cluster.
STORE_VERSIONS = ("external-secrets.io/v1", "external-secrets.io/v1beta1")
STORE_ANY_VERSION = "external-secrets.io/"      # the start of each apiVersion that is counted
STORE_FOLDERS_MOST = 16     # folders above a store's file: each one is a listing of GitHub for each ask


def no_number(word):
    raise ValueError(f"{word} is no number of JSON")


def finite(text):
    "A number of JSON with a fraction or an exponent, or ValueError for one that is no finite float (1e999)."
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError(f"{text} is no finite number")
    return value


def bounded(text):
    "An integer of JSON that a cluster's reader takes (64 bits), or ValueError (a number of 400 digits)."
    value = int(text)
    if not -2 ** 63 <= value < 2 ** 64:
        raise ValueError(f"{text[:20]}... is no integer that a cluster's JSON reader takes")
    return value


def store_text(value):
    """A value of a store's manifest as the text that a cluster reads, or None: a value that is no text, and a plain
    value of YAML (door_targets.Plain) that YAML reads as no text (a store named on, yes, null or 123 with no quotes is
    a bool, a null or a number for go-yaml, so the cluster makes no such store)."""
    if not isinstance(value, str) or isinstance(value, door_targets.Plain) and door_targets.yaml_other(value):
        return None
    return value


def store_docs(path, data):
    """The documents of a store's file as the door's own readers of a manifest read them, or None for a file that
    none of them reads: a YAML file that is not block style (door_targets.unread: no anchor, alias, merge key, tag,
    flow mapping or template), one whose stream a cluster's readers do not all split alike (door_render.split_docs),
    one document that the block reader reads as more than one, a key twice in one mapping (YAML's readers differ on
    which value counts), a form that the block reader reads in another way than YAML (block_tree's strict), and a
    JSON file that is not JSON with each key once. The block reader reads one document at a time, because it reads
    no document mark: two documents of one text would come back as one mapping."""
    if path.endswith(".json"):      # not through manifest_text: its block lines of a deep file take gigabytes
        try:
            return [json.loads(data.decode("utf-8"), object_pairs_hook=door_targets.no_key_twice,
                               parse_constant=no_number, parse_float=finite,     # a cluster's JSON reader takes no NaN
                               parse_int=bounded)]
        except (ValueError, RecursionError):
            return None
    text, why = door_targets.manifest_text(path, data)
    if why:
        return None
    try:
        docs = [door_targets.block_tree(part, strict=True) for part in door_render.split_docs(text)]
    except (door_render.Failed, RecursionError, ValueError):
        return None
    return [doc[0] for doc in docs] if all(len(doc) == 1 for doc in docs) else None


def store_items(value):
    """A list of a store's manifest as a list, or None: a list as it is (each text that YAML reads as no text as None,
    store_text), and a flow sequence of plain or quoted values on one line ([a, "b"]), which the block reader gives as
    one Plain text, as its values. A quoted text, of YAML or of JSON, in the place of a list is none: a cluster refuses
    a store with a text there, so the door names no project for it."""
    if isinstance(value, list):
        return [store_text(x) if isinstance(x, str) else x for x in value]
    if not isinstance(value, door_targets.Plain) or not door_targets.FLOW_LIST.fullmatch(value):
        return None
    items = [m.group() for m in re.finditer(door_targets.FLOW_ONE, value[1:-1])]
    return [x[1:-1] if len(x) >= 2 and x[0] == x[-1] and x[0] in "\"'" else
            None if door_targets.yaml_other(x) else x for x in items]


def store_answer(docs, kind, store, namespace):
    """The door's answer for one store in the documents of its file: {provider, region, organization, project}, or
    {error: <word>}. Only an object of the operator's own group (external-secrets.io) of that kind and name is the
    store. A namespace is served when a condition of a ClusterSecretStore names it in its namespaces, or when it has
    none (the operator's own rule); a SecretStore serves only the namespace of its manifest. A condition by labels or
    by a pattern is no answer that the door can read, so only its namespaces count. A document with an items key
    is rendered: kubectl and Argo CD apply any such document as a list of its items, whatever its kind, and an item
    with no kind takes the list's kind."""
    if any(isinstance(doc, dict) and any(str(key).lower() == "items" for key in doc) for doc in docs):
        return {"error": "rendered"}
    found = [o for o in door_targets.objects_in(docs) if o["kind"] == kind
             and o["apiVersion"].startswith(STORE_ANY_VERSION)
             and isinstance(o.get("metadata"), dict) and store_text(o["metadata"].get("name")) is not None
             and o["metadata"]["name"].strip() == store]      # stripped: a form that keeps spaces is counted too
    # and the answer is for the name as it is: a name with a space at an end is no name of the cluster
    if len(found) != 1 or found[0]["metadata"]["name"] != store or found[0]["apiVersion"] not in STORE_VERSIONS:
        return {"error": "not_one"}
    spec = found[0].get("spec") if isinstance(found[0].get("spec"), dict) else {}
    provider = spec.get("provider")
    # the operator takes one provider in a store: one more beside Bitwarden is a store that Founderizer does not know
    bitwarden = provider.get(STORE_PROVIDER) if isinstance(provider, dict) and len(provider) == 1 else None
    if not isinstance(bitwarden, dict):
        return {"error": "other_provider"}
    organization, project = bitwarden.get("organizationID"), bitwarden.get("projectID")
    if not all(isinstance(v, str) and STORE_UUID.fullmatch(v) for v in (organization, project)):
        return {"error": "other_provider"}
    pair = (bitwarden.get("apiURL"), bitwarden.get("identityURL"))
    region = next((name for name, own in BITWARDEN.items() if pair == own), None)
    if region is None:
        return {"error": "not_own_address"}
    if kind == "SecretStore":
        served = store_text(found[0]["metadata"].get("namespace")) == namespace
    elif spec.get("conditions") is None or isinstance(spec["conditions"], door_targets.Plain) and \
            spec["conditions"] in YAML_NULL:      # a quoted "null" is a text, which a cluster takes in no list's place
        served = True
    else:
        conditions = store_items(spec["conditions"])
        served = conditions == [] or any(isinstance(c, dict) and namespace in (store_items(c.get("namespaces")) or [])
                                         for c in conditions or [])
    if not served:
        return {"error": "no_namespace"}
    return {"provider": STORE_PROVIDER, "region": region, "organization": organization, "project": project}


# ---------------------------------------------------------------- the record

def _record_line(raw):
    """One valid numbered entry from record.jsonl, or None for a blank or broken line."""
    try:
        e = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if isinstance(e, dict) and type(e.get("n")) is int and e["n"] > 0:
        return e
    return None


def _record_line_at(f, pos, limit):
    """First valid entry starting in [pos, limit) of an open binary record file: (line_start_offset, n) or
    (limit, None). When pos > 0, skips the partial line containing pos so the returned offset is always a line start."""
    f.seek(pos)
    if pos > 0:
        f.readline()
    while True:
        off = f.tell()
        if off >= limit:
            return limit, None
        raw = f.readline()
        if not raw:
            return limit, None
        e = _record_line(raw)
        if e is not None:
            return off, e["n"]


class Record:
    """One numbered line for each call, never a value, a token or the content. The hub reads it after a number."""

    def __init__(self, path=RECORD_FILE):
        self.path, self.lock = path, threading.Lock()
        self.last = self._read_last()

    def _read_last(self):
        """Read the highest sequence number from the tail of record.jsonl without scanning the whole file."""
        with contextlib.suppress(OSError):
            with open(P(self.path), "rb") as f:
                f.seek(0, os.SEEK_END)
                pos = f.tell()
                carry = b""
                while pos > 0:
                    start = max(0, pos - RECORD_CHUNK)
                    f.seek(start)
                    buf = f.read(pos - start) + carry
                    pos = start
                    lines = buf.split(b"\n")
                    carry = lines.pop(0) if pos > 0 else b""
                    for raw in reversed(lines):
                        if raw:
                            e = _record_line(raw)
                            if e is not None:
                                return max(0, e["n"])
        return 0

    def add(self, **entry):
        # A field can hold a caller's own words (the target and the action of a call that the door refuses), as long
        # as a request's body: each field is one short text or a number
        entry = {k: v if v is None or isinstance(v, (int, float)) else str(v)[:RECORD_TEXT] for k, v in entry.items()}
        with self.lock:
            self.last += 1
            entry = dict(entry, n=self.last, ts=round(now(), 3))
            os.makedirs(os.path.dirname(P(self.path)), mode=0o700, exist_ok=True)
            with open(P(self.path), "ab+") as f:
                # a line that a full disk broke off ends first: it takes no whole line with it
                torn = f.seek(0, os.SEEK_END) and f.seek(-1, os.SEEK_END) is not None and f.read(1) != b"\n"
                f.write(b"\n" * torn + json.dumps(entry, sort_keys=True).encode() + b"\n")
                f.flush()
                os.fsync(f.fileno())
            return self.last

    def after(self, n, limit=RECORD_PAGE):
        if limit <= 0:
            return []
        out = []
        with contextlib.suppress(OSError):
            with open(P(self.path), "rb") as f:
                size = os.fstat(f.fileno()).st_size
                lo = 0
                if n > 0 and size > RECORD_CHUNK:
                    hi = size
                    while hi - lo > RECORD_CHUNK:
                        mid = (lo + hi) // 2
                        off, mid_n = _record_line_at(f, mid, hi)
                        if mid_n is None or mid_n > n:
                            hi = mid
                        else:
                            if off <= lo or off >= hi:
                                break
                            lo = off
                f.seek(lo)
                for raw in f:
                    e = _record_line(raw)
                    if e is not None and e["n"] > n:
                        out.append(e)
                        if len(out) >= limit:
                            break
        return out


# ---------------------------------------------------------------- the door

class Door:
    """The door's state in one process. call(), run() and the order of calls; the HTTP handler only parses."""

    def __init__(self, conf=None, http=None, ssh=None, clock=None, raw=None, box=None):
        self.conf = conf if conf is not None else read_json(CONF_FILE, {})
        self.http = http or door_providers.http
        self.raw = raw or http_raw      # a GET of bytes: the tarball of a GitOps repository
        self.box = box                  # the render box of a test; the door's own is its socket (box_call)
        self.ssh = ssh or self.ssh_call
        self.clock = clock or (lambda: datetime.datetime.now(datetime.timezone.utc))
        self.record = Record()
        self.lock = threading.Lock()
        self.names_lock = threading.Lock()      # one thread at a time brings the record of first names up to date
        self.host_locks, self.business_locks, self.repo_locks, self.tunnel_locks = {}, {}, {}, {}
        self.off_on_lost = None                 # when this process last said that it cannot read off-on.json
        self.off_on_late = {}                   # target -> a newer note than the disk's: a full disk took no write
        self.key_locks, self.key_failures = {}, {}      # one call of an account makes its work key; what failed last
        self.widget_lock = threading.Lock()     # one turnstile-new at a time in the whole door
        self.access_cache = (None, None)
        self.manage_peers = False         # the service enables this before it accepts a call
        # The last round's peers, the OS users of its boxes, its access file, and the time.monotonic() that ends them
        self.peer_read = kept_peers()
        self.peer_view = (None, None, None, None)       # access()'s last answer, after what it was made of
        self.peer_policy = read_json(STATE + "/peer-policy.json", {})
        self.yes_read_next = 0.0        # the time.monotonic() from which a call may ask the hub again (yes_read)
        self.asked, self.asked_kept = 0, 0      # the askings of the hub's signed statements (fetch_approvals)
        self.aws_sessions = {}          # each AWS role's session of an hour, in memory only (door_providers.aws_session)
        self.head_kept = None           # the last tree and tarball of a GitOps head that list and find read (at_head)

    # ---- the files
    def access(self):
        return self.access_pair()[1]

    def access_pair(self):
        """(the owner's file, the door's working view made from that same reading of it)."""
        base = self.configured_access()
        if not self.manage_peers:
            return base, base
        # A new policy of the hub, a new access file and a restart take the last round's reading, so no business agent
        # waits for the next round to be known. With no reading, or an old one, each waits.
        read, policy = self.peer_read if time.monotonic() < self.peer_read[3] else NO_PEERS, self.peer_policy
        *made_of, view = self.peer_view
        if not all(a is b for a, b in zip(made_of, (base, policy, read))):
            view = peer_access(base, *read[:2], policy, read[2] == base)
            self.peer_view = (base, policy, read, view)
        return base, view

    def configured_access(self):
        try:
            st = os.stat(P(ACCESS_FILE))
        except OSError:
            return {"v": 1, "agents": {}, "hosts": {}}
        # A new owner or a new mode of the file moves no mtime, and a read that failed before it must not stay: the
        # door reads the file again when any of these four changes.
        mark = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if self.access_cache[0] != mark:
            try:
                with open(P(ACCESS_FILE), encoding="utf-8") as f:
                    data = json.load(f)
            except OSError:         # not kept: the next call reads the file again
                return {"v": 1, "agents": {}, "hosts": {}}
            except ValueError:
                data = None
            # A file from before the rule of own_servers can hold the hub's server or the door's own at fix. The door
            # reads such a host as rule-only, so that a new release leaves no door that names nobody, and `door.py
            # access` refuses the next file that says fix there.
            hosts = data.get("hosts") if isinstance(data, dict) else None
            own = own_servers(data) if isinstance(hosts, dict) else {}
            for h in hosts.values() if own else []:
                if isinstance(h, dict) and h.get("mode") == "fix" and own_server(own, h):
                    h["mode"] = "rule-only"
            try:
                self.access_cache = (mark, validate_access(data))
            except ValueError:
                self.access_cache = (mark, {"v": 1, "agents": {}, "hosts": {}})     # a broken file names nobody
            else:
                self.keep_modes(data)       # the first read of a new file: a mode of a host that left it ends
                with contextlib.suppress(OSError, ValueError):  # and its new references get their first names
                    self.keep_names(data)
        return self.access_cache[1]

    def keep_modes(self, access):
        """settle_modes on the door's file of modes, at the first read of an access file that changed."""
        with contextlib.suppress(OSError), self.lock:
            modes = read_json(MODES_FILE, {})
            if isinstance(modes, dict) and settle_modes(access, modes):
                write_json(MODES_FILE, modes)

    def keep_names(self, access, ref=None, value=None, target=None, entries=None):
        """The door's record of the names of its keys (kept_names), with this access file in it, as it is on the disk
        now; or None for a record that the door cannot read. An OSError or AEAD ValueError propagates so unmarked
        secrets are never deleted on a broken secrets.key."""
        with self.names_lock:
            held = kept_names()
            if held is None:
                return None
            names, marks = held["names"], held["marks"]
            before = len(names), len(marks)
            batch = list(entries or ())
            if ref is not None:
                batch.append((ref, value, target))
            for b_ref, _b_val, b_target in batch:
                if b_ref is not None and b_target is not None and b_ref.lower() not in names \
                        and len(names) < NAMES_ENTRIES_CAP:
                    names[b_ref.lower()] = b_target[:NAME_KEPT]
            for key, name in sorted(first_names(access).items()):
                if key not in names and len(names) < NAMES_ENTRIES_CAP:
                    names[key] = name
            found = []
            for b_ref, b_val, _b_target in batch:
                if b_ref is not None and b_val is not None and of_marked(names.get(b_ref.lower())):
                    found.append((names[b_ref.lower()], b_val))
            for key, name in names.items():
                if of_marked(name) and os.path.exists(value_file(key)):
                    with contextlib.suppress(FileNotFoundError, UnicodeDecodeError):
                        found.append((name, held_value(key)))
            for name, text in found:
                mark = mark_for(name, text)
                if mark not in marks and len(marks) < NAMES_ENTRIES_CAP:
                    marks[mark] = name
            if (len(names), len(marks)) != before:
                write_json(NAMES_FILE, held, sync=True)
            return held

    def modes_said(self):
        """{host: {mode, at[, kept, why]}}: the mode that the door keeps for each host of its access file now, auto or
        full, and the time of the owner's statement that set it (null for a host at Auto with no statement). The hub
        reads it with the record and shows it to the owner beside the statement that it carries, so that a statement
        that the door did not take (another key signed it, or its time is not newer than the door's own) shows as not
        taken. Full access is said only while full_access says it for an agent that holds the host at Fix: a host
        at rule-only, on the never list or with no such agent is at Auto in this word, whatever statement the door
        keeps for it. Then `kept` is "full" and `why` is the reason (full_refusal): one word of MODE_WHY, and never a
        value. A host whose entry the door set back to Auto because the access file changed it (settle_modes: a new
        host key, or a name that left the file and came back) has `why` "reset", and `at` stays null: the time of the
        reset is in door:self modes. It is a reading: nothing of the door's reads it back."""
        access = self.access()
        hosts = access.get("hosts") or {}
        modes = read_json(MODES_FILE, {})
        out = {}
        for name in sorted(hosts)[:500]:
            entry = modes.get(name) if isinstance(modes, dict) else None
            if not isinstance(entry, dict) or entry.get("mode") not in MODES:
                continue
            word = self.mode_word(access, name, entry)
            out[name] = {k: word[k] for k in ("mode", "at", "kept", "why") if k in word and ("why" in word or
                                                                                    k in ("mode", "at"))}
        return out

    def mode_word(self, access, name, entry):
        """{mode, at, kept[, why]} of one host's kept entry (modes_said and door:self modes): the mode that the door
        honours, the time of its statement, the mode that the entry keeps, and the reason when the two differ or the
        door reset the entry (MODE_WHY)."""
        at = mode_time(entry) if "statement" in entry else None
        # Full access is said when full_access itself says it for an agent: the same check, so the two agree
        holders = [a for a, me in (access.get("agents") or {}).items()
                   if isinstance(me, dict) and (me.get("servers") or {}).get(name) == "fix"]
        if entry["mode"] == "full":
            why = [self.full_refusal(access, name, a, entry) for a in holders] or ["no-holder"]
            if None not in why:
                host = (access.get("hosts") or {}).get(name) or {}
                first = why[0] if host.get("mode") != "fix" or len(set(why)) == 1 else \
                    next(w for w in why if w != "holder-not-fix")
                return {"mode": "auto", "at": None, "kept": "full", "why": first}
            return {"mode": "full", "at": at, "kept": "full"}
        if "statement" not in entry and "after" in entry:
            return {"mode": "auto", "at": None, "kept": "auto", "why": "reset"}
        return {"mode": "auto", "at": at, "kept": "auto"}

    def modes_kept(self):
        """door:self modes: one line for each host of the access file, values-free: its name, the mode that the door
        honours, the mode that it keeps, whether the entry holds a statement and its time, the time of the entry's
        reset or first sight, whether its host key is the one of the access file, and the reason (MODE_WHY). No
        statement, signature or key is printed: only words, times and yes or no."""
        access = self.access()
        hosts = access.get("hosts") or {}
        modes = read_json(MODES_FILE, {})
        modes = modes if isinstance(modes, dict) else {}
        lines = [f"owner keys in the access file: {len(access.get('owner_keys') or [])}",
                 "host mode kept statement statement_at entry_at after host_key why"]
        for name in sorted(hosts)[:500]:
            entry = modes.get(name)
            if not isinstance(entry, dict) or entry.get("mode") not in MODES:
                lines.append(f"{name} auto none no - - - - no-entry")
                continue
            word = self.mode_word(access, name, entry)

            def t(v):
                return "-" if v is None else datetime.datetime.fromtimestamp(v, datetime.timezone.utc) \
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
            statement = "statement" in entry
            key = "same" if entry.get("host_key") == (hosts.get(name) or {}).get("host_key") else "other"
            lines.append(f"{name} {word['mode']} {entry['mode']} {'yes' if statement else 'no'} "
                         f"{t(mode_time(entry)) if statement else '-'} {'-' if statement else t(mode_time(entry))} "
                         f"{t(mode_time(entry, 'after'))} {key} {word.get('why', '-')}")
        return "\n".join(lines) + "\n"

    def caller(self, address):
        """The agent at this address, or None: Tailscale proves the address, and the access file names it."""
        for name, a in (self.access().get("agents") or {}).items():
            if a.get("address") == address:
                return name
        return None

    def secret_with_target(self, ref):
        """(value, target, app) of a value that the vault sealed to the door (read_secret_record)."""
        if not isinstance(ref, str) or not REF.fullmatch(ref):
            raise Refused("this account names no secret of the door")
        try:
            value, bound, app = read_secret_record(value_file(ref))
        except (OSError, ValueError):
            raise Refused(f"the door does not hold {ref} yet: the owner grants it to the door") from None
        return value.strip(), bound, app

    def secret(self, ref, target=None):
        """A value that the vault sealed to the door, opened by the vault sweep; never passed on."""
        value, bound, _app = self.secret_with_target(ref)
        if target is not None and bound is not None and bound != target:
            raise Refused(f"the central vault sealed {ref} for {bound}, not {target}")
        return value

    def setting(self, access, value):
        """The value of an app's new setting (new-projects plan N4), as bytes for the host's stdin: 32 random bytes in
        base64, or the key that the owner saved for the door as app:<app>:<NAME>, and never a provider's or database's
        key; or the secret of a Turnstile widget (widget_setting).

        The name in the door's file is the hub's word, so it is not enough: the key goes to the host only when any
        central-vault target bound into its sealed envelope matches, under the first name of its reference, and never
        when its value is a key that the door held for a provider or a database (keep_names)."""
        if value[0] == "widget":
            return self.widget_setting(access, *value[1:])
        source, name = value
        if source == "random":
            return base64.b64encode(secrets.token_bytes(32))
        credentials = access.get("credentials") or {}
        ref = (credentials.get(name) or {}).get("secret")
        if not ref:
            raise Refused(f"the door holds no key as {name}")
        if any(isinstance(c, dict) and same_ref(c.get("secret"), ref) for k, c in credentials.items() if k != name):
            raise Refused(f"{name} names a key that the door uses for something else: it goes in no app")
        given, bound_target, app = self.secret_with_target(ref)
        if bound_target is not None and bound_target != name:
            raise Refused(f"{name} holds a key that the central vault sealed for {bound_target}: it goes in no app")
        if app is None:
            raise Refused(f"{name} holds a key that the door kept from before the central vault signed what kind of "
                          f"key each one is, and the door asked the hub for a new copy of it: send the same call "
                          f"again in a few minutes")
        if not app:
            raise Refused(f"{name} holds a login, or a key that the central vault keeps as a database's or a "
                          f"provider's: it goes in no app")
        if given.startswith("pem:") and source != "review-key":
            raise Refused(f"{name} names the key of a GitHub App: it goes in no app")
        try:
            held = self.keep_names(access)
        except (OSError, ValueError) as e:
            raise Refused(f"the door could not write its record of the first names of its keys "
                          f"({e.__class__.__name__}), so it gives no saved key to an app now: send the same call "
                          f"again") from None
        if held is None:
            raise Refused(f"the door's record of the first names of its keys, {NAMES_FILE}, cannot be read, so it "
                          f"gives no saved key to an app: the owner puts an earlier copy of that file back on the "
                          f"door's server, or removes it, after the owner checked the hub and replaced at its provider "
                          f"each provider key that the door held, because the record then forgets what came after")
        if max(len(held["names"]), len(held["marks"])) >= NAMES_ENTRIES_CAP:
            # a full record takes no new name and no new mark, so a provider's key that came after it has none
            raise Refused(f"the door's record of the first names of its keys, {NAMES_FILE}, holds "
                          f"{NAMES_ENTRIES_CAP} entries and takes no more, so it gives no saved key to an app: tell "
                          f"the owner")
        first = held["names"].get(ref.lower())
        if first != name:
            raise Refused(f"{name} names a key that the door knew first as {first or 'several settings'}, and a key "
                          f"goes to an app only under its first name: tell the owner, who ends the door's hold of that "
                          f"key (grant_access with agent door and no level), removes it in Secrets, and saves it again "
                          f"on the next key card of {name}")
        try:
            known = held["marks"].get(door_providers.key_mark(given)) or held["marks"].get(keyed_mark(given))
        except OSError as e:
            raise Refused(f"the door could not read its secrets key ({e.__class__.__name__}), so it gives no saved "
                          f"key to an app now") from None
        if known:
            whose = "database's" if str(known).startswith("db:") else "provider's"
            raise Refused(f"{name} holds the value of a key that the door knows as {known}: a {whose} key goes in "
                          f"no app, so tell the owner, who makes another key for {name}")
        if source == "review-key":      # review-poster-key: one PEM, as the app saves an App key or as the file is
            pem = review_pem(given)
            if pem is None:
                raise Refused(f"{name} does not hold the private key of a GitHub App, a .pem file: it goes to no "
                              f"review poster")
            # The marks know the door's own App key by the text that the door holds, "pem:" and base64. The same key
            # saved as its .pem text has another mark, so each key of an App of the door's is compared as the one
            # PEM that review_pem makes of it (T-14401, F4).
            for own, c in sorted(credentials.items()):
                held_ref = c.get("secret") if isinstance(c, dict) else None
                if not own.lower().startswith("github:") or not isinstance(held_ref, str) or \
                        not REF.fullmatch(held_ref) or not os.path.exists(value_file(held_ref)):
                    continue        # no App of the door's, or a key that the door does not hold: no value to compare
                try:
                    theirs = read_secret_record(value_file(held_ref))[0]
                except (OSError, ValueError):
                    raise Refused(f"the door cannot read its own key of {own}, so it cannot tell that {name} is "
                                  f"another key: it goes to no review poster now") from None
                if hmac.compare_digest(review_pem(theirs) or b"", pem):
                    raise Refused(f"{name} holds the key of the door's own GitHub App, {own}: it goes to no review "
                                  f"poster, so tell the owner, who saves the review App's own key as {name}")
            return pem
        return given.encode()

    def runner_input(self, access, value):
        """What runner-new sends on the host's stdin (new-projects plan N6): a registration token and a remove token
        of the repository that the door made, from a token of the door's own for that one call, the repository's
        address, the runner's name, and the runner's latest release with the SHA-256 that GitHub publishes for it."""
        _, full, name = value
        owner = full.split("/")[0]
        conf = dict(github_app(access, owner) or {}, owner=owner)
        if not conf.get("app_id") or not conf.get("secret"):
            raise Refused(f"the door has no App of {owner}")
        ctx = {"credentials": conf, "http": self.http, "secret": self.secret}
        _, token = door_providers.one_call(conf, ctx, full, door_providers.RUNNER_TOKENS)
        got = {}
        for kind in ("registration", "remove"):
            status, answer = door_providers.gh(ctx, token, "POST", f"/repos/{full}/actions/runners/{kind}-token")
            if status != 201 or not isinstance(answer, dict) or not isinstance(answer.get("token"), str):
                raise door_providers.Stop(f"GitHub gave no {kind} token of {full} ({status})")
            got[kind] = answer["token"]
        status, release = self.http("GET", door_providers.RUNNER_RELEASE, {"Accept": "application/vnd.github+json"},
                                    None)
        if status != 200 or not isinstance(release, dict):
            raise door_providers.Stop(f"GitHub gave no release of the runner ({status})")
        version, sums = door_providers.runner_release(release)
        return json.dumps({"token": got["registration"], "remove": got["remove"], "url": f"https://github.com/{full}",
                           "name": name, "version": version, "sha256": sums}).encode()

    def minted(self, key_id):
        return key_id in read_json(MINTED_FILE, {})

    def minted_record(self, key_id):
        """The door's record of a key that it minted (keep_minted), or None."""
        record = read_json(MINTED_FILE, {}).get(key_id)
        return record if isinstance(record, dict) else None

    def keep_made(self, target, key):
        """A thing that a write through the door made, by its provider account: a later delete of it may run as an
        agent's own call (door_providers.made_keys)."""
        with self.lock:
            made = read_json(MADE_FILE, {})
            made.setdefault(target, {})[key] = round(now())
            write_json(MADE_FILE, made)

    def repo_record(self, kind, full, **fields):
        """The door's record of the repositories that it made (new-projects plan N3): "pending" before a repo-new
        is sent, "made" by the repository's id once GitHub answers, "deleted" after a repo-delete. With no fields, a
        "pending" or "made" asks for that entry, or None."""
        key = full.lower()
        with self.lock:
            held = read_json(REPOS_FILE, {"pending": {}, "made": {}})
            if not fields and kind in ("pending", "made"):
                return (held.get(kind) or {}).get(key)
            if kind == "pending":
                held.setdefault("pending", {})[key] = dict(fields, at=round(now()))
            elif kind == "made":
                held.setdefault("made", {})[key] = dict(fields, repo=full, at=round(now()))
                held.setdefault("pending", {}).pop(key, None)
            elif kind == "deleted":
                held.setdefault("made", {}).pop(key, None)
            write_json(REPOS_FILE, held)
        return None

    def made(self, target, key):
        """True when the door's own record shows that an agent made this through the door: a key that it minted, or a
        thing that a write made."""
        if key.startswith("key:"):
            return self.minted(key[4:])
        return key in (read_json(MADE_FILE, {}).get(target) or {})

    def aws_token(self):
        """The JWT-SVID of the door's own bot, which tbot renews; the door trades it at STS for a role's session."""
        try:
            with open(P(AWS_TOKEN_FILE), encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = ""
        if not token:
            raise door_providers.Stop(f"the door's bot has written no AWS token in {AWS_TOKEN_FILE}")
        return token

    def approved(self, access, sha):
        """The owner's signed yes to this exact call, now used, or None: each yes lets its one call through once."""
        with self.lock:
            entry = read_json(APPROVALS_FILE, {}).get(sha)
            if not isinstance(entry, dict) or approval(access, entry.get("statement"), entry.get("signature"),
                                                       read_json(DEVICES_FILE, {})) is None:
                return None
            used = read_json(APPROVED_FILE, {})
            key = hashlib.sha256(entry["statement"].encode()).hexdigest()
            if key in used:
                return None
            used = {k: v for k, v in used.items() if v > now() - 2 * APPROVAL_DAYS * 86400}
            used[key] = round(now())
            write_json(APPROVED_FILE, used)
        return entry

    def yes_read(self):
        """Before a call is refused for want of the owner's word: one read of the signed statements that the hub
        carries, so that a yes or a Full access of a moment ago counts for the very next call. True when the door
        asked. The sweep reads them each minute, and the hub tells the agent of the owner's answer at once: on
        13 November 2026 the owner's signed Full access was at the door 80 seconds later, the agent's call came
        before that and was refused, and the owner was told that the answer had not arrived. A hub that does not
        answer changes nothing: the call is decided on what the door holds, as before. One such read runs at a
        time: while it runs, and for YES_READ_LATER seconds after one that the hub hardly answered, a call does not
        ask, so a hub that hangs holds one call and not each of them."""
        with self.lock:
            started = time.monotonic()
            if started < self.yes_read_next:
                return False
            self.yes_read_next = started + YES_READ_LATER
        with contextlib.suppress(Exception):
            fetch_approvals(self)
        ended = time.monotonic()
        if ended - started <= YES_READ_SLOW:
            with self.lock:
                self.yes_read_next = ended + YES_READ_EVERY
        return True

    def update_host(self, host, name, manifest, code):
        """(outcome, words) of one host's update to the host parts of the release that the door runs: current, done,
        refused, failed or unreachable. Its help says its version and its release (an ops-root of version 1 names no
        release, and one that no self-update gave says none): a host of another release gets the bundle, with the
        commits down to its own release, which self-update checks the way down by. After a self-update that ended well
        the door asks the help once more: the new ops-root runs at once, and each of its calls puts the host's own parts
        in order (keep_drop_ins), which no call of the old one did. A new ops-root that gives no version line there
        does not run on that host, and the update failed. So it did where the host says that its lists of release keys
        stay those of before (renew_key_lists of ops-root): it would refuse the next release.

        A host that was off while the release went by that brought the keys of this one refuses this one for its keys
        (LACKS_KEYS). It then gets that release first, which its own lists know, and this one after it."""
        status, out = self.ssh(host, {"v": 1, "op": "help", "args": []}, None)
        if status in (255, 124):        # no session, or no answer within HELP_WAIT: the door asks again later
            return "unreachable", f"{name} did not answer the door: {out.strip()[-200:]}"
        found = re.match(HELP_LINE, out.strip()) if status == 0 else None
        if not found:
            return "failed", f"{name}'s ops-root gave no version ({status}): {out.strip()[-200:]}"
        if found.group(1) == manifest["revision"]:
            return "current", f"{name} runs the host parts of release {manifest['version']}"
        runs = found.group(1) if found.group(1) not in (None, "none") else ""
        outcome, said = self.send_host(host, name, manifest, code, runs)
        if outcome != "refused" or LACKS_KEYS not in said:
            return outcome, said
        first = self.first_release(name)
        if first is None:
            return "unreachable", f"{said}, and the hub did not give the release that brings its keys"
        if first["revision"] not in (manifest["revision"], runs):
            outcome, before = self.send_host(host, name, first, code, runs)
            if outcome == "done":
                outcome, said = self.send_host(host, name, manifest, code, first["revision"])
                return outcome, f"{before}; {said}"
            said = f"{said}, nor the one that brings its keys: {before}"
        return outcome, f"{said}. Add {name} to the door again from the app: that writes its release keys"

    def first_release(self, name):
        """The signed release that this host takes first, because it lacks the keys of the one that the door runs, as
        the hub gives it (GET /door/release with the host's name; hub.key_release): the door's own release where the
        hub knows no other, or None when the hub gave no answer. The host checks it with its own keys, and takes none
        from before its own."""
        hub = self.configured_access().get("hub") or {}
        if not hub.get("address"):
            return None
        status, answer = self.http("GET", hub_url(hub) + "/door/release", {"X-Fleet-Client": "door",
                                                                           "X-Fleet-Door-Host": name}, None)
        return answer if status == 200 and isinstance(answer, dict) and isinstance(answer.get("version"), str) and \
            re.fullmatch(r"[0-9a-f]{40}", str(answer.get("revision"))) else None

    def send_host(self, host, name, manifest, code, runs):
        """(outcome, words) of one self-update of this host to this release, from the release that it `runs` ("": none
        that it names)."""
        try:
            bundle = host_bundle(code, manifest, runs)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            return "failed", f"the door could not make the bundle for {name}: {e}"
        status, out = self.ssh(host, {"v": 1, "op": "self-update", "args": []}, json.dumps(bundle).encode())
        if status != 0:
            return ("refused" if status == 3 else "unreachable" if status == 255 else "failed"), \
                out.strip().removeprefix("refused: ")[-300:]
        said = out.strip() or f"{name} takes release {manifest['version']}"
        status, out = self.ssh(host, {"v": 1, "op": "help", "args": []}, None)
        stay = re.search(r"^release keys of before: (.+)$", out, re.M) if status == 0 else None
        if stay:
            return "failed", f"{said}, and its release keys are still those of before: {stay.group(1)}"
        if status in (255, 124) or (status == 0 and re.match(HELP_LINE, out.strip())):
            return "done", said         # a session that did not come: the next call of the host runs the new file
        return "failed", f"{said}, and the new ops-root gave no version ({status}): {out.strip()[-200:]}"

    def full_access(self, access, host, agent):
        """True when the owner's signed mode of this host is Full access and the door honours it here: the access file
        holds the host at fix, the host is on no never list, and the caller holds it at Fix in the host's own business
        (door-modes proposal, section 2). The door checks it all at each call, the statement's signature too, because
        the file's owner keys can change: a host at rule-only, or on the never list, ignores any statement. So does a
        host whose host key is not the one that the statement was accepted for (settle_modes): a new server that got
        the name of an old one is at Auto until the owner signs a new statement."""
        return self.full_refusal(access, host, agent) is None

    def full_refusal(self, access, host, agent, entry=None):
        """None when full_access honours the host's kept Full access for this agent, or else the reason, one word of
        MODE_WHY: the same checks in the same order, so that the door's word (modes_said) and door:self modes say why
        a kept Full access is not in effect. On 20 December 2026 five servers lost theirs after the owner key's repair
        of the day before, and the door's word said only Auto with no time, the same as a server that never had it."""
        h = (access.get("hosts") or {}).get(host)
        me = (access.get("agents") or {}).get(agent) or {}
        if not h or h.get("mode") != "fix":
            return "host-not-fix"
        if host in ((access.get("never") or {}).get("hosts") or []):
            return "never-list"
        if me.get("business") != h.get("business") or (me.get("servers") or {}).get(host) != "fix":
            return "holder-not-fix"
        entry = read_json(MODES_FILE, {}).get(host) if entry is None else entry
        if not isinstance(entry, dict) or entry.get("mode") != "full":
            return "not-full"
        if entry.get("host_key") != h.get("host_key"):
            return "host-key-changed"
        statement, signature = entry.get("statement"), entry.get("signature")
        found = mode_form(access, statement)
        if found is None:
            return "statement-form"
        if not access.get("owner_keys"):
            return "no-owner-keys"
        if not owner_signed(access["owner_keys"], statement, signature):
            return "owner-key-unknown"
        return None if found == (host, "full", entry.get("at")) else "statement-mismatch"

    def keep_minted(self, answer, about=None):
        """A key that the door minted: its id goes in the minted list, with the form that minted it and the name and
        prefix (<host>/) that the door gave it (about), which key-place and key-revoke check; its secret goes into the
        door's own secrets, where only the door reads it, until the door places it. A record of before has no form
        and no prefix, and its key works as it did."""
        key_id = answer.get("applicationKeyId") or answer.get("id")
        value = answer.get("applicationKey") or answer.get("key")
        if not isinstance(key_id, str) or not isinstance(value, str):
            raise door_providers.Stop("the provider gave no key id and value")
        about = about if isinstance(about, dict) else {}
        record = {"at": round(now()), "name": answer.get("keyName") or about.get("keyName")}
        record.update({k: about[k] for k in ("form", "namePrefix") if isinstance(about.get(k), str)})
        with self.lock:
            minted = read_json(MINTED_FILE, {})
            minted[key_id] = record
            write_json(MINTED_FILE, minted)
        path = os.path.join(P(SECRETS_DIR), "minted-" + hashlib.sha256(key_id.encode()).hexdigest())
        write_secret_file(path, f"{key_id}:{value}")

    def forget_minted(self, key_id):
        """A key that the door revoked: its id leaves the minted list, and its secret leaves the door's secrets."""
        with self.lock:
            minted = read_json(MINTED_FILE, {})
            if minted.pop(key_id, None) is not None:
                write_json(MINTED_FILE, minted)
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(P(SECRETS_DIR), "minted-" + hashlib.sha256(key_id.encode()).hexdigest()))

    def minted_secret(self, key_id):
        path = os.path.join(P(SECRETS_DIR), "minted-" + hashlib.sha256(key_id.encode()).hexdigest())
        try:
            return read_secret_record(path)[0].strip()
        except (OSError, ValueError):
            raise door_providers.Stop(f"the door holds no value of {key_id}") from None

    # ---- one call
    def call(self, address, target, op, args, content=None, task=None, hub_agent=None):
        """{ok, kind, out, why, n}: what the agent at this address reads. task: the task that the caller says it works
        in (ops sends it), which the record keeps beside the call, as the caller's own word and nothing more: it
        decides nothing. hub_agent: the agent that the hub authenticated and names, on the hub's billing route
        (billing_by_hub), which comes with no address of the agent's own."""
        task = task if isinstance(task, str) and TASK.fullmatch(task) else None
        noted = dict({"task": task} if task else {}, **({"via": "hub"} if hub_agent is not None else {}))
        agent = hub_agent if hub_agent is not None else self.caller(address)
        if agent is None:
            n = self.record.add(caller=address, target=target, action=op, kind="refused", outcome="refused",
                                why="not in the access file")
            return {"ok": False, "kind": "refused", "why": "this caller is not in the door's access file", "n": n,
                    "route": "holder"}
        configured, access = self.access_pair()
        listing = early = None  # DevOps plan X3: a sync with prune decides on what Argo CD wants to prune now
        if isinstance(target, str) and target.startswith("gitops:") and op == "sync" and args[1:] == ["prune"]:
            early = window_refusal(access, target, "deploy", self.clock())     # no listing run outside the window
            listing = None if early else self.prune_listing(access, agent, target, args[0])
        try:
            if hub_agent is not None:   # the status form of billing-ops alone, on the host of the project's entry
                d = door_targets.decide_billing_by_hub(access, agent, args, configured)
                target = d.host or target   # the record names the host of this same snapshot's entry
            else:
                d = door_targets.refused(early, target=target, route="window") if early else door_targets.decide(
                    access, agent, target, op, args, content, self.lookups(access, target, agent, listing))
        except (Refused, door_providers.Stop) as e:
            d = door_targets.refused(f"the door could not check this call: {e}", target=target, route="again")
        if d.kind != "refused" and d.write:
            at = self.clock()       # one moment for both: two windows that only touch have none in common
            why = window_refusal(access, d.host or target, d.window, at)
            if d.hours and not in_window([d.hours], at):
                why = f"{op} starts only from {d.hours[0]} to {d.hours[1]} UTC"
            if why:
                d = door_targets.refused(why, target=d.target, route="window")
        if getattr(d, "hash_content", None) is not None:
            # what the door adds to the call: a prune's list, a commit's regenerated file. The owner's yes is to them too (X3)
            content = (content or b"") + d.hash_content
        sha = call_hash(target, op, recorded_args(target, op, args), content)
        hashed = d.kind in ("own", "full")      # a refusal of these two kinds is the owner's to lift: it gives the hash
        # Full access is the owner's word for root scripts: another form that asks stays a yes of its own (B-668)
        full_host = d.host if d.kind == "full" and d.form == "run" else None

        def owners_word():
            """(Full access on the call's host, the owner's signed yes to this call, now used, and what of this call
            only that yes lets through: D25, a delete of what no agent made through the door, and every AWS delete)."""
            full = full_host is not None and self.full_access(access, full_host, agent)
            yes = self.approved(access, sha) if hashed and not full else None
            unmade = [key for key in door_providers.deletes(d.plan, self.credential(access, d.target))
                      if not self.made(d.target, key)] if d.kind == "own" and not yes else []
            return full, yes, unmade
        full, yes, unmade = owners_word()
        if (unmade or (d.kind == "full" and not full and not yes)) and self.yes_read():
            full, yes, unmade = owners_word()   # the owner's word of a moment ago: the door asked the hub for it now
        if full:                # door-modes proposal, step 4: the owner set this server to Full access
            d.kind, d.why = "own", f"{agent}'s own call, which it answers for: a root script with no box on " \
                                   f"{full_host}, which the owner set to Full access"
        elif yes:               # the owner said yes to this exact call: it runs once
            d.kind, d.why = "approved", f"the owner's signed yes (N-{yes['need']}) to this exact call, used once"
        elif d.kind == "full":  # door-modes proposal, step 3: what the next mode allows runs only with his yes
            d = door_targets.refused(d.why + "." + APPROVAL_NOTE.format(sha=sha) +
                                     (FULL_NOTE.format(host=full_host) if full_host else "") + d.note, target=d.target)
        elif d.kind == "own":
            if unmade:          # D25: the owner's, by code
                d = door_targets.refused(door_providers.delete_refusal(unmade[0], d.plan) + APPROVAL_NOTE.format(sha=sha),
                                         target=d.target)
            else:               # the owner, 11 November 2026: no model decides, "it needs to be the agent itself"
                d.why = f"{agent}'s own call, which it answers for: {d.why}"
        quiet = isinstance(target, str) and target.startswith("gitops:") and op == "find"

        def said(why):
            """The words of a call that did not pass, as the record keeps them: never an argument of a search, whose
            folder may be a word of it (find redis host, with no quotes), and whose words never go there."""
            if quiet and any(isinstance(a, str) and a in why for a in args or []):
                return "a search of the GitOps repository, which did not run"
            return why
        if d.kind == "refused":
            n = self.record.add(caller=agent, target=target, action=op, kind="refused", outcome="refused",
                                why=said(d.why)[:300], sha256=sha, **noted)
            answer = {"ok": False, "kind": "refused", "why": d.why, "n": n, "route": "yes" if hashed else
                      d.route if d.route in ROUTES else "none"}
            if hashed:
                answer["call"] = sha
            if full_host:       # the server whose Full access lets this call, and each later one, through
                answer["full_access"] = full_host
            if d.needs:
                answer.update(needs=d.needs, **({"level": d.level} if d.level else {}))
            return answer
        ran = log = unnamed = None      # a run that the door waited for and that ended badly: the record says how
        try:
            out = self.run(agent, access, d, op, args, content)
            ok, outcome = True, "done"
        except (Refused, door_providers.Stop) as e:
            ok, outcome, out = False, "failed", str(e)
            # of a power-off-on, whether it sent anything: the words are the door's own, never a provider's answer
            ran = str(e) if isinstance(e, RunFailed) or "off_on" in (d.plan or {}) else None
            log = e.log if isinstance(e, RunFailed) else None
            unnamed = e.recorded if isinstance(e, NoFolder) else None
        made = ((d.plan or {}).get("repo_new") or {}).get("name") if ok else None     # N3: what the call made
        if ok and d.form == "look":     # how much of the host went back to the caller: the count, never the bytes
            noted = dict(noted, bytes=len(out.encode("utf-8", "replace")))
        if ran and (op in door_targets.NODE_WORKFLOWS or (op in door_targets.FIXED_WORKFLOWS and
                                                          str(target).startswith("gitops:"))):
            # the call comes first: the cut at 300 takes the run's address, never a node or a deployment
            ran = f"{d.why}. {ran}"
        elif ran:
            ran = f"{ran}. {d.why}"
        try:
            n = self.record.add(caller=agent, target=target, action=op, kind=d.kind, outcome=outcome,
                                why=(unnamed or ran or (d.why if ok else said(d.why)))[:300],
                                sha256=sha,
                                **({"made": made} if made else {}),
                                **noted)
        except OSError:
            if "off_on" not in (d.plan or {}):
                raise
            # the caller hears of a server that is off also when the door's disk is full
            n, out = None, f"{out}. The door could not write this in its record: report it yourself"
        # the failed steps' log lines go to the caller alone: the repository's text, never in the record (RunFailed)
        return {"ok": ok, "kind": d.kind, "out" if ok else "why": out, "n": n, **({"log": log} if log is not None else {})}

    def billing_by_hub(self, agent, args, task=None):
        """One billing-ops status call that the hub asks for an agent that it names (door_targets.decide_billing_by_hub):
        the target is the host of the project's entry, and nothing that the hub sends chooses another form."""
        if not isinstance(agent, str) or agent not in (self.access().get("agents") or {}):
            n = self.record.add(caller=str(agent)[:60], target="billing-ops", action="billing-ops", kind="refused",
                                outcome="refused", why="not in the access file", via="hub")
            return {"ok": False, "kind": "refused", "why": "this caller is not in the door's access file", "n": n,
                    "route": "none"}
        # the target is the host that the decision takes from its one snapshot of the file (Door.call), never a read here
        return self.call(None, "billing-ops", "billing-ops", args if isinstance(args, list) else [], None, task,
                         hub_agent=agent)

    def run(self, agent, access, d, op, args, content):
        """What a decision runs: a host form through its second sshd, or a provider's plan. A write on one host waits
        for the one before it, and a reboot-class call holds its business until the host answers again. A repo-new or
        a repo-delete holds its repository's lock (new-projects plan N3), runner-new its repository's and then its
        host's (N6), and a tunnel route its tunnel's (N7). A power-off-on waits for none: it is refused."""
        if "off_on" in (d.plan or {}):
            lock = self.held(self.host_locks, "off-on:" + d.target)
            if not lock.acquire(blocking=False):
                raise Refused(f"an earlier {op} of {d.target} has not ended: nothing was sent")
            try:
                return door_providers.execute(d.plan, dict(self.provider_ctx(access, d.target), agent=agent))
            finally:
                lock.release()
        tunnel = (d.plan or {}).get("tunnel")
        if tunnel:          # N7: a tunnel's whole configuration, which a route reads and writes, one call at a time
            with self.held(self.tunnel_locks, tunnel.lower()):
                return self.act(access, d, op, args, content)
        repo = ((d.plan or {}).get("repo_new") or (d.plan or {}).get("repo_delete") or {}).get("name") or \
            (d.value[1] if d.value and d.value[0] == "runner" else None)
        if repo:
            with self.held(self.repo_locks, repo.lower()):
                if d.host and d.write:          # runner-new (N6): its repository's lock, then its host's
                    with self.held(self.host_locks, d.host):
                        return self.act(access, d, op, args, content)
                return self.act(access, d, op, args, content)
        if d.host and d.write:
            with self.held(self.host_locks, d.host):
                if d.reboot:
                    with self.held(self.business_locks, d.business or "-"):
                        try:
                            out = self.act(access, d, op, args, content)
                        except Refused:
                            raise                   # ops-root refused it: nothing ran on the host
                        except Exception:
                            # A session that ends badly can be the reboot itself, or Tailscale's own restart in its
                            # upgrade: the host may be going down all the same, so its business waits for it.
                            self.back(access, d.host)
                            raise
                        self.back(access, d.host)
                        return out
                return self.act(access, d, op, args, content)
        return self.act(access, d, op, args, content)

    def off_on(self):
        """The door's note of each power-off-on that has not ended, by target. A file that is there and cannot be read
        is no empty one: a call that nobody knows of may have left a server off."""
        try:
            with open(P(OFF_ON_FILE), encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            raise Refused(f"the door cannot read its note of the last power-off-on ({type(e).__name__})") from None

    def keep_off_on(self, target, note):
        """The note of a target, or None to drop it. What a full disk refuses stays in off_on_late for the sweep: the
        newer note, or that the call has ended and only its note is left to drop (`done`, from end_off_on: its words
        too). A first note that was refused does not, and it leaves the file again: its call sends nothing. It counts
        only with its name on the disk, because a power cut that takes it back leaves a server off that nobody knows."""
        with self.lock:
            held = self.off_on()
            was = held.pop(target, None)
            if note is not None:
                held[target] = note
            if was is not None:
                self.off_on_late[target] = dict(was, ended=True) if note is None else note
            first = was is None and note is not None
            try:
                write_json(OFF_ON_FILE, held, sync=True, named=first)
            except OSError:
                if first:
                    del held[target]
                    with contextlib.suppress(OSError):
                        write_json(OFF_ON_FILE, held, sync=True)
                raise
            self.off_on_late.pop(target, None)

    def off_on_note(self, target):
        """The note of a target, or None: the newer one in off_on_late, when that one is of the same call."""
        note, held = self.off_on().get(target), self.off_on_late.get(target)
        return held if note and held and held["asked"] == note["asked"] else note

    def end_off_on(self):
        """One step of each power-off-on that this door has noted and that no call runs now: the door stopped in it, or
        the call gave up with the server off. It asks for no grant and no list any more, because the door itself turned
        that server off. The record gets the words before the note changes: a door that stops between the two says
        them twice, and never not at all."""
        try:
            targets = list(self.off_on())
        except Refused as e:
            if self.off_on_lost is None or now() - self.off_on_lost >= door_providers.HZ_LATE:
                self.record.add(caller="door", target="hetzner", action="power-off-on", kind="rule", outcome="failed",
                                via="door", why=f"{e}: a server may be off, and the door does not know which one. It "
                                                f"turns none on until {OFF_ON_FILE} on its machine can be read again")
                self.off_on_lost = now()
            raise
        self.off_on_lost = None
        for target in targets:
            lock = self.held(self.host_locks, "off-on:" + target)
            if not lock.acquire(blocking=False):
                continue
            try:
                note = self.off_on_note(target)
                if note is None:
                    continue
                if note.get("ended"):
                    self.keep_off_on(target, None)
                    continue
                done = note.get("done")         # an end that the record took no line of: only its words are left
                try:
                    if not done:
                        ctx = self.provider_ctx(self.access(), target)
                        done = door_providers.hz_go_on(
                            note, door_providers.open_session("hetzner", ctx["credentials"], ctx), ctx)
                except Exception as e:  # noqa: BLE001   no key now, or half an answer: the next round tries again
                    note["read"] = "no answer"
                    door_diag("off-on", type(e).__name__)
                late = None if done else door_providers.hz_overdue(note, now())
                if not done and now() - note["asked"] >= door_providers.HZ_OFF_ON_END:
                    done = False, f"the door stops after a day: {door_providers.hz_far(note, now())}. Report it now: " \
                                  f"the owner looks at it in Hetzner's console"
                self.off_on_late[target] = dict(note, done=done) if done else note
                if done or late:
                    self.record.add(caller=note["agent"], target=target, action="power-off-on", kind="rule",
                                    outcome="done" if done and done[0] else "failed", via="door",
                                    why=done[1] if done else late[1])
                if late and not done:
                    note["said"] = dict(note.get("said", {}), **{late[0]: now()})
                self.keep_off_on(target, None if done else note)
            finally:
                lock.release()

    def backup_head(self, access, d):
        """backup-script-install and safety-file-install, right before the bytes go to the host: the branch still has
        the head that the decision read (door_targets.devops_source). A call that waited for its host behind another
        one, while the branch took a newer file or pin, sends nothing: the caller's next call is decided on the new
        head."""
        repo, head = d.value[2:4]
        branch = door_targets.BACKUP_BRANCH
        try:
            now_head = GitHub(self, access, repo).head(branch)
        except door_providers.Stop as e:
            raise Refused(f"the door could not read {branch} of {repo} again before the install: {e}") from None
        if now_head != head:
            raise Refused(f"{branch} of {repo} moved while this call waited ({head[:12]} to {now_head[:12]}): nothing "
                          f"went to {d.host}; send the call again")

    def host_said(self, host, op, out):
        "Why ops-root refused a form (status 3), in the words for the caller."
        said = out.strip().removeprefix("refused: ")
        if said.startswith(f"{op!r} is no form of a host"):    # the door has not updated the host yet
            said = (f"{host} runs an ops-root older than the door's, which has no form {op}: the door "
                    f"brings each host the ops-root of its release (update_hosts), so send the same call "
                    f"again in a few minutes")
        return said

    def safety_file(self, access, host, word):
        """The bytes of a host's safety file as it stands there now (door_targets.decide_safety), or why the host gives
        none, as text: no such file there, or one that root does not hold alone. Stop when the host gives no answer."""
        op = "safety-file"
        status, out = self.ssh(access["hosts"][host], {"v": 1, "op": op, "args": [word]}, None)
        if status == 3:
            return self.host_said(host, op, out)
        try:
            got = json.loads(out) if status == 0 else {}
            data, path = base64.b64decode(got["bytes"], validate=True), door_targets.OPS_ROOT.SAFETY_FILES[word]
            if (got["path"], got["sha256"]) == (path, hashlib.sha256(data).hexdigest()):
                return data
        except (ValueError, TypeError, KeyError):
            pass
        raise door_providers.Stop(f"{host} did not answer what its {word} file is now")

    def held(self, table, key):
        with self.lock:
            lock = table.setdefault(key, threading.Lock())
        return lock

    def act(self, access, d, op, args, content):
        if "db" in (d.plan or {}):      # incident intake, part 4: the decision is here, and the helper is not yet
            raise Refused(f"this door runs no SQL yet: it knows {d.target} and what {op} needs, and its database "
                          f"helper comes with a later release")
        if d.plan is None:
            req = {"v": 1, "op": op, "args": d.args}
            if d.call is not None:      # billing-ops: the app of the owner's entry, never the caller's words
                req["call"] = d.call
            stdin = content if op in door_targets.HOST_CONTENT else None
            if d.was is not None:       # safety-file-install: the host's file that the decision compared
                req["was"] = d.was
            if d.value and d.value[0] == "bytes":       # what the decision itself read (the forms of devops_source)
                stdin = d.value[1]
            if stdin is not None:       # ops-root installs only the bytes that have the request's sha256
                req["sha256"] = hashlib.sha256(stdin).hexdigest()
            if d.value and d.value[0] != "bytes":
                stdin = self.runner_input(access, d.value) if d.value[0] == "runner" else self.setting(access, d.value)
            if d.value and d.value[0] == "bytes":       # under the host's lock, after the wait for it (run)
                self.backup_head(access, d)
                if d.kind == "approved" and op == door_targets.BACKUP_FORM:     # a safety file has no such note
                    with backup_note_first("nothing was installed"):
                        self.end_backup_yes(d.value[2], d.value[4])
            status, out = self.ssh(access["hosts"][d.host], req, stdin)
            if status == 3:             # ops-root refused it before it ran, and before a script armed the timer
                raise Refused(self.host_said(d.host, op, out))
            if op in door_targets.TIMED_FORMS:
                out = out.rstrip("\n") + "\n" + self.timer_off(access["hosts"][d.host], d.host) + "\n"
            if status != 0:
                # ops-read already bounds a partial search. Its newest matches come first and its stop reason last.
                if status == 1 and op == "journal" and any(a.startswith("grep=") for a in d.args) and out.strip():
                    raise door_providers.Stop(out.strip())
                raise door_providers.Stop(out.strip()[-4000:] or f"the host answered {status}")
            if op == "help":            # the host lists only ops-root's forms
                out = out.rstrip("\n") + f"\n{'journal':<17} {'read':<6} {door_targets.OPS_READ.READS['journal']['help']}\n"
            return out
        plan = d.plan
        if plan.get("self_read") == "modes":     # door:self modes: the door's own kept modes, values-free
            return self.modes_kept()
        if "self_read" in plan:         # door:self: a fixed read of the door's own server, as the door's own user
            status, out = run_program(door_targets.OPS_READ.READS[plan["self_read"]]["argv"], None, {}, timeout=120,
                                      limit=HOST_OUT_MAX)
            if status not in (0, 3):    # systemctl says 3 when a unit that it lists is not active: still a read
                raise door_providers.Stop(out.strip()[-4000:] or f"{plan['self_read']} ended with status {status}")
            return out
        if plan.get("provider"):
            return door_providers.execute(plan, self.provider_ctx(access, d.target))
        if "text" in plan:              # a text that the door gives, such as the product's deploy workflow (N5)
            return plan["text"]
        if plan.get("workflow_form"):      # a pull request from a new branch of the door's, never a merge
            form = GitHub(self, access, plan["repo"], door_targets.WORKFLOW_FORM_PERMISSIONS)
            return form.workflow_pull_request(plan)
        hub = GitHub(self, access, plan["repo"])
        if "files" in plan:
            if plan.get("sources"):         # before the commit: a door that stops between them holds the key records
                self.sources_due(plan["repo"], add=plan["sources"])
            if d.kind == "approved":        # the owner's signed yes to this exact commit, and no other word (call)
                with backup_note_first("nothing was committed"):
                    self.keep_backup_yes(plan)
            out = hub.commit(plan)
            if d.kind == "approved":
                with contextlib.suppress(OSError):      # the commit is made: with no note, the form asks the owner
                    self.keep_backup_yes(plan, hub.commit_sha)
            self.keep_objects(plan, out)
            if plan.get("checks"):          # a GitOps commit: the agent learns how its checks ended, at once
                passed, words = hub.wait_checks(hub.commit_sha, hub.commit_branch)
                if not passed:
                    raise RunFailed(f"{out}, and {words}: fix the commit or revert it",
                                    log=hub.error_log(hub.checks_failed, hub.commit_sha))
                out = f"{out}; {words}"
            return out
        if "read" in plan:
            return hub.read(plan["read"], access)
        if "list" in plan or "find" in plan:
            # one at a time for each repository: each reads up to TAR_STREAM_MOST of a tarball in the door's memory
            lock = self.held(self.repo_locks, "files:" + plan["repo"].lower())
            if not lock.acquire(blocking=False):
                raise door_providers.Stop(f"another listing or search of {plan['repo']} runs now: send this call "
                                          f"again when it has ended")
            try:
                return hub.list_files(plan["list"], access) if "list" in plan else \
                    hub.find_lines(plan["find"], plan["folder"], access)
            finally:
                lock.release()
        if "workflow" in plan:
            out = hub.dispatch(plan["workflow"], plan["inputs"], wait=bool(plan.get("wait")))
            if plan.get("pruned"):          # the run passed: what it pruned is no longer waiting
                self.prune_done(plan["repo"], plan["pruned"])
            if plan.get("source"):          # the run passed: the live Application has the type that git has
                self.sources_due(plan["repo"], done=plan["source"])
            return out
        raise Refused("the door cannot run this")

    def sources_due(self, repo, add=(), done=None):
        """The Applications of this repository whose source a fix typed in git (door_targets.sources_fix) and no apply
        has brought to the cluster since: no key record of the owner's passes there while one is left."""
        with self.lock:
            held = read_json(SOURCES_FILE, {})
            mine = held.setdefault(repo.lower(), {})
            if add or done in mine:
                mine.update({name: round(now()) for name in add})
                mine.pop(done, None)
                write_json(SOURCES_FILE, held, sync=True)
            return sorted(mine)

    def keep_backup_yes(self, plan, commit=None):
        """The door's note of a commit that it made with the owner's signed yes (act): the SHA-256 of the backup
        script and of each host's list in it, for the form that installs that script (door_targets.backup_unsaid).
        One note for each file, of the newest such commit. With no commit the files of the plan lose theirs: act
        calls that before the commit, so that a door that stops between the two asks the owner once more, and never
        keeps an older yes. Only these files of the one repository are noted, and a deleted file has no note."""
        files = [(path, data) for path, data, _mode in plan["files"] if door_targets.backup_yes_path(path)]
        if not files or not door_targets.backup_repo(plan["repo"]):
            return
        with self.lock:
            held = read_json(BACKUP_YES_FILE, {})
            held = held if isinstance(held, dict) else {}
            for path, data in files:
                key = f"{plan['repo'].casefold()}:{path}"
                held.pop(key, None)
                if commit and data is not None:
                    held[key] = {"sha256": hashlib.sha256(data).hexdigest(), "commit": commit, "at": round(now())}
            write_json(BACKUP_YES_FILE, held, sync=True)

    def end_backup_yes(self, repo, files):
        """An install that the owner said yes to is about to run (act): that yes is newer than the notes, so the note of
        the script and of that host's list ends where it is of other bytes. Without this, a push that brings the older
        file back installs it with no question. No note comes from it: that yes is for one server, once."""
        with self.lock:
            held = read_json(BACKUP_YES_FILE, {})
            ended = [key for path, data in files if (key := f"{repo.casefold()}:{path}") in held
                     and self.backup_yes(repo, path) != hashlib.sha256(data).hexdigest()] \
                if isinstance(held, dict) else []
            if ended:
                write_json(BACKUP_YES_FILE, {key: held[key] for key in held if key not in ended}, sync=True)

    def backup_yes(self, repo, path):
        "The SHA-256 of a file that the owner said yes to (keep_backup_yes), or None: no note, or one that is not read."
        held = read_json(BACKUP_YES_FILE, {})
        entry = held.get(f"{repo.casefold()}:{path}") if isinstance(held, dict) else None
        return entry.get("sha256") if isinstance(entry, dict) else None

    def keep_objects(self, plan, out):
        """What a GitOps commit through the door removed and added (door_targets.commit_objects), once it is made. A
        removed object can then prune as the agent's own call (DevOps plan X3), and an added one is made, so that its
        later prune is a rule call. An object that a later commit adds again is no longer removed."""
        objects = plan.get("objects") or {}
        removed, added = objects.get("removed") or [], objects.get("added") or []
        if not removed and not added:
            return
        target = "gitops:" + plan["repo"]
        for key in added:
            self.keep_made(target, "object:" + key)
        commit = out.rsplit(" ", 1)[-1] if isinstance(out, str) else ""
        with self.lock:
            held = read_json(REMOVED_FILE, {})
            mine = held.setdefault(plan["repo"].lower(), {})
            for key in added:
                mine.pop(key, None)
            for key in removed:
                mine[key] = {"commit": commit, "at": round(now())}
            write_json(REMOVED_FILE, held)

    def removed_object(self, repo, key):
        "True when a commit through the door removed this object within REMOVED_DAYS (keep_objects)."
        entry = (read_json(REMOVED_FILE, {}).get(repo.lower()) or {}).get(key)
        return isinstance(entry, dict) and now() - (entry.get("at") or 0) < REMOVED_DAYS * 86400

    def prune_done(self, repo, keys):
        "The objects of a prune whose run passed: no longer waiting for one."
        with self.lock:
            held = read_json(REMOVED_FILE, {})
            mine = held.get(repo.lower()) or {}
            for key in keys:
                mine.pop(key, None)
            write_json(REMOVED_FILE, held)

    def prune_listing(self, access, agent, target, app):
        """What Argo CD wants to prune in one app now, for a sync with prune (DevOps plan X3): the door dispatches the
        repository's caller with prune=list, waits for that run, and reads its line LISTING_MARK from the logs of its
        jobs (door_targets.listing). None for a call that decide refuses anyway; a str says why there is no listing.
        That run is on a shared runner, so its listing is only a list to check: the door decides with its own record,
        and the prune run reads Argo CD again before it deletes anything."""
        repo = target.split(":", 1)[1]
        me = (access.get("agents") or {}).get(agent) or {}
        entry = door_targets.repo_entry(me, repo, ("gitops",)) if door_targets.REPO.fullmatch(repo) else None
        if not entry or not entry.get("sync") or not door_targets.APP_NAME.fullmatch(str(app)):
            return None
        hub = GitHub(self, access, repo)
        try:
            hub.dispatch(entry["sync"], {"app": app, "prune": "list"}, wait=True)
            found = door_targets.listing(hub.run_text(hub.run_id), app)
        except (Refused, door_providers.Stop) as e:
            found = f"the listing run failed: {e}"
        self.record.add(caller=agent, target=target, action="prune-list", kind="read",
                        outcome="done" if isinstance(found, dict) else "failed",
                        why=(f"Argo CD wants to prune {len(found['prune'])} objects in {app}" if isinstance(found, dict)
                             else found)[:300])
        return found

    def timer_off(self, host, name):
        """After a script or a run, which armed the host's rollback timer first: a host that answers the door now did not
        lock the door out, so the door ends the countdown, and the change stays. A host that does not answer keeps the
        countdown, and the timer puts its firewall, its network, sshd and Tailscale back. One line for the answer."""
        for attempt in range(TIMER_TRIES):
            if attempt:
                time.sleep(TIMER_PAUSE)
            status, out = self.ssh(host, {"v": 1, "op": "timer", "args": ["cancel"]}, None)
            if status == 0:
                return out.strip() or "the rollback timer is off"
            if status == 3:
                return f"{name} refused to end the rollback countdown: {out.strip().removeprefix('refused: ')}"
        return (f"{name} did not answer the door after the script: if the script armed the rollback timer, it puts the "
                f"firewall, the network, sshd and Tailscale back in 600 seconds, unless `ops {name} timer cancel` comes "
                f"first")

    def lookups(self, access, target, agent=None, listing=None):
        """The facts that the code checks of a commit or a deploy read from outside, each asked only when a check
        needs it: a file at the head of the branch that the commit goes to, the npm registry, a release run, the
        state of the default branch, a repository's default branch."""
        kind, _, repo = target.partition(":") if isinstance(target, str) else ("", "", "")
        facts = {"minted": self.minted, "minted_record": self.minted_record, "default_branch": lambda name: GitHub(self, access, name).branch(),
                 # what a write through the door made at this target (made_keys): a Cloudflare record of its own
                 # takes an ACME challenge, and its challenge's end, as a rule (door_providers.cloudflare)
                 "made": lambda key: isinstance(target, str) and self.made(target, key),
                 # hub, door or fleet for a host whose root opens keys of the whole fleet (own_server), else None
                 "own_server": lambda h: own_server(own_servers(access), h),
                 "made_repo": lambda name: self.repo_record("made", name),
                 # env-new and env-add with source key: the widgets of turnstile-new that take a setting
                 "widgets": lambda setting: self.widgets_for(agent, setting),
                 # backup-script-install and safety-file-install (door_targets.devops_source): a commit of the
                 # caller's devops repository, and the host's own file, which a new one is compared with
                 "safety_file": lambda host, word: self.safety_file(access, host, word),
                 "commit_facts": lambda name, sha, branch: GitHub(self, access, name).commit_facts(sha, branch),
                 "file_at": lambda name, path, at: GitHub(self, access, name).file_at_head(path, at, sure=True),
                 "tree_at": lambda name, at: GitHub(self, access, name).head_entries(at),    # the whole tree, or Stop
                 "backup_yes": self.backup_yes,
                 "made_app": lambda app: [r for r in (read_json(REPOS_FILE, {}).get("made") or {}).values()
                                          if isinstance(r, dict) and r.get("app") == app]}
        if kind not in ("commit", "gitops", "deploy") or not door_targets.REPO.fullmatch(repo):
            return facts
        hub = GitHub(self, access, repo)
        entry = (((access.get("agents") or {}).get(agent) or {}).get("repos") or {}).get(repo)
        branch = entry.get("branch") if isinstance(entry, dict) else None
        # One head for the whole decision (Reader A of 24 November 2026): the commit at the head of the branch, read
        # once; every file read, the tree, the render and the commit's parent are of it, and the commit's last read of
        # the branch, before it moves it, refuses a branch that moved meanwhile (GitHub.commit)
        once = {}

        def branch_name():      # the branch of the decision and of the commit (a made repository's workflows too)
            if "branch" not in once:
                once["branch"] = branch or hub.branch()
            return once["branch"]

        def head_sha():
            if "sha" not in once:
                once["sha"] = hub.head(branch_name())
            return once["sha"]

        def head_tree():
            if "tree" not in once:
                once["tree"] = hub.head_tree(head_sha())
            return once["tree"]
        facts.update(base_file=lambda path: hub.file_at_head(path, head_sha()), image_made=hub.image_made,
                     head_sha=head_sha, head_tree=head_tree, branch=branch_name,
                     deploy_facts=hub.deploy_facts, npm=self.npm, schema_ok=lambda path, data: True)
        if kind == "gitops":    # a sync with prune (DevOps plan X3): the listing, and the door's own record
            # The workflow-file form (door_targets.decide_workflow_form): its branch begins at the head of the default
            # branch, whatever branch the entry's commits go to, and each action's release is read from GitHub
            def default_head():
                if "default" not in once:
                    once["default"] = hub.head(hub.branch())
                return once["default"]

            def default_tree():
                if "default_tree" not in once:
                    once["default_tree"] = hub.head_tree(default_head())
                return once["default_tree"]
            facts.update(default_head=default_head, default_tree=default_tree, action_release=hub.action_release,
                         default_file=lambda path: hub.file_at_head(path, default_head(), sure=True))
            # the owner's key records of this agent for this repository, each checked (store_keys)
            facts.update(store_keys=lambda: store_keys(access, agent, repo), sources_due=lambda: self.sources_due(repo))
            facts.update(prune_listing=listing, removed_object=lambda key: self.removed_object(repo, key),
                         made_object=lambda key: self.made(target, "object:" + key),
                         # a repository that generates files, for a commit that no render writes them for (X3): by the
                         # tree, which is Stop when GitHub does not give it whole, and not by a read of the file, whose
                         # 403 or 500 was a repository with no declaration
                         declared=lambda: door_targets.declares(head_tree()))
        box = self.box or (box_call if os.path.exists(P(RENDER_SOCKET)) else None)
        # A door with no render box gives no render, and the rules that need none stay. But only for a repository that
        # this door never rendered: where it did, templates changed under the render, and the rules that read lines
        # no longer say what a commit does.
        if kind == "gitops" and (box or self.rendered(repo)):
            facts["render"] = lambda files: self.render(hub, head_sha(), files, box or box_call)

            def sources(names):     # each name of the branch that the door reads: a source of it is of this tree
                here = [branch_name()] + (["HEAD", ""] if branch_name() == hub.branch() else [])
                return self.render(hub, head_sha(), [], box or box_call, op="sources", fix=names, revisions=here)
            facts["sources"] = sources
            facts["retire"] = lambda files: self.render(hub, head_sha(), files, box or box_call, op="retire")
        return facts

    def rendered(self, repo, keep=False):
        "True when this door has rendered a commit of this repository. keep: it has now."
        with self.lock:
            known = read_json(RENDERED_FILE, {})
            known = known if isinstance(known, dict) else {}
            if keep and repo.lower() not in known:
                write_json(RENDERED_FILE, dict(known, **{repo.lower(): round(now())}))
            return repo.lower() in known

    def render(self, hub, head, files, box, op="render", **more):
        """The render of one GitOps commit (door_render.answer). The door gets the tarball of the commit at the head of
        the branch that the decision read (head), and gives it to the box with the commit's files. The report names
        that commit (head): each file at HEAD comes from it, and the door makes its commit on it, so what the door
        rendered is what the commit changes. A report with `skip` says that this repository cannot be rendered here (no
        programs yet, a tarball over the cap), and its commits keep the rules that need no render: but not once the door
        has rendered the repository, because an agent can make a repository grow. Then it is a refusal. op and more: a
        read of the sources (door_render.source_report), with what its request says, or the commit that gives an old
        Argo CD file its new name (door_render.retired)."""
        status, tar = self.raw("GET", f"{GitHub.API}/repos/{hub.repo}/tarball/{head}", {
            "Authorization": "Bearer " + hub.token(), "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}, door_render.TAR_MAX + 1)
        if status != 200:
            raise door_providers.Stop(f"GitHub answered {status} for the tarball of {hub.repo}")
        if len(tar) > door_render.TAR_MAX:
            report = {"v": 1, "ok": False, "skip": f"its tarball is over {door_render.TAR_MAX // 2 ** 20} MiB"}
        else:
            header = {"v": 1, "op": op, "repo": hub.repo, **more, "tar": len(tar),
                      "exposure": [p for p in self.access().get("exposure") or [] if isinstance(p, str)],
                      "files": [{"path": path, "size": None if data is None else len(data), "mode": mode}
                                for path, data, mode in files]}
            report = box(header, [tar] + [data for _path, data, _mode in files if data is not None])
        if not isinstance(report, dict):
            report = {"v": 1, "ok": False, "again": True, "why": "the render box gave no report"}
        if report.get("ok"):
            report["head"] = head
            self.rendered(hub.repo, keep=True)
        elif "skip" in report and self.rendered(hub.repo):
            report = {"v": 1, "ok": False, "again": True,
                      "why": f"the door rendered {hub.repo} before and cannot now ({report['skip']})"}
        return report

    def npm(self, name):
        if not re.fullmatch(r"(@[a-z0-9._-]+/)?[a-z0-9._-]{1,214}", name or ""):
            return None
        status, doc = self.http("GET", "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"),
                                {"Accept": "application/json"}, None)
        return doc if status == 200 and isinstance(doc, dict) else None

    def back(self, access, host):
        """Wait until a host that a reboot-class call touched answers a read again, so that the next reboot of its
        business waits for it."""
        h = access["hosts"].get(host)
        if not h:
            return
        end = time.monotonic() + REBOOT_BACK
        time.sleep(20)
        while time.monotonic() < end:
            status, _ = self.ssh(h, {"v": 1, "op": "uptime", "args": []}, None)
            if status == 0:
                return
            time.sleep(10)

    def credential(self, access, target):
        """The access file's credential of one provider account, with the account id that the door got for its token
        when the file names none (keep_account)."""
        conf = dict((access.get("credentials") or {}).get(target) or {})
        kept = read_json(ACCOUNTS_FILE, {}).get(target) or {}
        if not conf.get("account_id") and kept.get("account_id") and same_ref(kept.get("secret"), conf.get("secret")):
            # account_kept: the door's own reading of the key before, not the file's word. The names of what a call
            # makes and deletes take it; what a saved key is, and which account it is for, is asked of its provider
            conf.update(account_id=kept["account_id"], account_kept=True)
        return conf

    def keep_account(self, access, target, account_id):
        """The one account that a credential's token reaches, kept with that credential under the name of its
        secret: a new token on the card is asked again."""
        secret = ((access.get("credentials") or {}).get(target) or {}).get("secret")
        with self.lock:
            kept = read_json(ACCOUNTS_FILE, {})
            kept[target] = {"secret": secret, "account_id": account_id}
            write_json(ACCOUNTS_FILE, kept)

    # ---- the keys that the door makes for itself (door_providers.cloudflare_work_key)
    def key_kind(self, target, mark):
        """What the door knows of the key that is saved for this account, by the mark of its value, or None."""
        known = kept_keys()["kinds"].get(target)
        return known if isinstance(known, dict) and known.get("mark") == mark else None

    def keep_key_kind(self, target, mark, key):
        with self.lock:
            held = kept_keys()
            held["kinds"][target] = dict(key, mark=mark)
            write_json(KEYS_FILE, held)

    def work_path(self, target):
        return os.path.join(P(SECRETS_DIR), "work-" + hashlib.sha256(target.encode()).hexdigest())

    def work_key(self, target):
        """The work key that the door holds for this account, with its value, or None. One whose value the door cannot
        read, or whose value file is not the one that its entry names (value_mark: a write of one of the two files
        failed), comes without a value: the door then makes a new key, and deletes this one by its id."""
        entry = kept_keys()["work"].get(target)
        if not isinstance(entry, dict):
            return None
        try:
            value = read_secret_record(self.work_path(target))[0].strip()
        except (OSError, ValueError):       # not there, unsealed with another key, or no text
            value = ""
        return dict(entry, value=value) if value and door_providers.key_mark(value) == entry.get("value_mark") \
            else dict(entry)

    def keep_work_key(self, target, made):
        """A work key that the door made and that signed in: its value in the door's own secrets, where only the door
        reads it, and its id, its end and what made it in the list. None takes both away."""
        path = self.work_path(target)
        if made is None:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)
        else:           # whole or not at all: a file that a stop of the door cut would be a key that signs in nowhere
            write_secret_file(path, made["value"], target=target)
        with self.lock:
            held = kept_keys()
            if made is None:
                held["work"].pop(target, None)
            else:
                held["work"][target] = dict({k: v for k, v in made.items() if k != "value"}, at=round(now()))
            write_json(KEYS_FILE, held)

    def widget_path(self, target, name):
        """The file of one widget's secret. Its name is of its own kind: no key that the door minted and no reference
        of the owner's leads to it, so key-place, secret and env-new with the owner's key cannot reach it."""
        return os.path.join(P(SECRETS_DIR), "widget-" + hashlib.sha256(f"{target}\n{name}".encode()).hexdigest())

    def widgets(self):
        """The record of the widgets that turnstile-new made, {provider account: {name: facts}}. A row with the time
        `asked` holds a note too (note_widget), and with no site key it is that note alone. The record says whose each
        secret is, so a file that is there and cannot be read is no empty one: the call stops."""
        try:
            with open(P(WIDGETS_FILE), encoding="utf-8") as f:
                held = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            held = None
        if not isinstance(held, dict) or not all(
                isinstance(of, dict) and all(isinstance(w, dict) and isinstance(w.get("settings"), list)
                                             for w in of.values()) for of in held.values()):
            raise door_providers.Stop(f"the door cannot read its record of the Turnstile widgets ({WIDGETS_FILE}), "
                                      f"which says whose secret each one is")
        return held

    def widget(self, target, name):
        """The record of one widget, with its secret as `value`, or None. When the door cannot read the secret, or its
        file is not the one that the record names (value_mark), there is no value: turnstile-new then takes it from
        Cloudflare again."""
        record = (self.widgets().get(target) or {}).get(name)
        if record is None:
            return None
        try:
            value, bound, _ = read_secret_record(self.widget_path(target, name))
        except (OSError, ValueError):
            value = bound = None
        if value and bound == target and door_providers.key_mark(value) == record.get("value_mark"):
            return dict(record, value=value)
        return {k: record[k] for k in record if k != "value"}

    def keep_widget(self, target, record, secret):
        """A widget that is at Cloudflare: its secret in the door's own secrets first, and then its record. app=False:
        a second guard, so that the file is never read as the owner's key of an app.

        One widget has one record, the last one: each other row with its site key in the same account goes, whether
        another name of that account in the door's file has it or the widget had another name, for widgets_for counts
        each row as a widget. The secret's file of such a row goes after the record is on the disk."""
        write_secret_file(self.widget_path(target, record["name"]), secret, target=target, app=False)
        with self.lock:
            held = self.widgets()
            before = [(t, name) for t, of in held.items() for name, w in of.items()
                      if (t, name) != (target, record["name"]) and
                      all(w.get(k) == record[k] for k in ("account_id", "sitekey"))]
            for t, name in before:
                del held[t][name]
            held.setdefault(target, {})[record["name"]] = dict(
                record, value_mark=door_providers.key_mark(secret), at=round(now()))
            write_json(WIDGETS_FILE, held, sync=True)
            for t, name in before:
                with contextlib.suppress(OSError):      # one that stays is sealed, and no record leads to it
                    os.remove(self.widget_path(t, name))

    def note_widget(self, target, name, agent):
        """The note that the door asks Cloudflare for this widget now, on the disk before it does: `asked`, in the
        record of the widget that it had under this name, or as a row of its own, which gives no secret to anything.
        keep_widget puts the whole record in its place. agent None: Cloudflare made none, so the note goes."""
        with self.lock:
            held = self.widgets()
            of = held.setdefault(target, {})
            row = of.pop(name, None) or {"name": name, "agent": agent, "settings": []}
            row.pop("asked", None)
            if agent is not None:
                row["asked"] = round(now())
            if agent is not None or row.get("sitekey"):
                of[name] = row
            write_json(WIDGETS_FILE, held, sync=True, named=True)

    def widget_agent(self, site_key):
        "The agent whose widget has this site key, in whatever account and under whatever name, or None."
        return next((w.get("agent") for of in self.widgets().values() for w in of.values()
                     if w.get("sitekey") == site_key), None)

    def widgets_for(self, agent, setting):
        "Each (provider account, name) of the widgets that this agent made for this one setting, <app>:<NAME>."
        return [(target, name) for target, of in sorted(self.widgets().items()) for name, w in sorted(of.items())
                if w.get("agent") == agent and setting in w["settings"]]

    def widget_setting(self, access, target, name, agent, setting):
        """The secret of a widget, for the host's stdin. The decision found it in the record (door_targets), and a call
        in between can have changed that, so the door reads the record again now."""
        if f"app:{setting}" in (access.get("credentials") or {}) or \
                self.widgets_for(agent, setting) != [(target, name)]:
            raise Refused(f"what the door holds for {setting} changed in this moment: send the same call again")
        secret = (self.widget(target, name) or {}).get("value")
        if not secret:
            raise Refused(f"the door cannot read the secret of the widget {name!r} of {target}: send its turnstile-new "
                          f"with the same words again, which takes it from Cloudflare")
        return secret.encode()

    def key_said(self, target, action, outcome, why):
        """One line of the record for a work key that the door made or ended. A failure with the same words is said
        once in KEY_SAID_AGAIN seconds, so a call that an agent sends again and again fills no record."""
        if outcome == "failed":
            last = self.key_failures.get(target)
            if last and last[0] == why and now() - last[1] < KEY_SAID_AGAIN:
                return
            self.key_failures[target] = (why, now())
        else:
            self.key_failures.pop(target, None)
        self.record.add(caller="door", target=target, action=action, kind="key", outcome=outcome, why=why)

    def provider_ctx(self, access, target):
        return {"credentials": dict(self.credential(access, target), owner=target.partition(":")[2]),
                "http": self.http, "secret": lambda ref: self.secret(ref, target=target),
                "key_kind": lambda mark: self.key_kind(target, mark),
                "keep_key_kind": lambda mark, key: self.keep_key_kind(target, mark, key),
                "work_key": lambda: self.work_key(target),
                "keep_work_key": lambda made: self.keep_work_key(target, made),
                "key_lock": self.held(self.key_locks, target), "now": now, "sleep": time.sleep,
                "widget_lock": self.widget_lock, "widget": lambda name: self.widget(target, name),
                "keep_widget": lambda record, secret: self.keep_widget(target, record, secret),
                "note_widget": lambda name, agent: self.note_widget(target, name, agent),
                "widget_agent": self.widget_agent,
                "off_on": lambda: self.off_on_note(target),
                "keep_off_on": lambda note: self.keep_off_on(target, note),
                "said": lambda action, outcome, why: self.key_said(target, action, outcome, why),
                "keep": lambda kind, value, about=None: self.forget_minted(value) if kind == "revoked" else
                self.keep_minted(value, about),
                "made": lambda key: self.keep_made(target, key),
                "repos": self.repo_record,
                "account": lambda account_id: self.keep_account(access, target, account_id),
                "minted_secret": self.minted_secret, "aws_token": self.aws_token, "aws_sessions": self.aws_sessions,
                "host": lambda host, op, args, stdin: self.ssh(access["hosts"][host],
                                                               {"v": 1, "op": op, "args": args}, stdin),
                "run": lambda argv, stdin, env: run_program(argv, stdin, env)}

    def ssh_call(self, host, req, stdin):
        """One request through a host's second sshd, as ops-agent with the door's key, pinned to its host key. The
        door reads HOST_OUT_MAX of the answer at most, and a host's help, which answers at once, gets HELP_WAIT: the
        host sweep asks it of each host in turn, and one host that hangs must not hold the others for an hour. So
        does its safety-file, which a decision waits for."""
        known = os.path.join(P(STATE), f"known_hosts-{host['address']}-{host.get('port', SSHD_PORT)}")
        line = f"[{host['address']}]:{host.get('port', SSHD_PORT)} {host['host_key']}\n"
        os.makedirs(os.path.dirname(known), mode=0o700, exist_ok=True)
        with open(known, "w") as f:
            f.write(line)
        argv = ["ssh", "-T", "-p", str(host.get("port", SSHD_PORT)), "-i", P(SSH_KEY), "-o", "IdentitiesOnly=yes",
                "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes",
                "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", f"ops-agent@{host['address']}",
                base64.b64encode(json.dumps(req).encode()).decode()]
        wait = {"help": HELP_WAIT, "safety-file": HELP_WAIT, "operator-user": PEER_READ_WAIT}.get(req.get("op"), 3600)
        return run_program(argv, stdin, {}, timeout=wait, limit=HOST_OUT_MAX)

    # ---- the hub's two rights
    def hub_allowed(self, address, token, which):
        hub = (self.access().get("hub") or {})
        want = read_json(HUB_FILE, {}).get(which)
        return address == hub.get("address") and isinstance(token, str) and isinstance(want, str) and \
            hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), want)

    def github_tokens(self, agent, repos):
        """The hub asks for one agent's tokens, and names each grant: the door makes one for a repository that the
        access file gives that agent, or one in its business's pool, because the manager hands out what the pool
        holds, at no more than the level there. One installation token for each owner and level, from the door's App
        of that owner (credentials github:<owner>). One of the product's own repositories gets none, whatever the file
        gives, and its error says that no grant works (VENDOR_TOKEN_WORDS)."""
        access = self.access()
        me = (access.get("agents") or {}).get(agent)
        if me is None:
            raise Refused(f"{agent} is not in the door's access file")
        granted = me.get("github") or {}
        pool = (access.get("pools") or {}).get(me.get("business")) or {}
        levels = list(GITHUB_ACCESS)
        groups, refused, vendors = {}, [], []
        operator, kept, narrow = bool(me.get("servers") or me.get("business")), [], []
        own = repo_apps()
        if own is None:     # a repository may have an App of its own that the door cannot read now: no token at all
            raise Refused(f"the door cannot read its record of the Apps of one repository ({REPO_APPS_FILE})")
        for repo, level in sorted((repos or {}).items()):
            if door_targets.vendor(repo):
                vendors.append(repo)
                continue
            tops = [levels.index(x) for x in (granted.get(repo), pool.get(repo)) if x in GITHUB_ACCESS]
            if level not in GITHUB_ACCESS or not tops or levels.index(level) > max(tops):
                refused.append(repo)
                continue
            # new-projects plan N3: no deploy token on a repository that the door made, and no write token on it for
            # an Operator, whose workflow files there go through the door
            if self.repo_record("made", repo) and (level == "deploy" or (level == "write" and operator)):
                kept.append(repo)
                continue
            # M2: a repository with an App of its own gets its tokens from that App only, never from the door's own
            # App of its owner, and at read or write only, which is all that such an App holds
            app = own.get(repo.lower())
            if app and level not in ("read", "write"):
                narrow.append(repo)
                continue
            groups.setdefault((repo.split("/")[0], level, app["app_id"] if app else None), []).append(repo)
        tokens, errors = [], [{"repos": [r], "error": "neither the door's access file nor the business's pool gives "
                                                      "this agent that level"} for r in refused]
        errors += [{"repos": [r], "error": "this repository has a GitHub App of its own, which gives read or write and "
                                          "nothing more"} for r in narrow]
        errors += [{"repos": [r], "error": VENDOR_TOKEN_WORDS} for r in vendors]
        errors += [{"repos": [r], "error": "the door made this repository: it makes no deploy token on it, and no write "
                                          "token for an Operator, whose workflow files there go through the door"}
                   for r in kept]
        # the highest level first, as the hub's own path sends them: the session's GH_TOKEN is the first token
        # (fleet.py integration_env), so gh and the GitHub tool get the token that does the most; at one level, a
        # repository's own App before the door's own App of that owner (M2: the developer agents' source)
        for (owner, level, app_id), names in sorted(groups.items(), key=lambda g: (-levels.index(g[0][1]),
                                                                                  0 if g[0][2] else 1, g[0][0])):
            conf = {"app_id": app_id} if app_id else github_app(access, owner) or sole_app(access) or {}
            try:
                ctx = {"credentials": dict(conf, owner=owner), "http": self.http, "secret": self.secret}
                jwt = repo_app_jwt(app_id) if app_id else \
                    door_providers.app_jwt(conf["app_id"], self.secret(conf.get("secret")))
                inst = self.installation(jwt, names)
                # new-projects plan N1: a repository that the installation no longer lists (deleted on GitHub, or no
                # longer selected) is dropped before the token, so that it does not stop the tokens of the others
                listed = self.selected(jwt, inst)
                fault = repo_app_installation_fault(inst, listed, names[0].lower()) if app_id else None
                if fault:
                    raise Refused(fault)
                if listed is not None:
                    gone = [n for n in names if n.lower() not in listed]
                    if gone:
                        errors.append({"repos": gone, "error": "GitHub does not list it in the App's installation: it "
                                                               "was deleted, or it is not selected there"})
                    names = [n for n in names if n.lower() in listed]
                    if not names:
                        continue
                status, got = self.http("POST", f"https://api.github.com/app/installations/{inst['id']}/access_tokens",
                                        {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json",
                                         "Content-Type": "application/json"},
                                        json.dumps({"repositories": [n.split("/", 1)[1] for n in names],
                                                    "permissions": token_permissions(
                                                        level, inst.get("permissions"))}).encode())
                if status != 201 or not isinstance(got.get("token"), str):
                    raise door_providers.Stop(f"GitHub gave no token ({status})")
                tokens.append({"token": got["token"], "expires_at": got.get("expires_at"), "access": level,
                               "repos": names})
                del ctx
            except (KeyError, Refused, door_providers.Stop) as e:
                errors.append({"repos": names, "error": str(e)})
        self.record.add(caller="hub", target="github", action="token", kind="token",
                        outcome="done" if tokens else "failed", why=f"{agent}: {len(tokens)} tokens")
        return tokens, errors

    REPO_APP_LOCK = threading.Lock()    # one conversion at a time: a second ask gets 503 and does not wait

    def repo_app_code(self, data):
        """POST /github/app-code (the order of `main` on GitHub, M2, row 6): GitHub's one-time code of a manifest flow,
        converted here into the App of one repository, whose key the door keeps and never gives out. The code is the
        credential of that call (POST /app-manifests/<code>/conversions, with no token), so the door converts it at
        once and keeps nothing of it. Its answer holds the App's id, slug, owner, permissions, the page that installs
        it and the SHA-256 of its key's public half, which GitHub's App page shows: no secret. An App of another owner
        or with other permissions (repo_app_fault) is refused after GitHub made it: its key is dropped, and the owner
        deletes it on its page. One App for each repository: a second code for a repository that has one is refused
        before GitHub is asked. None for one of the product's own repositories that no App may reach (VENDOR_REPOS)."""
        extra = sorted(set(data) - {"code", "repo"})
        if extra:
            raise Refused(f"unknown field {extra[0]}")
        code, repo = data.get("code"), data.get("repo")
        if not isinstance(code, str) or not MANIFEST_CODE.fullmatch(code):
            raise Refused("code is GitHub's one-time code of the manifest flow")
        if not isinstance(repo, str) or not door_targets.REPO.fullmatch(repo):
            raise Refused("repo is the repository's owner/name")
        repo = repo.lower()
        made_at_press = ("GitHub may have made this code's App at the owner's press: the owner deletes it on the "
                         "account's Apps page on GitHub")
        if door_targets.vendor(repo):
            raise Refused(f"{repo} is one of the product's own repositories that no App of the door reaches. "
                          f"{made_at_press}")
        held = repo_apps()
        if held is None:
            raise Refused(f"the door cannot read its record of the Apps of one repository ({REPO_APPS_FILE}). "
                          f"{made_at_press}")
        old = held.get(repo)
        if old:
            # a redo after the check of the owner's press failed (M2): the door takes a second App for the repository
            # only when GitHub no longer knows the first one or no longer takes its key, which only its owner can
            # change on GitHub
            try:
                repo_app_path(old["app_id"])
            except Refused:
                raise Refused(f"the door holds the App {old['app_id']} for {repo} but no key file of its own for it, "
                              f"so it cannot ask GitHub about it: a code sent again changes nothing until root on the "
                              f"door's server removes {repo} from {REPO_APPS_FILE} or gives the key's file mode 400. "
                              f"{made_at_press}") from None
            gone = self.repo_app_gone(old["app_id"])
            if gone is None:
                raise Refused(f"the door cannot tell now whether GitHub still has the App {old['app_id']} of {repo}: "
                              f"send the code again in a moment. {made_at_press}")
            if not gone:
                raise Refused(f"the door holds the App {old['app_id']} for {repo} already: it takes no second one "
                              f"while GitHub has the first. {made_at_press}; to replace the first, the owner deletes "
                              f"it on GitHub, then makes the App again")
        # the key's folder first, so that a folder that is not the door's own leaves no App on GitHub without a key
        folder = P(REPO_APPS_DIR)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        info = os.lstat(folder)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
            raise Refused(f"{REPO_APPS_DIR} is not the door's own folder with mode 700: root makes it so first")
        spent = hashlib.sha256(code.encode()).hexdigest()[:16]
        status, made = self.http("POST", f"{GitHub.API}/app-manifests/{code}/conversions",
                                 {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}, b"")
        del code
        if status != 201:
            # every attempt leaves a line: a code that GitHub refuses just after the owner's press may have been
            # converted by another party first (the listener and the hub carry it), and the record shows it
            self.record.add(caller="hub", target="github", action="repo-app", kind="rule", outcome="failed",
                            why=f"{repo}: GitHub answered {status} to the code {spent}...")
            raise door_providers.Stop(f"GitHub made no App of this code ({status}): a code works once, within an hour "
                                      f"of the owner's press. If no conversion of it was meant before, another party "
                                      f"may hold that App's key: the owner deletes, on the account's Apps page, each "
                                      f"App that the door does not hold")
        fault = repo_app_fault(made, repo)
        if fault:
            if isinstance(made, dict):
                made.pop("pem", None)
            self.record.add(caller="hub", target="github", action="repo-app", kind="rule", outcome="refused",
                            why=f"{repo}: {fault}")
            raise Refused(f"{fault}, so the door kept no key of it. GitHub made it anyway: the owner deletes it at "
                          f"{repo_app_page(made)}")
        pem, app_id = made.pop("pem"), made["id"]
        made.pop("client_secret", None)
        made.pop("webhook_secret", None)
        path = os.path.join(folder, f"{app_id}.pem")
        try:
            return self.repo_app_keep(repo, made, pem, app_id, path, held)
        except Exception as e:
            self.record.add(caller="hub", target="github", action="repo-app", kind="rule", outcome="failed",
                            why=f"{repo}: App {app_id} made, its key not kept ({e.__class__.__name__})")
            raise

    def repo_app_gone(self, app_id):
        """True when GitHub no longer knows this App of a repository (its owner deleted it: GET /app with its own JWT
        answers 404, or 401 while the door's own App's JWT gets 200), False when GitHub has it, None when the door
        cannot tell (no key file, no answer, a 401 that its own App cannot rule out as the clock's)."""
        try:
            jwt = repo_app_jwt(app_id)
        except (Refused, door_providers.Stop):
            return None
        head = {"Accept": "application/vnd.github+json"}
        status, _ = self.http("GET", f"{GitHub.API}/app", dict(head, Authorization="Bearer " + jwt), None)
        if status in (200, 404):
            return status == 404
        if status != 401:
            return None
        # GitHub answers 401 also for a JWT that its clock refuses: a 401 counts as gone only while a JWT of the door's
        # own App, made by the same clock, gets 200 in the same call (the readers' round of 27 November 2026)
        own = next((c for k, c in sorted((self.access().get("credentials") or {}).items())
                    if k.lower().startswith("github:") and isinstance(c, dict) and c.get("app_id") and
                    c.get("secret")), None)
        if own is None:
            return None
        try:
            control = door_providers.app_jwt(own["app_id"], self.secret(own["secret"]))
        except (Refused, door_providers.Stop):
            return None
        status, _ = self.http("GET", f"{GitHub.API}/app", dict(head, Authorization="Bearer " + control), None)
        return True if status == 200 else None

    def repo_app_keep(self, repo, made, pem, app_id, path, held):
        """The key's file and the record of one App of a repository that GitHub made (repo_app_code)."""
        try:
            out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        except OSError as e:
            raise Refused(f"the door could not make the file of the App {app_id}'s key ({e.__class__.__name__}): "
                          f"the owner deletes the App at {repo_app_page(made)}") from None
        try:
            data = pem.encode("ascii")
            while data:
                data = data[os.write(out, data):]
            os.fsync(out)
        finally:
            os.close(out)
        del pem
        public = subprocess.run(["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"], capture_output=True,
                                timeout=20)
        key_sha256 = base64.b64encode(hashlib.sha256(public.stdout).digest()).decode() \
            if public.returncode == 0 and public.stdout else None
        owner = made["owner"]
        facts = {"app_id": app_id, "slug": made["slug"], "owner": owner["login"].lower(),
                 "permissions": dict(sorted(made["permissions"].items())), "made": int(now()),
                 "key_sha256": key_sha256}
        write_json(REPO_APPS_FILE, dict(held, **{repo: facts}), sync=True)
        old = held.get(repo)
        if old and old.get("app_id") != app_id:     # an App that GitHub no longer knows, or whose key it refuses
            with contextlib.suppress(OSError):
                os.remove(os.path.join(os.path.dirname(path), f"{int(old['app_id'])}.pem"))
        self.record.add(caller="hub", target="github", action="repo-app", kind="rule", outcome="done",
                        why=f"{repo}: App {app_id} ({made['slug']})" +
                            (f", in place of the App {old['app_id']}, whose key GitHub no longer takes" if old else ""))
        return dict(facts, repo=repo, install=f"https://github.com/apps/{made['slug']}/installations/new")

    def installation(self, jwt, names):
        """The installation of the door's App that holds these repositories, from the first of them that GitHub
        answers for: a repository that GitHub no longer has answers 404, and the next one asks."""
        for name in names:
            status, inst = self.http("GET", f"https://api.github.com/repos/{name}/installation",
                                     {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json"}, None)
            if status == 200 and isinstance(inst, dict) and isinstance(inst.get("id"), int) \
                    and not isinstance(inst.get("id"), bool):
                return inst
        raise door_providers.Stop("GitHub gave no installation of the App for these repositories")

    SELECTED = {}       # installation id -> (time, its repositories in lower case), for a minute
    SELECTED_IDS = {}   # installation id -> {owner/name in lower case: GitHub repository id}, paired with SELECTED

    def selected(self, jwt, inst):
        """The repositories of an installation that has selected repositories, in lower case and kept a minute, or
        None for one that has all of them, or more than the door reads."""
        if inst.get("repository_selection") != "selected":
            return None
        got = self.SELECTED.get(inst["id"])
        if got and got[0] > now() - 60:
            return got[1]
        repo_ids = {}
        repos = self.installation_repos(jwt, inst["id"], inst.get("account", {}).get("login", "?"), ids=repo_ids)
        if repos is not None:
            self.SELECTED[inst["id"]] = (now(), repos)
            self.SELECTED_IDS[inst["id"]] = repo_ids
        return repos

    def installation_repos(self, jwt, iid, login, active=False, ids=None):
        """Every repository of one installation, in lower case, read with a token of metadata only; None when it has
        more than the door reads. A page that GitHub does not give (a 5xx, a rate limit) is an error, never the end of
        the list: a short list would mark repositories that the App reaches as unreached for the hub (github_reach)
        and drop them from a token as no longer listed (selected; the coordinator's validator of 26 November 2026).
        active (github_repos): archived repositories are left out. ids: optional dict populated with
        {owner/name in lower case: GitHub repository id} when GitHub returns valid positive integer ids."""
        status, got = self.http("POST", f"{GitHub.API}/app/installations/{iid}/access_tokens",
                                {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json",
                                 "Content-Type": "application/json"},
                                json.dumps({"permissions": {"metadata": "read"}}).encode())
        token = got.get("token") if status == 201 and isinstance(got, dict) else None
        if not isinstance(token, str):
            raise door_providers.Stop(f"GitHub gave no token to read {login}'s installation ({status})")
        repos = set()
        for page in range(1, GITHUB_REACH_PAGES + 1):
            status, got = self.http("GET", f"{GitHub.API}/installation/repositories?per_page=100&page={page}",
                                    {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}, None)
            rows = got.get("repositories") if status == 200 and isinstance(got, dict) else None
            if not isinstance(rows, list):
                raise door_providers.Stop(f"GitHub gave no list of {login}'s repositories ({status})")
            rows = [r for r in rows or [] if isinstance(r, dict)]
            for r in rows:
                if isinstance(r.get("full_name"), str) and not (active and r.get("archived")):
                    full = r["full_name"].lower()
                    repos.add(full)
                    if ids is not None and github_id(r.get("id")):
                        ids[full] = r["id"]
            if len(rows) < 100:
                return repos
        return None

    def github_repos(self):
        """Every repository that the door's GitHub Apps reach, for the app's list that gives an agent its repositories
        (9 November 2026, the owner's yes to that list): {"accounts": {account: {"name": the account as GitHub writes
        it, "repos": [owner/name, ...]}}}, account and repository names in lower case. Unlike github_reach it lists an
        installation that has all its account's repositories too. Archived repositories and suspended installations
        are left out; an installation with more than the door reads is an error."""
        apps = sorted({(str(c["app_id"]), str(c["secret"]).lower())
                       for k, c in (self.access().get("credentials") or {}).items()
                       if k.lower().startswith("github:") and isinstance(c, dict) and c.get("app_id") and c.get("secret")})
        accounts, ids = {}, {}
        for app_id, ref in apps:
            jwt = door_providers.app_jwt(app_id, self.secret(ref))
            status, installs = self.http("GET", f"{GitHub.API}/app/installations?per_page=100",
                                         {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json"},
                                         None)
            if status != 200 or not isinstance(installs, list):
                raise door_providers.Stop(f"GitHub gave no list of the App's installations ({status})")
            for one in installs:
                account = (one.get("account") if isinstance(one, dict) else None) or {}
                iid, login = one.get("id") if isinstance(one, dict) else None, account.get("login")
                if isinstance(iid, bool) or not isinstance(iid, int) or not isinstance(login, str) or \
                        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login) or one.get("suspended_at"):
                    continue
                listed = self.installation_repos(jwt, iid, login, active=True, ids=ids)
                if listed is None:
                    raise door_providers.Stop(f"{login} has more repositories than the door reads")
                entry = accounts.setdefault(login.lower(), {"name": login, "repos": set()})
                entry["repos"] |= {r for r in listed if door_targets.REPO.fullmatch(r) and
                                   r.split("/")[0] == login.lower()}
                # M2: whether an installation of the door's own App holds all the account's repositories, the one
                # fact that tells the order's two branches apart; its key is on the door only
                entry["whole"] = entry.get("whole", False) or one.get("repository_selection") == "all"
        for repo in self.repo_apps_reached(ids=ids):       # M2: the one repository of each App of its own
            accounts.setdefault(repo.split("/")[0], {"name": repo.split("/")[0], "repos": set()})["repos"].add(repo)
        kept_ids = {r: ids[r] for e in accounts.values() for r in e["repos"] if r in ids}
        out = {"accounts": {a: {"name": e["name"], "repos": sorted(e["repos"]), "whole": e.get("whole", False)}
                            for a, e in sorted(accounts.items())}}
        if kept_ids:
            out["ids"] = kept_ids
        return out

    REACH_LOCK = threading.Lock()   # one read by repository id at a time: a second ask gets 503 and does not wait

    def github_repo_reach(self, data):
        """POST /github/repo-reach, for the hub's owner route and the proof of step M5 of the order of `main` on GitHub
        (version 17): whether one repository, by its id, is in an installation of the door's GitHub Apps (the agents'
        App in REPO_APPS_FILE and the door's own App in credentials). By the id, so that a rename does not hide it, and
        in every installation, also one with all its account's repositories (installation_holds). An installation or an
        App that the door cannot read in full says why (a word of REACH_WORDS) and "unknown", never "no", and so does
        a read that takes more than REACH_BUDGET seconds. "no" needs each installation's "no", REPO_APPS_FILE readable,
        the Apps of the door's files equal to the Apps of known, and each App's known ids found in that App's
        installations. The answer holds ids, counts and fixed words only: no token, no repository name and no account
        name."""
        repo_id, known = reach_form(data)
        deadline = REACH_CLOCK() + REACH_BUDGET
        apps = {}
        for k, c in (self.access().get("credentials") or {}).items():
            if k.lower().startswith("github:") and isinstance(c, dict) and c.get("app_id") and c.get("secret"):
                apps.setdefault(str(c["app_id"]), set()).add(("secret", str(c["secret"]).lower()))
        own = repo_apps()
        if own is not None:
            for entry in own.values():
                apps.setdefault(str(entry["app_id"]), set()).add(("repo_app", str(entry["app_id"])))
        rows, found = [], {}
        for app_id in sorted(apps):
            found[app_id] = set()
            try:
                self.app_holds(app_id, sorted(apps[app_id]), repo_id, known.get(app_id) or [], deadline,
                               found[app_id], rows)
            except ReachLate:
                rows.append({"app_id": app_id, "installation": None, "in": "unknown", "why": "out_of_time"})
                break
            except Exception:       # an answer cut short (IncompleteRead) or any other fault: "unknown", never none
                rows.append({"app_id": app_id, "installation": None, "in": "unknown", "why": "failed"})
        if own is None:             # REPO_APPS_FILE is present but unreadable: fail closed, never "no"
            rows.append({"app_id": None, "installation": None, "in": "unknown", "why": "no_list"})
        names = sorted(apps)
        if any(r["in"] == "yes" for r in rows):
            verdict = "yes"
        elif rows and all(r["in"] == "no" for r in rows) and names == sorted(known) and \
                all(found.get(a, set()) == set(known[a]) for a in names):
            verdict = "no"      # an App that no read covered, or a known repository that its reads did not find
        else:
            verdict = "unknown"
        return {"repo_id": repo_id, "in": verdict, "apps": names,
                "known": {a: sorted(found.get(a, set())) for a in names}, "installations": rows}

    def reach_call(self, deadline, method, url, headers, data=None):
        "One call of GitHub for the read by repository id, while its time lasts."
        if REACH_CLOCK() > deadline:
            raise ReachLate()
        return self.http(method, url, headers, data)

    def app_holds(self, app_id, sources, repo_id, known, deadline, found, rows):
        """The rows of one App, added to rows one by one, so that a read that stops keeps those before. With the first
        of its keys that GitHub takes (a stale second key of the same App does not make each answer "unknown"), every
        installation, each with a JWT made just before its use, so that the JWT's nine minutes do not end in a long
        read. Supports both secret-ref credentials ("secret", ref) and per-repository Apps ("repo_app", app_id) whose
        keys stay on disk in REPO_APPS_DIR. The list of installations is read again after the reads: an installation
        that went from a page read already moves another one out of the read, and one can come during the read, so two
        lists that differ are no_list."""
        make_jwt = installs = None
        signed = False
        for source in sources:
            kind, target = source if isinstance(source, tuple) else ("secret", source)
            try:
                if kind == "repo_app":
                    make = lambda tid=int(target): repo_app_jwt(tid)
                else:
                    key = self.secret(target)
                    make = lambda key=key: door_providers.app_jwt(app_id, key)
                jwt = make()
            except (Refused, door_providers.Stop, ValueError, OSError, subprocess.SubprocessError):
                continue
            signed = True
            installs = self.app_installations(jwt, deadline)
            if installs is not None:
                make_jwt = make
                break
        if installs is None:
            rows.append({"app_id": app_id, "installation": None, "in": "unknown",
                         "why": "no_list" if signed else "no_key"})
            return
        for one in installs:
            row = dict({"app_id": app_id}, **self.installation_holds(make_jwt(), one, repo_id, known, deadline))
            found.update(row["known"])
            rows.append(row)
        again = self.app_installations(make_jwt(), deadline)
        if again is None or {o["id"] for o in again} != {o["id"] for o in installs}:
            rows.append({"app_id": app_id, "installation": None, "in": "unknown", "why": "no_list"})

    def app_installations(self, jwt, deadline):
        """Every installation of one App, page by page until a page of fewer than 100; None when GitHub does not give a
        page, gives a row with no id or one installation twice, or has more than the door reads."""
        rows, seen = [], set()
        for page in range(1, REACH_ID_PAGES + 1):
            status, got = self.reach_call(deadline, "GET", f"{GitHub.API}/app/installations?per_page=100&page={page}",
                                          {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json"})
            if status != 200 or not isinstance(got, list) or len(got) > 100:
                return None
            for one in got:
                iid = one.get("id") if isinstance(one, dict) else None
                if not github_id(iid) or iid in seen:
                    return None
                seen.add(iid)
                rows.append(one)
            if len(got) < 100:
                return rows
        return None

    def installation_holds(self, jwt, one, repo_id, known, deadline):
        """Whether one installation holds the repository repo_id, and which of the known ids it holds, in two readings
        with one token of that installation that has metadata read only and no limit of repositories (a token limited
        to some repositories reads only those), which the door ends after the read. First GitHub's own answer for the
        id (repo_seen). Then every page of the installation's repositories (installation_ids). A repository that goes
        and one that comes between two pages keep total_count, and move another one into a page that the door read
        already, so a read of the pages alone can miss it: "no" needs the first reading's 404 too, and where the first
        reading says nothing (a public repository, which every token reads, or an error), two reads of every page with
        the same ids. A known id is found when both readings find it."""
        iid, selection = one["id"], one.get("repository_selection")
        row = {"installation": iid, "selection": selection if selection in ("all", "selected") else None,
               "total_count": None, "read": 0, "direct": None}
        status, got = self.reach_call(deadline, "POST", f"{GitHub.API}/app/installations/{iid}/access_tokens",
                                      {"Authorization": "Bearer " + jwt, "Accept": "application/vnd.github+json",
                                       "Content-Type": "application/json"},
                                      json.dumps({"permissions": {"metadata": "read"}}).encode())
        token = got.get("token") if status == 201 and isinstance(got, dict) else None
        if not isinstance(token, str):      # also a suspended installation: GitHub gives it no token
            return dict(row, known=[], why="no_token", **{"in": "unknown"})
        try:
            direct = self.repo_seen(token, repo_id, deadline)
            row["direct"] = {True: "yes", False: "no", None: None}[direct]
            ids, total, why = self.installation_ids(token, deadline)
            row.update(total_count=total, read=len(ids))
            again = set()
            if not why and direct is not False and repo_id not in ids:
                # two reads that end with no word each hold exactly total_count ids, so equal ids are equal counts
                again, _, why = self.installation_ids(token, deadline)
                if not why and again != ids:
                    why = "list_changed"
            out = dict(row, known=[k for k in known if k in ids and self.repo_seen(token, k, deadline) is True])
        finally:
            with contextlib.suppress(Exception):    # the token ends now, not an hour later
                self.http("DELETE", f"{GitHub.API}/installation/token",
                          {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}, None)
        if direct is True or repo_id in ids | again:    # a read that stopped can say "yes", never "no"
            return dict(out, **{"in": "yes"})
        if why:
            return dict(out, why=why, **{"in": "unknown"})
        return dict(out, **{"in": "no"})

    def repo_seen(self, token, repo_id, deadline):
        """GitHub's own answer whether an installation's token reaches one repository, by its id (GET
        /repositories/<id>): True for 200 with that id and a private repository, False for 404, and None for any
        other answer: a public repository, which every token reads, or an error."""
        status, got = self.reach_call(deadline, "GET", f"{GitHub.API}/repositories/{repo_id}",
                                      {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
        if status == 404:
            return False
        if status == 200 and isinstance(got, dict) and github_id(got.get("id")) and got["id"] == repo_id and \
                got.get("private") is True:
            return True
        return None

    def installation_ids(self, token, deadline):
        """One read of every page of an installation's repositories: (the ids, total_count, None) when it read exactly
        total_count ids and then a page of fewer than 100 (an empty one after a full page: a total_count too low by a
        whole page ends on a full page), or (what it read, total_count or None, a word of REACH_WORDS)."""
        ids, total, page = set(), None, 0
        while True:
            page += 1
            status, got = self.reach_call(deadline, "GET",
                                          f"{GitHub.API}/installation/repositories?per_page=100&page={page}",
                                          {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
            repos = got.get("repositories") if status == 200 and isinstance(got, dict) else None
            count = got.get("total_count") if isinstance(repos, list) else None
            if not isinstance(count, int) or isinstance(count, bool) or count < 0 or len(repos) > 100 or \
                    not all(isinstance(r, dict) and github_id(r.get("id")) for r in repos):
                return ids, total, "no_page"
            if total is None:
                total = count
                if count > REACH_ID_PAGES * 100:
                    return ids, total, "too_many"
            elif count != total:
                return ids, total, "count_changed"
            got_ids = {r["id"] for r in repos}
            # an id twice, or more ids than total_count: the list changed while the door read it
            if len(got_ids) != len(repos) or got_ids & ids or len(ids) + len(repos) > count:
                return ids, total, "list_changed"
            ids |= got_ids
            if len(repos) < 100:
                return (ids, total, None) if len(ids) == count else (ids, total, "short_page")

    def github_key(self, app_id, ref=None):
        """One key of an App of the door's file, for the hub's renewal of the key that it held (plan 13, item 4, the
        coordinator's yes of 7 November 2026): the references that the file names for that App, and of ref (the first
        of them, or another key that the door still holds) its fingerprint as GitHub's page shows it, whether GitHub
        still takes it, and the App's settings page. No key and no token leaves the door."""
        app_id = str(app_id or "")
        if not re.fullmatch(r"[1-9][0-9]{0,11}", app_id):
            raise Refused("app_id is the App's number")
        used = sorted({c["secret"].lower() for k, c in (self.access().get("credentials") or {}).items()
                       if k.lower().startswith("github:") and isinstance(c, dict) and str(c.get("app_id")) == app_id
                       and isinstance(c.get("secret"), str)})
        if not used:
            raise Refused(f"the door's file names no key of App {app_id}")
        ref = ref or used[0]
        pem = door_providers.app_pem(self.secret(ref))
        try:
            der = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem.encode(),
                                 capture_output=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            raise door_providers.Stop("openssl could not read the App key") from None
        if der.returncode != 0 or not der.stdout:
            raise door_providers.Stop("openssl could not read the App key")
        out = {"used": used, "ref": ref,
               "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(der.stdout).digest()).decode()}
        status, app = self.http("GET", f"{GitHub.API}/app", {"Authorization": "Bearer " + door_providers.app_jwt(
            app_id, pem), "Accept": "application/vnd.github+json"}, None)
        if status == 401:
            return dict(out, signs=False)
        if status != 200 or not isinstance(app, dict):
            raise door_providers.Stop(f"GitHub did not say whether it takes the App key ({status})")
        owner = app.get("owner") if isinstance(app.get("owner"), dict) else {}
        login, slug = owner.get("login"), app.get("slug")
        if not (isinstance(login, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login) and
                isinstance(slug, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug)):
            raise door_providers.Stop("GitHub gave no account and no name of the App")
        where = f"organizations/{login}/settings" if owner.get("type") == "Organization" else "settings"
        return dict(out, signs=True, owner=login, page=f"https://github.com/{where}/apps/{slug}")

    def store_facts(self, data):
        """POST /store: what one store of an agent's GitOps repository is, for the hub's request of a key for it.
        (200, {provider, region, organization, project}) or (422, {error: <a word of STORE_ERRORS>}); Refused for a
        body that is not in its form, and Stop when GitHub does not answer. The form and the agent's GitOps target are
        checked before any read of GitHub. The file is read at the head of the branch that the door commits to for
        that target (its own branch, else the repository's default one), and each read names that one commit."""
        agent, repo, path, kind, store, namespace = store_form(data)
        access = self.access()
        me = (access.get("agents") or {}).get(agent)
        never = {r.lower() for r in (access.get("never") or {}).get("repos") or [] if isinstance(r, str)}
        entry = door_targets.repo_entry(me, repo, ("gitops",)) if isinstance(me, dict) else None
        if entry is None or door_targets.vendor(repo) or repo.lower() in never:
            return 422, {"error": "no_target"}
        if door_targets.gitops_path_refused(path, access) or path.count("/") > STORE_FOLDERS_MOST:
            return 422, {"error": "no_file"}        # a secret path, one of the exposure register, or one too deep
        hub = GitHub(self, access, repo)
        try:
            branch = entry["branch"] if isinstance(entry.get("branch"), str) and entry["branch"] else hub.branch()
            ref = hub.head(branch)          # one commit for each read below: a push between them changes none
            raw = hub.file_at_head(path, ref, sure=True)
            if raw is None:
                hub.listing("", ref)        # GitHub's 404 for the whole repository at that commit is no missing file
                return 422, {"error": "no_file"}
            # A known limit: Kustomize with LoadRestrictionsNone can take a plain file of another folder as a resource
            # and patch it. The door reads only the folders above the file, so it does not see such a kustomization.
            if hub.folder_mark(path, ref):
                return 422, {"error": "rendered"}
        except Refused as e:            # the door has no App of the repository's owner
            raise door_providers.Stop(str(e)) from None
        except (KeyError, TypeError, ValueError):
            raise door_providers.Stop(f"GitHub gave an answer about {repo} that the door cannot read") from None
        docs = store_docs(path, raw)
        if docs is None:
            return 422, {"error": "rendered"}
        answer = store_answer(docs, kind, store, namespace)
        return 422 if "error" in answer else 200, answer

    def github_reach(self):
        """What the door's GitHub Apps reach, for the hub's marks of "What the App reaches" once the hub holds no App
        key (DevOps plan 13, item 4): each installation's settings page, built here from its account and its id and
        never taken from GitHub's answer; the accounts whose installation has all their repositories; the repositories
        of the others; the page that installs the App on another account; and the accounts that own the Apps. Every
        name in lower case. When GitHub returns repository ids, `ids` maps owner/name to its GitHub id and `own_ids`
        lists the ids of repositories with a GitHub App of their own (so a rename never leaks them into the pool).
        `actions`: the accounts whose installation holds Actions, of the App that makes this account's tokens
        (github_tokens) and read whole, so that the hub knows whose runs a token reads (readiness_actions). An account
        with a list of repositories and a second App's installation gives none: `repos` does not say whose each is.
        `actions_own`: {owner/name: whether its installation holds Actions} for each repository with a GitHub App of
        its own, whose tokens never come from its account's installation. An App or a record that the door cannot read
        gives no Actions."""
        access, actions, actions_own, listed_by, others = self.access(), set(), {}, set(), set()
        apps = sorted({(str(c["app_id"]), str(c["secret"]).lower())
                       for k, c in (self.access().get("credentials") or {}).items()
                       if k.lower().startswith("github:") and isinstance(c, dict) and c.get("app_id") and c.get("secret")})
        pages, every, repos, install, owners, ids, own_ids = {}, set(), set(), None, set(), {}, set()
        for app_id, ref in apps:
            headers = {"Authorization": "Bearer " + door_providers.app_jwt(app_id, self.secret(ref)),
                       "Accept": "application/vnd.github+json"}
            status, app = self.http("GET", f"{GitHub.API}/app", headers, None)
            slug = app.get("slug") if status == 200 and isinstance(app, dict) else None
            login = ((app.get("owner") if status == 200 and isinstance(app, dict) else None) or {}).get("login")
            if isinstance(login, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login):
                owners.add(login.lower())       # a private App reaches only the account that made it
            if install is None and isinstance(slug, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug):
                install = f"https://github.com/apps/{slug}/installations/new"
            status, installs = self.http("GET", f"{GitHub.API}/app/installations?per_page=100", headers, None)
            if status != 200 or not isinstance(installs, list):
                raise door_providers.Stop(f"GitHub gave no list of the App's installations ({status})")
            for one in installs:
                account = (one.get("account") if isinstance(one, dict) else None) or {}
                iid, login = one.get("id") if isinstance(one, dict) else None, account.get("login")
                if isinstance(iid, bool) or not isinstance(iid, int) or not isinstance(login, str) or \
                        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login):
                    continue
                pages[login.lower()] = (f"https://github.com/organizations/{login}/settings/installations/{iid}"
                                        if account.get("type") == "Organization" else
                                        f"https://github.com/settings/installations/{iid}")
                if one.get("suspended_at"):
                    continue        # it reaches nothing until the owner lets it work again, on that same page
                mints = github_app(access, login) or sole_app(access) or {}
                minted = str(mints.get("app_id")) == app_id
                reads = minted and actions_held(one)
                if not minted:
                    others.add(login.lower())
                if one.get("repository_selection") == "all":
                    every.add(login.lower())
                    if reads:
                        actions.add(login.lower())
                    continue
                listed = self.installation_repos(headers["Authorization"][7:], iid, login, ids=ids)
                if listed is None:
                    every.add(login.lower())    # more than the door reads: the hub marks none of this account's
                else:
                    repos.update(listed)
                    if reads:       # a list that the door read whole: it proves which repositories are in it
                        actions.add(login.lower())
                        listed_by.add(login.lower())
        actions -= listed_by & others
        records = repo_apps()
        for app in (records or {}).values():
            if github_id(app.get("repo_id")):
                own_ids.add(app["repo_id"])
        # M2/M5: kept the owner's to give (resource_kept)
        own = self.repo_apps_reached(ids=ids, own_ids=own_ids, actions=actions_own)
        repos.update(own)
        out = {"pages": pages, "all": sorted(every), "repos": sorted(repos), "install": install,
               "owners": sorted(owners), "own": own,
               "actions": sorted(actions) if records is not None else [], "actions_own": actions_own}
        if ids:
            out["ids"] = ids
        if own_ids:
            out["own_ids"] = sorted(own_ids)
        return out

    def repo_apps_reached(self, ids=None, own_ids=None, actions=None):
        """The repositories whose own App's installation holds them now, and only them (M2): each App counts for its
        one repository only, never for its account's others, and gives no installation page and no owner, which stay
        the door's own App's. An App that the door cannot read, or whose installation holds more than its repository
        (repo_app_installation_fault), reaches nothing (the hub then marks its repository unreached: the safe side).
        actions: optional dict populated with {owner/name: whether its installation holds Actions}, False for an App
        that reaches nothing."""
        reached = []
        for repo, app in sorted((repo_apps() or {}).items()):
            if actions is not None:
                actions[repo] = False
            try:
                jwt = repo_app_jwt(app["app_id"])
                inst = self.installation(jwt, [repo])
                if inst.get("suspended_at"):
                    continue
                listed = self.selected(jwt, inst)
            except (Refused, door_providers.Stop, KeyError, TypeError, ValueError):
                continue
            if repo_app_installation_fault(inst, listed, repo) is None:     # its one repository, and no other
                reached.append(repo)
                if actions is not None:
                    actions[repo] = actions_held(inst)
                rid = (self.SELECTED_IDS.get(inst["id"]) or {}).get(repo) if inst["id"] in self.SELECTED else None
                if not github_id(rid) and github_id(app.get("repo_id")):
                    rid = app["repo_id"]
                if github_id(rid):
                    if ids is not None:
                        ids[repo] = rid
                    if own_ids is not None:
                        own_ids.add(rid)
        return reached



# The bytes of GitHub's answer to a read of a whole tree (GitHub.head_tree): its trees API lists 100,000 entries and
# 7 MB at most, which its JSON gives in about 32 MiB; door_providers.http reads 4 MiB of other answers, and cut a tree
# of over about 15,000 entries, so that a commit of a medium monorepo was refused
TREE_MOST = 40 * 1024 * 1024

class GitHub:
    """One repository through the door's App of its owner: the commits the door makes, the filtered read of the
    GitOps repository, workflow runs, and the facts of the checks. A token of the App lasts an hour and stays here."""
    API = "https://api.github.com"
    TOKENS = {}                 # owner -> (token, until)
    BRANCHES = {}               # repository -> (its default branch, until)

    def __init__(self, door, access, repo, permissions=None):
        """permissions: a token of this object's own that asks for exactly these, and fails, naming each that the
        installation does not hold, before any request (the workflow-file form, door_targets.WORKFLOW_FORM_PERMISSIONS);
        it is never kept in TOKENS."""
        self.door, self.access, self.repo = door, access, repo
        self.permissions, self.own_token = permissions, None
        self.owner = repo.split("/")[0]
        self.run_id = None          # the run that this object's last waited dispatch started
        self.commit_sha = self.commit_branch = None     # the commit that this object made last

    def token(self):
        door_providers.own_app_refusal(self.repo)     # M2: before the cache, which holds a token of the owner's App
        if self.permissions:
            return self.narrow_token()
        got = self.TOKENS.get(self.owner.lower())
        if got and got[1] > now() + 300:
            return got[0]
        conf = github_app(self.access, self.owner) or {}
        ctx = {"credentials": dict(conf, owner=self.owner), "http": self.door.http, "secret": self.door.secret}
        try:
            token = door_providers.github_token(dict(conf, owner=self.owner), ctx, self.repo)
        except KeyError:
            raise Refused(f"the door has no App of {self.owner}") from None
        self.TOKENS[self.owner.lower()] = (token, now() + 3300)
        return token

    def narrow_token(self):
        """The token of this object's permissions, as asked and no less: an installation that does not hold one of them
        (or names none) is a refusal that names each missing permission as GitHub's App page shows it, and the two
        pages where the owner gives it (door_providers.permission_pages)."""
        if self.own_token and self.own_token[1] > now() + 300:
            return self.own_token[0]
        conf = github_app(self.access, self.owner) or {}
        ctx = {"credentials": dict(conf, owner=self.owner), "http": self.door.http, "secret": self.door.secret}
        try:
            token = door_providers.github_token(dict(conf, owner=self.owner), ctx, self.repo, self.permissions,
                                                strict=True)
        except KeyError:
            raise Refused(f"the door has no App of {self.owner}") from None
        except door_providers.Short as e:
            names = ", ".join(door_targets.PERMISSION_NAMES.get(n, n) for n in e.short)
            raise door_providers.Stop(f"the door's GitHub App on {self.owner} lacks {names}, which this call needs: "
                                      f"{e}") from None
        self.own_token = (token, now() + 3300)
        return token

    def branch(self):
        """The repository's default branch, as GitHub names it (main, master, ...), kept for an hour."""
        got = self.BRANCHES.get(self.repo.lower())
        if got and got[1] > now():
            return got[0]
        status, answer = self.call("GET", f"/repos/{self.repo}")
        name = answer.get("default_branch") if status == 200 and isinstance(answer, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", name):
            raise door_providers.Stop(f"GitHub gave no default branch of {self.repo} ({status})")
        self.BRANCHES[self.repo.lower()] = (name, now() + 3600)
        return name

    def call(self, method, path, body=None, most=None):
        """One request of GitHub's API. most: the bytes of an answer that the door reads, where it is not the 4 MiB of
        door_providers.http (a whole tree, TREE_MOST)."""
        status, answer = self.door.http(method, self.API + path, {
            "Authorization": "Bearer " + self.token(), "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json"},
            None if body is None else json.dumps(body).encode(), **({"most": most} if most else {}))
        return status, answer

    def file_at_head(self, path, branch=None, sure=False):
        """The bytes of one file at the head of a branch (the default one when none is named), or None. sure: only
        GitHub's 404 and a path that holds no file's own bytes (a folder, a symlink, a file of over 1 MB) are None,
        and each other answer is Stop, so that a GitHub that does not answer is no missing file."""
        ref = urllib.parse.quote(branch or self.branch(), safe="")
        status, answer = self.call("GET", f"/repos/{self.repo}/contents/{urllib.parse.quote(path)}?ref={ref}")
        if sure and status != 404 and (status != 200 or not isinstance(answer, (dict, list))):
            raise door_providers.Stop(f"GitHub answered {status} for {path} of {self.repo}")
        if sure and isinstance(answer, dict) and (answer.get("type") != "file" or answer.get("path") != path):
            return None             # a symlink: the contents API answers with the file that it points to
        if status != 200 or not isinstance(answer, dict) or answer.get("encoding") != "base64":
            return None
        return base64.b64decode(answer["content"])

    def head_entries(self, ref):
        """{path: {kind: "file" | "folder" | "link", sha, size}} of each entry of the tree at ref (a commit), in one
        read of GitHub's trees API, which lists the whole tree: a submodule and a symlink are links, and size is a
        file's own. Each answer that is not this tree whole is Stop: a status other than 200, a tree that GitHub cut
        ("truncated"), and an entry with no path or a type or mode that the door does not know."""
        status, got = self.call("GET", f"/repos/{self.repo}/git/trees/{urllib.parse.quote(ref, safe='')}?recursive=1",
                                most=TREE_MOST)
        if status == 200 and (isinstance(got, str) or isinstance(got, dict) and got.get("truncated") is True):
            raise CutTree(f"GitHub gives no whole tree of {self.repo}: it has more than 100,000 entries or 7 MB")
        entries = got.get("tree") if status == 200 and isinstance(got, dict) else None
        if not isinstance(entries, list) or got.get("truncated") is not False:
            raise door_providers.Stop(f"GitHub gave no whole tree of {self.repo} ({status})")
        found, known = {}, {("tree", "040000"): "folder", ("blob", "100644"): "file", ("blob", "100755"): "file",
                            ("blob", "120000"): "link", ("commit", "160000"): "link"}
        for entry in entries:
            kind = known.get((entry.get("type"), entry.get("mode"))) if isinstance(entry, dict) else None
            path = entry.get("path") if isinstance(entry, dict) else None
            if kind is None or not isinstance(path, str) or not path:
                raise door_providers.Stop(f"GitHub gave a tree of {self.repo} with an entry that the door does not read")
            found[path] = {"kind": kind, "sha": entry.get("sha"), "size": entry.get("size")}
        return found

    def head_tree(self, ref):
        """{path: "file" | "folder" | "link"} of each entry of the tree at ref (head_entries). door_targets.head_refused
        reads what each path of a commit is there, since a file written at a folder's path replaces the whole folder.
        One read for the whole decision, so a commit of many files in many folders costs one call of the App's hourly
        allowance, which all of the owner's agents share."""
        try:
            entries = self.head_entries(ref)
        except door_providers.Stop as e:
            raise door_providers.Stop(f"{e}: send the commit again later, or in a repository that the door can read "
                                      f"whole") from None
        return {path: entry["kind"] for path, entry in entries.items()}

    def head(self, branch):
        """The commit at the head of a branch. A branch that GitHub does not give (none of that name, or a repository
        that the door's token does not reach) is Stop, and no missing file."""
        status, got = self.call("GET", f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch)}")
        found = got.get("object") if status == 200 and isinstance(got, dict) else None
        sha = found.get("sha") if isinstance(found, dict) else None
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            raise door_providers.Stop(f"GitHub gave no head of {branch} in {self.repo} ({status})")
        return sha

    def commit_facts(self, sha, branch):
        """What backup-script-install and safety-file-install ask of one commit (door_targets.devops_source):
        {verified: GitHub verified its signature, reason: GitHub's word for that, on_main: it is the head of this
        branch or a commit before it, head: that head}, or None for a hash that GitHub does not know here. GitHub
        answers for a commit of any fork by its hash, so on_main is the comparison's own word: the head is ahead of or
        at the commit, and the commit is their merge base. Each other answer is Stop."""
        status, got = self.call("GET", f"/repos/{self.repo}/commits/{urllib.parse.quote(sha, safe='')}")
        if status in (404, 422):
            return None
        commit = got.get("commit") if status == 200 and isinstance(got, dict) else None
        if not isinstance(commit, dict) or got.get("sha") != sha:
            raise door_providers.Stop(f"GitHub gave no commit {sha} of {self.repo} ({status})")
        said = commit.get("verification") if isinstance(commit.get("verification"), dict) else {}
        head = self.head(branch)
        status, cut = self.call("GET", f"/repos/{self.repo}/compare/{sha}...{head}?per_page=1")
        if status != 200 or not isinstance(cut, dict):
            raise door_providers.Stop(f"GitHub did not compare {sha} with the head of {self.repo} ({status})")
        base = cut.get("merge_base_commit") if isinstance(cut.get("merge_base_commit"), dict) else {}
        return {"verified": said.get("verified") is True, "reason": str(said.get("reason"))[:40], "head": head,
                "on_main": cut.get("status") in ("ahead", "identical") and base.get("sha") == sha}

    def listing(self, folder, ref):
        "The entries of one folder at ref (the top of the repository for \"\"), as GitHub's contents API lists them."
        where = f"/repos/{self.repo}/contents" + (f"/{urllib.parse.quote(folder)}" if folder else "")
        status, listing = self.call("GET", f"{where}?ref={urllib.parse.quote(ref, safe='')}")
        if status != 200 or not isinstance(listing, list):
            raise door_providers.Stop(f"GitHub answered {status} for the folder {folder or '/'} of {self.repo}")
        return listing

    def folder_mark(self, path, ref):
        """The first name of FOLDER_MARKS (a chart's Chart.yaml, a kustomization) that a folder above this path holds
        at the head of ref: its own folder, each one above it, and the top of the repository. Or None. Each folder
        is one listing of its names, and no file's text is read. GitHub lists 1000 entries of a folder at most: in a
        folder of that many, each name of FOLDER_MARKS is asked alone."""
        parts, at = path.split("/")[:-1], urllib.parse.quote(ref, safe="")
        for n in range(len(parts), -1, -1):
            folder = "/".join(parts[:n])
            listing = self.listing(folder, ref)
            names = {e.get("name") for e in listing if isinstance(e, dict)}
            if len(listing) >= GITHUB_LISTED:
                names = set()
                for mark in FOLDER_MARKS:
                    name = f"{folder}/{mark}" if folder else mark
                    status, _ = self.call("GET", f"/repos/{self.repo}/contents/{urllib.parse.quote(name)}?ref={at}")
                    if status not in (200, 404):
                        raise door_providers.Stop(f"GitHub answered {status} for {name} of {self.repo}")
                    names |= {mark} if status == 200 else set()
            found = next((mark for mark in FOLDER_MARKS if mark in names), None)
            if found:
                return found
        return None

    def read(self, path, access):
        """A read at HEAD of the GitOps repository, through the filter: no Secret object leaves the door. Only of a
        path that the tree at the head names as a file (mode 100644 or 100755): GitHub's contents API answers a link to
        a file with that file's text, under the link's path or the file's own, so a link to a secret path, which a
        person can put in the repository, gave that path's file past gitops_path_refused."""
        head = self.head(self.branch())
        try:
            kind, sha = self.kind_at(path, head)
        except door_providers.Stop as e:
            raise door_providers.Stop(f"{e}, so the door cannot say that {path} is a file at HEAD") from None
        if kind == "link":
            raise Refused(f"{path} is a link or a submodule at HEAD")
        data = self.file_at_head(path, head) if kind == "file" and isinstance(sha, str) else None
        if data is None:
            raise Refused(f"{path} is not a file at HEAD")
        # the file's own bytes, as list and find take a member of the tarball: a listing that calls a link a file, and a
        # contents API that answers the link with the bytes of the file that it names, give other bytes than its blob
        if blob_sha(data, sha) != sha:
            raise Refused(f"{path} is not a file at HEAD: GitHub gave other bytes than the tree's")
        # The file as the patterns read it. One that is not block style is no refusal here, as it is in a commit: the
        # repository's own people wrote it, and the door is the agent's only way to read it. So it comes back, unless
        # the filter keeps it back (door_targets.kept_back).
        text, kept = door_targets.read_text(path, data)
        if kept:
            raise Refused(f"{path} {kept}")
        return text

    def kind_at(self, path, head):
        """(what the tree at a head says that a path is: "file" (100644 or 100755), "folder", "link" (a symlink or a
        submodule), or None; its sha). From the whole tree (at_head, which the door keeps); in a tree that GitHub cuts,
        from the contents API's listing of the path's folder (one call), which names each entry's type and sha: a
        symlink as one, and a submodule as a file (GitHub's old form), whose read the contents API answers with no
        bytes. read checks the bytes that it gets against the sha (blob_sha)."""
        tree = self.at_head(head)["tree"]
        if not isinstance(tree, CutTree):
            entry = tree.get(path) or {}
            return entry.get("kind"), entry.get("sha")
        folder = path.rpartition("/")[0]
        where = f"/repos/{self.repo}/contents" + (f"/{urllib.parse.quote(folder)}" if folder else "")
        status, listed = self.call("GET", f"{where}?ref={urllib.parse.quote(head, safe='')}")
        if status == 404:
            return None, None
        if status != 200 or not isinstance(listed, list):
            raise door_providers.Stop(f"GitHub answered {status} for the folder {folder or '/'} of {self.repo}")
        entry = next((e for e in listed if isinstance(e, dict) and e.get("path") == path), None)
        if entry is None and len(listed) >= GITHUB_LISTED:     # GitHub lists 1000 entries of a folder at most
            raise door_providers.Stop(f"GitHub lists {GITHUB_LISTED} entries of the folder {folder or '/'} at most")
        entry = entry or {}
        return {"file": "file", "dir": "folder", "symlink": "link", "submodule": "link"}.get(entry.get("type")), \
            entry.get("sha")

    def at_head(self, head, tar=False):
        """{tree: head_entries, or the CutTree of a tree that GitHub cuts; tar: the tarball} of the repository at a
        head, the tarball only when asked. The door keeps the last ones that it read, of one repository at one head,
        which never change: a second read, listing or search of the same head reads GitHub only for the head, and for a
        read's file (Door.head_kept)."""
        at = (self.repo.lower(), head)
        kept = getattr(self.door, "head_kept", None)
        kept = dict(kept) if isinstance(kept, dict) and kept.get("at") == at else {"at": at}
        if "tree" not in kept:
            try:
                kept["tree"] = self.head_entries(head)
            except CutTree as e:        # as big at the next call of this head
                kept["tree"] = e
        if tar and "tar" not in kept:
            status, raw = self.door.raw("GET", f"{self.API}/repos/{self.repo}/tarball/{head}", {
                "Authorization": "Bearer " + self.token(), "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28"}, door_render.TAR_MAX + 1)
            if status != 200:
                raise door_providers.Stop(f"GitHub answered {status} for the tarball of {self.repo}")
            if len(raw) > door_render.TAR_MAX:
                raise door_providers.Stop(f"the tarball of {self.repo} is over {door_render.TAR_MAX // 2 ** 20} MiB, "
                                          f"which the door does not read: read its files one by one")
            kept["tar"] = raw
        self.door.head_kept = kept
        return kept

    def head_files(self, folder, access, take, search=False):
        """What list and find of the GitOps repository read: each file below a folder (the whole repository for "") at
        the head of the default branch that read gives, one by one: take(path, the text that read gives). The names and
        kinds are the tree's at the head, which read takes too (head_entries); a path that read refuses by its name
        (door_targets.read_path_refused) is passed over, and not counted, as read never says whether it is there. The
        answer is the count of the other files below the folder, whose names nobody gets: a link or a submodule, a file
        of over CONTENTS_MOST bytes, a name that is not one line of printable text, a single file that the door holds
        back by its path (door_targets.held_path), one that the filter keeps back (door_targets.read_text), and a file
        of the tree whose bytes the tarball does not hold as they are. The bytes come from the tarball of the head (one
        read, as Door.render reads it, with its caps), a member only when git's hash of its bytes is the tree's sha of
        that file: git archive writes a file as .gitattributes says (another encoding, a substitution), and read gives
        the file's own bytes. A folder with no such path is NoFolder."""
        head = self.head(self.branch())
        try:
            tree = self.at_head(head)["tree"]
        except door_providers.Stop as e:
            raise door_providers.Stop(f"{e}, so the door cannot list or search its files now") from None
        if isinstance(tree, CutTree):
            raise door_providers.Stop(f"{tree}, so the door cannot list or search its files: read them one by one")
        prefix = folder + "/" if folder else ""
        below = {path: entry for path, entry in tree.items() if path.startswith(prefix) and entry["kind"] != "folder"
                 and (door_targets.held_path(path) or not door_targets.read_path_refused(path, access))}
        if folder and not below:
            raise NoFolder(f"{folder} is no folder at HEAD" + (": put words of more than one part in quotes"
                                                               if search else ""),
                           f"a {'search' if search else 'listing'} at HEAD through the filter, below a folder that is "
                           f"not there")
        left, wanted = 0, {}
        for path, entry in below.items():
            size, sha = entry.get("size"), entry.get("sha")
            if entry["kind"] != "file" or not isinstance(size, int) or size > CONTENTS_MOST or \
                    not isinstance(sha, str) or not path.isprintable() or door_targets.held_path(path):
                left += 1
            else:
                wanted[path] = sha
        until = time.monotonic() + HEAD_FILES_SECONDS
        for path, member, read in tar_entries(self.at_head(head, tar=True)["tar"], self.repo) if wanted else ():
            if time.monotonic() > until:
                raise door_providers.Stop(f"the files of {self.repo} took more than {HEAD_FILES_SECONDS} seconds to "
                                          f"read: name a folder")
            sha = wanted.get(path)
            if sha is None or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.size > CONTENTS_MOST:
                continue
            data = read()
            if blob_sha(data, sha) != sha:
                continue
            del wanted[path]
            text, kept = door_targets.read_text(path, data)
            if kept:
                left += 1
                continue
            take(path, text)
        return left + len(wanted)       # and each file of the tree that the tarball does not hold as the tree says

    def list_files(self, folder, access):
        """list [<folder>]: the paths of the files below a folder that read gives, sorted, LIST_MOST at most, with the
        count of the rest and of the files that read does not give."""
        names = []
        left = self.head_files(folder, access, lambda path, _text: names.append(path))
        names.sort()
        where = f"below {folder}" if folder else "in the repository"
        out = names[:LIST_MOST] or [f"No file {where} is one that read gives."]
        if len(names) > LIST_MOST:
            out.append(f"And {count(len(names) - LIST_MOST, 'file')}: name a folder to see them.")
        if left:
            out.append(f"{count(left, 'file')} {where} {'is' if left == 1 else 'are'} left out: read does not give "
                       f"{'it' if left == 1 else 'them'} (a file that the filter keeps back, a link, or a file of over "
                       f"1 MB).")
        return "\n".join(out) + "\n"

    def find_lines(self, words, folder, access):
        """find <words> [<folder>]: the lines that hold the words, in any case, of the files below a folder that read
        gives, in the text that read gives, as path:line: text, FIND_MOST at most, each cut to FIND_LINE characters
        around the words (a cut side marked with \u2026), with the count of the rest. A character that is not printable,
        but a tab, shows as U+FFFD, so that no line of a file looks like two. Nothing of a file that read does not give
        counts."""
        want, found, total = words.casefold(), [], 0

        def take(path, text):
            nonlocal total
            for n, line in enumerate(text.split("\n"), 1):
                line = line[:-1] if line.endswith("\r") else line
                low = line.casefold()
                at = low.find(want)
                if at < 0:
                    continue
                total += 1
                start = 0
                if len(line) > FIND_LINE and len(low) == len(line):     # around the words, where casefold keeps places
                    start = max(0, min(at - (FIND_LINE - len(want)) // 2, len(line) - FIND_LINE))
                end = min(len(line), start + FIND_LINE)
                shown = "".join(c if c == "\t" or c.isprintable() else "\ufffd" for c in line[start:end])
                found.append((path, n, ("\u2026" if start else "") + shown + ("\u2026" if end < len(line) else "")))
                if len(found) > 4 * FIND_MOST:
                    found.sort()
                    del found[FIND_MOST:]
        left = self.head_files(folder, access, take, search=True)
        found.sort()
        where = f"below {folder}" if folder else "in the repository"
        out = [f"{path}:{n}: {line}" for path, n, line in found[:FIND_MOST]] or \
            [f"No line of a file {where} that read gives holds these words."]
        if total > FIND_MOST:
            out.append(f"And {count(total - FIND_MOST, 'line')} hold them: name a folder or more words to see them.")
        if left:
            out.append(f"{count(left, 'file')} {where} {'was' if left == 1 else 'were'} not searched: read does not "
                       f"give {'it' if left == 1 else 'them'}.")
        return "\n".join(out) + "\n"

    def action_release(self, full, tag):
        """{sha, published, draft, prerelease} of the release `tag` of the action's repository `full` (owner/repo),
        or None when GitHub gives no such release or tag: its date and kind from the release, and the commit of its
        tag, through annotated tags too. The workflow-file form checks each pinned uses: against it (rule I-14)."""
        if not door_targets.REPO.fullmatch(full) or not re.fullmatch(r"v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}", tag):
            return None
        status, release = self.call("GET", f"/repos/{full}/releases/tags/{tag}")
        if status == 404:
            return None
        if status != 200 or not isinstance(release, dict):
            raise door_providers.Stop(f"GitHub answered {status} for the release {tag} of {full}")
        try:
            published = calendar.timegm(time.strptime(str(release.get("published_at")), "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            return None             # a draft has no date
        status, ref = self.call("GET", f"/repos/{full}/git/ref/tags/{tag}")
        if status == 404:
            return None
        found = ref.get("object") if status == 200 and isinstance(ref, dict) else None
        for _ in range(5):          # an annotated tag points to a tag object, which points to the commit
            if not isinstance(found, dict) or not re.fullmatch(r"[0-9a-f]{40}", str(found.get("sha"))):
                raise door_providers.Stop(f"GitHub gave no commit of the tag {tag} of {full} ({status})")
            if found.get("type") == "commit":
                # The commit's own committer date: a tag moved after its release keeps the release's date, and
                # GitHub gives no date of when a tag first pointed at a commit (door_targets.action_refused).
                status, commit = self.call("GET", f"/repos/{full}/git/commits/{found['sha']}")
                if status == 404:
                    return None
                if status != 200 or not isinstance(commit, dict):
                    raise door_providers.Stop(f"GitHub answered {status} for the commit of the tag {tag} of {full}")
                committer = commit.get("committer")
                try:
                    committed = calendar.timegm(time.strptime(str(committer.get("date")), "%Y-%m-%dT%H:%M:%SZ")) \
                        if isinstance(committer, dict) else None
                except ValueError:
                    committed = None        # the form refuses a commit with no date that it reads
                return {"sha": found["sha"], "published": published, "committed": committed,
                        "draft": release.get("draft"), "prerelease": release.get("prerelease")}
            if found.get("type") != "tag":
                raise door_providers.Stop(f"the tag {tag} of {full} points to no commit")
            status, tag_object = self.call("GET", f"/repos/{full}/git/tags/{found['sha']}")
            found = tag_object.get("object") if status == 200 and isinstance(tag_object, dict) else None
        raise door_providers.Stop(f"the tag {tag} of {full} goes through more tags than the door reads")

    def workflow_pull_request(self, plan):
        """The workflow-file form (door_targets.decide_workflow_form): the token of its permissions first (check 4,
        before any write), a NEW branch of the door's own at the head that the decision read, the commit on it, and a
        pull request from it to the default branch. GitHub refuses a branch that exists already (422), so the door
        never writes on a branch that it did not make here, and never on the default one. It never merges,
        approves or dispatches: a person's merge on GitHub is the yes. A pull request that GitHub refuses takes the
        branch away."""
        self.token()
        default = self.branch()
        name = (door_targets.WORKFLOW_FORM_BRANCH + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now())) + "-" +
                secrets.token_hex(4))
        if name == default or not plan.get("parent"):
            raise Refused("the form's branch would be the default branch, or it has no head to begin at")
        status, _ = self.call("POST", f"/repos/{self.repo}/git/refs", {"ref": "refs/heads/" + name,
                                                                        "sha": plan["parent"]})
        if status != 201:
            raise door_providers.Stop(f"GitHub answered {status} for the new branch {name}: nothing changed")
        try:
            self.commit(dict(plan, branch=name))
            title = plan["message"].split("\n", 1)[0][:200]
            # the commit of the files that the door checked: a later push to the branch shows as another head
            body = (door_targets.workflow_form_body(plan["files"]) + "\n\n" +
                    door_targets.WORKFLOW_FORM_CHECKED.format(sha=self.commit_sha))
            status, pull = self.call("POST", f"/repos/{self.repo}/pulls", {
                "title": title, "head": name, "base": default, "body": body})
            url = pull.get("html_url") if status == 201 and isinstance(pull, dict) else None
            if not isinstance(url, str):
                raise door_providers.Stop(f"GitHub answered {status} for the pull request of {name}")
        except Exception:
            self.call("DELETE", f"/repos/{self.repo}/git/refs/heads/{name}")
            raise
        return (f"{url}: the pull request of {self.repo} from the door's new branch {name} (at {self.commit_sha}) to "
                f"{default}; a person merges it, and the door never does")

    def commit(self, plan):
        """One commit on the branch's head, made through the API: the blobs, one tree on the head's tree, the commit,
        and the branch moved to it only when nothing moved it meanwhile. A commit that the door rendered goes on the
        commit that it rendered (plan parent), not on a head that it reads now."""
        branch = plan.get("branch") or self.branch()
        head = plan.get("parent")       # the commit that the door rendered: GitHub refuses the move if the branch left it
        if not head:
            status, ref = self.call("GET", f"/repos/{self.repo}/git/ref/heads/{branch}")
            if status != 200:
                raise door_providers.Stop(f"GitHub answered {status} for {branch}")
            head = ref["object"]["sha"]
        status, base = self.call("GET", f"/repos/{self.repo}/git/commits/{head}")
        if status != 200:
            raise door_providers.Stop(f"GitHub answered {status} for the head commit")
        entries = []
        for path, data, mode in plan["files"]:
            if data is None:
                entries.append({"path": path, "mode": mode, "type": "blob", "sha": None})
                continue
            status, blob = self.call("POST", f"/repos/{self.repo}/git/blobs",
                                     {"content": base64.b64encode(data).decode(), "encoding": "base64"})
            if status != 201:
                raise door_providers.Stop(f"GitHub answered {status} for a blob")
            entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob["sha"]})
        status, tree = self.call("POST", f"/repos/{self.repo}/git/trees",
                                 {"base_tree": base["tree"]["sha"], "tree": entries})
        if status != 201:
            raise door_providers.Stop(f"GitHub answered {status} for the tree")
        status, made = self.call("POST", f"/repos/{self.repo}/git/commits",
                                 {"message": plan["message"], "tree": tree["sha"], "parents": [head]})
        if status != 201:
            raise door_providers.Stop(f"GitHub answered {status} for the commit")
        if plan.get("parent"):
            # GitHub takes every move that is a fast-forward, also from a commit before the one that was rendered (a
            # branch that somebody set back). So the door reads the branch once more, just before it moves it.
            status, ref = self.call("GET", f"/repos/{self.repo}/git/ref/heads/{branch}")
            if status != 200 or ((ref or {}).get("object") or {}).get("sha") != head:
                raise door_providers.Stop(f"{branch} moved after the door read it for this commit: nothing changed")
        status, moved = self.call("PATCH", f"/repos/{self.repo}/git/refs/heads/{branch}",
                                  {"sha": made["sha"], "force": False})
        if status != 200:
            raise door_providers.Stop(f"{branch} moved meanwhile, or GitHub refused ({status}): nothing changed")
        self.commit_sha, self.commit_branch = made["sha"], branch
        return f"{self.repo} {branch} is at {made['sha']}"

    def dispatch(self, workflow, inputs, wait=False):
        """One workflow_dispatch on the default branch. wait (a GitOps sync): the call waits for that run to end and
        answers with how it ended, so a sync that fails is a failed call, in the door's record and for the agent;
        before, the door wrote done as soon as GitHub took the dispatch. GitHub gives the run's id when the request
        asks for it (return_run_details, REST API 2022-11-28; version 2026-03-10 gives it always). A plain 204 with
        no id: the door finds the run by its workflow, branch and start."""
        branch, started = self.branch(), now()
        path = f"/repos/{self.repo}/actions/workflows/{workflow}/dispatches"
        status, answer = self.call("POST", path, {"ref": branch, "inputs": inputs, "return_run_details": True})
        if status == 422 and "return_run_details" in json.dumps(answer):     # an API that does not know it
            status, answer = self.call("POST", path, {"ref": branch, "inputs": inputs})
        if status not in (200, 204):
            raise door_providers.Stop(f"GitHub answered {status} for {workflow}")
        if not wait:
            return f"{workflow} of {self.repo} started"
        run = answer.get("workflow_run_id") if status == 200 and isinstance(answer, dict) else None
        if not isinstance(run, int) or isinstance(run, bool) or run <= 0:
            run = self.find_run(workflow, branch, started)
        self.run_id = run
        return self.wait_run(workflow, run)

    def find_run(self, workflow, branch, started):
        """The id of the run that a dispatch started, when GitHub's answer named none: the one run of this workflow
        on this branch, by workflow_dispatch, that began at the dispatch or after it. Two such runs are no answer: the
        door cannot tell which one is its own."""
        query = urllib.parse.urlencode({"event": "workflow_dispatch", "branch": branch, "per_page": "20"})
        deadline = now() + RUN_FIND
        while True:
            status, runs = self.call("GET", f"/repos/{self.repo}/actions/workflows/{workflow}/runs?{query}")
            mine = []
            for r in ((runs or {}).get("workflow_runs") or []) if status == 200 and isinstance(runs, dict) else []:
                try:
                    begun = calendar.timegm(time.strptime(str(r.get("created_at"))[:19], "%Y-%m-%dT%H:%M:%S"))
                except ValueError:
                    continue
                if begun >= int(started) - 2 and isinstance(r.get("id"), int):
                    mine.append(r["id"])
            if len(mine) == 1:
                return mine[0]
            if len(mine) > 1:
                raise door_providers.Stop(f"{workflow} of {self.repo} started, and GitHub named no run: {len(mine)} "
                                          f"runs began since, so the door cannot say which one is this call's")
            if now() >= deadline:
                raise door_providers.Stop(f"{workflow} of {self.repo} started, and no run of it showed up within "
                                          f"{RUN_FIND} seconds")
            time.sleep(RUN_POLL)

    def wait_run(self, workflow, run):
        """How one run ended, once GitHub says that it is completed: the answer for success, Stop for every other
        conclusion (with the jobs and steps that failed) and for a run that has not ended after RUN_WAIT. A node's run
        that has not begun by then is cancelled: it would change the node later, outside the call's window. Where the
        door cannot say that a node's run is over (a cancel that GitHub does not take, a run that still runs), its words
        say that it can still run."""
        url = f"https://github.com/{self.repo}/actions/runs/{run}"
        deadline = now() + RUN_WAIT
        node = workflow in door_targets.NODE_WORKFLOWS.values()
        while True:
            status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}")
            late = now() >= deadline
            if late and node and not (status == 200 and isinstance(got, dict)):
                # one more read of a node's run: a fault of one read must not leave unread a run that can still begin
                status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}")
            if status == 200 and isinstance(got, dict):
                url = got.get("html_url") if isinstance(got.get("html_url"), str) else url
                if got.get("status") == "completed":
                    ended = got.get("conclusion")
                    if ended == "success":
                        return f"{workflow} of {self.repo}: run {run} passed ({url})"
                    raise RunFailed(f"{workflow} of {self.repo}: run {run} ended "
                                    f"{run_word(ended)}{self.failed_steps(run)} ({url})",
                                    log=self.error_log([run], got.get("head_sha")))
            if late:
                again = "call it again, and its run says how the node is"      # each file refuses what it cannot do
                still = f", and it can still run: {again}" if node else ""
                if node and status == 200 and isinstance(got, dict) and \
                        got.get("status") in ("queued", "pending", "requested", "waiting"):
                    ended, _ = self.call("POST", f"/repos/{self.repo}/actions/runs/{run}/cancel")
                    # the run can begin between the last read and the cancel: only a run that no runner took is one
                    # that did not change the node
                    begun = self.began(run)
                    raise RunFailed(f"{workflow} of {self.repo}: run {run} did not start within {RUN_WAIT // 60} "
                                    f"minutes, and " + (
                                        "the door cancelled it" if ended == 202 and begun is False else
                                        "the door cancelled it, but it began at the last moment and can have changed "
                                        f"the node: {again}" if ended == 202 and begun else
                                        f"the door cancelled it, but cannot read whether it began first: {again}"
                                        if ended == 202 else
                                        f"GitHub answered {ended} to its cancel, so it can have begun or can still "
                                        f"run: {again}") + f" ({url})")
                raise RunFailed(f"{workflow} of {self.repo}: run {run} did not end within "
                                f"{RUN_WAIT // 60} minutes, so the door cannot say that it passed{still} ({url})")
            time.sleep(RUN_POLL)

    def wait_checks(self, sha, branch=None):
        """(passed, words): how the workflow runs that the push of this commit started ended, for a GitOps commit
        through the door. The door waits CHECKS_FIND seconds for them to show up, the late ones too, then until each
        has ended, CHECKS_WAIT at most. Before, nobody learned that a commit broke the repository's own checks: on 11
        November 2026 they stayed red for about 31 hours. A run that does not end in time, or runs that GitHub does not
        give, are no failure of the commit: the words say so, and so do they of a check that failed on its run before
        this commit too (failed_before). After a failure, checks_failed holds the ids of the runs that this commit
        made fail, whose log lines the caller's answer carries (error_log)."""
        self.checks_failed = []
        query = urllib.parse.urlencode({"head_sha": sha, "event": "push", "per_page": "50"})
        begun = now()
        while True:
            status, got = self.call("GET", f"/repos/{self.repo}/actions/runs?{query}")
            if status != 200 or not isinstance(got, dict):
                return True, f"the door could not read its checks (GitHub answered {status})"
            runs = [r for r in got.get("workflow_runs") or [] if isinstance(r, dict) and isinstance(r.get("id"), int)
                    and not isinstance(r.get("id"), bool) and r.get("head_sha") in (None, sha)]
            settled = now() - begun >= CHECKS_FIND
            if settled and not runs:
                return True, "no check ran for it"
            if settled and all(r.get("status") == "completed" for r in runs):
                break
            if now() - begun >= CHECKS_WAIT:
                going = [run_word(r.get("name")) for r in runs if r.get("status") != "completed"]
                return True, (f"{len(going)} of its checks had not ended after {CHECKS_WAIT // 60} minutes: "
                              f"{', '.join(going[:5])}")
            time.sleep(RUN_POLL)
        bad = [r for r in runs if r.get("conclusion") not in ("success", "skipped", "neutral")]
        if not bad:
            return True, "its checks passed: " + ", ".join(sorted({run_word(r.get("name")) for r in runs}))

        def said(some):
            return "; ".join(f"{run_word(r.get('name'))} ended {run_word(r.get('conclusion'))}"
                             f"{self.failed_steps(r['id'])} ({r.get('html_url') if isinstance(r.get('html_url'), str) else r['id']})"
                             for r in some[:3])
        # A check that failed on its run before this commit too is not this commit's doing (12 November 2026: one that a
        # commit of the day before left red made each later door commit a failed call, which says "revert it").
        old = [r for r in bad if self.failed_before(r, branch)] if branch else []
        new = [r for r in bad if r not in old]
        if not new:
            return True, (f"its checks passed, except {len(old)} that failed on the run before this commit too, so not "
                          f"by this commit: {said(old)}")
        also = f"; and {len(old)} more that failed on the run before this commit too" if old else ""
        self.checks_failed = [r["id"] for r in new]
        return False, (f"its check {said(new)}" if len(new) == 1 else f"{len(new)} of its checks failed: {said(new)}") + also

    def failed_before(self, run, branch):
        """True when the newest run of the same workflow on the branch before this run that passed or failed (and was
        not cancelled), failed."""
        wid, number = run.get("workflow_id"), run.get("run_number")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (wid, number)):
            return False
        query = urllib.parse.urlencode({"branch": branch, "event": "push", "status": "completed", "per_page": "20"})
        status, got = self.call("GET", f"/repos/{self.repo}/actions/workflows/{wid}/runs?{query}")
        if status != 200 or not isinstance(got, dict):
            return False
        earlier = [r for r in got.get("workflow_runs") or [] if isinstance(r, dict) and r.get("workflow_id") in (None, wid)
                   and isinstance(r.get("run_number"), int) and not isinstance(r.get("run_number"), bool)
                   and r["run_number"] < number and r.get("conclusion") in ("success", "failure")]
        return bool(earlier) and max(earlier, key=lambda r: r["run_number"]).get("conclusion") == "failure"

    def run_text(self, run):
        """The logs of a run's jobs that ran, one after the other: what a listing run printed (Door.prune_listing). A
        skipped job has no log (12 November 2026: GitHub answers 404 for it, and the first live listing failed so),
        and the log of a job that just ended can come a few seconds late."""
        status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}/jobs?per_page=50")
        jobs = [j for j in ((got or {}).get("jobs") or [] if status == 200 and isinstance(got, dict) else [])
                if isinstance(j, dict) and isinstance(j.get("id"), int) and not isinstance(j.get("id"), bool)
                and j.get("conclusion") != "skipped"]
        if not jobs:
            raise door_providers.Stop(f"GitHub gave no jobs of run {run} that ran ({status})")
        texts = []
        for job in jobs:
            for attempt in range(LOG_TRIES):
                try:
                    texts.append(self.job_log(job["id"]))
                    break
                except door_providers.Stop:
                    if attempt == LOG_TRIES - 1:
                        raise
                    time.sleep(LOG_PAUSE)
        return "\n".join(texts)

    def job_log(self, job, most=LOG_MOST, timeout=None):
        """The log of one job, as text, its first `most` bytes at most. GitHub answers with a redirect to an address
        that needs no token, and the door follows it with no token: the App's token never goes to another host. With
        `timeout`, each of the two requests takes it; without it, each has its own default."""
        wait = {} if timeout is None else {"timeout": timeout}
        status, location = http_redirect("GET", f"{self.API}/repos/{self.repo}/actions/jobs/{job}/logs", {
            "Authorization": "Bearer " + self.token(), "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}, **wait)
        if status not in (301, 302, 303, 307, 308) or not isinstance(location, str) or \
                not location.startswith("https://"):
            raise door_providers.Stop(f"GitHub gave no log of job {job} ({status})")
        status, raw = http_raw("GET", location, {}, most, **wait)
        if status != 200:
            raise door_providers.Stop(f"the log of job {job} could not be read ({status})")
        return raw.decode("utf-8", "replace")

    def began(self, run):
        """Whether a runner took a job of the run (a runner's name or id, or a step), False when none did, None when
        the door cannot read its jobs. One read, right after the cancel: it lags GitHub as each read does, so a run
        that a runner took in the last second before the cancel can still read as not begun."""
        status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}/jobs?per_page=50")
        if status != 200 or not isinstance(got, dict) or not isinstance(got.get("jobs"), list):
            return None
        return any(isinstance(job, dict) and (job.get("runner_name") or job.get("runner_id") or job.get("steps"))
                   for job in got["jobs"])

    def failed_steps(self, run):
        "The jobs and steps of a run that failed, as words for the answer: ', in <job> / <step>' for three at most."
        status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}/jobs?per_page=50")
        found = []
        for job in ((got or {}).get("jobs") or []) if status == 200 and isinstance(got, dict) else []:
            if not isinstance(job, dict) or job.get("conclusion") in (None, "success", "skipped", "neutral"):
                continue
            steps = [s.get("name") for s in job.get("steps") or []
                     if isinstance(s, dict) and s.get("conclusion") not in (None, "success", "skipped", "neutral")]
            found.append(" / ".join(run_word(x) for x in [job.get("name")] + steps[:1] if x))
        return (", in " + "; ".join(found[:3])) if found else ""

    def held_values(self, sha):
        """What the log lines of a run at this commit must not say, where the repository is a GitOps one: each line of
        each file that the door holds back (door_targets.held_path, leaving_path), and each part of such a line, of
        HELD_LEAST characters at least, between its ends or any characters that are no letter and no digit. A password
        as plain text has no form that log_line knows, and any such character can stand beside it or in it. The values
        are the parts with HELD_LEAST such characters in them at most: those in a longer part, or in the whole line,
        overlap and cover it, and log_line makes one *** of them. The files are those of the commit and of its parents:
        a step can print what the commit took away. Each read that does not give all of this is Stop, and error_log
        gives no line. Not covered: a step that prints a value in another form (base64, escaped for JSON or for an
        address) or cut inside a word (one half of it on each of two lines); one that prints the history, from the
        second commit after the one that took the file away; and a run of another repository that checks this one
        out."""
        if not any(isinstance(agent, dict) and door_targets.repo_entry(agent, self.repo, ("gitops",))
                   for agent in (self.access.get("agents") or {}).values()):
            return []
        status, got = self.call("GET", f"/repos/{self.repo}/git/commits/{urllib.parse.quote(str(sha), safe='')}")
        parents = got.get("parents") if status == 200 and isinstance(got, dict) else None
        if not isinstance(parents, list):
            raise door_providers.Stop(f"GitHub gave no commit of {self.repo} ({status})")
        said = {}                       # the blob's sha -> the file's text: the same file of two commits is read once
        for at in [sha] + [parent["sha"] for parent in parents]:
            for path, entry in self.head_entries(at).items():
                if (door_targets.held_path(path) or door_targets.leaving_path(path)) and entry["sha"] not in said:
                    data = self.file_at_head(path, at, sure=True)
                    if data is None:
                        raise door_providers.Stop(f"GitHub gave no text of a held file of {self.repo}")
                    said[entry["sha"]] = data.decode("utf-8", "replace")
        values = set()
        for line in {line for text in said.values() for line in text.splitlines()}:
            marks = [-1] + [mark.start() for mark in re.finditer(r"[\W_]", line)] + [len(line)]
            values.update(line[a + 1:b] for i, a in enumerate(marks) for b in marks[i + 1:i + HELD_LEAST + 2])
        return sorted(value for value in values if len(value) >= HELD_LEAST and not value.isspace())

    def error_log(self, runs, sha):
        """What the failed steps of these runs printed, for the caller's answer: [{of: "<job> / <step>", lines}],
        for the first ERR_JOBS failed jobs of each of the first ERR_RUNS runs, ERR_TOTAL characters of lines in all
        (error_lines). [] when the door got none. It never raises, and it answers after ERR_BUDGET seconds at the
        latest: a read that still runs then ends by its own timeout, and its lines are not in the answer. On a failure
        the jobs of a run are read a second time (failed_steps read them first), which keeps failed_steps as it is.
        `sha`: the commit that the runs ran at; no line says what a held file has there (held_values)."""
        found = []

        def read():
            used, held = 0, self.held_values(sha)
            for run in list(runs)[:ERR_RUNS]:
                status, got = self.call("GET", f"/repos/{self.repo}/actions/runs/{run}/jobs?per_page=50")
                jobs = [j for j in ((got or {}).get("jobs") or [] if status == 200 and isinstance(got, dict) else [])
                        if isinstance(j, dict) and j.get("conclusion") not in (None, "success", "skipped", "neutral")
                        and isinstance(j.get("id"), int) and not isinstance(j.get("id"), bool)]
                for job in jobs[:ERR_JOBS]:
                    steps = [s for s in job.get("steps") or [] if isinstance(s, dict)
                             and s.get("conclusion") not in (None, "success", "skipped", "neutral")]
                    of = " / ".join(run_word(x) for x in [job.get("name")] + [s.get("name") for s in steps[:1]] if x)
                    try:
                        started = calendar.timegm(time.strptime(str(steps[0].get("started_at"))[:19],
                                                                "%Y-%m-%dT%H:%M:%S")) if steps else None
                    except ValueError:
                        started = None
                    text = None
                    for attempt in range(LOG_TRIES):
                        try:
                            text = self.job_log(job["id"], ERR_LOG_MOST, ERR_LOG_TIMEOUT)
                            break
                        except door_providers.Stop:
                            if attempt < LOG_TRIES - 1:
                                time.sleep(LOG_PAUSE)
                    if text is None:
                        continue
                    lines, kept = error_lines(text, started, [t for t, _ in list(self.TOKENS.values())] + held), []
                    for line in lines:
                        if used + len(line) > ERR_TOTAL:
                            break
                        used += len(line)
                        kept.append(line)
                    if kept:
                        found.append({"of": of, "lines": kept})
                    if len(kept) < len(lines):
                        return              # ERR_TOTAL: no line of a later job either

        def safe():
            try:
                read()
            except Exception:           # the log is a help to the caller: its failure changes nothing of the answer
                pass
        reader = threading.Thread(target=safe, name="door-error-log", daemon=True)
        try:
            reader.start()
        except RuntimeError:            # no thread can start now: the answer goes as it is, with no line
            return []
        reader.join(ERR_BUDGET)
        return list(found)

    def image_made(self, image):
        """True when a green run of the repository that built the image made its tag: the run of that tag's push, or
        one whose head commit is the tag. That repository is the one that the access file's `images` names for the
        image, else, for an image of GitHub's registry (ghcr.io/<owner>/<name>), that <owner>/<name>, which GitHub
        reads in any case. An image of another registry counts only through the access file: a run of a repository
        made a tag there only where that registry's image is that repository's (before 23 November 2026 the door read
        the last two parts of any name, so after a commit that set another registry, later tags there counted as
        made). A run it cannot read is no run."""
        name, _, tag = image.rpartition(":")
        if not name or "/" in tag or "@" in name or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", tag):
            return False
        parts = name.lower().split("/")         # a registry's host in any case is that host (the map's keys are lower)
        repo = (self.access.get("images") or {}).get("/".join(parts)) or \
            ("/".join(parts[1:]) if len(parts) == 3 and parts[0] == "ghcr.io" else "")
        if not door_targets.REPO.fullmatch(repo) or door_targets.vendor(repo):
            return False
        built = GitHub(self.door, self.access, repo)
        try:
            if re.fullmatch(r"[0-9a-f]{7,40}", tag):
                status, runs = built.call("GET", f"/repos/{repo}/actions/runs?status=success&per_page=100")
                return status == 200 and any(str(r.get("head_sha", "")).startswith(tag)
                                             for r in (runs or {}).get("workflow_runs") or [])
            status, runs = built.call("GET", f"/repos/{repo}/actions/runs?" + urllib.parse.urlencode(
                {"branch": tag, "status": "success", "per_page": "20"}))
            return status == 200 and any(r.get("head_branch") == tag for r in (runs or {}).get("workflow_runs") or [])
        except (Refused, door_providers.Stop):
            return False

    def deploy_facts(self, repo):
        entry = None
        for a in (self.access.get("agents") or {}).values():
            entry = entry or ((a.get("repos") or {}).get(repo) or None)
        workflow = (entry or {}).get("deploy")
        status, head = self.call("GET", f"/repos/{repo}/commits/{urllib.parse.quote(self.branch(), safe='')}")
        if status != 200:
            return None
        status, runs = self.call("GET", f"/repos/{repo}/actions/workflows/{workflow}/runs?status=success&per_page=1")
        released = ((runs or {}).get("workflow_runs") or [{}])[0].get("head_sha") if status == 200 else None
        status, checks = self.call("GET", f"/repos/{repo}/commits/{head['sha']}/check-runs?per_page=100")
        green = status == 200 and all(c.get("conclusion") in ("success", "skipped", "neutral")
                                      for c in checks.get("check_runs") or [{}])
        hold = (entry or {}).get("hold")
        return {"parent": (head.get("parents") or [{}])[0].get("sha"), "released": released,
                "door_made": ((head.get("commit") or {}).get("committer") or {}).get("name", "").endswith("[bot]"),
                "green": green, "hold": bool(hold and self.file_at_head(hold) not in (None, b""))}


def github_app(access, owner):
    """The door's App of one owner (credentials github:<owner>), in whatever case the owner's name comes."""
    want = f"github:{owner}".lower()
    return next((c for k, c in (access.get("credentials") or {}).items() if k.lower() == want), None)


def sole_app(access):
    """The door's one GitHub App, when its file names one App only: an account that the owner installed it on after
    the move has no line of its own yet, and GitHub's installation of the repository decides, as it did for the hub."""
    apps = {(str(c.get("app_id")), str(c.get("secret")).lower()): c
            for k, c in (access.get("credentials") or {}).items()
            if k.lower().startswith("github:") and isinstance(c, dict) and c.get("app_id")}
    return next(iter(apps.values())) if len(apps) == 1 else None


def actions_held(inst):
    """Whether this installation holds Actions, so that a token from it reads the runs (token_permissions)."""
    held = inst.get("permissions")
    return isinstance(held, dict) and held.get("actions") in ("read", "write")


def token_permissions(level, held):
    """The permissions of an agent's token at this level, from an installation that holds `held` (its own permissions,
    as GitHub gives them with the installation): GITHUB_ACCESS of the level, and three that an App can lack. For read
    and write also checks: read where the installation holds Checks (M2: the agents' App of the product's source, so
    that an agent reads the gate's check), and actions: read where the installation holds Actions, so that the agent can
    read the runs of GitHub Actions and show that CI passed (10 November 2026: a write token got 404 on a repository's
    runs). And issues where the installation holds Issues: read at read, so that the agent reads the issues of its
    repositories, and write at write and deploy, so that it also opens them and comments on them (12 November 2026: a
    write token got 403 on a comment to the developer that the team's policy lets it talk to in GitHub issues), but
    never more than the installation holds. GitHub refuses the whole token (422) when it asks for a permission that the
    installation does not hold, and an older App can lack both, so where the installation names neither the token is
    exactly GITHUB_ACCESS of the level."""
    asked = dict(GITHUB_ACCESS[level])
    held = held if isinstance(held, dict) else {}
    if level in ("read", "write") and held.get("actions") in ("read", "write"):
        asked["actions"] = "read"
    if level in ("read", "write") and held.get("checks") in ("read", "write"):
        asked["checks"] = "read"        # M2: an agent reads why the gate or CI refused its pull request
    if held.get("issues") in ("read", "write"):
        asked["issues"] = "write" if level != "read" and held["issues"] == "write" else "read"
    return asked


class NoRedirect(urllib.request.HTTPRedirectHandler):
    "A redirect comes back as the answer, and is not followed."

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_redirect(method, url, headers, timeout=30):
    """(status, the Location of a redirect, or the answer's text): one call that never follows a redirect, so that its
    headers, a token among them, reach this host alone."""
    req = urllib.request.Request(url, method=method, headers=dict(headers, **{"User-Agent": "fleet-door"}))
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as r:
            return r.status, r.read(64 * 1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else ""
    except (urllib.error.URLError, OSError) as e:
        return 599, str(e)


class TarEntry(tarfile.TarInfo):
    """One member of a tarball that the door reads (tar_entries): a long name or a pax header of over TAR_HEADER_MOST
    bytes is refused before Python's tarfile reads it whole into memory."""

    def _proc_member(self, tar):
        if self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                         tarfile.SOLARIS_XHDTYPE) and self.size > TAR_HEADER_MOST:
            raise tarfile.HeaderError("a header over the door's cap")
        return super()._proc_member(tar)


class Capped(io.RawIOBase):
    "A stream that ends the reading with OSError past `most` bytes: the tarball after gzip, which can be any size."

    def __init__(self, inner, most):
        self.inner, self.most, self.n = inner, most, 0

    def readable(self):
        return True

    def read(self, size=-1):
        data = self.inner.read(size)
        self.n += len(data)
        if self.n > self.most:
            raise OSError("over the door's cap")
        return data


def tar_entries(raw, repo):
    """Each member of a repository's tarball as GitHub packs it (gzip, one top folder, which goes), in its order, read
    in memory and never on a disk: (its path in the repository, the member, a function that gives the bytes of a file).
    A member whose name has an empty, . or .. part is passed over, and so is the top folder: GitHub.head_files takes a
    member only for a path of the tree whose sha its bytes have. The render's caps (door_render.unpack): TREE_FILES
    members and TREE_BYTES of files. The tarball is read as a stream, once, with a cap on its bytes after gzip and on
    each header (TarEntry): nothing in it is followed or written. Over a cap, and a tarball that cannot be read, is
    Stop."""
    unread = (tarfile.TarError, OSError, EOFError, zlib.error, RecursionError)  # RecursionError: a chain of long names

    def stop(e):
        return door_providers.Stop(f"the tarball of {repo} cannot be read ({e.__class__.__name__})")

    def bytes_of(tar, member):          # called by the reader while this member is the stream's current one
        try:
            return tar.extractfile(member).read()
        except unread as e:
            raise stop(e) from None
    if raw[:2] != b"\x1f\x8b":         # GitHub's tarball is gzip: a plain tar cut between two members reads as whole
        raise door_providers.Stop(f"the tarball of {repo} cannot be read (no gzip)")
    count = size = 0
    try:
        stream = gzip.GzipFile(fileobj=io.BytesIO(raw))
        with tarfile.open(fileobj=Capped(stream, TAR_STREAM_MOST), mode="r|", tarinfo=TarEntry) as tar:
            for member in tar:
                parts = member.name.split("/")
                if len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
                    continue
                count, size = count + 1, size + (member.size if member.isreg() else 0)
                if count > door_render.TREE_FILES or size > door_render.TREE_BYTES:
                    raise door_providers.Stop(f"{repo} has more than {door_render.TREE_FILES} files or "
                                              f"{door_render.TREE_BYTES // 2 ** 30} GiB, which the door does not read "
                                              f"at once: read its files one by one")
                yield "/".join(parts[1:]), member, lambda tar=tar, member=member: bytes_of(tar, member)
    except unread as e:
        raise stop(e) from None


def count(n, word):
    "n more of a word, as an answer says it: 1 more file, 2 more files."
    return f"{n} more {word}" + ("" if n == 1 else "s")


def blob_sha(data, sha):
    "git's hash of a file's bytes as a blob, of the kind of the sha that it is compared with (SHA-1, or SHA-256)."
    return (hashlib.sha1 if len(sha) == 40 else hashlib.sha256)(b"blob %d\0" % len(data) + data).hexdigest()


def http_raw(method, url, headers, limit, timeout=120):
    """(status, the bytes of the answer, at most `limit`): a tarball, or the archive of a pinned program."""
    req = urllib.request.Request(url, method=method, headers=dict(headers, **{"User-Agent": "fleet-door"}))
    try:
        with door_providers._HTTP_OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(limit)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError):
        return 599, b""


def box_call(header, blobs):
    """One request to the render box, and its answer (door_render.serve): the header as one JSON line, then the bytes
    that it names. {ok: False, skip} when the box is not there, and {ok: False, why, again} when it took the request
    and gave no answer: a render that ended early says nothing about the commit, so the commit is refused."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(RENDER_WAIT)
        s.connect(P(RENDER_SOCKET))
    except OSError as e:
        s.close()
        return {"v": 1, "ok": False, "skip": f"the render box is not there ({e.__class__.__name__})"}
    try:
        with s:
            s.sendall(json.dumps(header).encode() + b"\n")
            for blob in blobs:
                s.sendall(blob)
            s.shutdown(socket.SHUT_WR)
            got = bytearray()
            while len(got) <= RENDER_ANSWER_MAX:
                chunk = s.recv(1024 * 1024)
                if not chunk:
                    break
                got += chunk
        said = json.loads(got)
        if not isinstance(said, dict) or said.get("v") != 1:
            raise ValueError("no answer of version 1")
        return said
    except (OSError, ValueError, RecursionError) as e:
        return {"v": 1, "ok": False, "again": True,
                "why": f"the render box gave no answer ({e.__class__.__name__}): send the same call again"}


def run_program(argv, stdin, env, timeout=600, limit=None):
    """(status, output) of one program. limit: the most bytes of its output that the door reads; a program that
    writes more is stopped, with status 1 and one line in place of its output."""
    env = dict({"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}, **env)
    if limit is not None:
        return run_capped(argv, stdin, env, timeout, limit)
    try:
        r = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           env=env, stdin=None if stdin is not None else subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, f"{argv[0]} is not on the door"
    except subprocess.TimeoutExpired:
        return 124, f"{os.path.basename(argv[0])} took longer than {timeout} seconds"
    return r.returncode, r.stdout.decode("utf-8", "replace")


def run_capped(argv, stdin, env, timeout, limit):
    """run_program with a cap on the output: one thread reads it and stops the program at the first byte over the cap,
    and one writes the input, so that neither pipe fills while the other waits."""
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    except FileNotFoundError:
        return 127, f"{argv[0]} is not on the door"
    got, over = [], []

    def read():
        size = 0
        with contextlib.suppress(OSError, ValueError):
            while True:
                chunk = p.stdout.read1(65536)
                if not chunk:
                    return
                size += len(chunk)
                if size > limit:
                    over.append(size)
                    p.kill()
                    return
                got.append(chunk)

    def write():
        with contextlib.suppress(OSError, ValueError):
            p.stdin.write(stdin)
        with contextlib.suppress(OSError, ValueError):
            p.stdin.close()
    threads = [threading.Thread(target=fn, daemon=True) for fn in ([read, write] if stdin is not None else [read])]
    for t in threads:
        t.start()
    late = False
    try:
        p.wait(timeout)
    except subprocess.TimeoutExpired:
        late = True
        p.kill()
        p.wait()
    for t in threads:
        t.join(5)
    if not threads[0].is_alive():       # a reader that still waits holds the pipe: closing it here would wait too
        with contextlib.suppress(OSError, ValueError):
            p.stdout.close()
    name = os.path.basename(argv[0])
    if late:
        return 124, f"{name} took longer than {timeout} seconds"
    if over:
        return 1, f"{name} wrote more than {limit // 1024} KiB, which the door does not read"
    return p.returncode, b"".join(got).decode("utf-8", "replace")


# ---------------------------------------------------------------- HTTP

class CallerGone(Exception):
    """The caller ended its connection while the door read its request or wrote its answer: no error of the door's."""


class Handler(BaseHTTPRequestHandler):
    server_version = "fleet-door"
    door = None                 # the Door, set by serve()

    def log_message(self, fmt, *args):
        pass

    def source(self):
        return self.client_address[0]

    def answer(self, status, data):
        raw = json.dumps(data).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            raise CallerGone() from None

    def bearer(self):
        value = self.headers.get("Authorization") or ""
        return value[7:].strip() if value.lower().startswith("bearer ") else None

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0:           # a read of a negative length would go on to the end of the stream, with no cap
            raise Refused("the Content-Length is a number, 0 or more")
        if n > BODY_MAX:
            raise Refused("the body is over 512 KiB")
        try:
            raw = self.rfile.read(n)
        except (BrokenPipeError, ConnectionResetError):
            raise CallerGone() from None
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise Refused("the body is not JSON") from None
        if not isinstance(data, dict):
            raise Refused("the body is a JSON object")
        return data

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/ping":
            agent = self.door.caller(self.source())
            return self.answer(200 if agent else 403, {"ok": bool(agent), "agent": agent})
        if path == "/record":
            if not self.door.hub_allowed(self.source(), self.bearer(), "record_sha256"):
                return self.answer(403, {"error": "the record is the hub's to read, with its own secret"})
            after = urllib.parse.parse_qs(query).get("after", ["0"])[0]
            return self.answer(200, {"entries": self.door.record.after(int(after) if after.isdigit() else 0),
                                     "last": self.door.record.last, "modes": self.door.modes_said()})
        if path == "/github/reach":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "what the App reaches is the hub's to read, with its token secret"})
            try:
                return self.answer(200, self.door.github_reach())
            except (Refused, door_providers.Stop) as e:
                return self.answer(502, {"error": str(e)})
        if path == "/github/repos":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "the repositories that the Apps reach are the hub's to read, with "
                                                  "its token secret"})
            try:
                return self.answer(200, self.door.github_repos())
            except (Refused, door_providers.Stop) as e:
                return self.answer(502, {"error": str(e)})
        self.answer(404, {"error": "no such route"})

    def do_POST(self):
        try:
            data = self.body()
        except Refused as e:
            return self.answer(400, {"error": str(e)})
        if self.path == "/call":
            target, op, args = data.get("target"), data.get("action"), data.get("args", [])
            content = None
            if data.get("content") is not None:
                try:
                    content = base64.b64decode(data["content"], validate=True)
                except (ValueError, TypeError):
                    return self.answer(400, {"error": "content is base64"})
            result = self.door.call(self.source(), target, op, args, content, data.get("task"))
            return self.answer(200 if result["ok"] else 403 if result["kind"] == "refused" else 502, result)
        if self.path == "/billing/status":
            # an agent with no address of its own asks through the hub, which authenticated it in its own session
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "the hub's billing route is the hub's to ask, with its token secret"})
            result = self.door.billing_by_hub(data.get("agent"), data.get("args"), data.get("task"))
            return self.answer(200 if result["ok"] else 403 if result["kind"] == "refused" else 502, result)
        if self.path == "/github/token":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "a GitHub token is the hub's to ask for, with its own secret"})
            try:
                tokens, errors = self.door.github_tokens(data.get("agent"), data.get("repos"))
            except Refused as e:
                return self.answer(403, {"error": str(e)})
            return self.answer(200, {"tokens": tokens, "errors": errors})
        if self.path == "/github/key":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "an App key's state is the hub's to read, with its token secret"})
            try:
                return self.answer(200, self.door.github_key(data.get("app_id"), data.get("ref")))
            except Refused as e:
                return self.answer(403, {"error": str(e)})
            except door_providers.Stop as e:
                return self.answer(502, {"error": str(e)})
        if self.path == "/store":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "what a store is, is the hub's to ask, with its token secret"})
            try:
                status, answer = self.door.store_facts(data)
            except Refused as e:
                return self.answer(400, {"error": str(e)})
            except door_providers.Stop as e:
                return self.answer(502, {"error": str(e)})
            return self.answer(status, answer)
        if self.path == "/github/app-code":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "a repository's App is the hub's to hand over, with its token "
                                                  "secret"})
            if not self.door.REPO_APP_LOCK.acquire(blocking=False):
                return self.answer(503, {"error": "a conversion runs already: send this when it ends"})
            # the lock goes before the answer is written: a caller that posts again as soon as it reads the answer
            # must not find the conversion that has just ended still running
            try:
                status, answer = 200, self.door.repo_app_code(data)
            except Refused as e:
                status, answer = 400, {"error": str(e)}
            except door_providers.Stop as e:
                status, answer = 502, {"error": str(e)}
            finally:
                self.door.REPO_APP_LOCK.release()
            return self.answer(status, answer)
        if self.path == "/github/repo-reach":
            if not self.door.hub_allowed(self.source(), self.bearer(), "token_sha256"):
                return self.answer(403, {"error": "whether the Apps reach a repository is the hub's to ask, with its "
                                                  "token secret"})
            if not self.door.REACH_LOCK.acquire(blocking=False):
                return self.answer(503, {"error": "a read by repository id runs already: ask again when it ends"})
            try:        # as above: the lock goes before the answer is written
                status, answer = 200, self.door.github_repo_reach(data)
            except Refused as e:
                status, answer = 400, {"error": str(e)}
            finally:
                self.door.REACH_LOCK.release()
            return self.answer(status, answer)
        self.answer(404, {"error": "no such route"})


class DoorServer(ThreadingHTTPServer):
    """The door's HTTP server. A caller that ended its connection is no error of the door's: the hub or an agent's
    machine that gave up before the answer (Handler.answer), in the middle of its request (Handler.body), or before it
    sent one, which is a reset while the server reads the request line. socketserver printed a traceback for each one,
    as the hub's server did 630 times in 30 days (hub.HubServer), and such lines hide the errors that are the door's
    own. Every other error prints as before, also a connection that a provider reset in the door's own work: that one
    passes through a route (do_GET, do_POST)."""
    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self._active = {}
        self._active_cond = threading.Condition()
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def serve_forever(self, poll_interval=0.1):
        return super().serve_forever(poll_interval)

    def process_request(self, request, client_address):
        with self._active_cond:
            self._active[request] = "accepted"
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._active_cond:
                if self._active.get(request) == "accepted":
                    del self._active[request]
                    self._active_cond.notify_all()
            raise

    def process_request_thread(self, request, client_address):
        with self._active_cond:
            taken = self._active.get(request) == "accepted"
            if taken:
                self._active[request] = "taken"
        if not taken:
            self.shutdown_request(request)
            return
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._active_cond:
                self._active.pop(request, None)
                self._active_cond.notify_all()

    def drain(self, timeout=DRAIN_WAIT):
        """Wait up to `timeout` seconds for already-accepted requests to finish before the process ends."""
        deadline = time.monotonic() + timeout
        with self._active_cond:
            while self._active:
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                self._active_cond.wait(timeout=left)

    def handle_error(self, request, client_address):
        _, error, where = sys.exc_info()
        if isinstance(error, CallerGone):
            return
        if isinstance(error, (BrokenPipeError, ConnectionResetError)) and not any(
                frame.f_code.co_name in ("do_GET", "do_POST") for frame, _ in traceback.walk_tb(where)):
            return
        super().handle_error(request, client_address)


def serve(door=None, address=None, port=None):
    door = door or Door()
    door.manage_peers = True
    Handler.door = door
    httpd = DoorServer((address or door.conf.get("address"), port or door.conf.get("port", DOOR_PORT)), Handler)
    prev = None
    try:
        if threading.current_thread() is threading.main_thread():
            def on_stop(signum, frame):
                httpd._BaseServer__shutdown_request = True
            prev = signal.signal(signal.SIGTERM, on_stop)
        threading.Thread(target=vault_sweep, args=(door,), daemon=True).start()
        threading.Thread(target=host_sweep, args=(door,), daemon=True).start()
        threading.Thread(target=peer_sweep, args=(door,), daemon=True).start()
        threading.Thread(target=off_on_sweep, args=(door,), daemon=True).start()
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if prev is not None:
            signal.signal(signal.SIGTERM, prev)
        if hasattr(httpd, "server_close"):
            httpd.server_close()
        if hasattr(httpd, "drain"):
            httpd.drain()


def git_raw(code, *args):
    """The bytes that git gives of the door's code folder, which root owns and the door's user reads: safe.directory
    lets the door's user read it, and nothing here writes it."""
    r = subprocess.run(["git", "-c", "safe.directory=*", "-C", code, *args], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
                       env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
                            "HOME": os.environ.get("HOME", "/")})
    if r.returncode != 0:
        raise ValueError(f"git {args[0]} gave {r.returncode}: {r.stderr.decode('utf-8', 'replace').strip()[-200:]}")
    return r.stdout


def host_bundle(code, manifest, floor):
    """What self-update reads (host/ops-root, verify_bundle and descends): the signed manifest of the release that the
    door runs, its commit, its root tree and its host/ tree as raw git objects, the host files, and the commits on the
    way down to the host's own release, when it has one. The published history is one commit for each release, so
    the way down is short for a host that took the releases before."""
    revision = manifest["revision"]

    def raw(kind, name):
        return base64.b64encode(git_raw(code, "cat-file", kind, name)).decode()
    listed = git_raw(code, "ls-tree", "--name-only", f"{revision}:host").decode().split()
    history = []
    if floor:
        history = [raw("commit", sha) for sha in
                   git_raw(code, "rev-list", "--ancestry-path", f"{floor}..{revision}").decode().split()
                   if sha != revision]
    return {"manifest": manifest, "commit": raw("commit", revision), "root": raw("tree", f"{revision}^{{tree}}"),
            "host": raw("tree", f"{revision}:host"), "history": history,
            "files": {name: raw("blob", f"{revision}:host/{name}") for name in HOST_FILES if name in listed}}


def update_hosts(door):
    """Each host of the access file takes the host parts of the release that the door runs: ops-root, ops-read,
    inventory and app-release, by self-update, the one form by which ops-root takes a new version of itself, and only
    from a release that a release key signed and that descends from the release that it came from. Before, a host
    kept the copy of its install for good. The door asks each host for its release and sends the update only to a host
    of another release: once for each host and release, and again after HOST_RETRY for a host that did not answer.
    Each update that the door sends leaves a line in its record. A host on the never list is no target of the door."""
    revision, manifest = running_revision(), read_json(RELEASE_JSON, None)
    code = os.path.join(P(CODE), revision) if revision else ""
    if not revision or not isinstance(manifest, dict) or manifest.get("revision") != revision or \
            not os.path.isdir(os.path.join(code, "host")):
        return []
    access = door.access()
    never = set((access.get("never") or {}).get("hosts") or [])
    with door.lock:
        state = read_json(HOSTS_FILE, {})
    done = []
    for name, host in sorted((access.get("hosts") or {}).items()):
        last = state.get(name) or {}
        if name in never or (last.get("revision") == revision and (last.get("outcome") != "unreachable" or
                                                                   now() - (last.get("at") or 0) < HOST_RETRY)):
            continue
        with door.held(door.host_locks, name):
            outcome, said = door.update_host(host, name, manifest, code)
        if outcome != "current":
            door.record.add(caller="door", target=name, action="self-update", kind="rule",
                            outcome="done" if outcome == "done" else "refused" if outcome == "refused" else "failed",
                            why=said[:300])
        done.append((name, outcome))
        with door.lock:
            write_json(HOSTS_FILE, dict(read_json(HOSTS_FILE, {}), **{name: {
                "revision": revision, "outcome": outcome, "at": round(now())}}))
    return done


def policy_peers(status):
    """The names, addresses and tags that the local Tailscale daemon can authenticate now."""
    if not isinstance(status, dict) or status.get("BackendState") != "Running" or not isinstance(status.get("Peer"), dict):
        return []
    peers = []
    for node in [status.get("Self"), *status["Peer"].values()]:
        if not isinstance(node, dict):
            continue
        name = str(node.get("DNSName") or "").rstrip(".").lower().split(".")[0]
        ips, tags = node.get("TailscaleIPs"), node.get("Tags") or []
        if not HOST.fullmatch(name) or not isinstance(ips, list) or not isinstance(tags, list):
            continue
        addr = next((ip for ip in ips if isinstance(ip, str) and ":" not in ip and tailnet_address(ip)), None)
        if addr:
            peers.append((name, addr, {tag for tag in tags if isinstance(tag, str)}))
    return peers


def kept_peers():
    """The last round's reading of the door that ran before this one (each release restarts it), while it counts."""
    kept = read_json(PEERS_FILE, {})
    with contextlib.suppress(KeyError, TypeError, ValueError):
        left = PEERS_LAST - (now() - kept["at"])
        if 0 < left <= PEERS_LAST:
            return [(name, at, set(tags)) for name, at, tags in kept["peers"]], dict(kept["users"]), None, \
                time.monotonic() + left
    return NO_PEERS


def peer_access(base, peers, users, policy, same=True):
    """Apply the owner's tailnet policy to enrolled hosts and callers. Root's file alone supplies the host
    key, address, mode, business and caller identity. A tag alone never installs a host or moves a caller.
    An entry of root's file under an agent's old name (the hub's `renamed`) takes the limits of its name now
    until the owner's Mac writes the file again: a rename is no removal, so it ends none of its access.
    same: False where the peers and the users were read for another file than base: the owner can have taken the
    business from an agent since, so an agent with no server in base, or on a box with no reading, waits for the next
    round, and none gains a host before it."""
    policy = policy if isinstance(policy, dict) and policy.get("hub") == base.get("hub") else {}
    renamed = policy.get("renamed") if isinstance(policy.get("renamed"), dict) else {}
    places = policy.get("addresses") if isinstance(policy.get("addresses"), dict) else {}
    holds = policy.get("holds") or {}
    hosts = {}
    never = (base.get("never") or {}).get("hosts") or []
    businesses = {}
    for name, host in (base.get("hosts") or {}).items():
        if name in never or holds.get(name) == "parts":
            continue
        kind = host.get("business")
        matches = [tags for peer, addr, tags in peers if peer == name and addr == host["address"]]
        if kind != "fleet":
            if len(matches) != 1 or "tag:door" in matches[0]:
                continue
            tags = {tag[13:] for tag in matches[0] if tag.startswith("tag:business-") and tag != "tag:business-fleet"}
            if kind not in tags:
                continue
            businesses[name] = tags
        if holds.get(name) in ("judged", "rule-only") or len(businesses.get(name, ())) > 1:
            host = dict(host, mode="rule-only")
        hosts[name] = host
    agents = {}
    for name, entry in (base.get("agents") or {}).items():
        entry = dict(entry)
        agents[name] = entry
        # The name whose limits count: the entry's own, or the name now of an agent that the owner renamed.
        who = renamed.get(name) if name not in policy.get("servers", {}) and isinstance(renamed.get(name), str) else name
        # An agent made under one name and renamed since keeps its first OS user, which is not fleet-<name> (2 December
        # 2026: each business operator box of the fleet). Root's file can pin it (the entry's "user", which the owner's
        # Mac read on the box): that user alone is then the agent's own, it gains a business host as fleet-<name> does,
        # and no `users` or `renamed` of the hub gives the entry to another user of a box that the door read.
        pinned = entry.get("user")
        if isinstance(pinned, str) and AGENT_OS_USER.fullmatch(pinned):
            own = kept = {pinned}
        else:
            own = {"fleet-" + name, "fleet-" + who}
            # The OS user that team.json gives the agent (the hub's `users`): only a user of that shape (AGENT_OS_USER)
            # counts, and it only keeps the address that root's file gives the agent; it never gains a business host
            # (below), so it cannot widen access.
            os_users = policy.get("users") if isinstance(policy.get("users"), dict) else {}
            kept = own | {u for u in (os_users.get(name), os_users.get(who))
                          if isinstance(u, str) and AGENT_OS_USER.fullmatch(u)}
        old = entry.get("servers") or {}
        allowed = {n: level for n, level in old.items() if n in hosts}
        business, address = entry.get("business"), entry.get("address")
        # No caller for an agent that the owner removed, or that the hub has at another address now, with or without a
        # reading of its box: a new agent there can have the same OS user, and got its databases, accounts and targets.
        # Nor at the address of two agents, where the door cannot tell the caller (a holder of before keeps its entry).
        place = places.get(who)
        if "servers" in policy and who not in policy["servers"] or address and (
                place and place != address or list(places.values()).count(address) > 1):
            entry.pop("address", None)
            allowed = {}
        elif business and business != "fleet" and address:
            tag = "tag:operator-" + business
            boxes = [(addr, tags) for _, addr, tags in peers if tag in tags and "tag:door" not in tags]
            if (len(boxes) != 1 or boxes[0][0] != address or
                    {key for key in boxes[0][1] if key.startswith("tag:operator-")} != {tag}
                    or address in users and users[address] not in kept
                    or not same and not (old and policy and address in users)):
                # No caller at an address whose operator identity changed or is ambiguous.
                entry.pop("address", None)
                allowed = {}
            else:
                allowed = {n: level for n, level in allowed.items() if n not in businesses or business in businesses[n]}
                if same and users.get(address) in own and who in policy.get("servers", {}):
                    # Only the OS user of a pinned operator box can gain a previously unheld business host.
                    for n, tags in businesses.items():
                        if business in tags:
                            allowed.setdefault(n, "fix")
        if "servers" in policy:
            cap = policy["servers"].get(who, {})
            for server in list(allowed):
                if who not in policy["servers"] or server in cap and cap[server] not in ("read", "fix", "patch"):
                    del allowed[server]
                elif cap.get(server) == "read":
                    allowed[server] = "read"
                elif cap.get(server) == "patch" and hosts[server].get("kind") != "fleet":
                    del allowed[server]
            if "github" in entry:
                limits = policy["repos"].get(who, {})
                levels = list(GITHUB_ACCESS)
                entry["github"] = {repo: levels[min(levels.index(level), levels.index(limits[repo]))]
                                   for repo, level in entry["github"].items() if limits.get(repo) in levels}
            if "providers" in entry:
                cards = ("backblaze:", "cloudflare:", "hetzner:", "azure:", "tailscale:", "app:")
                entry["providers"] = [c for c in entry["providers"] if not c.startswith(cards)
                                      or who in policy["credentials"].get(c, [])]
        if old or allowed:
            entry["servers"] = allowed
    return dict(base, hosts=hosts, agents=agents)


def reconcile_peers(door):
    base = door.configured_access()
    hub = base.get("hub") or {}
    if hub.get("address"):
        code, policy = door.http("GET", hub_url(hub) + "/door/peer-policy", {"X-Fleet-Client": "door"}, None)
        if code == 200 and isinstance(policy, dict) and all(isinstance(policy.get(k), dict)
                for k in ("holds", "servers", "repos", "credentials")) and all(isinstance(v, dict)
                for k in ("servers", "repos") for v in policy[k].values()) and all(isinstance(v, list)
                for v in policy["credentials"].values()):
            policy = dict(policy, hub=hub)
            if policy != door.peer_policy:
                write_json(STATE + "/peer-policy.json", policy, sync=True)
                door.peer_policy = policy
    code, out = run_program(["tailscale", "status", "--json"], None, {}, timeout=8)
    peers = policy_peers(json.loads(out)) if code == 0 else []
    if not peers:
        raise ValueError("Tailscale names no peer")     # a running one names the door itself: the last reading stays
    users = {}
    hosts = base.get("hosts") or {}
    candidates = {entry.get("address") for entry in (base.get("agents") or {}).values()
                  if entry.get("business") not in (None, "fleet")}
    end = time.monotonic() + PEER_SWEEP_BUDGET
    for name, address, tags in peers:
        if time.monotonic() >= end:
            break       # a box not read this round gains no business host, and keeps its other access
        host = hosts.get(name) or {}
        if address not in candidates or host.get("address") != address or "tag:door" in tags or not any(
                tag.startswith("tag:operator-") for tag in tags):
            continue
        code, out = door.ssh(host, {"v": 1, "op": "operator-user", "args": []}, None)
        if code == 0:
            try:
                user = json.loads(out)
            except (ValueError, RecursionError):
                continue        # a box that answers with no JSON is unread, as one that does not answer
            if user is None or isinstance(user, str):
                users[address] = user
    door.peer_read = (peers, users, base, time.monotonic() + PEERS_LAST)
    write_json(PEERS_FILE, {"at": now(), "peers": [(*peer[:2], sorted(peer[2])) for peer in peers], "users": users})


def peer_sweep(door):
    """reconcile_peers each minute, in a thread of its own that no error ends: a round that fails leaves the last view,
    which expires on its own, and says why on the door's standard error (its journal)."""
    while True:
        try:
            reconcile_peers(door)
        except Exception as error:
            print(f"door: the peer policy round stopped: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        time.sleep(60)


def host_sweep(door, once=False):
    """update_hosts each minute, in a thread of its own: a host that does not answer holds no yes of the owner."""
    while True:
        with contextlib.suppress(Exception):
            update_hosts(door)
        if once:
            return
        time.sleep(60)


def off_on_sweep(door, once=False):
    """end_off_on every 30 seconds, in a thread of its own, from the door's start on: a door that took its own release
    in the middle of a power-off-on turns that server on again at once."""
    while True:
        try:
            door.end_off_on()
        except Exception as e:      # noqa: BLE001
            door_diag("off-on", type(e).__name__)
        if once:
            return
        time.sleep(30)


def item_secret(text):
    """The key in one opened copy. The central vault seals the item as the owner's app saved it, one JSON object with the
    key as its "password" (and the user name, the address and the seed beside it); a copy that is no such object is the
    key itself (a provider's JSON key file too). None for a key that the fleet made (an object with a "made" member,
    VAULT.md limit 35): it reads one site for a session's swap, and the door, which uses a key whole, takes none; the
    hub sends it none and the central vault seals none for it, so one that comes anyway is a fault, and stays out."""
    try:
        item = json.loads(text.lstrip("\ufeff"))
    except ValueError:
        return text
    except RecursionError:              # no key nests that deep: none, and the pass goes on
        return None
    if isinstance(item, dict) and "made" in item:
        return None
    secret = item.get("password") if isinstance(item, dict) else None
    return secret if isinstance(secret, str) and secret.strip() else text


def _central_sign_mac(pub_b64):
    return hmac.new(door_secrets_key(), b"door-central-sign\x00" + pub_b64.encode("ascii"), hashlib.sha256).hexdigest()


def pinned_central_sign_key():
    """The key that CENTRAL_SIGN_FILE pins (str), None when no pin is there, or False when the file is there and is no
    good pin (not this door's secrets key's HMAC, broken, or not readable): fail-closed."""
    if not os.path.lexists(P(CENTRAL_SIGN_FILE)):
        return None
    try:
        held = read_json(CENTRAL_SIGN_FILE, None)
        if not isinstance(held, dict) or held.get("v") != 1 or not isinstance(held.get("public"), str) \
                or not isinstance(held.get("mac"), str):
            return False
        vault.owner_key(held["public"])
        if not hmac.compare_digest(held["mac"], _central_sign_mac(held["public"])):
            return False
    except (OSError, ValueError):
        return False
    return held["public"]


def pin_central_sign_key(pub_b64):
    """Pin `pub_b64` in CENTRAL_SIGN_FILE under SECRETS_KEY's HMAC, once: the record is written and synced in a file of
    its own, which then takes the pin's name with a link, which never replaces a file that is there; the folder is
    synced after. Returns the key that the pin holds now: this one, or the one that another writer pinned first, or
    False for a pin that is there and is no good one. Raises OSError or ValueError when the pin could not be made, so
    nothing trusts a key that is not on the disk."""
    vault.owner_key(pub_b64)
    held = pinned_central_sign_key()
    if held is not None:
        return held
    path = P(CENTRAL_SIGN_FILE)
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    temp = f"{path}.new.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w",
                  encoding="utf-8") as f:
            json.dump({"v": 1, "public": pub_b64, "mac": _central_sign_mac(pub_b64)}, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(temp, path)
        except FileExistsError:
            pass                        # another writer pinned first: its key is the pin
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
    held = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(held)
    finally:
        os.close(held)
    return pinned_central_sign_key()


def trusted_central_sign_key(access):
    """Trusted P-256 `central_sign_public` (str), None before any R06 envelope or access pin arrived, or False when
    CENTRAL_SIGN_FILE or SECRETS_KEY is tampered/unreadable, or the key could not be pinned (fail-closed).

    The first key is pinned for good: once CENTRAL_SIGN_FILE holds one under the secrets key's HMAC, an access file
    that names another key gets False, and the pin is never written again from an access file. Only a key that no
    pin holds yet is pinned from the access file, and it counts only once the pin is on the disk and holds it (VAULT.md
    says how root replaces a pin after a new central vault)."""
    explicit = access.get("central_sign_public") if isinstance(access, dict) else None
    if explicit is not None:
        try:
            vault.owner_key(explicit)
        except ValueError:
            return False
    held = pinned_central_sign_key()
    if held is False:
        return False
    if held is not None:
        if explicit is not None and explicit != held:
            door_diag("central-sign", "the access file names another signing key of the central vault than the one "
                                      "that the door pinned: no sealed copy opens until root replaces the pin")
            return False
        return held
    if explicit is None:
        return None
    try:
        held = pin_central_sign_key(explicit)
    except (OSError, ValueError):
        return False                    # a key that is not pinned on the disk is trusted for nothing
    return held if held == explicit else False


def app_kind(title, login):
    """True when a value with this stored title and this login shape may go into an app's setting: no login (a user
    name or a seed), and a title that names no other kind of key than an app's (vault.door_title_prefix)."""
    kind = vault.door_title_prefix(title)
    return not login and (kind is None or kind.startswith("app:"))


def open_door_copy(access, ref, text, devices=None):
    """(secret, target, app) from one copy opened with the door's age key, or (None, None, False) when the copy is a
    made key, cannot be parsed, or fails its central-vault `door_envelope` provenance check. app: whether the value may
    go into an app's setting (app_kind of the title and the login's shape that the central vault signed). Once
    `central_sign_public` is known from `access.json` or TOFU-pinned in `CENTRAL_SIGN_FILE`, anonymous `age` copies
    lacking `door_envelope` or `central_sig` are rejected fail-closed."""
    none = None, None, False
    trusted_pub = trusted_central_sign_key(access)
    if trusted_pub is False:
        return none
    try:
        item = json.loads(text.lstrip("\ufeff"))
    except ValueError:
        return none if trusted_pub is not None else (text, None, True)
    except RecursionError:
        return none
    if not isinstance(item, dict):
        return none if trusted_pub is not None else (text, None, True)
    if "made" in item:
        return none
    if vault.DOOR_ENVELOPE not in item:
        if trusted_pub is not None:
            return none
        return item_secret(text), None, not vault.login_shaped(text)
    env = item.get(vault.DOOR_ENVELOPE)
    if not isinstance(env, dict) or type(env.get("v")) is not int or env["v"] != 1:
        return none
    if env.get("machine") != "door" or not isinstance(env.get("login"), str) or env["login"].lower() != ref.lower():
        return none
    fleet = access.get("fleet")
    if fleet and env.get("fleet") != fleet:
        return none
    secret = item.get("password")
    if not isinstance(secret, str) or not secret.strip():
        return none
    digest = hashlib.sha256(secret.strip().encode("utf-8")).hexdigest()
    if not isinstance(env.get("sha256"), str) or not hmac.compare_digest(env["sha256"], digest):
        return none
    target = env.get("target")
    if target is not None:
        if not isinstance(target, str) or not DOOR_TARGET.fullmatch(target):
            return none
        named = [name for name, c in (access.get("credentials") or {}).items()
                 if isinstance(c, dict) and same_ref(c.get("secret"), ref)]
        if named and any(name != target for name in named):
            return none
    # unsigned (a central vault from before R06, and no key pinned): the copy's own words, which the hub could change
    app = app_kind(env.get("title"), vault.login_shaped(text))
    has_csig = any(k in env for k in ("central_pub", "central_statement", "central_sig"))
    if trusted_pub is not None or has_csig:
        c_pub = trusted_pub or env.get("central_pub")
        c_stmt, c_sig = env.get("central_statement"), env.get("central_sig")
        if not isinstance(c_pub, str) or (env.get("central_pub") not in (None, c_pub)) \
                or not isinstance(c_stmt, str) or not isinstance(c_sig, str):
            return none
        try:
            vault.owner_key(c_pub)
            c_said = json.loads(c_stmt)
        except (ValueError, RecursionError):
            return none
        if not isinstance(c_said, dict) or vault.canonical(c_said) != c_stmt \
                or type(c_said.get("v")) is not int or c_said["v"] != 1 or c_said.get("kind") != "door-envelope" \
                or c_said.get("machine") != "door" or c_said.get("login") != ref.lower() \
                or c_said.get("sha256") != digest or c_said.get("target") != target \
                or not isinstance(c_said.get("title"), str) or c_said["title"] != env.get("title") \
                or not isinstance(c_said.get("login_shaped"), bool) \
                or (fleet and c_said.get("fleet") != fleet):
            return none
        if not owner_signed([c_pub], c_stmt, c_sig):
            return none
        # signed: the central vault's own reading of the stored item, whatever the copy's other words say
        app = app_kind(c_said["title"], c_said["login_shaped"] or vault.login_shaped(text))
        if trusted_pub is None:
            try:
                if pin_central_sign_key(c_pub) != c_pub:
                    return none         # another writer pinned another key first: that one is the pin
            except (OSError, ValueError):
                return none
    if target is not None and target.startswith("app:") and not app:
        return none                         # a login, or a database's or provider's key, under an app's name
    if "grant" in env and not door_grant_statement(access, env["grant"], ref, devices=devices):
        return none
    return secret, target, app


def migrate_plaintext_secrets():
    """One-time upgrade pass sealing any pre-R06 plaintext regular file in SECRETS_DIR once SECRETS_KEY is readable."""
    folder = P(SECRETS_DIR)
    if not os.path.isdir(folder):
        return True
    door_secrets_key()
    done = True
    for name in sorted(os.listdir(folder)):
        if ".new" in name:
            continue
        path = os.path.join(folder, name)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                continue
            with open(path, "rb") as f:
                raw = f.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024 or raw.startswith(SEALED_MAGIC):
                continue
            # nothing that the central vault signed says what kind of key it is: no app gets it until a new copy
            # (fetch_sealed asks the hub for one) classifies it
            write_secret_file(path, raw.decode("utf-8"), app=None)
        except (OSError, ValueError) as e:
            done = False
            door_diag("secrets-migrate", f"{name}: {e.__class__.__name__}")
    return done


def vault_sweep(door, once=False):
    """The door's sealed copies, from the hub, each minute: the hub carries a copy that the central vault sealed to
    the door's pinned key, and only this OS user opens it, with `age` and the door's own identity. The owner's signed
    yeses come the same way."""
    while True:
        if not getattr(door, "_plaintext_migrated", False):
            try:
                door._plaintext_migrated = migrate_plaintext_secrets()
            except Exception as e:      # noqa: BLE001
                door_diag("secrets-migrate", e.__class__.__name__)
        for topic, step in (("fetch-sealed", fetch_sealed), ("fetch-approvals", fetch_approvals),
                            ("end-keys", end_keys)):
            try:
                step(door)
            except Exception as e:      # noqa: BLE001
                door_diag(topic, e.__class__.__name__)
        if once:
            return
        time.sleep(60)


def kept_keys():
    """The door's file of its keys, in its two parts: what each saved key is ("kinds", by account), and the work keys
    that the door made ("work", by account). A file that is not there, or that holds anything else, is an empty one:
    the door then asks what its keys are again, and makes its work keys again."""
    held = read_json(KEYS_FILE, {})
    held = held if isinstance(held, dict) else {}
    return {part: held[part] if isinstance(held.get(part), dict) else {} for part in ("kinds", "work")}


def of_provider(name):
    """True for the name of a provider's credential, <provider>:<account>: an app's setting (app:), a database's login
    (db:) and no name ("" or None) are none."""
    return bool(name) and name.partition(":")[0] in door_providers.PROVIDERS


def of_marked(name):
    """True for a credential name whose value must never be replayed into an app setting under a new reference."""
    return of_provider(name) or (isinstance(name, str) and name.startswith("db:"))


def mark_for(name, text):
    """The mark kept in NAMES_FILE for `name`: unsalted key_mark for a random provider key, keyed HMAC under the
    door's local secrets.key for a database login whose password a person may have chosen."""
    clean = text.strip()
    if of_provider(name):
        return door_providers.key_mark(clean)
    return keyed_mark(clean)


def held_value(ref):
    """The value that the door holds under a reference, read for its mark only (Door.keep_names): no call uses it, so
    it is no use of a key, and Door.secret, which a call's use goes through, does not read it."""
    return read_secret_record(value_file(ref))[0].strip()


def first_names(access):
    """{reference, in lower case: its name} of one access file, as the door's record keeps it for a reference that it
    does not know: a provider's name before any other, and a name that is no app's setting before one that is, so that a
    key that a provider's name and another name both name on the day of the update is the provider's and has its mark;
    and "" for one that several settings of apps name, because none of them is the first."""
    named = {}
    for name, c in sorted((access.get("credentials") or {}).items()):
        if isinstance(c, dict) and isinstance(c.get("secret"), str):
            named.setdefault(c["secret"].lower(), []).append(name[:NAME_KEPT])
    out = {}
    for ref, found in named.items():       # a provider's name first, then a database's, then the others
        others = sorted((name for name in found if not name.startswith("app:")), key=lambda name: not of_provider(name))
        out[ref] = others[0] if others else found[0] if len(found) == 1 else ""
    return out


def kept_names():
    """The door's record of the names of its keys, {v: 1, names: {reference in lower case: its first name}, marks:
    {mark of a provider's key: that provider's name}}, or None for a file that is there and that the door cannot read:
    it is broken, or of another version. No file is the first start of a door that keeps the record, and the record
    then begins with the access file of that moment. A file that cannot be read is never written over, because an empty
    one would forget every first name: root puts an earlier copy of it back, or takes it away, and the record then
    begins again with the names of now. A state folder that was put back from a copy brings the record of its day: a
    reference that is newer than the copy gets its first name from the file of now, and each value that the door holds
    gets its mark again."""
    try:
        with open(P(NAMES_FILE), encoding="utf-8") as f:
            held = json.load(f)
    except FileNotFoundError:
        return {"v": 1, "names": {}, "marks": {}}
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(held, dict) or set(held) != {"v", "names", "marks"} or type(held["v"]) is not int or \
            held["v"] != 1:
        return None
    for part, form in (("names", REF), ("marks", re.compile("[0-9a-f]{64}"))):
        if not isinstance(held[part], dict) or not all(form.fullmatch(key) and key == key.lower() and
                                                       isinstance(name, str) for key, name in held[part].items()):
            return None
    return held


def end_keys(door):
    """The door's work keys whose grant ended, each minute: a key of an account that left the access file, or that no
    agent holds any more, is deleted at its provider with the key that made it, and leaves the door's list and its
    secrets, with one line in the record. A key that the door cannot delete now is asked again while it lives; one
    that it can no longer delete (the key that made it is gone, or the provider refuses it) only leaves the door, and
    its provider ends it within the day (door_providers.CF_KEY_LIFE). An access file that the door could not read
    ends nothing. Returns the accounts whose key left the door."""
    access = door.access()
    if not isinstance(access.get("hub"), dict):         # no file, or a broken one: it names nobody, and ends nothing
        return []
    credentials = access.get("credentials") or {}
    used = {t for a in (access.get("agents") or {}).values() if isinstance(a, dict) for t in a.get("providers") or []}
    if set(kept_keys()["kinds"]) - set(credentials):        # what the door knew of a key that left its file
        with door.lock:
            held = kept_keys()
            held["kinds"] = {t: k for t, k in held["kinds"].items() if t in credentials}
            write_json(KEYS_FILE, held)
    ended = []
    for target in sorted(kept_keys()["work"]):
        if target in credentials and target in used:
            continue
        with contextlib.suppress(Exception):        # one account that fails holds no other account's key
            if end_key(door, target, (credentials.get(target) or {}).get("secret")):
                ended.append(target)
    return ended


def end_key(door, target, ref):
    """end_keys for one account; True when its work key left the door. ref: the saved key of the account now, if the
    access file still has one; else the one that made the work key."""
    with door.held(door.key_locks, target):
        entry = kept_keys()["work"].get(target)
        if not isinstance(entry, dict):
            door.keep_work_key(target, None)
            return False
        try:
            status = door_providers.cloudflare_end(door.secret(ref or entry.get("secret"), target=target),
                                                   entry.get("account_id"), entry.get("id"), {"http": door.http})
        except Refused:
            status = None           # the door no longer holds the key that made it
        alive = isinstance(entry.get("until"), (int, float)) and entry["until"] > now()
        if status is not None and alive and (status >= 500 or status in (408, 425, 429)):
            return False            # the provider did not answer: the next minute asks again
        door.keep_work_key(target, None)
        done = status is not None and (200 <= status < 300 or status == 404)
        door.key_said(target, "key-end", "done",
                      (f"the grant ended: the door deleted its work key (token {entry.get('id')})" if done else
                       f"the grant ended: the work key left the door, and its provider ends it within the day (token "
                       f"{entry.get('id')})"))
        return True


def hub_url(hub):
    """http://<address>:<port> of the hub of the access file, with an IPv6 address in brackets."""
    host = hub["address"] if ":" not in hub["address"] else f"[{hub['address']}]"
    return f"http://{host}:{hub.get('port', 8765)}"


def fetch_sealed(door):
    access = door.access()
    hub = access.get("hub") or {}
    if not hub.get("address"):
        return 0
    try:                                # a value that leaves the door below has its mark first (Door.keep_names)
        recorded = door.keep_names(access)
    except (OSError, ValueError) as e:
        door_diag("keep-names", e.__class__.__name__)
        recorded = None
    base = hub_url(hub)
    status, answer = door.http("GET", f"{base}/door/sealed", {"X-Fleet-Client": "door"}, None)
    if status != 200 or not isinstance(answer, dict):
        return 0
    opened = 0
    keep = answer.get("keep")
    # a grant that ended: its value leaves the door too (never a minted key's), but not in a pass whose record the door
    # could not read or write. A full record (NAMES_ENTRIES_CAP) holds no take-back: it gives no saved key to an app
    # (Door.setting), so a value that leaves with no mark is never replayed into one
    if isinstance(keep, list) and recorded is not None:
        kept = {hashlib.sha256(str(ref).lower().encode()).hexdigest() for ref in keep}
        for name in os.listdir(P(SECRETS_DIR)) if os.path.isdir(P(SECRETS_DIR)) else []:
            if re.fullmatch(r"[0-9a-f]{64}", name) and name not in kept:
                os.remove(os.path.join(P(SECRETS_DIR), name))
    devices = read_json(DEVICES_FILE, {})
    devices = devices if isinstance(devices, dict) else None
    ready = []
    for item in (answer.get("copies") or [])[:256]:
        ref, sealed = item.get("login"), item.get("sealed")
        if not REF.fullmatch(str(ref or "")) or not isinstance(sealed, str):
            continue
        status, value = run_program(["age", "--decrypt", "-i", P(VAULT_KEY)], sealed.encode(), {})
        if status != 0 or not value.strip():
            continue
        opened_value, target, app = open_door_copy(access, ref, value.strip(), devices=devices)
        if opened_value is None:
            # a made key, an unreadable copy, or an envelope whose provenance failed: not kept and not confirmed
            print(f"the door keeps no made key and no copy that it cannot read: the copy of {ref} stays out", flush=True)
            continue
        ready.append((item, ref, value, opened_value, target, app))
    if ready:
        # Batch all marks into a single NAMES_FILE write before replacing any secret file on disk.
        door.keep_names(access, entries=[(ref, opened, target) for _i, ref, _v, opened, target, _a in ready])
    for item, ref, value, opened_value, target, app in ready:
        write_secret_file(value_file(ref), opened_value, target=target, app=app)
        door.http("POST", f"{base}/door/sealed/{item.get('id')}", {"Content-Type": "application/json",
                                                                    "X-Fleet-Client": "door"},
                  json.dumps({"sha256": hashlib.sha256(value.strip().encode()).hexdigest()}).encode())
        opened += 1
    ask_fresh(door, base, access, keep)
    return opened


def ask_fresh(door, base, access, keep):
    """Ask the hub for a new copy of each value that the door kept from before R06 (app None: nothing that the
    central vault signed says its kind), so that the central vault's signed words classify it (POST
    /door/sealed/fresh). The hub then seals it again at its next minute; a hub from before that answers 404, and the
    value goes into no app meanwhile. The references that were asked for."""
    named = keep if isinstance(keep, list) else [c.get("secret") for c in (access.get("credentials") or {}).values()
                                                 if isinstance(c, dict)]
    refs = sorted({str(r).lower() for r in named if REF.fullmatch(str(r or ""))})
    legacy = []
    for ref in refs:
        try:
            if read_secret_record(value_file(ref))[2] is None:
                legacy.append(ref)
        except (OSError, ValueError):
            continue
    if legacy:
        door.http("POST", f"{base}/door/sealed/fresh", {"Content-Type": "application/json", "X-Fleet-Client": "door"},
                  json.dumps({"logins": legacy[:256]}).encode())
    return legacy[:256]


def fetch_approvals(door):
    """The owner's signed yeses that the hub carries (GET /door/approvals, answered to the door's address only). The
    hub can hold one back, and nothing more: the door checks each signature itself and keeps only the good ones."""
    # Root's file, and not the view that the tailnet's peers limit it to (Door.access): the modes are kept by root's
    # names and host keys, as keep_modes keeps them. The view holds no business server while the door has no
    # reading of the tailnet, and settle_modes against it ended each signed Full access of a business server at each
    # start of the door, which came back at Auto with a new floor (R22, the owner's fleet, December 2026). A call still
    # meets the peers of now: Door.call and full_access read access().
    access = door.configured_access()
    hub = access.get("hub") or {}
    if not hub.get("address") or not access.get("owner_keys"):
        return 0
    # The sweep's thread and a call's thread (Door.yes_read) can both ask. Each asking takes a number before it asks,
    # and an answer is kept only when no later asking was kept already: so an answer that the hub gave earlier never
    # takes the place of a later one, with a yes that it does not have or a phone's key that the owner took away.
    with door.lock:
        door.asked = asking = getattr(door, "asked", 0) + 1
    status, answer = door.http("GET", hub_url(hub) + "/door/approvals", {"X-Fleet-Client": "door"}, None)
    if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get("approvals"), list):
        return 0
    devices = device_keys(access, answer.get("devices") if isinstance(answer.get("devices"), list) else [])
    kept = {}
    for item in answer["approvals"][:200]:
        found = approval(access, item.get("statement"), item.get("signature"), devices) \
            if isinstance(item, dict) else None
        if found:
            kept[found[0]] = {"need": found[1], "statement": item["statement"], "signature": item["signature"]}
    # The owner's signed modes (step 4): the door keeps the newest statement of each host, so an older one cannot
    # come back, and a mode that the hub stops serving stays as it was. Only a newer statement changes it, and
    # the end of the server that it was accepted for (settle_modes): each one goes with its host's key of now,
    # and none is taken that is from before the door first saw that server under its name (mode_floor).
    #
    # The signatures are checked here, before the lock that each call of an agent takes (approved): a check is some
    # milliseconds, and a hub that serves many statements must not hold the calls. The form is read first, against
    # a copy of the kept modes, so that a statement that is not newer than the kept one, which is each one of a
    # quiet minute, costs no signature check. Under the lock, each checked statement is held to the floor again.
    given = answer.get("modes") if isinstance(answer.get("modes"), list) else []
    seen = read_json(MODES_FILE, {})
    seen = json.loads(json.dumps(seen)) if isinstance(seen, dict) else {}
    settle_modes(access, seen)
    signed, checks = [], {}
    for item in given[:MODES_READ]:
        form = mode_form(access, item.get("statement")) if isinstance(item, dict) else None
        if not form or not isinstance(seen.get(form[0]), dict) or form[2] <= mode_floor(seen[form[0]]):
            continue
        checks[form[0]] = checks.get(form[0], 0) + 1
        if checks[form[0]] > MODE_CHECKS:       # the hub serves a few of each host: more of one name are not read
            continue
        if mode_statement(access, item.get("statement"), item.get("signature")) == form:
            signed.append((form, item))
    with door.lock:
        if asking < getattr(door, "asked_kept", 0):
            return 0                # nothing of this answer is kept
        door.asked_kept = asking
        write_json(DEVICES_FILE, devices)
        write_json(APPROVALS_FILE, kept)
        modes = read_json(MODES_FILE, {})
        modes = modes if isinstance(modes, dict) else {}
        changed = settle_modes(access, modes)
        for found, item in signed:
            if isinstance(modes.get(found[0]), dict) and found[2] > mode_floor(modes[found[0]]):
                modes[found[0]] = {"mode": found[1], "at": found[2], "statement": item["statement"],
                                   "signature": item["signature"],
                                   "host_key": access["hosts"][found[0]]["host_key"]}
                changed = True
        if changed:
            write_json(MODES_FILE, modes)
    return len(kept)


# ---------------------------------------------------------------- root commands

def access_in(raw):
    """The access file's bytes as the object that the door's own reader (read_json) takes from them, or None: no file,
    or one that is no JSON object in UTF-8."""
    try:
        data = json.loads(raw.decode("utf-8")) if raw is not None else None
    except (ValueError, RecursionError):
        data = None
    return data if isinstance(data, dict) else None


def owner_keys_in(raw):
    """The owner keys of the access file's bytes, or [] for a file that is not one: such a file keeps today's write."""
    keys = (access_in(raw) or {}).get("owner_keys")
    return keys if isinstance(keys, list) else []


def cmd_access(args):
    """root: the access file, one JSON object on stdin. The owner's app sends it over its own SSH. With --was, the
    SHA-256 of the file as the app read it, with the white space around it left out (DoorAccess.digest): under one
    lock with the write, a file that is another one now is refused, so a write of another of the owner's Macs after
    that read is not lost, and the app reads the file again. A file that is no JSON object is nobody's write, and the
    door names nobody from it: the app's write repairs it, as before. Without
    --was, the file is written as before, unless the file names two or more owner keys: two Macs of the owner write
    it then, and a write with no compare could take the other Mac's write back, its key with it."""
    if os.geteuid() != 0 and not os.environ.get("FLEET_DOOR_ROOT"):
        sys.exit("door.py access runs as root")
    was = getattr(args, "was", None)
    if was is not None and not re.fullmatch(r"[0-9a-f]{64}", was):
        sys.exit("refused: --was is the SHA-256 of the access file, in lower-case hex")
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        sys.exit("the access file is over 1 MiB")
    try:
        data = validate_access(json.loads(raw))
    except ValueError as e:
        sys.exit(f"refused: {e}")
    group = None
    with contextlib.suppress(KeyError):
        import grp
        group = grp.getgrnam("door").gr_gid
    # The door's group and the mode go on the file before it takes the place of the old one: a door that read it
    # between the two steps could not open it, and named nobody. The lock is a file of its own: the write replaces the
    # access file, and a lock on the old one would hold nobody else.
    os.makedirs(os.path.dirname(P(ACCESS_LOCK)), mode=0o700, exist_ok=True)
    lock = os.open(P(ACCESS_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(P(ACCESS_FILE), "rb") as f:
                held = f.read()
        except OSError:
            held = None
        if was is not None:
            if held is None or (access_in(held) is not None and
                                hashlib.sha256(held.strip(b" \t\r\n")).hexdigest() != was):
                sys.exit("refused: the access file changed after the read that this write was made from")
        elif len(owner_keys_in(held)) >= 2:
            sys.exit("refused: the access file names two or more owner keys, and a write without --was could take "
                     "another Mac's write back. The one that passes: python3 -I /opt/fleet-door/current/door.py access "
                     "--was <the SHA-256 of the file with no white space around it: "
                     "printf %s \"$(cat /etc/fleet-door/access.json)\" | sha256sum>")
        write_json(ACCESS_FILE, data, mode=0o640, group=group)
    finally:
        os.close(lock)
    try:
        ensure_secrets_key()
    except OSError as e:
        door_diag("secrets-key", e.__class__.__name__)
    print(f"access file saved: {len(data.get('agents') or {})} agents, {len(data.get('hosts') or {})} hosts")


def billing_entry_text(project, entry):
    """One project's entry of calls.billing-ops as the read-back prints it: canonical JSON, and its SHA-256."""
    text = json.dumps({project: entry}, sort_keys=True, separators=(",", ":"))
    return text, hashlib.sha256(text.encode()).hexdigest()


def cmd_billing_call(args):
    """root: the owner's narrow route for one project's entry of calls.billing-ops in the access file, and nothing
    else of it. The owner's session runs it over its own SSH (`sudo python3 -I /opt/fleet-door/current/door.py
    billing-call ...`); no agent's call and no hub route reaches it.
      show [project]    prints each entry (or one) and its SHA-256: the read-back
      set <project>     takes the entry's JSON on stdin, {host, unit, environment, port, notices, callers}, checks the
                        whole file with it, writes it under the lock of `access`, reads the file back and prints the
                        entry as `show` does; exit 0 only when the read-back is the entry that it was given
      check <project>   takes the intended entry on stdin: exit 0 when the file holds exactly that, 1 otherwise
      remove <project>  takes the project's entry out: nobody calls it then
    The owner's Mac keeps the field at each of its writes (DoorAccess.plan keeps every field that it does not make),
    and its write with --was is refused when this changed the file after its read, so neither loses the other's."""
    if os.geteuid() != 0 and not os.environ.get("FLEET_DOOR_ROOT"):
        sys.exit("door.py billing-call runs as root")
    project = args.project
    if project is not None and (not door_targets.OPS_ROOT.BILLING_WORD.fullmatch(project) or
                                project in door_targets.BILLING_FIELDS + ("project",)):
        sys.exit(f"refused: {project!r} is not a project's name")

    def held():
        with open(P(ACCESS_FILE), encoding="utf-8") as f:
            return validate_access(json.load(f))

    def entries():
        try:
            data = held()
        except (OSError, ValueError) as e:
            sys.exit(f"refused: the access file cannot be read as the door reads it ({e.__class__.__name__}: {e})")
        return door_targets.billing_projects(data.get("calls"))

    def wanted():
        raw = sys.stdin.buffer.read(16 * 1024 + 1)
        if len(raw) > 16 * 1024:
            sys.exit("refused: an entry is at most 16 KiB")
        try:
            entry = json.loads(raw)
        except ValueError:
            sys.exit("refused: stdin is no JSON")
        if not isinstance(entry, dict) or set(entry) != set(door_targets.BILLING_FIELDS):
            sys.exit(f"refused: the entry is {{{', '.join(door_targets.BILLING_FIELDS)}}}")
        try:                # each value of the types that the file takes: notices 1 is no true, port 3100.0 no 3100
            validate_calls({"billing-ops": {project: entry}})
        except ValueError as e:
            sys.exit(f"refused: {e}")
        return entry

    def same(found, entry):
        """The file's entry is exactly the one given: the same canonical text, so the same digest."""
        return found is not None and billing_entry_text(project, found)[0] == billing_entry_text(project, entry)[0]

    if args.verb == "show":
        found = entries()
        names = [project] if project is not None else sorted(found)
        if project is not None and project not in found:
            sys.exit(f"no entry for {project}")
        for name in names:
            text, digest = billing_entry_text(name, found[name])
            print(f"{text}\nbilling-call {name} sha256 {digest}")
        if not names:
            print("no billing-ops entry")
        return
    if project is None:
        sys.exit(f"refused: billing-call {args.verb} names one project")
    if args.verb == "check":
        entry, found = wanted(), entries()
        if same(found.get(project), entry):
            print(f"billing-call {project} same sha256 {billing_entry_text(project, found[project])[1]}")
            return
        diff = sorted(k for k in door_targets.BILLING_FIELDS if json.dumps((found.get(project) or {}).get(k),
                                                                           sort_keys=True) !=
                      json.dumps(entry.get(k), sort_keys=True))
        sys.exit(f"billing-call {project} differs: " + (", ".join(diff) if project in found else "no entry"))
    entry = wanted() if args.verb == "set" else None
    group = None
    with contextlib.suppress(KeyError):
        import grp
        group = grp.getgrnam("door").gr_gid
    os.makedirs(os.path.dirname(P(ACCESS_LOCK)), mode=0o700, exist_ok=True)
    lock = os.open(P(ACCESS_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            data = held()
        except (OSError, ValueError) as e:
            sys.exit(f"refused: the access file cannot be read as the door reads it ({e.__class__.__name__}: {e})")
        projects = dict(door_targets.billing_projects(data.get("calls")))     # the first release's shape moves
        if entry is None:
            if project not in projects:
                sys.exit(f"no entry for {project}")
            del projects[project]
        else:
            projects[project] = entry
        calls = dict(data.get("calls") or {})
        if projects:
            calls["billing-ops"] = projects
        else:
            calls.pop("billing-ops", None)
        if calls:
            data["calls"] = calls
        else:
            data.pop("calls", None)
        try:
            validate_access(data)
        except ValueError as e:
            sys.exit(f"refused: {e}")
        write_json(ACCESS_FILE, data, mode=0o640, group=group)
        back = entries()        # read back under the same lock: no other set or remove comes between
    finally:
        os.close(lock)
    if entry is None:
        if project in back:
            sys.exit(f"billing-call {project}: the read-back still holds it")
        print(f"billing-call {project} removed")
        return
    if not same(back.get(project), entry):
        sys.exit(f"billing-call {project}: the read-back differs from the entry given")
    text, digest = billing_entry_text(project, back[project])
    print(f"{text}\nbilling-call {project} sha256 {digest}")


def cmd_hub_secrets(args):
    if os.geteuid() != 0 and not os.environ.get("FLEET_DOOR_ROOT"):
        sys.exit("door.py hub-secrets runs as root")
    token, record = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    write_json(HUB_FILE, {"token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                          "record_sha256": hashlib.sha256(record.encode()).hexdigest()}, mode=0o644)
    print(json.dumps({"token": token, "record": record}))


def running_revision():
    """The revision whose code `current` points at, or "" before the first update."""
    link = os.path.join(P(CODE), "current")
    return os.path.basename(os.path.realpath(link)) if os.path.lexists(link) else ""


def ensure_follow_units():
    """The root timer that takes each signed release by itself (plan 13, item 2). Every update writes it when its text
    differs, so a door that door.sh installed before it, as worker-6's, gets it at its next update."""
    changed = False
    for name, text in ((FOLLOW_UNIT + ".service", FOLLOW_SERVICE), (FOLLOW_UNIT + ".timer", FOLLOW_TIMER)):
        path = P(os.path.join(SYSTEMD, name))
        old = None
        with contextlib.suppress(OSError):
            with open(path, encoding="utf-8") as f:
                old = f.read()
        if old != text:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".new", "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path + ".new", 0o644)
            os.replace(path + ".new", path)
            changed = True
    if changed:
        run_program(["systemctl", "daemon-reload"], None, {})
    run_program(["systemctl", "enable", "--now", FOLLOW_UNIT + ".timer"], None, {})
    return changed


def write_unit(name, text):
    "One unit file of systemd, replaced whole when its text differs. True when it changed."
    path = P(os.path.join(SYSTEMD, name))
    old = None
    with contextlib.suppress(OSError):
        with open(path, encoding="utf-8") as f:
            old = f.read()
    if old == text:
        return False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".new", "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path + ".new", 0o644)
    os.replace(path + ".new", path)
    return True


def file_sha256(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def ensure_render():
    """root: the render box of GitOps commits, put in place by the door's own update, with no step of a person. The
    two pinned programs (door_render.PINS) come from their publishers: the archive has the pinned SHA-256, and so has
    the one program that is taken out of it, which becomes root's file in TOOLS_DIR; an older version goes. The
    socket and the service of the box are written when their text differs. `take` calls it, and so does every run of
    `follow`: the release that brings this code is taken by the code before it, and a download that failed is tried
    again 10 minutes later. Returns what it could not do, one line each: the door then keeps the rules that need no
    render."""
    said = []
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
    tools = P(door_render.TOOLS_DIR)
    for name, pin in sorted(door_render.PINS.items()):
        path, sums = P(door_render.tool_path(name)), pin.get(arch)
        if sums is None:
            said.append(f"no {name} is pinned for {platform.machine()}")
            continue
        if file_sha256(path) == sums["program"]:
            continue
        status, raw = http_raw("GET", pin["url"].format(arch=arch), {}, TOOL_MAX)
        if status != 200 or hashlib.sha256(raw).hexdigest() != sums["archive"]:
            said.append(f"{name} {pin['version']}: its archive did not come, or is not the pinned one ({status})")
            continue
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
                data = tar.extractfile(pin["member"].format(arch=arch)).read(TOOL_MAX)
        except (tarfile.TarError, KeyError, AttributeError, OSError, EOFError):
            data = b""
        if hashlib.sha256(data).hexdigest() != sums["program"]:
            said.append(f"{name} {pin['version']}: the program in its archive is not the pinned one")
            continue
        folder = os.path.dirname(path)
        os.makedirs(folder, mode=0o755, exist_ok=True)
        with open(path + ".new", "wb") as f:
            f.write(data)
        for made, mode in ((path + ".new", 0o755), (folder, 0o755), (tools, 0o755)):
            os.chmod(made, mode)
        os.replace(path + ".new", path)
        for other in os.listdir(tools):
            if other.startswith(name + "-") and other != os.path.basename(folder):
                shutil.rmtree(os.path.join(tools, other), ignore_errors=True)
    said += ensure_tree(arch, tools)
    changed = [write_unit(RENDER_UNIT + ".socket", RENDER_SOCKET_UNIT),
               write_unit(RENDER_UNIT + "@.service", RENDER_SERVICE)]
    if any(changed):
        run_program(["systemctl", "daemon-reload"], None, {})
    if changed[0] and os.path.exists(P(RENDER_SOCKET)):
        run_program(["systemctl", "restart", RENDER_UNIT + ".socket"], None, {})
    elif any(changed) or not os.path.exists(P(RENDER_SOCKET)):
        run_program(["systemctl", "enable", "--now", RENDER_UNIT + ".socket"], None, {})
    return said


def ensure_tree(arch, tools):
    """root: each pinned folder (door_render.TREE_PINS), such as the portable Ruby that a repository's own generator
    runs in the box. Its archive has the pinned SHA-256; the door unpacks it whole into TOOLS_DIR, files and folders
    only, each on a path of the folder and no link; and the program in it has its pinned SHA-256 too. The folder
    takes the place of the one before it at once, and an older version goes. Returns what it could not do, one line
    each: a repository that generates files then waits, and the render's own programs do not."""
    said = []
    for name, pin in sorted(door_render.TREE_PINS.items()):
        path, sums = P(door_render.tree_tool_path(name)), pin.get(arch)
        if sums is None:
            said.append(f"no {name} is pinned for {platform.machine()}")
            continue
        if file_sha256(path) == sums["program"]:
            continue
        url = pin["url"].format(arch=arch, brew=(pin.get("brew") or {}).get(arch, arch))
        status, raw = http_raw("GET", url, {}, TOOL_MAX)
        if status != 200 or hashlib.sha256(raw).hexdigest() != sums["archive"]:
            said.append(f"{name} {pin['version']}: its archive did not come, or is not the pinned one ({status})")
            continue
        folder = os.path.join(tools, f"{name}-{pin['version']}")
        fresh, top = folder + ".new", pin["tree"].split("/")[0]
        shutil.rmtree(fresh, ignore_errors=True)
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
                for member in tar:
                    parts = door_render.safe(member.name.rstrip("/"))
                    if parts is None or parts[0] != top or not (member.isreg() or member.isdir()):
                        raise ValueError(f"{member.name!r} is not a file or a folder of {top}")
                    dest = os.path.join(fresh, *parts)
                    if member.isdir():
                        os.makedirs(dest, mode=0o755, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(dest), mode=0o755, exist_ok=True)
                    with tar.extractfile(member) as src, open(dest, "wb") as f:
                        shutil.copyfileobj(src, f)
                    os.chmod(dest, 0o755 if member.mode & 0o111 else 0o644)
        except (tarfile.TarError, OSError, ValueError, EOFError) as e:
            shutil.rmtree(fresh, ignore_errors=True)
            said.append(f"{name} {pin['version']}: its archive could not be unpacked ({e})"[:300])
            continue
        if file_sha256(os.path.join(fresh, *pin["member"].split("/"))) != sums["program"]:
            shutil.rmtree(fresh, ignore_errors=True)
            said.append(f"{name} {pin['version']}: the program in its archive is not the pinned one")
            continue
        for folder_in, _dirs, _names in os.walk(fresh):
            os.chmod(folder_in, 0o755)      # whatever the umask: the box's own user reads the folder
        os.chmod(tools, 0o755)
        if os.path.lexists(folder):
            os.rename(folder, folder + ".old")
        os.rename(fresh, folder)
        shutil.rmtree(folder + ".old", ignore_errors=True)
        for other in os.listdir(tools):
            if other.startswith(name + "-") and other != os.path.basename(folder):
                shutil.rmtree(os.path.join(tools, other), ignore_errors=True)
    return said


def render_ready():
    "ensure_render, for an update: its lines are printed, and nothing that it meets stops the update."
    try:
        for line in ensure_render():
            print(f"the render box: {line}")
    except Exception as e:      # noqa: BLE001  the door's release is taken whatever the box does
        print(f"the render box: {e.__class__.__name__}: {e}")


def take(raw):
    """One signed release for the door, the same for `update` and `follow`: the release keys pinned at install, of
    either file, check the manifest (a fleet that takes releases early runs one that the early key signed); a held
    release and one that does not descend from the release the door runs are refused, as every machine refuses them
    (lifecycle.may_take); the public repository is cloned at that revision beside the code that runs, `current` points
    at it, and the service starts again. Older code folders go, but the one that ran last stays. Returns a line;
    SystemExit refuses."""
    import releases
    try:
        manifest = releases.check(raw, releases.read_keys(P(ETC), "release-key.pub")
                                  + releases.read_keys(P(ETC), "early-key.pub"))
    except (ValueError, releases.Untrusted) as e:
        sys.exit(f"refused: {e}")
    if manifest.get("hold"):
        sys.exit(f"refused: release {manifest['version']} is held")
    revision, running = manifest["revision"], running_revision()
    floor = (open(P(FLOOR_FILE)).read().strip() if os.path.exists(P(FLOOR_FILE)) else "")
    target = os.path.join(P(CODE), revision)
    fresh = not os.path.isdir(target)
    repo = target
    if fresh:
        repo = tempfile.mkdtemp(dir=P(CODE), prefix=".new-")
        os.chmod(repo, 0o755)       # mkdtemp makes it 0700, and the door's own user runs the code in it
        for argv in (["git", "init", "-q", repo], ["git", "-C", repo, "fetch", "-q", UPSTREAM, revision],
                     ["git", "-C", repo, "checkout", "-q", "--detach", "FETCH_HEAD"]):
            status, out = run_program(argv, None, {}, timeout=600)
            if status != 0:
                shutil.rmtree(repo, ignore_errors=True)
                sys.exit(f"the clone at {revision} failed: {out[-300:]}")
    if floor and floor != revision:     # also for a folder of an older release that is still on the disk
        run_program(["git", "-C", repo, "fetch", "-q", UPSTREAM, floor], None, {}, timeout=600)
        status, _ = run_program(["git", "-C", repo, "merge-base", "--is-ancestor", floor, revision], None, {})
        if status != 0:
            if fresh:
                shutil.rmtree(repo, ignore_errors=True)
            sys.exit(f"refused: {revision} does not descend from {floor}, the release the door runs")
    if fresh:
        os.rename(repo, target)
    if running == revision:
        try:
            ensure_secrets_key()
        except OSError as e:
            door_diag("secrets-key", e.__class__.__name__)
        ensure_follow_units()
        render_ready()
        keep_release(manifest)
        return f"the door runs release {manifest['version']} ({revision[:12]}) already"
    link = os.path.join(P(CODE), "current")
    with contextlib.suppress(FileNotFoundError):
        os.remove(link + ".new")
    os.symlink(target, link + ".new")
    os.replace(link + ".new", link)
    with open(P(FLOOR_FILE), "w") as f:
        f.write(revision + "\n")
    try:
        ensure_secrets_key()
    except OSError as e:
        door_diag("secrets-key", e.__class__.__name__)
    run_program(["systemctl", "restart", "fleet-door.service"], None, {})
    for name in os.listdir(P(CODE)):    # the clones of older releases: a full history each, so the disk keeps two
        if re.fullmatch(r"[0-9a-f]{40}", name) and name not in (revision, running):
            shutil.rmtree(os.path.join(P(CODE), name), ignore_errors=True)
    ensure_follow_units()
    render_ready()
    keep_release(manifest)
    return f"the door runs release {manifest['version']} ({revision[:12]})"


def keep_release(manifest):
    """The signed manifest of the release that the door runs, which its pinned keys checked, kept for its hosts'
    self-update (update_hosts) where root writes and the door's user reads. A held release is never kept, as take()
    never runs one."""
    if isinstance(manifest, dict) and not manifest.get("hold") and read_json(RELEASE_JSON, None) != manifest:
        write_json(RELEASE_JSON, manifest, mode=0o644)


def cmd_update(args):
    """root: a signed release manifest on stdin. door.sh gives the first one, and the app gives one over its own SSH
    to a door that has no follow timer yet (plan 13, item 2); the timer takes every later one (cmd_follow)."""
    if os.geteuid() != 0 and not os.environ.get("FLEET_DOOR_ROOT"):
        sys.exit("door.py update runs as root")
    try:
        raw = json.loads(sys.stdin.read(65536))
    except ValueError as e:
        sys.exit(f"refused: {e}")
    print(take(raw))


def named_keys():
    """The release keys that this door checks a release with, those of both pinned files, as one header of its question:
    a door that lacks the keys of the hub's release gets the release that brings them first (hub.key_release)."""
    import base64
    import releases
    return ",".join(base64.b64encode(key).decode() for name in ("release-key.pub", "early-key.pub")
                    for key in releases.read_keys(P(ETC), name))


def ran_before(revision, running):
    """Whether the release that runs came after this one: it is in the history of the code that runs."""
    if not (running and isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision)) or revision == running:
        return False
    return run_program(["git", "-C", os.path.join(P(CODE), running), "merge-base", "--is-ancestor", revision, running],
                       None, {})[0] == 0


def cmd_follow(args):
    """root, from the follow timer every 10 minutes: the hub's signed release (GET /door/release on the private
    network, which the hub answers only to the door's address), taken as `update` takes one when it is not the release
    that runs. The door checks it with its own pinned keys, so the hub only carries it. The door says which release it
    runs and which keys it holds, so that the hub can give it an earlier release first; an answer that the door is past
    already is left at once, with no clone."""
    if os.geteuid() != 0 and not os.environ.get("FLEET_DOOR_ROOT"):
        sys.exit("door.py follow runs as root")
    # The render box and its programs, in every run: the code before this one took the release that brought them, a
    # download that failed is tried again, and neither waits for the hub.
    try:
        ensure_secrets_key()
    except OSError as e:
        door_diag("secrets-key", e.__class__.__name__)
    render_ready()
    hub = read_json(ACCESS_FILE, {}).get("hub") or {}
    if not hub.get("address"):
        print("the access file names no hub yet")
        return
    running = running_revision()
    status, answer = door_providers.http("GET", hub_url(hub) + "/door/release", {
        "X-Fleet-Client": "door", "X-Fleet-Door-Runs": running or "", "X-Fleet-Door-Keys": named_keys()}, None)
    if status != 200 or not isinstance(answer, dict):
        sys.exit(f"the hub gave no release ({status})")
    if ran_before(answer.get("revision"), running):
        print("the door runs a later release than the one that the hub gives, and keeps it")
        return
    if answer.get("revision") == running:
        # A door that took this release with the code before it has no copy of its manifest: its hosts get theirs now
        import releases
        with contextlib.suppress(ValueError, releases.Untrusted):
            keep_release(releases.check(answer, releases.read_keys(P(ETC), "release-key.pub")
                                        + releases.read_keys(P(ETC), "early-key.pub")))
        renew_keys()
        return
    renew_keys()
    print(take(answer))


def renew_keys():
    """The door's own two lists of release keys become the new ones, once (vault.renew_key_lists): after the manifest of
    the release that brought this step is kept, which a key of before signed, and before a release that only a new key
    signed is checked. A host that is added later gets the door's lists (DoorHosts.swift, bundleProgram)."""
    _, changed, why = vault.renew_key_lists(ETC, root=os.environ.get("FLEET_DOOR_ROOT", ""))
    for line in filter(None, (*changed, why)):
        print(line)


PROBE_WAIT = 30         # seconds that one check of probe may take; a forward that the host took runs until then
# Why check 1's connection failed (`probe --first`): (stopped, one whole line of ssh's own, fixed words or None for a
# line that names no cause). The words are fixed because they reach the manager's [hub] line, and a host chooses some
# of ssh's lines: its disconnect message is printed even at LogLevel=ERROR, with any line in it. So a cause is taken
# only when every line is of ssh's own form and none carries the host's text (FIRST_PEER); ssh's text stays in the
# check's third field, which the owner's app does not send. `connect`: the door did not reach the host's second sshd;
# `login`: it reached it, and was not let in. Each word is of the app's alphabet (DoorHosts.causeWords: lower case).
FIRST_LINES = tuple((stopped, re.compile(line), said) for stopped, line, said in (
    ("connect", r"Connection timed out during banner exchange", "the host's second sshd sent no ssh banner in time"),
    ("connect", r"ssh: connect to host \S+ port \d+: (?:Connection|Operation) timed out",
     "the door's connection to port {port} timed out"),
    ("connect", r"ssh: connect to host \S+ port \d+: Connection refused",
     "port {port} of the host refused the door's connection"),
    ("connect", r"ssh: connect to host \S+ port \d+: No route to host", "the door has no route to the host"),
    ("connect", r"ssh: connect to host \S+ port \d+: Network is unreachable",
     "the door's network does not reach the host"),
    ("connect", r"ssh: connect to host \S+ port \d+: [A-Za-z' ]+", "the door could not connect to port {port}"),
    # \S[^\s@]* and not \S+ before the @: a line of many @ made \S+@\S+ read the rest again from each @
    ("login", r"\S[^\s@]*@\S+: Permission denied \([a-z,-]+\)\.", "the host's second sshd refused the door's key"),
    ("login", r"kex_exchange_identification: (?:read: )?Connection (?:closed by remote host|reset by peer)",
     "the host closed the door's connection"),
    ("login", r"Connection (?:closed|reset) by \S+ port \d+", "the host closed the door's connection"),
    (None, r"Connection to \S+ port \d+ timed out", None),
    (None, r"Warning: Identity file \S+ not accessible: [A-Za-z ]+\.", None),
))
FIRST_PEER = re.compile(r"(?:Received disconnect from|Disconnected from|Bad remote protocol version)")
FIRST_HOST_KEY = "the host's key is not the one that the door's file holds"
FIRST_NO_WORDS = "the host closed the door's connection with no words"
FIRST_SLOW = f"the host's second sshd gave no answer in {PROBE_WAIT} s"
FIRST_OTHER = "the host's second sshd did not let the door in"


def first_cause(status, out, port):
    """(stopped, fixed words) for check 1's answer when it failed at all (status 255 of ssh, or 124 of run_program), or
    None for a host that answered in another way, which gets the ten checks. A line of the host's own text, or of no
    form that FIRST_LINES knows, gives the general words, so that no host chooses which cause the manager reads."""
    if status == 124:
        return "login", FIRST_SLOW
    if status != 255:
        return None
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if not lines:
        return "login", FIRST_NO_WORDS
    if any(FIRST_PEER.match(line) for line in lines):     # the lines as split above, also at a lone \r
        return "login", FIRST_OTHER
    if lines[-1] == "Host key verification failed.":     # after ssh's own warning of a key that changed
        return "login", FIRST_HOST_KEY
    found = None
    for line in lines:
        known = next((rule for rule in FIRST_LINES if rule[1].fullmatch(line)), None)
        if known is None:
            return "login", FIRST_OTHER
        if known[2] and found is None:
            found = (known[0], known[2].format(port=port))
    return found or ("login", FIRST_OTHER)


def probe(host):
    """Test 1 of the DevOps plan, as code (new-projects plan N8 (b), the coordinator's word of 6 November 2026): through
    a host's second sshd, as ops-agent with the door's own key, a login with no request, a shell, a TTY, scp, a TCP
    forward of both kinds, a Unix-socket forward and a form outside the list all fail, and a fixed read and a rule
    form through sudo ops-root work. It reads the host's key from the access file, into a known_hosts of its own. Gives
    [[name, ok, what it saw when not ok]]."""
    return probe_checks(host)[0]


def probe_checks(host, first=False):
    """probe's checks, and where they stopped. With first (`probe --first`, which the owner's app passes when the door's
    code has it, API 1.241), check 1's connection runs first, and when it fails at all (first_cause), the other checks
    do not run: a host that the network does not let the door reach answers in about 15 s in place of about 150 s,
    inside the 120 s that the app waits. Gives (checks, None), or ([check 1, failed], (stopped, fixed words))."""
    port, target = str(host.get("port", SSHD_PORT)), f"ops-agent@{host['address']}"
    checks = []
    with tempfile.TemporaryDirectory(prefix="door-probe-") as folder:
        known = os.path.join(folder, "known_hosts")
        with open(known, "w") as f:
            f.write(f"[{host['address']}]:{port} {host['host_key']}\n")
        opts = ["-i", P(SSH_KEY), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={known}",
                "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR"]
        ssh = ["ssh", "-p", port, *opts]

        def req(op, *args):
            return base64.b64encode(json.dumps({"v": 1, "op": op, "args": list(args)}).encode()).decode()

        def check(name, argv, good):
            status, out = run_program(argv, None, {}, timeout=PROBE_WAIT)
            ok = bool(good(status, out))
            checks.append([name, ok, "" if ok else f"{status}: {out.strip()[-200:]}"])
        refused = re.compile(r"(?i)prohibited|open failed|forwarding failed")
        if first:       # check 1, from one connection: when it fails at all, the other checks do not run
            status, out = run_program(ssh + ["-T", target], None, {}, timeout=PROBE_WAIT)
            ok = status == 3 and "requests only" in out
            checks.append(["a login with no request gets no shell", ok, "" if ok else f"{status}: {out.strip()[-200:]}"])
            stopped = first_cause(status, out, port)
            if stopped:
                return checks, stopped
        else:
            check("a login with no request gets no shell", ssh + ["-T", target],
                  lambda status, out: status == 3 and "requests only" in out)
        check("a shell command is refused", ssh + ["-T", target, "bash -i"], lambda status, out: status == 3)
        check("no TTY", ssh + ["-tt", target, req("uptime")], lambda status, out: "PTY allocation request failed" in out)
        check("no scp", ["scp", "-P", port, *opts, "/dev/null", f"{target}:/tmp/door-probe-scp"],
              lambda status, out: status not in (0, 124))
        check("no TCP forward", ssh + ["-W", "127.0.0.1:22", target],
              lambda status, out: status not in (0, 124) and refused.search(out))
        check("no remote TCP forward", ssh + ["-N", "-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:0:127.0.0.1:22",
                                              target], lambda status, out: status not in (0, 124))
        check("no Unix-socket forward", ssh + ["-N", "-o", "ExitOnForwardFailure=yes", "-R",
                                               "/tmp/door-probe.sock:127.0.0.1:22", target],
              lambda status, out: status not in (0, 124))
        check("a form outside the list is refused", ssh + ["-T", target, req("nonsense")],
              lambda status, out: status == 3)
        check("a fixed read works", ssh + ["-T", target, req("uptime")],
              lambda status, out: status == 0 and "load average" in out)
        check("sudo ops-root runs a rule form", ssh + ["-T", target, req("daemon-reload")],
              lambda status, out: status == 0 and "systemd read its units again" in out)
    return checks, None


def cmd_probe(args):
    """The door's user, as the owner's app runs it over its own SSH after a host got its parts (N8 (b)): probe, as one
    JSON line {host, passed, checks}, and with --first, when check 1's connection failed, also {stopped, cause}
    (probe_checks: `connect` or `login`, and fixed words). The status is 0 only when every check passed."""
    host = (read_json(ACCESS_FILE, {}).get("hosts") or {}).get(args.host)
    if not isinstance(host, dict) or not tailnet_address(host.get("address", "")) or \
            not HOST_KEY.fullmatch(host.get("host_key", "")):
        sys.exit(f"{args.host} is no host of the access file")
    checks, stopped = probe_checks(host, first=args.first)
    passed = all(ok for _, ok, _ in checks)
    line = {"host": args.host, "passed": passed, "checks": checks}
    if stopped:
        line["stopped"], line["cause"] = stopped
    print(json.dumps(line))
    sys.exit(0 if passed else 1)


def cmd_render_check(args):
    """What the render box can reach, as one JSON line (door_render.probe, run inside the box): the families of socket
    that it can make, the network interfaces that it sees, the key paths that it can read, its user and its programs.
    The status is 0 only when the box is closed and holds both programs."""
    facts = box_call({"v": 1, "op": "probe"}, [])
    print(json.dumps(facts, sort_keys=True))
    sys.exit(0 if facts.get("ok") and facts.get("boxed") and all((facts.get("tools") or {"": False}).values()) else 1)


def cmd_status(args):
    access = read_json(ACCESS_FILE, {})
    print(f"door: {len(access.get('agents') or {})} agents, {len(access.get('hosts') or {})} hosts, record "
          f"{Record().last}, release {(open(P(FLOOR_FILE)).read().strip()[:12] if os.path.exists(P(FLOOR_FILE)) else 'none')}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="door.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve").set_defaults(fn=lambda a: serve())
    accessing = sub.add_parser("access")
    accessing.add_argument("--was")         # the owner's app greps this line (DoorAccess.wasProbe)
    accessing.set_defaults(fn=cmd_access)
    billing = sub.add_parser("billing-call")     # the owner's route for one project's entry of calls.billing-ops
    billing.add_argument("verb", choices=("show", "set", "check", "remove"))
    billing.add_argument("project", nargs="?")
    billing.set_defaults(fn=cmd_billing_call)
    sub.add_parser("update").set_defaults(fn=cmd_update)
    sub.add_parser("follow").set_defaults(fn=cmd_follow)
    sub.add_parser("hub-secrets").set_defaults(fn=cmd_hub_secrets)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    sub.add_parser("render-check").set_defaults(fn=cmd_render_check)
    probing = sub.add_parser("probe")
    probing.add_argument("host")
    probing.add_argument("--first", action="store_true")    # the owner's app greps this line (DoorAccess.firstProbe)
    probing.set_defaults(fn=cmd_probe)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
