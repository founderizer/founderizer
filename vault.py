#!/usr/bin/env python3
"""Fleet vault broker for a Linux worker: the store's key and the handover key belong to the vault, not to agents.

The broker runs as its own user (for example fleet-vault). Only that user can read the key of the fleet's own store
and the age key that opens sealed handovers. Agents run as the worker's user, so they can read neither, and no
operation of the broker gives them a login: it answers with an outcome, or with a handover that only the receiving
machine's broker can open. The helper sends only a job number; the broker takes the login, the receiving agent and
that agent's pinned handover key from the hub's confirmation of the job, never from the request.

A broker opens its logins from **the fleet's own store** (store, store_key): one age-encrypted file on this machine.
No account, no organization and no network. A value reaches it only from the central vault, sealed to this broker's
pinned key (deposit); its names are listed with  store-list , and  store-init  makes the key and the empty store. The
key is an age identity in the broker's state folder, mode 600, which only the vault user can read; an agent never
reads the store, the key or a value. It is the only store: Founderizer has no Bitwarden backend any more (11 November
2026), and load_config refuses a configuration that names a Bitwarden key, so the broker does not start on one.

A broker belongs to a machine and not to one agent: `worker_group` is the group of that machine's agent users, so an
agent the owner adds later, or one whose OS user changed, reaches it with no change to its configuration. Such a
broker has no `agent` of its own and every request to it names its caller, which is how it can be installed with the
machine, before it has its first agent (`hubsetup.vault_install`). `worker_uid`, one user, is the form of a machine
that ran one agent, and it still works.

A Linux broker does handovers. It signs an agent in in the agent's own browser on that server (plan 04, S5), as the
Mac vault helper does in the owner's Chrome (same protocol).

A Linux broker also makes a new login for a confirmed job (create_login): it makes the password, keeps a record
before its one save, and answers with the login's name. It needs nothing more, because the store writes itself.

With a curl program in its configuration, a Linux broker also sends one HTTP request for a confirmed job (call_api):
to the origin of the saved login and with its key, which stays in the broker. It keeps the identity of each request
that it started, so the same request is never sent again, and a cancel ends the requests of one task attempt.
Without that key the broker sends no request.

A Linux broker also gives a session start the API keys that the owner lets the calling agent read (read): the hub
names them, and the broker reads each value and registers its fingerprints before it gives it to the worker's user.

A Linux broker also takes a key or a login that the owner typed into Founderizer on his Mac (deposit): the central
vault seals the value to this broker's pinned key, for a grant that the owner signed, the hub carries the sealed copy,
and the broker opens it, has the hub compare the value's fingerprints with the owner's, and saves it under the same
reference. When the owner replaced the value of that reference (the central vault's signed replace), the hub says so
with the delivery, and the broker puts the new value in the place of the one that an earlier delivery saved.

A Linux broker also gives such a delivered secret back (withdraw) when no agent of its machine holds it any more: the
hub names the reference for one confirmed job, and the broker removes the item only when its store says that the
owner's vault delivered it, never a login that the owner saved there himself or that this vault made.

With the part "swap" in its configuration, which only a root step writes, a Linux broker also keeps such a key out
of the sessions (the key swap): the session start gets a placeholder, and a second process of this program, the swap
proxy (`vault.py swap`), which runs as a user of its own that cannot read the store, puts the real key into the
Authorization header, or into the one header that the key's form names, of an HTTPS request to that key's own site.
The broker gives the proxy one value for one
placeholder, one OS user and one host, after the hub said that the grant is live now.

A broker writes no key into another host: place, which wrote one into an application's .env file or a Kubernetes
Secret over SSH, left the broker (DevOps plan 0.3). It hands a login over to another machine (handover) only when the
owner's keys in its own configuration show that he signed a pin of the receiving key.

With `"central": true` in its configuration, the same program is the fleet's **central vault** on the hub's server:
one store that holds every secret of the fleet, which answers only the hub's user, never calls the hub and needs no
network. It takes a value that the owner sealed to its key in his app (intake), and a new value under a reference
that it holds only with the owner's signed statement about that very copy (replace). It seals a copy of a value only to
a machine key that the owner signed (pin, unpin, seal), only for a grant of that value to an agent of that machine
that the owner signed, or for a value that he signed into the grantable pool (grant, ungrant, pool, unpool), and its
backup only to a recovery key that the owner signed (recovery, export), while it has no list of his devices. The owner
signs with an ECDSA P-256 key of his Mac and the vault verifies every statement itself,
so a hub that is broken into cannot add a machine of its own and pull every secret in one call. It removes a value
that the owner took out of the fleet (remove) only while no grant or pool that he signed names it. It makes a key
itself (make), for a route that an agent of the fleet built: the value stays in its store, the answer has only the key's
hash and its fingerprints, each sealed copy of the key carries the mark "made", and the key leaves the store only after
the owner's signed unpool of it. It keeps the list
of the owner's devices once root gave it the first list key (owner): a device's list key adds and ends the devices
whose keys sign the owner's decisions (client-add, client-end). It runs as its own
user (CENTRAL_UNIT), and only root installs or updates it (`hubsetup.py central-vault`): no release reaches it.

Run a copy that the worker's user cannot change (root-owned, outside the worker's checkout), with a root-owned
configuration and programs, because an agent can change every file in its own checkout:
    python3 /usr/local/lib/fleet-vault/vault.py serve --config /etc/fleet-vault/vault.json
    python3 vault.py unit --config /etc/fleet-vault/vault.json --user fleet-vault --group <worker group>
    python3 /usr/local/lib/fleet-vault/vault.py store-init --config /etc/fleet-vault/vault.json \\
        --user fleet-vault                                       (as root; the fleet's own store, safe to run again)
    python3 /usr/local/lib/fleet-vault/vault.py store-list --config /etc/fleet-vault/vault.json
                                                                 (as the vault user; names only, never a value)
    python3 vault.py unit --central --config /etc/fleet-vault-central/vault.json --group <the hub user's group>
    python3 -I /usr/local/lib/fleet-vault-central/vault.py owner --statement <text> --signature <base64>
                                                                 (root runs it as the central vault's own user: the
                                                                 first list key of the owner's devices, one time)
    python3 /usr/local/lib/fleet-vault/vault.py swap --config /etc/fleet-vault/vault.json
                                                                 (as the swap proxy's own user; its service runs it)
    python3 vault.py unit --swap --config /etc/fleet-vault/vault.json     (the swap proxy's service)
Protocol 2: one JSON line in, one JSON line out, on a Unix socket. See UI-API.md, "Vault isolation (V3)", and for the
central vault "the central vault (central_vault)".
Standard library only; Python 3.9+.
"""
# This is the one Fleet file that a release never delivers. The broker runs a root-owned copy at
# /usr/local/lib/fleet-vault/vault.py, outside every checkout a helper updates, and `lifecycle.OWNER_ONLY` lists
# this file among the ones a helper never loads -- so a commit that changes only this file advances the revision
# every machine reports and reaches no broker. Each machine brings its own copy across instead: its server service
# compares the installed program with the vault.py of its checkout and, where they differ, runs the one root
# command the installers put there, /usr/local/sbin/fleet-vault-program (server.Service.vault_program,
# hubsetup.vault_program_script). A broker that does not come up on a new program gets back the one that was
# serving, and a broker still behind ten minutes later is what the hub's `vault_behind` warning is for.
#
# So **changing this file is the only thing that exercises that path**, and on 23 October 2026 it had never run:
# over the whole retained journal of both Linux hosts, `journalctl _UID=$(id -u fleet)` held no line "brought this
# machine's vault broker onto", and eight of "could not bring" -- the command was missing until that morning, and
# the brokers were then caught up by hand. This comment is the change that tests it for the first time.
import argparse
import base64
import codecs
import contextlib
import errno
import fcntl
import gzip
import hashlib
import hmac
import ipaddress
import json
import grp
import math
import queue
import os
import pwd
import re
import secrets
import select
import selectors
import shlex
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

PROTOCOL = 2
PROVENANCE = 1          # a locked copy says which handover job and source login made it
KEYS = {"hub", "age_key", "socket", "age"}                                   # every broker
# agent is the one agent whose vault this is, the form of a machine that ran one agent, and it is optional: a broker
# that serves the agents of its machine has no agent of its own, and every request of such a broker names its caller
# (caller()). It can therefore be installed before the machine has its first agent, which is when a Linux machine is
# installed. A request with no caller and no agent here is refused, because nothing would say who asked.
# Who may ask this broker, one of the two or both. worker_group is the group of every agent user of this machine
# (hubsetup.AGENT_GROUP), so an agent added later, or one whose user changed, reaches the broker with no change
# here; worker_uid is one user, the form of a machine that ran one agent. A configuration with neither is refused,
# because then nobody could ask.
CALLER_KEYS = {"worker_uid", "worker_group"}
# The owner's own keys and the fleet's ID, both or neither (DevOps plan 0.3): with them a broker hands a login over only
# to a recipient that the owner signed a pin for (handover); without them it hands over nothing. The root step of a
# machine writes them (hubsetup.py vault --owner-key ... --fleet ...), and nothing the hub sends changes them.
OWNER_PIN_KEYS = {"owner_keys", "fleet"}
GROUP_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
# The store, both keys: the fleet's own encrypted file on this machine, and the key that opens it. It is the one store
# that a configuration names.
STORE_KEYS = {"store", "store_key"}
# The keys of the Bitwarden backend, which is gone (11 November 2026): a Secrets Manager project (region, token_file,
# bws, bws_config) and its write setup (sdk, sdk_sha256, write_project). A configuration with one of them is refused,
# so a broker never opens a Bitwarden token, and its store is the fleet's own.
BITWARDEN_KEYS = {"region", "token_file", "bws", "bws_config", "sdk", "sdk_sha256", "write_project"}
NO_BITWARDEN = ("Founderizer has no Bitwarden backend any more, so this vault broker does not start: its "
                "configuration names {keys}. Give it the fleet's own store: store and store_key, made by store-init, "
                "and no Bitwarden key. Its values come from the central vault.")
AGENT_NAME = re.compile(r"[a-z][a-z0-9-]{1,30}\Z")         # $ took "ada\n" (Door's triage, 3 December 2026)
# An agent's name in a record that this vault keeps: an older vault took "ada\n" too, so a record of such a name stays
# as it is, and its file stays readable. No new statement gets one in (AGENT_NAME), also no ungrant: such a grant stays.
KEPT_AGENT = re.compile(r"[a-z][a-z0-9-]{1,30}\n?\Z")
CALLER_KEY = re.compile(r"[A-Za-z0-9_-]{43}")          # an agent key (owner API 1.12): 256 bits, base64url
# The central vault's own operations, beside status: a central vault serves only these, and a machine's broker none.
CENTRAL_OPERATIONS = ("intake", "pin", "unpin", "recovery", "grant", "ungrant", "pool", "unpool", "default_pool",
                      "seal", "inventory", "export", "remove", "key_addresses", "hub_key", "client-add", "client-end",
                      "make", "scan_tags", "model_grant")
# The keys that the central vault keeps for the hub (hub_key; UI-API.md 1.202): the key of its Google file, which the
# hub seals so that a copy of the hub user's files does not open it, and its scan key (SCAN_KEY), with which the hub's
# search reads the tags of the values (scan_tag), so that a copy of its records with their tags opens nothing.
HUB_KEYS = ("google", "secret_scan")
# The addresses that select each row of the hub's table of well-known services (lifecycle.KEY_TABLE: the API hosts,
# and the pages as (host, path)), for the central vault's key_addresses. A copy, because the central vault runs this
# file alone and takes no host from the hub: test_key_table holds it equal to the hub's table.
KEY_TABLE_PLACES = {
    "openai": {"hosts": ("api.openai.com",),
               "pages": (("platform.openai.com", "/api-keys"), ("platform.openai.com", "/settings/organization/api-keys"))},
    "replicate": {"hosts": ("api.replicate.com",), "pages": (("replicate.com", "/account/api-tokens"),)},
    "cloudflare": {"hosts": ("api.cloudflare.com",), "pages": ()},
    "fal": {"hosts": ("fal.run", "queue.fal.run"), "pages": ()},
}
OPERATIONS = ("status", "signin", "handover", "probe", "create", "request", "cancel", "read", "deposit",
              "withdraw") + CENTRAL_OPERATIONS
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,59}")         # read: the variable name of an API key, as the hub checks it
READS = 32                  # read: the most values that one session gets
STORE = 1                           # the format of the fleet's own store
REQUEST_KEY = "curl"                # optional (call_api): the curl program that sends a request; without it, none is sent
PLACE_KEY = "ssh"                   # optional and not used: place left the broker (DevOps plan 0.3); an older
                                    # installer wrote it, so a configuration that has it still loads
JOURNAL = "creates.json"            # in the broker's private state folder, beside the store
# The fixed sentences of a save, as the Mac vault helper says them for its own store. No text repeats a value.
NOT_SET_UP = "This machine's vault is not set up to save logins."
SAVE_REFUSED = "The vault store refused this save and made nothing."
SAVE_UNKNOWN = "The vault could not confirm that its store saved the login. It is not sent again."
SAVE_UNREGISTERED = "The login is saved, but the hub did not register it."
SAVE_CHANGED = "This save was made with other values. It is not made again."
NO_RECORD = "The vault could not keep its record of this save, so it made nothing."
NOT_MADE_HERE = "This vault did not make this login for that request, so it does not use it."
REQUESTS = "requests.json"          # the requests that this broker started, in the same folder
# The fixed sentences of a request (call_api). "Nothing was sent" is said only when the broker knows it. The first
# five are this broker's own; the Mac vault helper says the other eight in the same words.
NO_REQUESTS = "This machine's vault is not set up to send requests."
SAVED_ONLY = "A request needs a login that is saved in this fleet's vault, not a handed-over copy. Nothing was sent."
BAD_ADDRESS = "This login's address is not one that the vault can send to. Nothing was sent."
NO_REQUEST_RECORD = "The vault could not keep its record of this request. Nothing was sent."
NOT_STARTED = "The vault could not start this request. Nothing was sent."
NOT_HTTPS = "This login's address is not HTTPS. Nothing was sent."
NO_HEADER = "This saved value cannot be sent as a header. Nothing was sent."
UNREACHABLE = "The service could not be reached. Nothing was sent."
STOPPED = "This task's requests were stopped. Nothing was sent."
SENT_UNKNOWN = "The request may have been sent. Its answer is not known. It is not sent again."
CANCELED = "The request was stopped before its answer. The service can have received it. It is not sent again."
REPEATED = "This request was already started. It is not sent again."
NO_PROOF = "The vault cannot prove that its request ended."
# The name that a request says at the service: an edge can refuse curl's default one (6 November 2026)
USER_AGENT = "Founderizer-Fleet/1 (vault)"
REQUEST_LIMIT = 60          # seconds that the curl child of a request gets when the agent names none; a test gives less
ANSWER_LIMIT = 65536        # bytes of an answer's body that the helper gets; the child is ended when more come
HEAD_LIMIT = 262144         # bytes of an answer before its body: the status line and the headers
PATIENCE = 5                # seconds that a cancel waits for the end of a child that it ended
SERVED = 64                 # connections that the broker serves at one time; the next ones wait
NOT_SENT = (6, 7)           # curl's exit statuses that prove that nothing went out: the host's name was not found, and
                            # no connection was made. Every other end of a child that started is unknown
API_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
API_BODY = 65536            # the most bytes of a request's body
API_PATH = re.compile(r"/(?!/)[!-\"$-\[\]-~]{0,1999}")       # one leading slash, then visible ASCII without # and \
API_HEADER = re.compile(r"header:([A-Za-z][A-Za-z0-9_-]{0,63})")
API_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
# The five the agent may not set: Host decides where the key goes, Authorization is what `auth` writes, and the other
# three are how a request is smuggled. Everything else is the agent's own (hub.py says the same, at more length).
API_FIXED = ("host", "authorization", "content-length", "transfer-encoding", "connection")
API_AUTH_FIXED = API_FIXED + ("content-type",)
API_HEADERS_MAX = 16
API_VALUE = re.compile(r"[ -~\xa0-\U0010ffff]{1,1000}")
GENERATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
HEAD = re.compile(rb"HTTP/[0-9.]+ ([0-9]{3})[^\n]*\n(?:[^\r\n][^\n]*\n)*\r?\n")     # a status line, headers, an empty line
ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')       # one escape of a JSON string
UNDO = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
SECRET_REF = re.compile(r"bws://([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})")
SEALED_REF = re.compile(r"sealed:(\d{1,9})")
RECIPIENT = re.compile(r"age1[0-9a-z]{58}")
ARMOR = "-----BEGIN AGE ENCRYPTED FILE-----"
DELIVERED = "delivered from the owner's vault"      # a deposit's note: only an item with it is withdrawn
TAKEN = "taken from the owner"                      # an intake's note
MADE = "made"               # the note of a key that the central vault made itself (make), and the name of the mark in
                            # each sealed copy of it. Only an item with TAKEN or MADE leaves the central store (remove)
MADE_BYTES = 32             # the random bytes of such a key: 43 characters of base64url
MADE_REQUESTS = 16          # the records of requests that a made key keeps: its birth and the newest 15, so its item
                            # does not grow for ever; a retry of a replace older than these is a new request
# The central vault (`"central": true`): exactly these keys. No hub, because it never calls one; no worker_uid or
# worker_group, because only the hub's user asks it; no Bitwarden, curl, ssh or write key, because it does none of that.
CENTRAL_KEYS = {"central", "hub_uid", "fleet", "owner_keys", "age", "age_key", "store", "store_key", "socket", "state"}
FLEET_ID = re.compile(r"[0-9a-f]{16}")              # the hub's fleet_id()
OWNER_KEYS = 8                                      # the most owner keys that may sign
MACHINE = re.compile(r"[a-z][a-z0-9-]{0,62}")       # a machine of a pin
# The lifetime of the owner's pin of a handover's recipient (package 4 of the vault's gates, C2): a pin locks a handover
# for 90 days from the time that it names, by this machine's clock. This broker keeps no record of an unpin, so an old pin
# of a key that the owner took back ends here within that time, and the owner's app signs each pin again after 7 days.
# A pin dated more than a day after this machine's clock is not taken either, so a clock ahead on the owner's Mac cannot
# make a pin live longer. The central vault keeps no statement of the owner's from that far ahead, of any kind that
# central_signed takes (choice C50): one from ahead would stay its record's newest until its time, and no statement
# dated right could end it. A replace (intake) is not checked so.
PIN_LIFE = 90 * 86400
PIN_AHEAD = 86400
STATE = 1                                           # the format of the central vault's state file
# The fields of each statement that the owner signs: all of them, and no other.
# grant: the owner gives this secret to this agent, whose vault is on this machine, so the vault may seal it to that
# machine's pin; ungrant takes that back. pool: the owner lets the manager hand this secret out (team.json
# "resources"), so the vault may seal it to any pinned machine; unpool takes that back. default_pool: the same, signed by
# the owner's app under the hood for the hub's default (owner feature pool_default), which no record of an unpool takes
# back: only the owner's own pool puts a secret that they took out back into the pool (the Door area's read of 24
# November 2026), so a hub that is broken into cannot undo their "Only you".
STATEMENTS = {"pin": {"v", "kind", "fleet", "machine", "recipient", "at"},
              "unpin": {"v", "kind", "fleet", "machine", "at"},
              "recovery": {"v", "kind", "fleet", "recipient", "at"},
              "grant": {"v", "kind", "fleet", "login", "agent", "machine", "at"},
              "ungrant": {"v", "kind", "fleet", "login", "agent", "at"},
              "pool": {"v", "kind", "fleet", "login", "at"},
              "unpool": {"v", "kind", "fleet", "login", "at"},
              "default_pool": {"v", "kind", "fleet", "login", "at"},
              # model_grant: a grant of a model account's key to an agent, which the owner's app signs where the hub
              # names the key (the agent's setup). It holds the site of the account's provider, from the app's own
              # table, and the vault keeps it as a grant only for a key whose own saved site is that one
              # (check_model_grant).
              "model_grant": {"v", "kind", "fleet", "login", "agent", "machine", "site", "at"},
              # replace: the owner puts a new value under a reference that the vault holds. sha256 is of the sealed
              # copy that his app made, so the statement is about that one copy and no other (intake).
              "replace": {"v", "kind", "fleet", "login", "sha256", "at"},
              # The list of the owner's devices (F17, held_clients). client-add: one device with its keys, and an
              # iPhone also with its save key; client-end: the hashes (key_hash) of each key of the devices that end,
              # as one text. A list key signs both. client-first: the device that gets the list's first list key, which
              # its own sign key signs and root gives (first_list_key).
              "client-add": {"v", "kind", "fleet", "device", "os", "label", "sign", "list", "at"},
              "client-end": {"v", "kind", "fleet", "keys", "at"},
              "client-first": {"v", "kind", "fleet", "device", "os", "label", "sign", "list", "at"},
              # launch (Founderizer Cloud B2a): owner-signed 1-hour authorization naming up to LAUNCH_MACHINES new
              # servers (sorted comma-separated, never "door") that may be pinned once on first boot while the owner's
              # Mac lid is closed. Enforced strictly at both intake and launch_pin against the vault's wall clock,
              # active decision_keys, and never-overwrite pin state.
              "launch": {"v", "kind", "fleet", "machines", "at", "expires"}}
# The list of the owner's devices and the signers of the kept records (F17, design A, 1.1 and 1.2): two files of the
# central vault beside its state, and never members of it, because the program from before them refuses a state with a
# member that it does not know, and must run again when an update puts it back.
CLIENTS = "clients.json"
SIGNERS = "signers.json"
LAUNCHES = "launches.json"
LAUNCH_VERSION = 1
LAUNCH_MAX_TTL = 3600                               # 1 hour hard cap on a launch window (expires - at)
LAUNCH_CLOCK_SKEW = 300                             # max future clock skew on a launch statement's `at` (5 min)
LAUNCH_MACHINES = 32                                # most machine names in one launch statement
LAUNCH_ACTIVE_MAX = 16                              # most concurrent unexpired launch statements kept
CLIENT_LIST = 1                                     # the format of both files
CLIENT_OS = ("mac", "iphone", "windows")            # an iPhone's entry has one key more, save, which asks for the face
CLIENT_DEVICE = re.compile(r"[a-z][a-z0-9-]{1,30}")     # as the hub names an owner device (hub.ENTRY_ID)
CLIENT_LABEL = 40                                   # characters of a device's label, as the hub's (validate_team)
KEY_HASH = re.compile(r"[0-9a-f]{64}")              # the SHA-256 of the 65 bytes of one public key
ENDED_KEYS = 1024                                   # the most keys of the ended set (1.2 rule 4)
UNKNOWN_ENDED = 16                                  # of them, for one signer, the most that this vault never held
END_KEYS = 16                                       # the most keys that one client-end names
# A key that moves money stays the owner's to give (the supervisor's decision of 24 November 2026 on the pool default:
# RULES.md keeps money with the owner): its value is read here, where it is, never by a name that the hub gives.
# Stripe's unrestricted secret keys, live and test; a restricted key (rk_) and a webhook secret (whsec_) stay in the
# default. Stripe is the one payment provider whose keys the fleet's secrets held on that day (by their names); the key
# of another provider joins this list with its own shape.
MONEY_KEYS = re.compile(r"sk_(?:live|test)_[0-9A-Za-z]{16,}")
DOOR_MACHINE = "door"       # the name under which the owner pins the door's key and signs its grants (hub.py DOOR_PIN)
DOOR_GRANTS = "door_grants.json"
DOOR_TARGETS_FILE = "door_targets.json"
MODEL_GRANTS = "model_grants.json"
DOOR_SIGN_KEY = "door_sign.key"
DOOR_ENVELOPE = "door_envelope"
DOOR_PROVIDERS = ("backblaze", "cloudflare", "github", "hetzner", "aws", "azure", "tailscale")
DOOR_TARGET = re.compile(r"(?:db:[a-z0-9][a-z0-9-]{0,39}|app:[a-z][a-z0-9-]{0,23}:[A-Z][A-Z0-9_]{0,63}|(?:"
                         + "|".join(DOOR_PROVIDERS) + r"):[A-Za-z0-9][A-Za-z0-9._-]{0,63})")
# The sites of the model providers' keys (lifecycle.KEY_PROVIDERS, the "site" of each one): the only sites that a
# model_grant names. A copy, because the central vault runs this file alone: test_vault_central holds it equal to
# lifecycle's.
MODEL_SITES = ("https://generativelanguage.googleapis.com", "https://api.x.ai", "https://opencode.ai",
               "https://openrouter.ai", "https://ollama.com")
COPY_MAX = 16384            # characters of one sealed copy that the owner gives, as the hub's DEPOSIT_COPY_MAX
CENTRAL_LINE = 65536        # bytes of one request line to the central vault: an intake carries a sealed copy
# The central vault's own user. Not a fleet-* name: the hub's user may put any fleet-* user into the agents' group
# (fleet-agent-user), and this user must never be one that the hub's user can move.
CENTRAL_USER = "founderizer-vault"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never a second request: a caller's key must not go to another place."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


class Refused(Exception):
    """A request that the broker does not serve. The text goes back to the helper; it never holds a secret."""


class EgressSubuidOverlap(Refused):
    """An agent's /etc/subuid range overlaps a local /etc/passwd UID or another agent's subuid range."""


class HubSilent(Refused):
    """hub(): no answer of the hub came. The connection was refused, was reset, closed before the answer began or timed
    out: what a vault gets while the hub restarts, because the hub's own process listens on its port and binds it
    again only near the end of its start. A Refused, so each caller that catches Refused is as before; the key swap
    tells it from each answer of the hub (swap_asks). A connection that closes in the middle of an answer is
    http.client's IncompleteRead, which hub() lets through as before: an error of the broker, and no yes."""


def log(text):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + text, file=sys.stderr, flush=True)


def unchangeable(path, what):
    """A file that the worker's user can neither change nor replace: not a link, and the file and every folder above
    it (on the given path and on the real path) are owned by root or this user and writable by no one else. A folder
    that others can write lets them put another file in its place after this check."""
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
        raise SystemExit(f"{what} must be owned by root or the vault user and writable by no one else: {path}")
    folders = set()
    for start in (os.path.abspath(path), os.path.realpath(path)):
        folder = os.path.dirname(start)
        while True:
            folders.add(folder)
            if folder == os.path.dirname(folder):
                break
            folder = os.path.dirname(folder)
    for folder in sorted(folders):
        info = os.stat(folder)
        if info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
            raise SystemExit(f"{what} is in a folder that others can change ({folder}); every folder above it must be "
                             f"owned by root or the vault user and writable by no one else: {path}")


def load_config(path):
    unchangeable(path, "The vault configuration")
    with open(path, encoding="utf-8") as f:
        conf = json.load(f)
    if isinstance(conf, dict) and "central" in conf:        # the central vault's own form; every other one as before
        return central_config(conf)
    given = set(conf) if isinstance(conf, dict) else set()
    if given & BITWARDEN_KEYS:          # the one clear refusal of an old configuration: the broker does not start
        raise SystemExit(NO_BITWARDEN.format(keys=", ".join(sorted(given & BITWARDEN_KEYS))))
    if not isinstance(conf, dict) or given - KEYS - CALLER_KEYS - STORE_KEYS - {REQUEST_KEY, PLACE_KEY, "agent"} \
            - OWNER_PIN_KEYS - {SWAP_KEY} or (given & OWNER_PIN_KEYS) not in (set(), OWNER_PIN_KEYS) or \
            not KEYS <= given or not given & CALLER_KEYS or not STORE_KEYS <= given:
        raise SystemExit("The vault configuration needs exactly: " + ", ".join(sorted(KEYS)) + "; optionally agent, "
                         "the one agent whose vault it is; who may ask it: " +
                         " or ".join(sorted(CALLER_KEYS)) + ", or both; its one store: " +
                         " and ".join(sorted(STORE_KEYS)) + " (the fleet's own, made by store-init); optionally the "
                         "owner's keys: " + " and ".join(sorted(OWNER_PIN_KEYS)) + ", both or neither; for API "
                         "requests also: " + REQUEST_KEY + "; for the key swap also: " + SWAP_KEY + "; and " +
                         PLACE_KEY + " (read and not used), as older installers wrote it")
    # The key swap: only the form of its part is checked here, because each refusal here stops the broker. What a
    # machine can lose later (the proxy's user, the openssl program) is read at each start, and stops only the swap
    # (with_swaps).
    if SWAP_KEY in conf and not swap_shape(conf[SWAP_KEY]):
        raise SystemExit(SWAP_KEY + " must be the key swap of this machine: {\"user\": the swap proxy's OS user, "
                         "\"vault\": the vault's OS user, \"port\": the proxy's port on 127.0.0.1, \"openssl\": "
                         "the absolute path of the openssl program}")
    if "agent" in conf and (not isinstance(conf["agent"], str) or not AGENT_NAME.fullmatch(conf["agent"])):
        raise SystemExit("agent must be the Fleet name of the one agent whose vault this is, or be left out")
    if OWNER_PIN_KEYS <= given:
        owner_pin_config(conf)
    if not re.fullmatch(r"https?://[^/\s]+", str(conf["hub"])):
        raise SystemExit("hub must be the hub's address, for example http://100.80.1.2:8765")
    uid = conf.get("worker_uid")
    if "worker_uid" in conf and (not isinstance(uid, int) or isinstance(uid, bool) or uid < 0 or uid == os.getuid()):
        raise SystemExit("worker_uid must be the worker's user ID, never the vault user's")
    group = conf.get("worker_group")
    if "worker_group" in conf:
        if not isinstance(group, str) or not GROUP_NAME.fullmatch(group):
            raise SystemExit("worker_group must be the name of the group of this machine's agent users")
        try:
            members = grp.getgrnam(group)
        except KeyError:
            raise SystemExit(f"there is no group {group} on this machine") from None
        # The vault **user's** own groups, read from the passwd and group files, and never this process's gid: the
        # service runs with Group=<this very group> so that the socket is readable by the machine's agent users, so
        # the running gid is always it, and reading that refused every correctly installed broker.
        me = pwd.getpwuid(os.getuid())
        if me.pw_name in members.gr_mem or members.gr_gid == me.pw_gid:
            raise SystemExit("worker_group must be the group of the agents' users, never one the vault user is in")
    for key in ("age_key", "socket", "age", "store", "store_key"):
        if not isinstance(conf[key], str) or not os.path.isabs(conf[key]):
            raise SystemExit(f"{key} must be an absolute path")
    unchangeable(conf["age"], "The age program")                     # the agent cannot swap a program
    if REQUEST_KEY in conf:             # call_api: the program that gets the key of a request, checked as the other two
        if not isinstance(conf[REQUEST_KEY], str) or not os.path.isabs(conf[REQUEST_KEY]):
            raise SystemExit("curl must be an absolute path")
        unchangeable(conf[REQUEST_KEY], "The curl program")
    if PLACE_KEY in conf and (not isinstance(conf[PLACE_KEY], str) or not os.path.isabs(conf[PLACE_KEY])):
        raise SystemExit("ssh must be an absolute path")        # the program itself is checked when the broker starts
    return conf


def state_folder(conf):
    """The broker's private folder, which holds its store. Its journal and its record of started requests lie there,
    and only the vault user can read it."""
    return os.path.dirname(os.path.abspath(conf["store"]))


def canonical_id(value):
    """The lower-case form of a UUID, or None."""
    try:
        return str(uuid.UUID(value)) if isinstance(value, str) and len(value) == 36 else None
    except ValueError:
        return None


def read_private(path, what):
    """A vault file, read for one request so that a removed or replaced file counts at once."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf-8") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Refused(f"the vault {what} file must belong to the vault user and have mode 600")
            text = f.read()
        folder = os.stat(os.path.dirname(os.path.abspath(path)))
    except (OSError, UnicodeError):
        raise Refused(f"the vault broker has no readable {what}") from None
    if folder.st_uid != os.getuid() or folder.st_mode & 0o077:
        raise Refused(f"the vault {what} folder must belong to the vault user and have mode 700")
    if not text.strip():
        raise Refused(f"the vault {what} file is empty")
    return text


def public_key(path, what):
    """The public half of one of this broker's keys, from the comment that age-keygen writes into the key file. The
    file is read for one request, so a removed or replaced key counts at once."""
    m = re.search(r"^# public key: (age1[0-9a-z]{58})$", read_private(path, what), re.M)
    if not m:
        raise Refused(f"the vault {what} file has no public key line")
    return m.group(1)


def recipient(conf):
    """This broker's public handover key."""
    return public_key(conf["age_key"], "handover key")


def admitted(conf, uid):
    """May this user ask the broker: the one worker user of the configuration (worker_uid), or any user of the group
    of this machine's agent users (worker_group). The socket's own mode already limits callers to that group, and
    this reads the same boundary again by user, so a renamed or added agent user reaches the broker with no change
    to the configuration and no user of another group reaches it through a group it shares with one.

    The central vault answers one user only: the hub's (hub_uid). The socket's group is the hub user's group, so this
    is what keeps out any other user of that group."""
    if conf.get("central") is True:
        return uid == conf.get("hub_uid")
    if conf.get("worker_uid") is not None and uid == conf["worker_uid"]:
        return True
    group = conf.get("worker_group")
    if not group:
        return False
    try:
        who, members = pwd.getpwuid(uid), grp.getgrnam(group)
    except KeyError:
        return False
    return who.pw_name in members.gr_mem or who.pw_gid == members.gr_gid


def peer_uid(conn):
    if hasattr(socket, "SO_PEERCRED"):          # Linux: struct ucred {pid, uid, gid}
        return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]
    return struct.unpack("2I", conn.getsockopt(0, 1, 76)[:8])[1]     # macOS LOCAL_PEERCRED: struct xucred


def hub(conf, method, path, body=None):
    """One hub call. With a caller (shared broker callers), it carries the caller's agent key, for this request only."""
    headers = {"Content-Type": "application/json"}
    if conf.get("agent_key"):
        headers["Authorization"] = "Bearer " + conf["agent_key"]
    if conf.get("caller_user"):         # one OS user for each agent: whom the request came from, by the socket
        headers["X-Fleet-Caller-User"] = conf["caller_user"]
    request = urllib.request.Request(conf["hub"].rstrip("/") + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with NO_PROXY.open(request, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            data = json.loads(e.read() or b"{}")
        except ValueError:
            data = {}
        if e.code == 403 and isinstance(data, dict) and data.get("auth") in ("os_user", "os_user_shared"):
            raise Refused("the hub gives this agent's vault nothing now: its key came from another user account, or "
                          "it shares its user account with another agent") from None
        if e.code == 403 and isinstance(data, dict) and data.get("auth") == "cloud_key_required":
            raise Refused("this Founderizer Cloud hub takes no call for this agent without its key, which its server's "
                          "own service makes at the install") from None
        if e.code == 403 and isinstance(data, dict) and data.get("auth"):      # one fixed text, as the Mac vault helper
            raise Refused("the hub did not accept this agent's key") from None
        return e.code, data
    except OSError:                     # no answer came (HubSilent)
        raise HubSilent("the vault broker could not reach the hub") from None
    except ValueError:                  # an answer came, and it is not JSON
        raise Refused("the vault broker could not reach the hub") from None


def owner_pin_config(conf):
    """The owner's keys and the fleet's ID of a broker's configuration (OWNER_PIN_KEYS), checked as the central vault
    checks its own."""
    if not isinstance(conf["fleet"], str) or not FLEET_ID.fullmatch(conf["fleet"]):
        raise SystemExit("fleet must be the fleet's ID: 16 lowercase hex characters")
    keys = conf["owner_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= OWNER_KEYS:
        raise SystemExit(f"owner_keys must list 1 to {OWNER_KEYS} public keys of the owner")
    for text in keys:
        try:
            owner_key(text)
        except ValueError:
            raise SystemExit("each of owner_keys must be the base64 of an uncompressed P-256 public key (65 bytes: "
                             "04, X, Y) that is a point of the curve") from None


def owner_keys_held(conf):
    """Refused when this broker's configuration has no owner keys: such a vault hands no login over. `handover` asks
    this before it confirms the hub's one-use job, so such a vault uses up no job."""
    if not OWNER_PIN_KEYS <= set(conf):
        raise Refused("this machine's vault holds no key of the owner, so it hands no login over")


def owner_pinned(conf, confirmed):
    """Refused unless the owner signed a pin of the recipient that the hub named for this handover: the pin statement
    that the hub carries beside the job, checked here with the owner's keys of this broker's own configuration. The hub
    names the receiving agent and its key, and a hub that is broken into could name a key of its own; it cannot sign
    for the owner (DevOps plan 0.3). The pin must also be from the last PIN_LIFE, and not from more than PIN_AHEAD after
    now: this broker keeps no record of an unpin, so an old pin of a key that the owner took back would otherwise lock a
    login for it for ever (C2)."""
    owner_keys_held(conf)
    pin = confirmed.get("pin")
    if not isinstance(pin, dict):
        raise Refused("the owner has signed no pin of the receiving machine's key, so the login is not handed over")
    said = owner_statement(conf, pin, "pin")
    if said["recipient"] != confirmed["recipient"]:
        raise Refused("the owner's pin names another key than the one the login would be locked for, so it is not "
                      "handed over")
    age = time.time() - said["at"]
    if age > PIN_LIFE:
        raise Refused("the owner's pin of the receiving machine's key is more than 90 days old, so the login is not "
                      "handed over")
    if age < -PIN_AHEAD:
        raise Refused("the owner's pin of the receiving machine's key is dated after now, so the login is not handed "
                      "over")


def confirm_job(conf, job, kind):
    """The hub opens a job once: an open sign-in, handover or request of this agent. It names the login, and for a
    handover the receiving agent and its pinned handover key."""
    said = {"job": job, "kind": kind, "provenance": PROVENANCE}
    if kind == "request":               # for a request, this broker says that it compares created_by (below)
        said["creation"] = 1
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}", said)
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != job:
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not confirm this job" + (f": {reason}" if isinstance(reason, str) else ""))
    login = data.get("login")
    if not isinstance(login, str) or not (SECRET_REF.fullmatch(login) or SEALED_REF.fullmatch(login)):
        raise Refused("the hub named no valid login for this job")
    source = data.get("source")
    if source is not None and not (isinstance(source, str) and SECRET_REF.fullmatch(source)):
        raise Refused("the hub named no valid source login for this job")
    if kind == "handover" and not (AGENT_NAME.fullmatch(str(data.get("target"))) and
                                   RECIPIENT.fullmatch(str(data.get("recipient")))):
        raise Refused("the hub named no receiving agent with a pinned handover key")
    salts = data.get("fingerprint_salts")
    if not isinstance(salts, dict) or not all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp")):
        raise Refused("the hub gave no fingerprint salts for this job")
    if data.get("created_by") is not None:
        # The hub allows this job only because a create job of the same task made the login. The hub has that from
        # the worker's report, so this broker's own journal must have the creation with this login.
        made, journal = data["created_by"], conf.get("_journal")
        try:
            claim = creation(dict(made, task=data.get("task")), conf["agent"]) \
                if isinstance(made, dict) and made.get("agent") == conf["agent"] else None
        except Refused:
            claim = None
        if not (claim and journal and journal.made(claim["request_id"], claim["binding"], login)):
            raise Refused(NOT_MADE_HERE)
    return data


def canonical_seed(value):
    """The base32 seed of a TOTP value: the secret of an otpauth:// URI (percent-decoded) or the value itself,
    without whitespace, "-" and "=" padding, in upper case."""
    if value.startswith("otpauth://"):
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(value).query).get("secret", [""])[0]
    return re.sub(r"[\s=-]", "", value).upper()


def eligible(value):
    """A value that the hub's existing filter can find in a text: 8 or more characters and no whitespace."""
    return len(value) >= 8 and not re.search(r"\s", value)


def fingerprints(login, salts, scan_key=None):
    """The salted fingerprints of a login's eligible secret values: its password, and its seed in both forms. With
    scan_key, the central vault's answer to scan_tags: each one has its tag too (scan_tag), but the seed's form as the
    login holds it where that is not its canonical form (an otpauth:// URI, a seed in lower case or with dashes), whose
    tag is None: two tags of one seed would give a holder of the scan key two views of its characters, 80 bits of a
    seed of some 120 (VAULT.md, limit 39), and the hub finds that form by its hash."""
    values = [("password", login["password"], True)]
    if "totp" in login:
        seed = canonical_seed(login["totp"])
        values.append(("totp", login["totp"], seed == login["totp"]))
        if seed != login["totp"]:
            values.append(("totp", seed, True))
    return [dict({"kind": kind, "hash": hashlib.sha256((salts[kind] + value).encode()).hexdigest(), "len": len(value)},
                 **({"tag": scan_tag(scan_key, value) if tagged else None} if scan_key else {}))
            for kind, value, tagged in values if eligible(value)]


# The tag of a value for the hub's search for logins (R14). The hub keeps a salted hash of each login and no value, so
# its search hashed every window of every run of a text for each login: 4 minutes for the 5.7 MB of one delivery with
# 166 logins (20 November 2026). A tag (scan_tag) is "v1:<the scan key's id>:<5 marks>:<final dots>": the marks of the 5
# places that start the SCAN_WINDOW characters before a value's final dots, one byte each, a keyed mix of the
# SCAN_WIDTH characters from its place (scan_mixed), and how many final dots the value has, up to SCAN_DOTS. The hub
# makes the marks of every place of a text in one pass of C (a keyed table, then shifts and XORs of one large integer),
# one search of a regex for the places whose marks are a login's, and the hashes of that login only there: so it finds
# every login, as before, in a time that grows with the text and not with the logins (hub.py scan_spans). The window is
# the end of a value and not its start: the first characters of many keys are public (sk-ant-api03-, github_pat_11, a
# Slack token's workspace and bot), and a text of them made the hub check a login at each place (a review of R14, 1
# December 2026). The marks are under the scan key, a key of the hub's that the central vault keeps for it (hub_key
# secret_scan): the vault makes the tags of the values that it holds, the hub those of the values that it holds itself,
# both with these functions, so both make one tag. A tag gives a holder of that key SCAN_TAG_BITS bits of the window's
# characters and the count of the final dots, and nothing of the other characters; without the key, nothing. So only a
# value of SCAN_TAGGED_LEAST characters or more before its final dots, which holds SCAN_TAG_BITS + SCAN_KEPT_BITS bits
# or more by the classes of its characters (scan_bits), has a tag: SCAN_KEPT_BITS stay out of that holder's reach. The
# hub finds every other value by its hash, as before.
SCAN_KEY = "secret_scan"        # its name among HUB_KEYS
SCAN_VERSION = "v1"             # the version of these functions, first in each tag: the hub reads a tag of its own
#                                 version only, so a hub and a vault of two versions find each login by its hash
SCAN_WIDTH = 8                  # the characters that the mark of a place reads: the hub's LOGIN_LEAST
SCAN_MARKS = 5                  # the marks of a tag: the hub reads every other place, and 4 of them, 32 bits, find a
#                                 login in each of the two ways in which its window lies against those places
SCAN_WINDOW = SCAN_MARKS + SCAN_WIDTH - 1       # 12: the characters that the marks of a tag read
SCAN_DOTS = 3                   # the hub's DROPPED_DOTS: a name drops up to 3 final dots of a login, and the hub finds
#                                 the rest without them too, so the window lies before them
SCAN_TAGGED_LEAST = 24          # the characters of a value before its final dots, at least, for a tag
SCAN_TAG_BITS = 8 * SCAN_MARKS  # what a tag gives of its window to a holder of the scan key
SCAN_KEPT_BITS = 80             # what a value with a tag keeps beyond them, at least
SCAN_SHIFTS = (7, 15, 30)       # the mix of the bytes: the 8 sums of some of them (0, 7, 15, 22, 30, 37, 45, 52) differ,
#                                 they reach each of the 8 bytes from a place, and the largest, 52 + 7, stays inside
#                                 them, so a mark reads its own 8 characters and no other
SCAN_FIX = bytes(b - 0x80 if 0xD8 <= b <= 0xDF else b for b in range(256))     # no two marks are half a UTF-16 pair
SCAN_TABLES = {}                # key -> its table (scan_table): one process holds one key or two
SCAN_TAGS_MOST = 64             # logins of one scan_tags request


def scan_key_id(key):
    """The id of a scan key: 16 hex characters that open nothing, as atrest.key_id and hub_key_ids make them."""
    return hashlib.sha256(b"founderizer key id\x00" + bytes(key)).hexdigest()[:16]


def scan_table(key):
    """The lane of each byte under a scan key: an order of the 256 bytes that BLAKE2b under the key makes, as the table
    of bytes.translate, so that two characters of a text never have one lane."""
    key = bytes(key)
    table = SCAN_TABLES.get(key)
    if table is None:
        table = bytes(sorted(range(256), key=lambda b: hashlib.blake2b(bytes([b]), key=key, person=b"scan lanes v1",
                                                                      digest_size=16).digest()))
        if len(SCAN_TABLES) >= 4:
            SCAN_TABLES.clear()
        SCAN_TABLES[key] = table
    return table


def scan_low(text):
    """The low byte of each character of a text, as the marks read it: the text's own bytes for ASCII, else the
    first byte of each character's UTF-32 (a lone surrogate's too)."""
    return text.encode("ascii") if text.isascii() else text.encode("utf-32-le", "surrogatepass")[::4]


def scan_mixed(low, table):
    """The mark of each place of a text (low: scan_low of it), one byte for each: the keyed lanes (table) of the
    SCAN_WIDTH characters from that place, mixed (SCAN_SHIFTS), never 0xD8 to 0xDF (SCAN_FIX). The last SCAN_WIDTH - 1
    read past the end and stand for no place."""
    lanes = low.translate(table)
    mixed = int.from_bytes(lanes, "little")
    for shift in SCAN_SHIFTS:
        mixed ^= mixed >> shift
    return mixed.to_bytes(len(lanes), "little").translate(SCAN_FIX)


def scan_marks(low, table):
    """The marks of a text as the hub's search reads them: one character for every other place, the 16 bits of the
    marks of the places 2i and 2i + 1 (scan_mixed), never a surrogate."""
    mixed = scan_mixed(low, table)
    return mixed[:len(mixed) & ~1].decode("utf-16-le")


def scan_bits(text):
    """The bits of a random text of the classes of these characters, as scan_tag counts them: its length times the log of
    the size of their alphabet, 10 for digits alone, 16 for the hex digits of one case alone, else 10 for digits, 26
    for each case of letters, and one for each other character that it holds."""
    if re.fullmatch(r"[0-9]+", text):
        size = 10
    elif re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", text):
        size = 16
    else:
        size = (10 * bool(re.search(r"[0-9]", text)) + 26 * bool(re.search(r"[a-z]", text)) +
                26 * bool(re.search(r"[A-Z]", text)) + len(set(re.sub(r"[0-9A-Za-z]", "", text))))
    return len(text) * math.log2(max(size, 2))


def scan_tag(key, value):
    """The tag of one value under a scan key: "v1:<the key's id>:<the marks of the 5 places that start the SCAN_WINDOW
    characters before its final dots, in hex>:<its final dots, up to SCAN_DOTS>". None for a value that the hub's search
    cannot find (eligible), and for one that a tag would give too much of (SCAN_TAGGED_LEAST, scan_bits)."""
    if not eligible(value):
        return None
    dots = min(len(value) - len(value.rstrip(".")), SCAN_DOTS)
    body = len(value) - dots
    if body < SCAN_TAGGED_LEAST or scan_bits(value[:body]) < SCAN_TAG_BITS + SCAN_KEPT_BITS:
        return None
    marks = scan_mixed(scan_low(value[body - SCAN_WINDOW:body]), scan_table(key))[:SCAN_MARKS]
    return f"{SCAN_VERSION}:{scan_key_id(key)}:{marks.hex()}:{dots}"


# The known answer of each version of the tags: fixed key bytes, a value (non-ASCII in its window, two final dots) and
# its tag, a text of ASCII and the hex of its marks (scan_marks, UTF-16LE), and the SHA-256 of SCAN_FIX and of the key's
# table (scan_table), whose every byte the marks of two texts do not read: an edit of SCAN_FIX[0] kept the other answers
# (the validators of R14, round 3), and lost the tags whose marks hold that byte. The hub trusts a tag of its own
# version for as long as it holds the row, and asks no tag again for a row that has one (hub.py scan_tags_taken): so a
# change of any bit of these functions (SCAN_SHIFTS, SCAN_FIX, the table's person, the window, scan_low) that kept the
# version would make every stored tag find nothing, for good, with every test that makes its tags with the same
# functions passing (the validators of R14, round 2). A change of them is a new SCAN_VERSION with its own answer here.
SCAN_KNOWN = {
    "v1": (bytes(range(32)), "Known-answer-of-the-tags-7Qz-\u00e9\u20ac\U0001f600-v1..",
           "v1:75efafcbe47473a4:5e2e327ded:2", "The quick brown fox, 0123456789; a-test-ABCdef.",
           "a1ab909c11c58c9a4bb9acf8fd017fa3cb8f72387a1a4c41878fff05ae66ad9bce39258af527c40807f9ea27e43b",
           "d3e37d1a51053482d11eb12b4e9b63cb41c6334d59a057d0dec524dee459e277"),
}


def scan_sound():
    """Whether these functions give the known answer of their version (SCAN_KNOWN): if not, this process makes no tag
    and trusts none (SCAN_SOUND), and every login is found by its hash."""
    known = SCAN_KNOWN.get(SCAN_VERSION)
    if known is None:
        return False
    key, value, tag, text, marks, tables = known
    try:
        return scan_tag(key, value) == tag and \
            scan_marks(scan_low(text), scan_table(key)).encode("utf-16-le").hex() == marks and \
            hashlib.sha256(bytes(SCAN_FIX) + scan_table(key)).hexdigest() == tables
    except Exception:       # noqa: BLE001 -- no answer is no known answer
        return False


SCAN_SOUND = scan_sound()      # at the import: the functions that this process runs
if not SCAN_SOUND:
    print(f"WARNING: vault.py's tags of logins do not give the known answer of {SCAN_VERSION}: this process makes and "
          f"trusts no tag, and the hub finds every login by its hash", file=sys.stderr, flush=True)


def protect(conf, confirmed, login, read=None):
    """Register salted fingerprints of the login's eligible secret values before it is used (UI-API.md,
    "Fingerprints of handled logins"). Other values are not registered and the login is still used. When a value
    is registered, the login is used only after the hub's exact receipt. read: the reference of a value that a session
    reads (owner feature secrets); the hub then takes the fingerprints for that reference and no job."""
    items = fingerprints(login, confirmed["fingerprint_salts"])
    if not items:
        return
    said, field = ({"login": read}, "login") if read else ({"job": confirmed["job"]}, "job")
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}/fingerprints", dict(said, fingerprints=items))
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get(field) != said[field] \
            or not all(isinstance(data.get(k), int) and not isinstance(data.get(k), bool) for k in ("stored", "known")) \
            or data["stored"] + data["known"] != len(items):
        raise Refused("this login could not be protected in messages, so it was not used")


def run(argv, data, env=None):
    try:
        return subprocess.run(argv, input=data, capture_output=True, text=True, timeout=30,
                              env=env or {"PATH": "/usr/local/bin:/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


PROVIDER_SITES = ("claude.ai", "claude.com", "chatgpt.com", "auth.openai.com", "x.ai")   # the providers' sign-in sites
PROVIDER_KEY_SITES = ("platform.claude.com", "api.x.ai")   # an API console or a paid API under one of them: a key
                                                            # read there stays allowed (api.x.ai: the AI providers build)


def provider_site(host):
    """True for a model provider's own sign-in site, with its subdomains. Fleet holds no provider credential: the
    owner signs in to their own account in their own session, through the provider's own flow, and that is the
    condition on which Anthropic permits an operator to host the unmodified Claude Code at all. So no login of
    Fleet's may be one, and sign_in, create_login and save_key refuse these sites. An API key of a provider's paid
    API (console.anthropic.com, platform.claude.com, platform.openai.com) is another thing and stays allowed: it is
    a key the owner pays per call, not the subscription credential of a session. That is why OpenAI's entry is
    auth.openai.com, where a ChatGPT account signs in, and not all of openai.com, and why PROVIDER_KEY_SITES keeps
    the console platform.claude.com apart from claude.com."""
    host = str(host or "").lower().rstrip(".")
    if any(host == site or host.endswith("." + site) for site in PROVIDER_KEY_SITES):
        return False
    return any(host == site or host.endswith("." + site) for site in PROVIDER_SITES)


def check_login(value):
    """{username, password, url[, totp]} with an http(s) address that names a host and no user. An API key (owner
    feature secrets) is such an item with an empty user name."""
    try:
        login = json.loads(value) if isinstance(value, str) else value
        if not isinstance(login, dict) or not isinstance(login.get("username", ""), str) or \
                not all(isinstance(login.get(k), str) and login[k] for k in ("password", "url")):
            raise ValueError()
        url = urllib.parse.urlsplit(login["url"])
        if url.scheme not in ("https", "http") or not url.hostname or url.username or url.password:
            raise ValueError()
        if login.get("totp") is not None and not isinstance(login["totp"], str):
            raise ValueError()
        if provider_site(url.hostname):
            raise Refused("this login is for a model provider's own site, and Fleet uses none: the owner signs in to "
                          "their own account in their own session")
    except (ValueError, TypeError, AttributeError):
        raise Refused("the login is invalid: it needs a password and an http(s) url, an optional user name, and an "
                      "optional authenticator seed in totp") from None
    return dict({k: login[k] for k in ("password", "url", "totp") if login.get(k) is not None},
                username=login.get("username", ""))


def check_value(value):
    """{password[, totp]} of an item that a session reads (owner feature secrets): an API key, which needs no address."""
    try:
        item = json.loads(value)
        if not isinstance(item, dict) or not (isinstance(item.get("password"), str) and item["password"]) or \
                not isinstance(item.get("totp", ""), str):
            raise ValueError()
    except (ValueError, TypeError):
        raise Refused("the item is not a saved value") from None
    return {k: item[k] for k in ("password", "totp") if item.get(k)}


def login_shaped(value):
    """True for a stored item with a user name or an authenticator seed, of any type: the shape of a login. The owner's
    choice C11 of 13 November 2026 keeps such an item out of a session (`read`, and the proxy's `swap_value`). A field
    that is there and not empty counts, whatever its type, so that no later writer opens a gap with a user name that is
    not a string. A login that was saved with no user name and no seed has the shape of a key, and this cannot tell."""
    try:
        item = json.loads(value)
    except (ValueError, TypeError):
        return False
    return isinstance(item, dict) and any(item.get(k) not in (None, "") for k in ("username", "totp"))


def made_login(text):
    """The key of a key that the fleet made, from this plain text (a copy that a vault opened, or a value of this
    store), as check_login reads it: {"password", "url", "username": ""}. None for a text without the member "made".

    The central vault writes such a key as one member and nothing beside it, {"made": {"password": ..., "url": ...}}
    (copy_text), and this broker keeps it so in its store (deposit). No program from before this form reads a key
    there: an older vault.py reads a password beside an address (check_value, check_login, also in its delivered), and
    Fleet Vault on a Mac too (VaultProtocol.swift VaultDeposit.value, VaultSecret), so each refuses such a copy and
    such a stored value with no word of the hub's. Only the text itself gives the mark: no word of the hub's beside a
    copy sets it or clears it. A member "made" in another form is in no copy of the central vault's, so such an item
    is refused, and nothing of it is used."""
    try:
        item = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(item, dict) or MADE not in item:
        return None
    key = item[MADE]
    if set(item) != {MADE} or not isinstance(key, dict) or set(key) != {"password", "url"} or \
            not made_site(key["url"]):          # the one form of a site that make writes: https, a DNS name, a port
        raise Refused('the item has a member "made" that is not a key that the fleet made, so it is not used')
    return check_login(key)


def made_text(login):
    """The form in which a store keeps the key of a key that the fleet made (made_login): as the copy holds it."""
    return canonical({MADE: {"password": login["password"], "url": login["url"]}})


def opened(text):
    """The login in this text (check_login), or the key of a key that the fleet made (made_login) with the member
    "made": true, so that a step that takes the login can refuse a made key (handover, signin)."""
    made = made_login(text)
    return dict(made, **{MADE: True}) if made is not None else check_login(text)


# A key that the fleet made (VAULT.md, "A made key") goes into a request only to its own site: with call_api, or with
# the key swap. A handover would give it to a vault that can be of a program from before that rule, and a sign-in types
# it into a page of the agent's own browser, which the agent's own programs can read.
MADE_NO_HANDOVER = ("the fleet made this key for a route, so it is not handed over: the manager gives it to an agent "
                    "with a grant")
MADE_NO_SIGNIN = ("the fleet made this key for a route, so it is not typed into a page: use it with call_api, or read "
                  "it as a placeholder on a server that swaps keys")


def provenance(text, data, sid):
    """The source login of a locked copy, after the provenance inside the copy matched the hub's record of the copy
    (its job and source login). Only the sending broker could put it there, because only that broker opened the
    login, so a copy that is sent again under another job or source is refused. A copy that says nothing carries no
    source login."""
    try:
        made = json.loads(text).get("fleet")
    except (ValueError, AttributeError):
        made = None
    if made is None:
        return None
    if made != {"v": PROVENANCE, "job": data.get("job"), "source": data.get("source")}:
        raise Refused(f"sealed:{sid} was made for another handover, so it is not used")
    return made["source"]


def open_login(conf, ref, task, store):
    """(the login, its name, its source login), inside the broker only. store: this machine's own store, which opens
    a saved login (LocalStore). The login has the member "made" when it is a key that the fleet made (opened)."""
    m = SECRET_REF.fullmatch(ref)
    if m:
        item = store.item(m.group(1))
        return opened(item["value"]), item["key"], ref.lower()
    sid = SEALED_REF.fullmatch(ref).group(1)
    query = urllib.parse.urlencode({"agent": conf["agent"], "task": task or ""})
    code, data = hub(conf, "GET", f"/sealed/{sid}?{query}")
    if code != 200 or ARMOR not in str(data.get("ciphertext")):
        raise Refused(f"the hub did not give sealed:{sid}" + (f": {data['error']}" if isinstance(data.get("error"), str)
                                                              else ""))
    read_private(conf["age_key"], "handover key")          # owner and mode are checked before age reads it
    r = run([conf["age"], "-d", "-i", conf["age_key"]], data["ciphertext"])
    if r is None or r.returncode != 0:
        raise Refused(f"sealed:{sid} cannot be opened with this machine's handover key")
    source = provenance(r.stdout, data, sid)
    return opened(r.stdout), str(data.get("label") or f"sealed:{sid}"), source


def handover(conf, job):
    """Lock one login for the receiving agent's broker. The answer holds only the locked copy. A key that the fleet
    made is not handed over (MADE_NO_HANDOVER)."""
    owner_keys_held(conf)               # a vault that hands nothing over must not use up the job either
    store = LocalStore(conf)            # a broken vault must not use up the job
    read_private(conf["age_key"], "handover key")
    confirmed = confirm_job(conf, job, "handover")
    owner_pinned(conf, confirmed)       # DevOps plan 0.3: a recipient that the owner signed, and no other
    login, label, source = open_login(conf, confirmed["login"], confirmed.get("task"), store)
    if login.get(MADE):
        raise Refused(MADE_NO_HANDOVER)
    if confirmed.get("source") is not None and source != confirmed["source"]:
        raise Refused("the hub and the copy name different source logins, so the login is not handed over")
    protect(conf, confirmed, login)
    made = {"v": PROVENANCE, "job": job, "source": source}
    r = run([conf["age"], "-a", "-r", confirmed["recipient"]], json.dumps(dict(login, fleet=made)))
    if r is None or r.returncode != 0 or ARMOR not in r.stdout:
        raise Refused("the login could not be locked for the receiving agent")
    for secret in [login["password"]] + ([login["totp"]] if "totp" in login else []):
        if len(secret) >= 8 and secret in r.stdout:     # a short value can appear in any text by chance
            raise Refused("the locked copy was not locked, so it is not sent")
    return {"ok": True, "v": PROTOCOL, "job": job, "to": confirmed["target"], "label": label, "ciphertext": r.stdout}


def read(conf, purpose=None, uid=None):
    """read (owner feature secrets): the API keys that the calling agent reads in its sessions, as {variable name:
    value}. The hub names them for this agent now; the broker reads each value itself and registers its fingerprints
    before it gives it, so that the hub masks it in texts. The worker's user may read exactly these values. A value
    that the broker cannot read or protect is left out, and its name is in missing. purpose: "check" or "session", which
    the hub is told: it gives no key to a session of an agent whose Shell box is off (support plan F1).

    The key swap: on a machine whose configuration has the part "swap", a key that the hub names with a site is
    given as a placeholder, which this broker keeps for the calling OS user (uid) and that site, and never as the
    value; when it cannot be a placeholder, it is left out. The answer's `swap` then names the proxy, the folder of
    the sites' CA certificates, and each such variable with its host. On a machine without that part, each value is
    given as before.

    A key that the fleet made (made_login: its form is in the stored value, from the copy that the central vault
    sealed) is never a value here. It is a placeholder only on a machine that swaps keys, and only when the site that
    the hub names is the key's own, the address in its value. Else it is left out, and the answer's `made` names its
    variable. No word of the hub's changes that: the form and the site are in the value itself."""
    store = LocalStore(conf)
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}/read",
                     {"for": purpose} if purpose in ("check", "session") else {})
    found = data.get("secrets") if isinstance(data, dict) else None
    if code != 200 or not isinstance(found, list) or data.get("ok") is not True or len(found) > READS:
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not name the secrets to read" + (f": {reason}" if isinstance(reason, str) else ""))
    env, missing, swapped, multi, named = {}, [], {}, {}, set()
    logins = []             # C11: (variable, reference) of each value that has the shape of a login: none is given
    made = []               # (variable, reference) of each key that the fleet made and that gets no placeholder here
    placed = set()          # the references that got a placeholder: one that another name left out stays on
    for x in found:
        name, ref = x.get("env") if isinstance(x, dict) else None, x.get("login") if isinstance(x, dict) else None
        salts = x.get("fingerprint_salts") if isinstance(x, dict) else None
        if not (isinstance(name, str) and ENV_NAME.fullmatch(name) and name not in env and isinstance(ref, str)
                and SECRET_REF.fullmatch(ref) and isinstance(salts, dict)
                and all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp"))):
            raise Refused("the hub named no valid secrets to read")
        sites = None
        if "_swap" in conf and (x.get("site") is not None or x.get("sites") is not None or x.get("swap") is not None):
            # this machine swaps keys, and the hub names this key's site(s): a placeholder, or nothing
            named.add(ref.lower())
            sites = swap_sites(x.get("site"), x.get("sites"))
            token, form = x.get("swap"), x.get("form", SWAP_FORMS[0])
            if conf.get("_swaps") is None or type(uid) is not int or not sites or not swap_form(form, full=True) \
                    or not (isinstance(token, str) and SWAP_TOKEN.fullmatch(token)):
                missing.append(name)
                continue
        try:
            stored = store.item(SECRET_REF.fullmatch(ref).group(1))["value"]
            if login_shaped(stored):
                # C11: a login's value never reaches a session, as itself or as a placeholder. Its reference leaves
                # `named`, so `Swaps.only` drops a placeholder that an earlier read made. This rule is for a session's
                # read and the swap way only: a login that an agent holds as "Uses it" goes through `send` (call_api)
                # as before.
                named.discard(ref.lower())
                logins.append((name, ref.lower()))
                missing.append(name)
                continue
            fleet_key = made_login(stored)
            if fleet_key is not None and not (sites and sites == [swap_site(fleet_key["url"])]):
                # A key that the fleet made: a placeholder for its own site, or nothing. Its reference leaves `named`,
                # so `Swaps.only` switches off a placeholder of it that an earlier read made for another site.
                named.discard(ref.lower())
                made.append((name, ref.lower()))
                missing.append(name)
                continue
            value = {"password": fleet_key["password"]} if fleet_key is not None else check_value(stored)
            protect(conf, {"fingerprint_salts": salts}, value, read=ref.lower())
            if sites:
                value = {"password": conf["_swaps"].place(uid, conf["agent"], ref.lower(), sites[0][0], sites[0][1],
                                                          form, token, sites=sites)}
                swapped[name] = swap_origin(*sites[0])
                if len(sites) > 1:
                    multi[name] = [swap_origin(*s) for s in sites]
                placed.add(ref.lower())
        except Refused:
            missing.append(name)
            continue
        env[name] = value["password"]
    if conf.get("_swaps") is not None and type(uid) is int:
        try:                    # the placeholders of keys that the hub names with a site no more
            conf["_swaps"].only(uid, conf["agent"], named | placed)
        except Refused:
            pass                # the list stays as it is: each use of an entry still asks the hub
    log(f"read {len(env)} of {len(found)} value(s) for a session of {conf['agent']}"
        + (f", {len(swapped)} of them as a placeholder" if swapped else ""))
    log(f"a session read of {conf['agent']} left out {len(logins)} value(s) with a user name or an authenticator seed"
        + (f": {', '.join(ref for _, ref in logins)}" if logins else ""))   # a reference opens nothing
    if made:
        log(f"a session read of {conf['agent']} left out {len(made)} key(s) that the fleet made, which a session gets "
            f"only as a placeholder for the key's own site on a machine that swaps keys: "
            f"{', '.join(ref for _, ref in made)}")
    # `missing` names each variable that the session does not get, as before; `logins`, only when there is one, names
    # those of them that C11 left out, and `made` those that are keys that the fleet made, so an answer with neither
    # keeps its shape for an older helper
    reply = {"ok": True, "v": PROTOCOL, "env": env, "missing": missing}
    if logins:
        reply["logins"] = [name for name, _ in logins]
    if made:
        reply["made"] = [name for name, _ in made]
    if swapped:
        reply["swap"] = {"proxy": f"http://127.0.0.1:{conf['_swap']['port']}", "ca": SWAP_RUN, "names": swapped}
        if multi:
            reply["swap"]["sites"] = multi
    return reply


def probe(conf, job):
    """Which logins of the agent's profile this vault can open (owner API 1.9): the hub names them for one probe job.
    The answer has fixed codes only: no part of a login leaves the broker."""
    try:
        store = LocalStore(conf)
    except Refused:
        store = None                    # a vault without its key or its store opens nothing, and says so per login
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}", {"job": job, "kind": "probe"})
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != job \
            or data.get("kind") != "probe":
        raise Refused("the hub did not confirm this probe job")
    logins = data.get("logins")
    if not isinstance(logins, list) or len(logins) > 32 or \
            not all(isinstance(x, str) and SECRET_REF.fullmatch(x) for x in logins):
        raise Refused("the hub named no valid logins to probe")
    results = [store.probe(ref) if store else {"login": ref, "state": "not_readable", "reason": "no_token"}
               for ref in logins]
    log(f"probe job={job}: {sum(r['state'] == 'readable' for r in results)} of {len(results)} readable")
    return {"ok": True, "v": PROTOCOL, "job": job, "results": results}


def delivered(text, item):
    """The value in a delivered copy: a login needs its address, and an API key keeps one when it has it. Only the
    members of a login or a key: the central vault's intake reads the owner's copy with it too, so no other member
    (also no mark "made") goes into a store from here. It refuses, and never exits, because the broker serves the next
    request."""
    try:
        given = json.loads(text)
    except ValueError:
        raise Refused("the delivered copy holds no item") from None
    if item == "api_key" and isinstance(given, dict) and "url" not in given:
        return check_value(text)
    return check_login(given)


def deposit(conf, number):
    """deposit (owner feature central_vault): save in this machine's own store one key or login that the central
    vault sealed to this broker's pinned key. The helper names only the delivery. The hub gives the sealed copy, the
    secret's reference, title and kind, and the salts of its fingerprints; the copy is opened here with the handover
    key, and the hub compares the value's fingerprints with the ones that the owner's vault registered under that
    reference before anything is saved. It is saved under the same reference, so `bws://<id>` names one value in every
    vault of the fleet, and the answer holds no part of it.

    replaces: the hub's word, in its answer for this delivery and never in the helper's request, that the owner
    replaced the value of this reference. Then the value goes into the place of the one that an earlier delivery
    saved here (LocalStore.put), and the answer says "replaced". The key swap needs nothing more: its proxy reads the
    store at each use, so the next request of a session carries the new value under the same placeholder.

    A copy of a key that the fleet made is kept in its own form (made_login, made_text): only the copy's own text
    gives that form, never the hub's answer beside the copy, and a copy with a member "made" in another form is
    refused.

    made_keys: this broker's own word to the hub, in each request of a copy, that it keeps a key that the fleet made
    out of each session and check (read, swap_value). The hub gives the copy of a made key only to a request with it
    (hub helper_deposit). A process of an agent can send the hub a request with the word too, but it gets only a copy
    that this machine's vault key opens; and a vault program from before this rule never sends it."""
    store = LocalStore(conf)            # a store that does not open refuses before the hub gives the copy
    read_private(conf["age_key"], "handover key")
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}", {"job": number, "kind": "deposit",
                                                                     "made_keys": True})
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != number \
            or data.get("kind") != "deposit":
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not give this delivery" + (f": {reason}" if isinstance(reason, str) else ""))
    ref, title, item, text, salts = (data.get(k) for k in ("login", "title", "item", "ciphertext", "fingerprint_salts"))
    replaces = data.get("replaces") is True     # the hub's word in this answer: the owner replaced this value
    m = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not (m and plain_line(title, 200) and item in ("login", "api_key") and isinstance(text, str) and ARMOR in text
            and isinstance(salts, dict)
            and all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp"))):
        raise Refused("the hub gave no valid delivery")
    r = run([conf["age"], "-d", "-i", conf["age_key"]], text)
    if r is None or r.returncode != 0:
        raise Refused("the delivered copy cannot be opened with this machine's vault key")
    made = made_login(r.stdout)         # the central vault made this key (copy_text): it stays in its own form
    value = made if made is not None else delivered(r.stdout, item)
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}/fingerprints",
                     {"deposit": number, "fingerprints": fingerprints(value, salts)})
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("deposit") != number:
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not confirm this value" + (f": {reason}" if isinstance(reason, str) else ""))
    text = made_text(made) if made is not None else json.dumps(value, sort_keys=True, separators=(",", ":"),
                                                                ensure_ascii=False)
    saved = store.put(m.group(1).lower(), title, text, DELIVERED, replace=replaces)
    log(f"deposit job={number}: {ref.lower()} {saved}")
    swap_given(conf, ref.lower())
    return {"ok": True, "v": PROTOCOL, "deposit": number, "login": ref.lower(), "saved": saved}


def withdraw(conf, number):
    """withdraw (helper feature secret_withdrawals): remove from this machine's own store one secret that the owner's
    vault delivered here and that no agent of this machine holds any more. The helper names only the job; the hub
    names the reference. Only an item that a deposit saved is removed: a login that the owner saved here himself, or
    that this vault made, is refused, because the hub's catalog is not where it came from. "absent" when the store
    has no such item, so a withdrawal that is asked again ends the same way."""
    store = LocalStore(conf)            # a store that does not open refuses before the hub's job is used
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}", {"job": number, "kind": "withdraw"})
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != number \
            or data.get("kind") != "withdraw":
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not confirm this withdrawal" + (f": {reason}" if isinstance(reason, str) else ""))
    ref = data.get("login")
    m = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not m:
        raise Refused("the hub named no valid login for this withdrawal")
    removed = store.remove(m.group(1).lower(), DELIVERED)
    log(f"withdraw job={number}: {ref.lower()} {removed}")
    swap_taken(conf, ref.lower())
    return {"ok": True, "v": PROTOCOL, "withdrawal": number, "login": ref.lower(), "removed": removed}


# ---------------------------------------------------------------- the sign-in on a Linux server (plan 04, S5)
# On a Linux server an agent's browser is its own Chrome (plan 04, S2). It listens for DevTools on 127.0.0.1 and the
# agent's port of root's ports file, where the fleet's table (D11) lets in only the agent's user, this broker's user and
# root. The broker fills a sign-in form there as the Mac's vault helper fills one in the owner's Chrome
# (VaultBrowser.swift): the page's origin and the form's action are checked in the page, in the same script that fills.
# Its scripts run in a world of their own and reach the DOM only through that world's prototypes, so neither a script
# nor the markup of the page changes what they read. The agent gets only the outcome. The broker records the origins of
# the sign-in's top-level pages and the cookies of other sites that the sign-in created (their names, never a value);
# the hub keeps them with the agent's use of the login, and when that use ends it has the agent's helper clear them in
# that browser (S2's clear, hub signin_clear_sweep). What an agent's own programs can still reach in its own browser is
# in VAULT.md (item 26).

SIGNIN_PORTS = "/etc/fleet-browser/ports"       # root's file: one line <user> <DevTools port> <screen-sharing port>
SIGNIN_STEP = 20.0          # seconds that one step of a sign-in (a submit, a code) waits for its page at most
SIGNIN_TICK = 1.0           # seconds between two looks at a page that changes with no event (a page of scripts)
SIGNIN_QUIET = 2.0          # seconds with no new top-level page, document request or load before a page's state counts
SIGNIN_FIRST_LOOK = 3.0     # seconds after a submit before the first look, which wipes the fields: as the Mac's one look
SIGNIN_TOTAL = 60.0         # seconds for the whole fill in the browser: below the helper's wait for the broker (90)
SIGNIN_CLEANUP = 5.0        # seconds that the clean-up of a fill has, also after the whole fill's time ran out
SIGNIN_OTP = ("input[autocomplete=one-time-code],input[name*=otp i],input[id*=otp i],input[name=code],"
              "input[id=code]")             # VaultBrowser.otpSelector
SIGNIN_ORIGINS, SIGNIN_COOKIES = 50, 200    # the most that one record names (lifecycle.browser_clear_valid)
# lifecycle.BROWSER_HOST: a host that a clear can name (a DNS name or an IPv4 address, in lower case)
SIGNIN_HOST = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*")
SIGNIN_EVENTS = ("Page.frameNavigated", "Page.loadEventFired", "Page.navigatedWithinDocument",
                 "Network.requestWillBeSent")       # the events that signin_settle reads; no other is kept
SIGNIN_KEPT = 1 << 22       # bytes of such events that a connection keeps between two waits, each 1 KiB at least
SIGNIN_EVENT = 1 << 10      # what one kept event counts at least: a flood of small events holds 4096 at most
SIGNING = set()             # the uids whose sign-in runs now, while the broker's lock is free (signin)


def signin_port(user, path=None):
    """The DevTools port of this OS user by root's ports file (D11), or a refusal: the file must be a plain file of
    root's that only root writes, and the user's line of the contract's form."""
    try:
        fd = os.open(SIGNIN_PORTS if path is None else path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise Refused("this server has no browser of an agent (no ports file)") from None
    with os.fdopen(fd, encoding="ascii", errors="replace") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused("the browsers' ports file is not root's own, so it names no port")
        text = f.read(1 << 20)
    for line in text.split("\n"):
        parts = line.split(" ")
        if len(parts) == 3 and parts[0] == user and re.fullmatch(r"93[0-9]{2}", parts[1]):
            return int(parts[1])
    raise Refused("this agent has no browser port on this server")


def signin_sockets(match, tables=None):
    """The uids of the sockets of the kernel's own whole lists (IPv4 and IPv6) whose row `match` takes. A list that
    cannot be read adds a uid of -1, which no agent has; a kernel with no IPv6 has no such socket either."""
    uids = set()
    for path, _six in SWAP_TABLES if tables is None else tables:
        try:
            with open(path, encoding="ascii") as f:
                next(f, None)               # its head line
                for line in f:
                    row = line.split()
                    if len(row) > 7 and match(row):
                        uids.add(int(row[7]))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, UnicodeDecodeError):
            uids.add(-1)
    return uids


def signin_listeners(port, tables=None):
    """The uids of every socket that listens on this TCP port, on any address (a dual-stack socket on [::] takes
    connections to 127.0.0.1 too)."""
    return signin_sockets(lambda row: row[3] == "0A" and row[1].rpartition(":")[2] == f"{port:04X}", tables)


def signin_peer(port, local, tables=None):
    """The uids of the sockets whose own port is `port` and whose other end is this broker's port `local`: on
    loopback, the far end of the broker's own connection (in the IPv4 list, or in the IPv6 one as a mapped address)."""
    return signin_sockets(lambda row: row[1].rpartition(":")[2] == f"{port:04X}" and
                          row[2].rpartition(":")[2] == f"{local:04X}", tables)


class CdpTooLarge(Refused):
    """A DevTools message above SigninCdp.MOST, read past and dropped (SigninCdp.message): `ident` is the top-level
    "id" at its start (None for an event, or where its start has none), `session` is its "sessionId" when present in
    the header before "result"/"error" or trailing footer (None otherwise), and `matched` says that it answers the call
    that waits now (SigninCdp.call). `over`: a message above SigninCdp.DRAIN, whose connection is closed unread."""

    def __init__(self, ident=None, over=False, session=None):
        super().__init__("the agent's browser sent a DevTools message above " + ("128 MiB" if over else "8 MiB"))
        self.ident, self.over, self.session, self.matched = ident, over, session, False


def cdp_large_meta(head, tail=b""):
    """(top-level integer "id" or None, top-level "sessionId" or None) from the start (`head`) and end (`tail`) of a
    DevTools message. Never extracts an "id" from an event (a message with top-level "method") or from inside "params"."""
    raw, end = bytes(head), bytes(tail)
    prefix = re.split(rb'"(?:result|error|params)"\s*:', raw, maxsplit=1)[0]
    sess = re.search(rb'[{,]\s*"sessionId"\s*:\s*"([A-Za-z0-9_.:-]{1,128})"', prefix)
    if sess is None and end:
        sess = re.search(
            rb',\s*"sessionId"\s*:\s*"([A-Za-z0-9_.:-]{1,128})"\s*(?:,\s*"(?:id|method)"\s*:\s*(?:[0-9]{1,15}|"[^"]{1,128}")\s*)?\}\s*$',
            end,
        )
    session = sess.group(1).decode("ascii") if sess else None
    if re.search(rb'[{,]\s*"method"\s*:', prefix) or (
        end and re.search(rb',\s*"method"\s*:\s*"[^"]{1,128}"\s*(?:,\s*"sessionId"\s*:\s*"[A-Za-z0-9_.:-]{1,128}"\s*)?\}\s*$', end)
    ):
        return None, session
    found = re.search(rb'[{,]\s*"id"\s*:\s*([0-9]{1,15})\s*[,}]', prefix)
    if found is None and end:
        found = re.search(rb',\s*"id"\s*:\s*([0-9]{1,15})\s*(?:,\s*"sessionId"\s*:\s*"[A-Za-z0-9_.:-]{1,128}"\s*)?\}\s*$', end)
    ident = int(found.group(1)) if found else None
    return ident, session


class SigninCdp:
    """**A DevTools connection to one agent's own Chrome** on 127.0.0.1:<port>, only where each socket that listens on
    that port is of the agent's uid, and only where the far end of the connection is of it too (D11: another user's
    answer proves nothing and gets no fill). One call at a time; the events that signin_settle reads, up to SIGNIN_KEPT
    bytes, are kept for `wait`. Every read has an end, and `limit` (monotonic) ends them all: a peer that sends a byte
    now and then holds nobody past it. Raises Refused. (fleet.Cdp is the helper's copy of this client.)
    A message above MOST is read past without a byte kept, across its continuation frames, up to DRAIN (message):
    an answer of that size to the call that waits refuses that call alone (CdpTooLarge), and the connection goes on;
    an event of that size is dropped where SKIP_LARGE is true (the broker's own sign-in), and ends the call
    otherwise."""

    MOST = 1 << 23          # the largest message that it reads, 8 MiB
    # the largest message that it reads past: 128 MiB. Wave 0 (9 December 2026): a page of 24,000 elements gave a
    # 62.6 MiB answer to Accessibility.getFullAXTree, and chrome-devtools-mcp 1.12.0 lived on after
    # CDP_MESSAGE_TOO_LARGE
    DRAIN = 1 << 27
    SKIP_LARGE = True

    def __init__(self, port, uid, timeout=10.0, tables=None, limit=None):
        self.port = port
        self.world_ids = {}
        self.broken = False
        self.timeout, self.limit, self.last, self.rest, self.events, self.kept, self.size = \
            timeout, limit, 0, b"", [], 0, 0
        if signin_listeners(port, tables) != {uid}:
            raise Refused(f"no browser of this agent alone listens on its port {port}: start its browser task first")
        end = self.end(timeout)
        try:
            path = urllib.parse.urlsplit(self.version(port, end)["webSocketDebuggerUrl"]).path
        except (KeyError, TypeError, ValueError, AttributeError, OSError) as e:
            raise Refused(f"the agent's browser gave no DevTools address ({type(e).__name__})") from None
        if not re.fullmatch(r"/devtools/browser/[A-Za-z0-9-]{1,64}", path):
            raise Refused("the agent's browser gave no DevTools address of Chrome's own form")
        self.browser = path.rsplit("/", 1)[1]
        try:
            self.sock = socket.create_connection(("127.0.0.1", port), timeout=max(0.1, end - time.monotonic()))
        except OSError as e:
            raise Refused(f"the agent's browser took no DevTools connection: {e}") from None
        try:
            key = base64.b64encode(os.urandom(16)).decode()
            self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                               ).encode())
            while b"\r\n\r\n" not in self.rest:
                part = self.recv(end)
                if not part or len(self.rest) > 65536:
                    raise Refused("the agent's browser ended the DevTools connection at its start")
                self.rest += part
            head, self.rest = self.rest.split(b"\r\n\r\n", 1)
            if b" 101 " not in head.split(b"\r\n", 1)[0]:
                raise Refused("the agent's browser refused the DevTools connection")
            if signin_peer(port, self.sock.getsockname()[1], tables) != {uid}:
                raise Refused(f"the far end of the connection to port {port} is not this agent's browser")
        except BaseException:
            self.close()
            raise

    def end(self, seconds):
        """When a read that may take `seconds` ends: never after the whole fill's limit."""
        end = time.monotonic() + seconds
        return end if self.limit is None else min(end, self.limit)

    @staticmethod
    def version(port, end, name="version"):
        """Chrome's /json/version, by HTTP on a socket of its own and before `end`, at most 64 KiB. /json/list gives its
        pages, the one in front first, at most 1 MiB."""
        most = 1 << (16 if name == "version" else 20)
        with socket.create_connection(("127.0.0.1", port), timeout=max(0.1, end - time.monotonic())) as sock:
            sock.sendall(f"GET /json/{name} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            said, length = b"", None
            while length is None or len(said.partition(b"\r\n\r\n")[2]) < length:
                left = end - time.monotonic()
                if left <= 0:
                    raise OSError("no answer in time")
                sock.settimeout(left)
                part = sock.recv(1 << 16)
                if not part:
                    break
                said += part
                if len(said) > most:
                    raise ValueError("an answer above its limit")
                head, cut, _ = said.partition(b"\r\n\r\n")
                found = re.search(rb"(?im)^content-length:[ \t]*([0-9]{1,7})[ \t]*\r?$", head) if cut else None
                length = int(found.group(1)) if found else length
        head, cut, body = said.partition(b"\r\n\r\n")
        if not cut or not re.match(rb"HTTP/1\.[01] 200 ", head):
            raise ValueError("no address")
        return json.loads(body[:length] if length is not None else body)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if getattr(self, "broken", False):
            return
        self.broken = True
        self.rest = b""
        with contextlib.suppress(OSError):
            self.sock.close()

    def recv(self, end):
        left = end - time.monotonic()
        if left <= 0:
            raise Refused("the sign-in ran out of its time in the agent's browser"
                          if self.limit is not None and time.monotonic() >= self.limit else
                          "the agent's browser did not answer in time")
        try:
            self.sock.settimeout(left)
            return self.sock.recv(1 << 16)
        except (TimeoutError, socket.timeout):
            raise Refused("the agent's browser did not answer in time") from None
        except OSError as e:
            self.close()
            raise Refused(f"the DevTools connection to the agent's browser failed: {e}") from None

    def send(self, message, opcode=0x1, end=None):
        if getattr(self, "broken", False):
            raise Refused("the agent's browser ended the DevTools connection")
        end = self.end(self.timeout) if end is None else end
        left = end - time.monotonic()
        if left <= 0:
            raise Refused("the sign-in ran out of its time in the agent's browser"
                          if self.limit is not None and time.monotonic() >= self.limit else
                          "the agent's browser did not answer in time")
        data = message if isinstance(message, (bytes, bytearray)) else json.dumps(message).encode()
        size, mask = len(data), os.urandom(4)
        length = bytes([0x80 | size]) if size < 126 else bytes([0x80 | 126]) + size.to_bytes(2, "big") \
            if size < 65536 else bytes([0x80 | 127]) + size.to_bytes(8, "big")
        try:
            self.sock.settimeout(left)
            self.sock.sendall(bytes([0x80 | opcode]) + length + mask +
                              websocket_mask(data, mask))
        except (TimeoutError, socket.timeout):
            self.close()
            raise Refused("the agent's browser did not answer in time") from None
        except OSError as e:
            self.close()
            raise Refused(f"the DevTools connection to the agent's browser failed: {e}") from None

    def take(self, n, end):
        if getattr(self, "broken", False):
            raise Refused("the agent's browser ended the DevTools connection")
        if len(self.rest) >= n:
            data, self.rest = self.rest[:n], self.rest[n:]
            return data
        data = bytearray(self.rest)
        self.rest = b""
        try:
            while len(data) < n:
                part = self.recv(end)
                if not part:
                    self.close()
                    raise Refused("the agent's browser ended the DevTools connection")
                data.extend(part)
        except BaseException:
            if data:
                data.clear()
                self.close()
            part = b""
            raise
        self.rest = bytes(data[n:])
        return bytes(memoryview(data)[:n])

    def skip(self, n, end, keep_tail=256):
        """The next `n` bytes of the connection, read and dropped as they come (at most 64 KiB at a time), returning
        only the last `keep_tail` bytes so tail metadata (e.g. a trailing "sessionId") can still be inspected."""
        if getattr(self, "broken", False):
            raise Refused("the agent's browser ended the DevTools connection")
        tail = b""

        def feed(chunk):
            nonlocal tail
            if keep_tail and chunk:
                tail = (tail + chunk[-keep_tail:])[-keep_tail:]

        if len(self.rest) >= n:
            chunk, self.rest = self.rest[:n], self.rest[n:]
            feed(chunk)
            return tail
        if self.rest:
            feed(self.rest)
            n -= len(self.rest)
            self.rest = b""
        try:
            while n > 0:
                part = self.recv(end)
                if not part:
                    raise Refused("the agent's browser ended the DevTools connection")
                take_len = min(n, len(part))
                feed(part[:take_len])
                if len(part) > n:
                    self.rest = bytes(part[n:])
                n -= take_len
        except BaseException:
            part = tail = b""
            self.close()
            raise
        return tail

    def message(self, end):
        """Chrome's next whole message; its first bytes before `end`, and a message that began is read whole within a
        call's own time, so that the connection never stops in the middle of one. A ping gets its pong. A message
        above MOST is read to its end and dropped, with no byte of it kept beyond its first 128 and last 256 bytes
        (its "id" and optional "sessionId": CdpTooLarge), so that the next message is read as before; one above DRAIN
        or any mid-frame/mid-message error closes the connection so a partial frame is never parsed as later frame
        headers."""
        if getattr(self, "broken", False):
            raise Refused("the agent's browser ended the DevTools connection")
        body, data, started, large, head, tail, total = bytearray(), b"", False, False, b"", b"", 0
        while True:
            try:
                first, second = self.take(2, end)
            except BaseException:
                if started or large:
                    body.clear()
                    body, data, head, tail = bytearray(), b"", b"", b""
                    self.close()
                raise
            try:
                fin = bool(first & 0x80)
                opcode = first & 0x0F
                size = second & 0x7F
                if (first & 0x70) or (second & 0x80) or opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA) or \
                        (opcode >= 0x8 and (not fin or size >= 126)):
                    self.close()
                    raise Refused("the agent's browser sent an invalid DevTools frame")
                if opcode < 0x8:
                    end = max(end, self.end(self.timeout))
                if size == 126:
                    size = int.from_bytes(self.take(2, end), "big")
                    if size < 126:
                        self.close()
                        raise Refused("the agent's browser sent an invalid DevTools frame")
                elif size == 127:
                    size = int.from_bytes(self.take(8, end), "big")
                    if size < 65536 or size >> 63:
                        self.close()
                        raise Refused("the agent's browser sent an invalid DevTools frame")
                if opcode == 0 and not (started or large):
                    self.close()
                    raise Refused("the agent's browser sent an unexpected DevTools frame")
                if 0 < opcode < 0x8 and (started or large):
                    self.close()
                    raise Refused("the agent's browser sent an unexpected DevTools frame")
                if opcode < 0x8 and (large or size + len(body) > self.MOST):
                    total = (total if large else len(body)) + size
                    if total > self.DRAIN:
                        body.clear()
                        body, data, head, tail = bytearray(), b"", b"", b""
                        self.close()        # the rest of it is never read: no later message of this connection
                        raise CdpTooLarge(over=True)
                    if not large:
                        large = True
                        head, tail = bytes(body[:128]), bytes(body[-256:])
                        body.clear()
                        body, data = bytearray(), b""
                    if len(head) < 128 and size > 0:
                        want = min(size, 128 - len(head))
                        part = self.take(want, end)
                        head += part
                        tail = (tail + part)[-256:]
                        part = b""
                        size -= want
                    if size > 0:
                        skipped_tail = self.skip(size, end)
                        tail = (tail + skipped_tail)[-256:]
                        skipped_tail = b""
                    if first & 0x80:
                        ident, sess = cdp_large_meta(head, tail)
                        head = tail = b""
                        raise CdpTooLarge(ident, session=sess)
                    continue
                data = self.take(size, end)
                if opcode == 0x8:
                    data = b""
                    self.close()
                    raise Refused("the agent's browser ended the DevTools connection")
                if opcode == 0x9:
                    self.send(data, 0xA)
                    data = b""
                elif opcode != 0xA:
                    started = True
                    body.extend(data)
                    data = b""
                    if first & 0x80:
                        self.size = len(body)
                        try:
                            return json.loads(body)
                        except ValueError:
                            self.close()
                            raise Refused("the agent's browser sent a DevTools message that is not JSON") from None
                else:
                    data = b""
            except CdpTooLarge as e:
                body.clear()
                body, data, head, tail = bytearray(), b"", b"", b""
                if e.over:
                    self.close()
                raise
            except BaseException:
                body.clear()
                body, data, head, tail = bytearray(), b"", b"", b""
                self.close()
                raise

    def track_context(self, event):
        if not isinstance(event, dict):
            return
        session, method = event.get("sessionId"), event.get("method")
        p = event.get("params") or {}
        if method == "Runtime.executionContextCreated":
            world = p.get("context") or {}
            if isinstance(world.get("uniqueId"), str) and len(self.world_ids) < 8192:
                self.world_ids[session, world["id"]] = world
        elif method == "Runtime.executionContextDestroyed":
            self.world_ids.pop((session, p.get("executionContextId")), None)
        elif method in ("Runtime.executionContextsCleared", "Target.detachedFromTarget"):
            if method == "Target.detachedFromTarget":
                session = p.get("sessionId")
            self.world_ids = {k: v for k, v in self.world_ids.items() if k[0] != session}

    def keep(self, event):
        """An event that signin_settle reads (a document request of a frame, a navigation, a load), with only the
        fields that it reads, while the kept events stay under SIGNIN_KEPT bytes on the connection; every other
        message goes."""
        params = event.get("params") if isinstance(event, dict) and isinstance(event.get("params"), dict) else {}
        self.track_context(event)
        size = max(self.size, SIGNIN_EVENT)
        if not isinstance(event, dict) or event.get("method") not in SIGNIN_EVENTS or \
                self.kept + size > SIGNIN_KEPT or \
                event["method"] == "Network.requestWillBeSent" and params.get("type") != "Document":
            return
        frame = params.get("frame") if isinstance(params.get("frame"), dict) else {}
        request = params.get("request") if isinstance(params.get("request"), dict) else {}
        text = lambda v: v[:8192] if isinstance(v, str) else None
        self.events.append({"method": event["method"], "sessionId": text(event.get("sessionId")),
                            "params": {"type": text(params.get("type")), "frameId": text(params.get("frameId")),
                                       "request": {"url": text(request.get("url"))},
                                       "frame": {"id": text(frame.get("id")), "url": text(frame.get("url")),
                                                 "parentId": text(frame.get("parentId"))}}})
        self.kept += size

    def call(self, method, params=None, session=None):
        """The result of one DevTools call; Refused for an error of Chrome's, and with nothing sent once the whole
        fill's time ran out."""
        if self.limit is not None and time.monotonic() >= self.limit:
            raise Refused("the sign-in ran out of its time in the agent's browser")
        self.last += 1
        end = self.end(self.timeout)
        self.send({"id": self.last, "method": method, "params": params or {},
                   **({"sessionId": session} if session else {})}, end=end)
        while True:
            try:
                answer = self.message(end)
            except CdpTooLarge as e:
                if e.ident == self.last and not e.over and e.session == (session or None):
                    e.matched = True        # this call's own answer: the call is refused, the connection goes on
                    raise
                if e.over or not self.SKIP_LARGE:
                    raise
                continue                    # an event that nobody here reads
            if isinstance(answer, dict) and answer.get("id") == self.last:
                if "error" in answer:
                    raise Refused(f"the agent's browser refused {method}: "
                                  f"{str((answer['error'] or {}).get('message'))[:200]}")
                result = answer.get("result")
                return result if isinstance(result, dict) else {}
            self.keep(answer)

    def wait(self, end):
        """The events that came since the last wait, and then each new one until `end`, as they come: an iterator."""
        end = end if self.limit is None else min(end, self.limit)
        while True:
            while self.events:
                event = self.events.pop(0)
                self.kept = 0 if not self.events else self.kept
                yield event
            try:
                if end - time.monotonic() <= 0:
                    return
                self.keep(self.message(end))
            except CdpTooLarge as e:
                if e.over or not self.SKIP_LARGE:
                    raise                   # an event above 8 MiB: none that signin_settle reads
            except Refused as e:
                if not getattr(self, "broken", False) and (
                        time.monotonic() >= end or "did not answer in time" in str(e)
                        or "ran out of its time" in str(e)):
                    return
                raise


class signin_free:
    """`with signin_free(conf):` the broker's lock is free while the agent's browser works (as a request's curl child
    runs with it free), so that every other agent's vault calls go on meanwhile."""

    def __init__(self, conf):
        self.lock = conf.get("_lock")

    def __enter__(self):
        if self.lock is not None:
            self.lock.release()

    def __exit__(self, *_):
        if self.lock is not None:
            self.lock.acquire()


def signin_origin(url):
    """The origin of a login's address as a page's location.origin says it: scheme://host[:port], with no default
    port."""
    parts = urllib.parse.urlsplit(url)
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    port = parts.port
    return f"{scheme}://{host}" + (f":{port}" if port and port != {"http": 80, "https": 443}.get(scheme) else "")


# The scripts' helpers are VaultBrowser.dom of the Mac's Fleet Vault, byte for byte (test_vault_signin holds it, and
# the Mac's VaultBrowserFlowTests run them in a stand-in page): each reaches the DOM only through the prototypes of its
# own world, which a page's markup cannot shadow by a name (<input name="action">, <img name="querySelector">). `read` a
# getter, `$` and `$$` a query, `form` the form of an HTML field (none for an `input` inside `<svg>`), `own` the first
# field of the form itself (through its elements, also one that form= ties to it), `away` a form's action off the
# page's origin, `post` a GET form and its buttons made to send by POST (a formaction to another origin goes), `send`
# the submit with the vault's own submitter, a GET submit that only the page could make held, and the secret wiped
# after it (at pagehide when the page sends it itself), `set` a value with the events that a framework listens to,
# `secret` a secret only into a field of a kind that takes one, with no pattern, min, max, step or dir, made readonly
# (no validity, so no `:valid` or `:user-valid` rule matches it) and with a fixed style, which it reads back from the
# computed style with a throwaway value in the field before it types (a shadow root's `::slotted` rule with
# `!important` beats an inline style: Fleet Vault 0.3.17, b9dfa593), and `wipe` the emptying of such a field, which
# takes readonly away again. `valid` reads each field's validity through the prototypes, so that `send` submits no
# form that checks its fields (no `novalidate`) while one of them is not valid: the browser would lay the page out
# and focus that field while the secret is in its own field. `closes` reads whether the nearest HTML dialog around a
# dialog form is open, the only case that sends (Fleet Vault 0.3.18, 12553a04). The gaps that the Mac's `dom`
# comment names as not closed hold here too: a `::slotted` rule whose condition comes true after the look, while the
# secret stays in the page (a handler of the page took the submit, or a dialog form), can still give a password's
# length or a code's digits.
SIGNIN_DOM = ("const D=Document.prototype,E=Element.prototype,F=HTMLFormElement.prototype,I=HTMLInputElement.prototyp"
              "e,N=Node.prototype,T=EventTarget.prototype,V=Event.prototype;const read=(P,n,o)=>Object.getOwnProperty"
              "Descriptor(P,n).get.call(o),$=(n,s)=>(n===document?D:E).querySelector.call(n,s),$$=s=>D.querySelectorA"
              "ll.call(document,s),form=e=>e instanceof HTMLInputElement?read(I,'form',e):null,own=(f,s)"
              "=>{const c=read(F,'elements',f);for(let i=0;i<c.length;i++)if(E.matches.call(c[i],s))return c[i];"
              "return null},away=f=>{try{return new URL(read(F,'action',f)).origin!==location.origin}catch("
              "x){return true}},post=f=>{const g=read(F,'method',f)==='get';if(g)E.setAttribute.call(f,"
              "'method','post');const c=$$('button,input');for(let i=0;i<c.length;i++){const b=c[i],P=b instanceof HT"
              "MLButtonElement?HTMLButtonElement.prototype:b instanceof HTMLInputElement?I:null;if(!P||read("
              "P,'form',b)!==f)continue;if(E.hasAttribute.call(b,'formmethod')&&read(P,'formMethod',b)==='get')"
              "E.setAttribute.call(b,'formmethod','post');if(E.hasAttribute.call(b,'formaction')){let o=null;"
              "try{o=new URL(read(P,'formAction',b)).origin}catch(x){}if(o!==location.origin)E.removeAttribute.call("
              "b,'formaction')}}return g},closes=f=>{for(let a=read(N,'parentElement',f);a;a=read(N,'parentElement',"
              "a))if(a instanceof HTMLDialogElement)return read(HTMLDialogElement.prototype,'open',a);return false}"
              ",valid=f=>{const c=read(F,'elements',f);for(let i=0;i<c.length;i++){const x=c[i],P=x instanceof HTMLIn"
              "putElement?I:x instanceof HTMLSelectElement?HTMLSelectElement.prototype:x instanceof HTMLTextAreaEleme"
              "nt?HTMLTextAreaElement.prototype:x instanceof HTMLButtonElement?HTMLButtonElement.prototype:null;"
              "if(P&&read(P,'willValidate',x)&&!read(ValidityState.prototype,'valid',read(P,'validity',"
              "x)))return false}return true},send=(f,e,get)=>{if(!read(F,'noValidate',f)&&!valid(f)){wipe("
              "e);return false}const open=closes(f);let b=null,ev=null,held=false;if(get){b=D.createElement.call("
              "document,'button');E.setAttribute.call(b,'type','submit');E.setAttribute.call(b,'formmethod',"
              "'post');E.setAttribute.call(b,'hidden','');N.appendChild.call(f,b)}const c=x=>{if(read(V,"
              "'target',x)===f)ev=x},h=x=>{if(read(V,'target',x)===f&&!read(V,'defaultPrevented',x)&&get)"
              "{V.preventDefault.call(x);held=true}};T.addEventListener.call(window,'submit',c,true);T.addEventListen"
              "er.call(window,'submit',h);try{F.requestSubmit.call(f,b)}catch(x){ev=null}finally{T.removeEventListene"
              "r.call(window,'submit',c,true);T.removeEventListener.call(window,'submit',h);if(b)E.remove.call("
              "b)}const took=!!ev&&read(V,'defaultPrevented',ev),dialog=read(F,'method',f)==='dialog',went=!!ev&&!hel"
              "d&&(took||!dialog||open),page=went&&(took||dialog);if(page)T.addEventListener.call(window,"
              "'pagehide',()=>wipe(e),{once:true});else wipe(e);return went},set=(e,v)=>{Object.getOwnPropertyDescrip"
              "tor(I,'value').set.call(e,v);const q=x=>{V.preventDefault.call(x);V.stopImmediatePropagation.call("
              "x)};T.addEventListener.call(window,'submit',q,true);try{T.dispatchEvent.call(e,new Event("
              "'input',{bubbles:true}));T.dispatchEvent.call(e,new Event('change',{bubbles:true}))}finally{"
              "T.removeEventListener.call(window,'submit',q,true)}},fits=e=>e instanceof HTMLInputElement&&['text',"
              "'tel','password','number'].includes(read(I,'type',e)),secret=(e,v)=>{if(!fits(e))return false;"
              "['pattern','min','max','step','dir'].forEach(n=>E.removeAttribute.call(e,n));E.setAttribute.call("
              "e,'readonly','');const s=read(HTMLElement.prototype,'style',e),C=CSSStyleDeclaration.prototype,"
              "u=Object.getOwnPropertyDescriptor(I,'value').set,w=[['field-sizing','fixed'],['-webkit-text-security',"
              "'disc'],['transition','none'],['animation','none']];w.forEach(([n,x])=>C.setProperty.call("
              "s,n,x,'important'));u.call(e,'1');const k=getComputedStyle(e),beaten=[['field-sizing','fixed'],"
              "['-webkit-text-security','disc'],['transition-property','none'],['animation-name','none']].some("
              "([n,x])=>{const y=C.getPropertyValue.call(k,n);return y!==''&&y!==x});u.call(e,'');if(beaten)"
              "{E.removeAttribute.call(e,'readonly');return false}set(e,v);return true},wipe=e=>{if(fits("
              "e)){set(e,'');E.removeAttribute.call(e,'readonly')}},seen=e=>e instanceof HTMLElement&&"
              "E.checkVisibility.call(e,{checkOpacity:true,checkVisibilityCSS:true})&&"
              "(r=>{const R=DOMRectReadOnly.prototype;return read(R,'width',r)>=2&&read(R,'height',r)>=2})(E.getBoundingClientRect.call(e))&&"
              "!E.matches.call(e,':disabled')&&!E.closest.call(e,'[aria-hidden=true i],[inert]'),"
              "first=s=>{const c=$$(s);for(let i=0;i<c.length;i++)if(c[i] instanceof HTMLInputElement&&seen(c[i]))return c[i];return null},"
              "newpw=f=>{const c=$$('input[type=password]');const r=[];for(let i=0;i<c.length;i++){const x=c[i];"
              "if(form(x)===f&&seen(x)&&/(^|\\s)new-password(\\s|$)/i.test(E.getAttribute.call(x,'autocomplete')||''))"
              "r.push(x)}return r},fillnew=(np,f,o,w)=>{for("
              "let i=0;i<np.length;i++){if(!secret(np[i],w)){for(let j=0;j<i;j++)wipe(np[j]);return 'bad-field'}}if((f"
              "&&away(f))||location.origin!==o){for(let i=0;i<np.length;i++)wipe(np[i]);return 'moved'}T.addEventListene"
              "r.call(window,'pagehide',()=>{for(let i=0;i<np.length;i++)wipe(np[i])},{once:true});return 'filled-passw"
              "ord-only'};")


def signin_fill(origin, login):
    """VaultBrowser.fillScript: the user name and the password into the form of the page's first visible password
    field (`first`, the `seen` test: a hidden password field gets neither the fill nor the submit), and its submit, only on the login's origin and only for a form whose answer goes to that origin. Where any password field
    of that form has autocomplete=new-password (sign-up / password creation), fills only those marked fields with
    secret(), leaves every other field (such as a name field before the password) untouched, registers a pagehide
    wipe, and never submits ('filled-password-only'). The user name otherwise goes into the first user field of that
    form itself (`own`). The origin and the action are read again just before the submit, because the page's own
    listeners of the input events run between."""
    return ("(()=>{" + SIGNIN_DOM + "if(location.origin!==%s)return 'wrong-origin';"
            "const p=first('input[type=password]');const f=p&&form(p);if(!f)return 'no-form';"
            "if(away(f))return 'wrong-action';const g=post(f),np=newpw(f);"
            "if(np.length)return fillnew(np,f,%s,%s);"
            "const u=own(f,'input[type=email],input[type=text],input:not([type])');"
            "if(u)set(u,%s);if(!secret(p,%s))return 'bad-field';"
            "if(away(f)||location.origin!==%s){wipe(p);return 'moved';}return send(f,p,g)?'filled':'not-sent';})()"
            % (json.dumps(origin), json.dumps(origin), json.dumps(login["password"]),
               json.dumps(login.get("username", "")), json.dumps(login["password"]), json.dumps(origin)))


def signin_check(origin):
    """VaultBrowser.checkScript: `form` while a password field is there, `otp` on a code page, `loading` before the
    page has its fields, `none` when the sign-in went through. A password or a code that is still in the page after
    its submit (a page that did not go) is wiped, so that no later click of the page sends it."""
    return ("(()=>{" + SIGNIN_DOM + "if(location.origin!==%s)return 'wrong-origin';"
            "const p=$(document,'input[type=password]'),k=$(document,%s);wipe(p);wipe(k);"
            "return p?'form':k?'otp':read(D,'readyState',document)==='loading'?'loading':'none';})()"
            % (json.dumps(origin), json.dumps(SIGNIN_OTP)))


def signin_code(origin, code):
    """VaultBrowser.otpScript: the authenticator code into the code field's form, and its submit, with the same checks
    as the fill."""
    return ("(()=>{" + SIGNIN_DOM + "if(location.origin!==%s)return 'wrong-origin';"
            "const e=$(document,%s);const f=e&&form(e);if(!f)return 'no-form';"
            "if(away(f))return 'wrong-action';const g=post(f);if(!secret(e,%s))return 'bad-field';"
            "if(away(f)||location.origin!==%s){wipe(e);return 'moved';}return send(f,e,g)?'filled':'not-sent';})()"
            % (json.dumps(origin), json.dumps(SIGNIN_OTP), json.dumps(code), json.dumps(origin)))


# A sign-in that is not confirmed: each password and code field of the page is emptied, with the events that a page's
# framework listens to, so that no field and no state of the page keeps what the vault typed for the agent's tools
SIGNIN_EMPTY = ("(()=>{" + SIGNIN_DOM + "$$(%s).forEach(x=>wipe(x));return 'emptied';})()"
                % json.dumps("input[type=password]," + SIGNIN_OTP))


def totp_now(seed, at=None):
    """An RFC 6238 authenticator code from a base32 seed or an otpauth:// URI (fleet.totp_code's rule)."""
    digits, period, algorithm = 6, 30, "sha1"
    if seed.startswith("otpauth://"):
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(seed).query))
        seed = params.get("secret", "")
        try:
            digits, period = int(params.get("digits", 6)), int(params.get("period", 30))
        except ValueError:
            raise Refused("the login's authenticator settings are not supported") from None
        algorithm = params.get("algorithm", "SHA1").lower()
    if algorithm not in ("sha1", "sha256", "sha512") or not 6 <= digits <= 8 or not 1 <= period <= 300:
        raise Refused("the login's authenticator settings are not supported")
    seed = re.sub(r"[\s=-]", "", seed).upper()
    try:
        key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    except ValueError:
        key = b""
    if not key:
        raise Refused("the login's authenticator seed is not base32")
    mac = hmac.new(key, struct.pack(">Q", int((time.time() if at is None else at) // period)),
                   getattr(hashlib, algorithm)).digest()
    offset = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def signin_run(cdp, session, script):
    """One script in the page's main frame, in a world of the vault's own: its answer, or None where the page went
    away under it. A stable world name reuses the isolated world until the document changes."""
    try:
        frame = (((cdp.call("Page.getFrameTree", session=session).get("frameTree") or {}).get("frame")) or {}).get("id")
        if not isinstance(frame, str) or not frame:
            return None
        name = getattr(cdp, "vault_world", None)
        if not name:
            name = cdp.vault_world = "fleet-vault-" + secrets.token_hex(12)
        world = cdp.call("Page.createIsolatedWorld", {"frameId": frame, "worldName": name}, session=session)
        context = world.get("executionContextId")
        if type(context) is not int or context <= 0:
            return None
        unique = world.get("executionContextUniqueId")
        if not unique:
            lookup = getattr(cdp, "world_ids", {})
            meta = lookup.get((session, context), {})
            if meta.get("name") == name and (meta.get("auxData") or {}).get("frameId") == frame:
                unique = meta.get("uniqueId")
            elif any(s == session for s, _ in lookup):
                return None  # The renderer moved before the new world's identity was confirmed.
        address = {"uniqueContextId": unique} if unique else {"contextId": context}
        said = cdp.call("Runtime.evaluate", {"expression": script, **address, "returnByValue": True}, session=session)
    except Refused:
        return None
    value = (said.get("result") or {}).get("value") if not said.get("exceptionDetails") else None
    return value if isinstance(value, str) else None


def signin_saw(seen, url):
    """The origin of a top-level page's address into `seen`: http and https only, at most SIGNIN_ORIGINS."""
    if isinstance(url, str) and url.split(":", 1)[0].lower() in ("http", "https") and len(seen) < SIGNIN_ORIGINS:
        try:
            seen.add(signin_origin(url))
        except ValueError:
            pass


def signin_settle(cdp, session, frame, origin, seen, step=SIGNIN_STEP, tick=SIGNIN_TICK, quiet=SIGNIN_QUIET,
                  first=SIGNIN_FIRST_LOOK, watch=None):
    """After a submit: the page's state by signin_check once the tab has been quiet for `quiet` seconds (no new
    top-level page, no document request of its main frame, no load, no same-page navigation of its main frame):
    `none`, `otp`, `wrong-origin` (a sign-in that ends on another site), or `form` on a page that loaded after a new
    top-level page (the site gave its form back). Else the last state when `step` runs out, or the whole fill's
    limit. It reads the tab's events as they come and looks at the page once each `tick`, but not before `first`
    seconds after the submit: each look wipes a password or a code that is still in the page (signin_check), and a
    page's own handler may still read its field until then, as the Mac's one look comes 3 s after the submit. Each
    top-level page that the tab goes to, each redirect on the way too, goes into `seen`: a single sign-on page that
    comes after the landing page also, while the tab is not quiet yet. `watch`, a dict, gets `navigated`: whether a
    new top-level page came after the submit (the form went), also one that has not loaded yet."""
    end, last, navigated, loaded = time.monotonic() + step, time.monotonic(), False, False
    look = time.monotonic() + first
    if getattr(cdp, "limit", None) is not None:
        end = min(end, cdp.limit)           # the whole fill's time: no look that would only meet the limit
    while True:
        for event in cdp.wait(min(end, time.monotonic() + tick)):
            params = event.get("params") if isinstance(event.get("params"), dict) else {}
            if event.get("sessionId") != session:
                continue
            method = event.get("method")
            if method == "Page.frameNavigated" and not (params.get("frame") or {}).get("parentId"):
                signin_saw(seen, (params.get("frame") or {}).get("url"))
                navigated, last = True, time.monotonic()
            elif method == "Network.requestWillBeSent" and params.get("type") == "Document" and \
                    params.get("frameId") == frame:
                signin_saw(seen, (params.get("request") or {}).get("url"))
                last = time.monotonic()
            elif method == "Page.loadEventFired":
                loaded, last = loaded or navigated, time.monotonic()
            elif method == "Page.navigatedWithinDocument" and params.get("frameId") == frame:
                last = time.monotonic()     # the main frame's own history; a widget's frame keeps nothing open
        if time.monotonic() < min(look, end):
            continue
        state = signin_run(cdp, session, signin_check(origin))
        settled = state in ("none", "otp", "wrong-origin") or state == "form" and loaded
        if settled and time.monotonic() - last >= quiet or time.monotonic() >= end:
            if watch is not None:
                watch["navigated"] = navigated
            return state


def signin_cookies(cdp):
    """Every cookie of the agent's browser, as Chrome lists them (S2: Storage.getCookies answers on the browser)."""
    cookies = cdp.call("Storage.getCookies").get("cookies")
    return [c for c in cookies if isinstance(c, dict)] if isinstance(cookies, list) else []


def signin_host(host):
    """A host that a clear can name (lifecycle.browser_clear_valid): not an IPv6 address, no dot at its end."""
    return isinstance(host, str) and bool(SIGNIN_HOST.fullmatch(host))


def signin_record(seen, before, after):
    """What the hub keeps for the clear at the end of the login's use (lifecycle.browser_clear_valid): the origins of
    the sign-in's top-level pages, and each cookie that the sign-in created on a domain of none of them (embedded
    content), by its name, its domain, its path and its partition; never a value. A cookie that was there before stays
    out, also with a new value: it is of another session of that site (plan 04, round 11). A domain of a top-level page
    loses all its cookies at the clear anyway. An entry that the rule would refuse stays out, so that the rest gets
    through: an IPv6 host, a host with a dot at its end, a cookie with no name."""
    key = lambda c: (c.get("name"), c.get("domain"), c.get("path"), json.dumps(c.get("partitionKey"), sort_keys=True))
    old = {key(c) for c in before}
    origins = sorted(o for o in seen if signin_host(urllib.parse.urlsplit(o).hostname or ""))
    hosts = {urllib.parse.urlsplit(o).hostname for o in origins}
    made = []
    for c in after:
        name, domain = c.get("name"), str(c.get("domain") or "").lower()
        path, part = c.get("path"), c.get("partitionKey")
        bare = domain.removeprefix(".")
        site = part.get("topLevelSite") if isinstance(part, dict) else None
        if key(c) in old or not (isinstance(name, str) and 0 < len(name) <= 4096) or not signin_host(bare) or \
                any(h == bare or h.endswith("." + bare) for h in hosts) or \
                not (path is None or isinstance(path, str) and path.startswith("/") and len(path) <= 4096) or \
                not (site is None or isinstance(site, str) and 0 < len(site) <= 4096):
            continue
        made.append(dict({"name": name, "domain": domain}, **({"path": path} if path is not None else {}),
                         **({"partitionKey": {"topLevelSite": site}} if site is not None else {})))
    return {"origins": origins[:SIGNIN_ORIGINS], "cookies": made[:SIGNIN_COOKIES]}


def cookie_digest(cookie):
    """A short hash of one cookie with its value, so that a record can tell a changed cookie and holds no value."""
    return hashlib.sha256(json.dumps([cookie.get(k) for k in ("name", "domain", "path", "partitionKey", "value")],
                                     sort_keys=True).encode()).hexdigest()[:32]


def signin_scopes(before, after):
    """The cookie domains that page scripts can read after a sign-in: each cookie with no HttpOnly that it created or
    changed (`before`: the cookie_digest of each cookie before it). A cookie of `Domain=example.com` set at
    login.example.com is in document.cookie at www.example.com, on any port and scheme, so its scope `.example.com`
    covers that domain and each host under it (origin_signed)."""
    scopes = set()
    for c in after:
        bare = str(c.get("domain") or "").lower().removeprefix(".")
        if c.get("httpOnly") is not True and cookie_digest(c) not in before and signin_host(bare):
            scopes.add("." + bare)
    return sorted(scopes)


def signin_page(cdp, login, code=None, keep=None, step=SIGNIN_STEP, tick=SIGNIN_TICK, quiet=SIGNIN_QUIET,
                first=SIGNIN_FIRST_LOOK):
    """**The fill in the agent's own Chrome**, as VaultBrowser.signIn fills in the owner's: requires exactly one tab of
    the login's origin (refuses when zero or more than one tab shows that origin before attaching or running any
    script). On a sign-up / password-creation form (`autocomplete=new-password`), fills only the marked new-password
    fields without submitting, keeps the origin/cookie record, does not wipe the fields, and returns
    `('password_only', False)`. Otherwise types the user name and password and submits; then, where the site asks for
    one and the login has a seed, the authenticator code (`code()` makes it now). Once it typed: a sign-in that is not
    confirmed, also one that an error ends, empties each password and code field of its page, and `keep` gets the
    record (signin_record) in each case. A tab whose fill stopped after it may have typed is emptied too. After a fill
    or a code that answered `not-sent` (a listener of the page can hide a submit that went) or nothing (the fill can
    still run in the page), the broker watches that tab as after a submit, so that a sign-in that went is taken and its
    record kept; a watch that ends on a code page or on another site, or after a new page came, shows that the form
    went, and ends as a fill that went. Returns (signed in or `'password_only'`, with a code)."""
    origin = signin_origin(login["url"])
    before = signin_cookies(cdp)
    tabs = [t for t in cdp.call("Target.getTargets").get("targetInfos") or []
            if isinstance(t, dict) and t.get("type") == "page" and str(t.get("url") or "").startswith(origin + "/")]
    if not tabs:
        raise Refused(f"no tab of the agent's browser shows {origin}: open the site's sign-in page there first, then "
                      f"ask again")
    if len(tabs) > 1:
        raise Refused(f"more than one tab of the agent's browser shows {origin}: close every extra tab on {origin}, "
                      f"leaving only the sign-in page, then ask again")
    session = frame = state = said = None
    seen, with_code, coded = {origin}, False, ""
    try:
        tab = tabs[0]
        session = cdp.call("Target.attachToTarget", {"targetId": tab.get("targetId"), "flatten": True}).get(
            "sessionId")
        cdp.call("Runtime.enable", session=session)
        cdp.call("Page.enable", session=session)
        cdp.call("Network.enable", session=session)
        frame = (((cdp.call("Page.getFrameTree", session=session).get("frameTree") or {}).get("frame")) or {}).get(
            "id")
        said = signin_run(cdp, session, signin_fill(origin, login))
        if said == "filled-password-only":
            state = "password_only"
            return "password_only", False
        if said not in ("filled", "not-sent", None):
            if said not in ("wrong-origin", "no-form", "wrong-action"):
                signin_run(cdp, session, SIGNIN_EMPTY)          # it may have typed before it stopped
            cdp.call("Target.detachFromTarget", {"sessionId": session})
            session = None
            if said == "bad-field":
                raise Refused(f"the sign-in form on {origin} has a password field that the vault types no secret "
                              f"into: the page's style takes back its size or its glyphs, or puts a transition or an "
                              f"animation on it")
            raise Refused(f"no tab on {origin} shows a sign-in form whose answer goes to {origin}")
        watch = {}
        state = signin_settle(cdp, session, frame, origin, seen, step, tick, quiet, first, watch)
        if state == "otp" and code is not None:
            coded = signin_run(cdp, session, signin_code(origin, code()))
            if coded == "bad-field":
                raise Refused(f"the code page on {origin} has a code field that the vault types no code into: it takes "
                              f"no code, or the page's style takes back its size or its glyphs, or puts a transition "
                              f"or an animation on it")
            if coded in ("filled", "not-sent", None):       # as at the fill: a code that can have gone is watched
                with_code = coded in ("filled", "not-sent")
                state = signin_settle(cdp, session, frame, origin, seen, step, tick, quiet, first)
        if state != "none" and state != "wrong-origin":    # on another site the form went: signin's own words
            if coded == "not-sent":
                raise Refused(f"the code form on {origin} sent nothing that the vault saw: it sends by GET in the "
                              f"page's address, a field of it is not valid, it is a dialog form with no HTML dialog "
                              f"around it or whose nearest one is not open, or a listener of the page stopped its "
                              f"submit or hid it from the vault, and then the code can have gone to {origin}")
            if coded is None:
                raise Refused(f"the code page on {origin} gave the vault no answer, and the page did not sign in after "
                              f"it")
            went = state == "otp" or watch.get("navigated")   # a code page, or a new page: the form went
            if coded == "" and said == "not-sent" and not went:
                raise Refused(f"the sign-in form on {origin} sent nothing that the vault saw: it sends by GET in the "
                              f"page's address, a field of it is not valid (required and empty, or refused by its type "
                              f"or pattern), it is a dialog form with no HTML dialog around it or whose nearest one "
                              f"is not open, or a listener of the page stopped its submit or hid it from the vault, "
                              f"and then the form can have gone to {origin}. "
                              f"The vault typed into no other tab: close this page and ask again to use another one")
            if coded == "" and said is None and not went:
                raise Refused(f"the sign-in form on {origin} gave the vault no answer, and the page did not sign in "
                              f"after it; the vault typed into no other tab")
    finally:
        if session is not None:
            if getattr(cdp, "limit", None) is not None:     # the clean-up has its own seconds, also after the limit
                cdp.limit = max(cdp.limit, time.monotonic() + SIGNIN_CLEANUP)
            if state not in ("none", "password_only"):
                signin_run(cdp, session, SIGNIN_EMPTY)
            if keep is not None:
                try:
                    after = signin_cookies(cdp)
                except Refused:
                    after = before                  # the cookies cannot be read now: the record keeps its origins
                # the hub's record (signin_record), and the cookie domains that the broker protects (signin_scopes)
                keep(dict(signin_record(seen, before, after),
                          scopes=signin_scopes({cookie_digest(c) for c in before}, after)))
            try:
                cdp.call("Target.detachFromTarget", {"sessionId": session})
            except Refused:
                pass
    return state == "none", with_code


# The raw browser ports are private. A connection to cdp.sock has one peer and one
# upstream connection. Commands are decoded and re-encoded at this boundary. In
# particular a Target.sendMessageToTarget wrapper can never hide a second command.
BROWSER_RUN = "/run/fleet-browser"
BROWSER_METHOD_BLOCKED = {"code": -32000, "message": "CDP_METHOD_BLOCKED"}


def browser_account(suffix):
    # ports.browser_account: keep the complete suffix within the 32-byte account limit.
    name = "fleet-browser-" + suffix
    return name if len(name) <= 32 else "fbr-" + suffix


def browser_pair(uid):
    user = caller_user(uid)
    suffix = user.removeprefix("fleet-")
    if uid == 0 or not user.startswith("fleet-") or not AGENT_NAME.fullmatch(suffix):
        raise Refused("this user has no dedicated browser")
    name = browser_account(suffix)
    try:
        agent, owner = pwd.getpwuid(uid), pwd.getpwnam(name)
        agents, browsers = grp.getgrnam("fleet-agents"), grp.getgrnam("fleet-browsers")
    except KeyError:
        raise Refused("the dedicated browser user is missing") from None

    def member(account, group):
        return account.pw_gid == group.gr_gid or account.pw_name in group.gr_mem

    if (owner.pw_uid in (0, uid, os.geteuid()) or not member(agent, agents) or member(agent, browsers) or
            not member(owner, browsers) or member(owner, agents) or owner.pw_dir != "/home/" + name or
            owner.pw_shell != "/usr/sbin/nologin"):
        raise Refused("the browser must have a separate, provisioned user")
    return user, owner.pw_uid


BROWSER_STATE_LOCK = threading.Lock()


def browser_records(conf, user, login=None, record=None):
    """Only sign-in writes these records. The hub's event identifies the login to
    revoke. The browser always clears the origins and cookies observed by the broker."""
    folder = os.path.join(os.path.dirname(conf["socket"]), "signed")
    agent = user.removeprefix("fleet-")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused("the signed-origin record needs a private runtime directory")
    marker = os.path.join(folder, agent)
    path = os.path.join(state_folder(conf), "signed-" + agent) if conf.get("store") else \
        os.path.join(folder, "." + agent + ".records")
    with BROWSER_STATE_LOCK:
        records = json.loads(read_private(path, "browser logins")) if os.path.lexists(path) else {}
        if not isinstance(records, dict):
            raise Refused("the broker's browser login record is invalid")
        if record is not None:
            kept = records.setdefault(login, {"origins": [], "cookies": []})
            kept["origins"] = sorted(set(kept["origins"]).union(record["origins"]))
            kept["cookies"].extend(c for c in record["cookies"] if c not in kept["cookies"])
            if record.get("scopes") or "scopes" in kept:
                kept["scopes"] = sorted(set(kept.get("scopes", [])).union(record.get("scopes", [])))
            keep_file(path, records, "browser logins")
        if record is not None or (records and not os.path.exists(marker)):
            # the mark: each signed origin, and each cookie domain `.example.com` of a sign-in (origin_signed)
            keep_file(marker, sorted({o for group in records.values() for key in ("origins", "scopes")
                                      for o in group.get(key, [])}), "signed origins")
        elif not records and not os.path.exists(marker):
            # Root removes both records when it removes the agent. A later account
            # with this name can start with an empty profile in this same broker.
            conf.get("_signed_origins", {}).pop(marker, None)
        return records


def browser_mark(conf, user):
    marker = os.path.join(os.path.dirname(conf["socket"]), "signed", user.removeprefix("fleet-"))
    with BROWSER_STATE_LOCK:
        cache = conf.setdefault("_signed_origins", {})
        try:
            info = os.stat(marker, follow_symlinks=False)
        except FileNotFoundError:
            if marker in cache:
                raise Refused("the signed-origin record is missing")
            return frozenset()
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        if marker not in cache or cache[marker][0] != stamp:
            cache[marker] = stamp, frozenset(json.loads(read_private(marker, "signed origins")))
        return cache[marker][1]


def origin_signed(origin, signed):
    """True where the mark (browser_mark) holds this origin, or a cookie domain `.example.com` that holds its host on
    any port and scheme (signin_scopes)."""
    if origin in signed:
        return True
    if not signed or not isinstance(origin, str):
        return False
    try:
        host = urllib.parse.urlsplit(origin).hostname or ""
    except ValueError:
        return False
    labels = host.split(".") if host else []
    return any("." + ".".join(labels[i:]) in signed for i in range(len(labels)))


def origins_signed(origins, signed):
    return any(origin_signed(origin, signed) for origin in origins)


def browser_frame_origins(tree):
    pending, origins = [tree], set()
    while pending:
        node = pending.pop()
        frame = node["frame"]
        for url in (frame.get("securityOrigin"), frame.get("url")):
            if browser_web_url(url) and url != "about:blank":
                origins.add(signin_origin(url))
        pending.extend(node.get("childFrames", []))
    return origins


def browser_scripts(conf, user, add=(), clear=()):
    """Keep the origins on which an agent has run its own code before a first credential fill or a take-over
    (`clear`: the origins whose documents and workers browser_prepare_login replaced since)."""
    directory = state_folder(conf) if conf.get("store") else os.path.join(os.path.dirname(conf["socket"]), "signed")
    path = os.path.join(directory, "scripted-" + user.removeprefix("fleet-"))
    with BROWSER_STATE_LOCK:
        cache = conf.setdefault("_scripted_sites", {})
        if path not in cache:
            cache[path] = frozenset(json.loads(read_private(path, "browser scripts"))) if os.path.exists(path) else frozenset()
        old = cache[path]
        sites = (old | set(add)) - set(clear)
        if len(sites) > 1024 or "*" in sites:
            sites = {"*"}  # Bound durable state. Refresh on each fill if the ledger filled.
        if sites != old:
            keep_file(path, sorted(sites), "browser scripts")
            cache[path] = frozenset(sites)
        return cache[path]


def browser_frame_hosts(infos, trees=None):
    """{each `iframe` target of `infos`: the page target that holds it, or None where no frame known here is its
    parent}. Chrome's site isolation runs a frame of another site in an `iframe` target of its own, which its page's
    Page.getFrameTree does not show. Its parentFrameId names a frame of its page or of another such target: a
    target's id is its own top frame's, and `trees` ({target: its Page.getFrameTree}) gives the frames inside."""
    kinds = {t.get("targetId"): t.get("type") for t in infos}
    owner = {target: target for target in kinds}
    for target, tree in (trees or {}).items():
        pending = [tree]
        while pending:
            node = pending.pop()
            owner[node["frame"].get("id")] = target
            pending.extend(node.get("childFrames", []))
    parents = {t.get("targetId"): t.get("parentFrameId") for t in infos if t.get("type") == "iframe"}
    hosts = {}
    for frame in parents:
        at, passed = frame, set()
        while kinds.get(at) == "iframe" and at not in passed:
            passed.add(at)
            at = owner.get(parents[at])
        hosts[frame] = at if kinds.get(at) == "page" else None
    return hosts


def browser_prepare_login(cdp, origins):
    """Replace each page that shows one of `origins` in any frame (each web page for "*"), and the service workers
    and cache storage of those origins, keeping the tabs and their addresses. A frame of another site shows in an
    `iframe` target of its own (browser_frame_hosts): its page is replaced, and each web page where no page is known
    to hold it. Returns the origins replaced."""
    # Code that ran before the grant could have installed a handler in an existing
    # document or service worker, or kept a window.open handle in a frame. Replace only
    # affected documents, keeping their tabs. This browser runs with the back/forward
    # document cache disabled.
    origins = set(origins)
    infos = [t for t in cdp.call("Target.getTargets")["targetInfos"] if t.get("type") in ("page", "iframe")]
    pages = [t["targetId"] for t in infos if t["type"] == "page"]
    sessions, trees, restore, replaced, attached = {}, {}, [], set(), set()
    end = min(cdp.limit or time.monotonic() + 15, time.monotonic() + 15)

    def detach(session):
        # A session that a failed detach leaves ends with this connection of the broker's own, which no agent client
        # reads: the clean-up goes on.
        attached.discard(session)
        with contextlib.suppress(Refused):
            cdp.call("Target.detachFromTarget", {"sessionId": session})

    try:
        try:
            for target in infos:
                tid = target["targetId"]
                try:
                    session = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
                    attached.add(session)
                    trees[tid] = cdp.call("Page.getFrameTree", session=session)["frameTree"]
                except Refused:
                    # A frame that went away meanwhile (an advertisement's turn) took its document with it.
                    if target["type"] == "page" or any(t.get("targetId") == tid for t in
                                                       cdp.call("Target.getTargets")["targetInfos"]):
                        raise
                    continue
                sessions[tid] = session
                if target["type"] == "iframe":
                    detach(session)
            hosts = browser_frame_hosts(infos, trees)
            hits = {page: set() for page in pages}
            for target, tree in trees.items():
                shown = browser_frame_origins(tree)
                hit = shown if "*" in origins else shown & origins
                host = hosts.get(target, target)
                for page in [host] if host else [p for p in pages if browser_web_url(trees[p]["frame"].get("url"))]:
                    hits[page] |= hit
            for page in pages:
                session, url = sessions[page], trees[page]["frame"].get("url")
                if not hits[page]:
                    detach(session)
                    continue
                if not browser_web_url(url):
                    raise Refused("the login page has an unexpected address")
                restore.append((session, url))
                replaced |= hits[page]
                cdp.call("Runtime.enable", session=session)
                cdp.call("Page.navigate", {"url": "about:blank"}, session)
                while cdp.call("Page.getFrameTree", session=session)["frameTree"]["frame"]["url"] != "about:blank":
                    if time.monotonic() >= end:
                        raise Refused("the previous login document is still open")
                    time.sleep(0.05)
            for origin in sorted(replaced):
                cdp.call("Storage.clearDataForOrigin", {"origin": origin,
                                                        "storageTypes": "service_workers,cache_storage"}, restore[0][0])
        finally:
            navigation, failed = [], False
            for session, url in restore:
                try:
                    reply = cdp.call("Page.navigate", {"url": url}, session)
                    if reply.get("errorText") or not reply.get("loaderId"):
                        failed = True
                    else:
                        navigation.append((session, reply["loaderId"]))
                except Refused:
                    failed = True
            if failed:
                raise Refused("the login page could not be opened again")
        for session, loader in navigation:
            while True:
                frame = cdp.call("Page.getFrameTree", session=session)["frameTree"]["frame"]
                if frame.get("loaderId") == loader and signin_run(cdp, session, "document.readyState") in (
                        "interactive", "complete"):
                    break
                if time.monotonic() >= end:
                    raise Refused("the new login page did not finish loading")
                time.sleep(0.05)
            detach(session)
    finally:
        # No session of the broker's stays on a tab or a frame after a fault: a frame that went away took its own.
        for session in sorted(attached):
            with contextlib.suppress(Refused):
                cdp.call("Target.detachFromTarget", {"sessionId": session})
    return replaced


def browser_revoke(conf, user, cdp, request):
    if not isinstance(request, dict):
        raise Refused("the login clear is invalid")
    records = browser_records(conf, user)
    if "login" in request:
        ref = request["login"]
        if not isinstance(ref, str):
            raise Refused("the login clear is invalid")
        selected = [records[ref]] if ref in records else []
    else:
        # A queued event from an older hub has no login ID. It can select a locally
        # recorded login, but cannot supply an origin or cookie to the privileged CDP call.
        origins = request.get("origins")
        if not isinstance(origins, list) or not all(isinstance(o, str) for o in origins):
            raise Refused("the login clear needs origins")
        selected = [record for record in records.values() if set(origins).intersection(record["origins"])]
    for record in selected:
        browser_clear(cdp, record)
    # A caller can request a clear directly. It cannot remove a mark or make a
    # previously protected origin scriptable by claiming that its grant ended.


def browser_clear(cdp, clear):
    """Clear only data in this caller's protected profile. The reply never contains a cookie.
    Even after a clear, proxy clients cannot run code in the profile that held the login."""
    if not isinstance(clear, dict):
        raise Refused("the login clear needs origins")
    origins, named = clear.get("origins"), clear.get("cookies", [])
    if not isinstance(origins, list) or not origins or not isinstance(named, list) or not all(isinstance(c, dict) for c in named):
        raise Refused("the login clear is invalid")
    hosts = set()
    for origin in origins:
        if not isinstance(origin, str) or not origin.startswith(("https://", "http://")) or signin_origin(origin) != origin:
            raise Refused("the login clear names an invalid origin")
        hosts.add(urllib.parse.urlsplit(origin).hostname)
    cookies = signin_cookies(cdp)
    bases = {min((c["domain"].lstrip(".") for c in cookies if host == c["domain"].lstrip(".") or
                  c["domain"].startswith(".") and host.endswith(c["domain"])), key=len, default=host) for host in hosts}

    def within(host):
        return host and any(host == b or host.endswith("." + b) for b in bases)

    def matches(cookie):
        return within(cookie["domain"].lstrip(".")) or any(
            cookie.get("name") == item.get("name") and cookie.get("domain") == item.get("domain") and
            ("path" not in item or cookie.get("path") == item["path"]) and
            (cookie.get("partitionKey") or {}).get("topLevelSite") ==
            (item.get("partitionKey") or {}).get("topLevelSite") for item in named)

    def cookie_id(c):
        return (c.get("name"), c.get("domain"), c.get("path"), json.dumps(c.get("partitionKey"), sort_keys=True),
                c.get("value"))

    def pages():
        return {t["targetId"]: t.get("url") or "" for t in cdp.call("Target.getTargets").get("targetInfos", [])
                if isinstance(t, dict) and t.get("type") == "page" and isinstance(t.get("targetId"), str)}

    own = cdp.call("Target.createTarget", {"url": "about:blank", "background": True})["targetId"]
    closed = set()
    try:
        session = cdp.call("Target.attachToTarget", {"targetId": own, "flatten": True})["sessionId"]
        for target, url in pages().items():
            if target != own and within(urllib.parse.urlsplit(url).hostname):
                closed.add(target)
                try:
                    cdp.call("Target.closeTarget", {"targetId": target})
                except Refused:
                    if target in pages():
                        raise
        close_end = min(cdp.limit or time.monotonic() + 5, time.monotonic() + 5)
        while closed.intersection(pages()):
            if time.monotonic() >= close_end:
                raise Refused("a page of the ended login is still open")
            time.sleep(0.1)
        doomed = [c for c in signin_cookies(cdp) if matches(c)]
        for cookie in doomed:
            cdp.call("Network.deleteCookies", {k: cookie[k] for k in ("name", "domain", "path", "partitionKey")
                                                if k in cookie}, session)
        for origin in origins:
            cdp.call("Storage.clearDataForOrigin", {"origin": origin, "storageTypes": "all"}, session)
        stale = len(set(map(cookie_id, doomed)).intersection(map(cookie_id, signin_cookies(cdp))))
        if stale:
            raise Refused(f"{stale} cookie(s) of the ended login are still present")
    finally:
        if set(pages()) - closed - {own}:
            cdp.call("Target.closeTarget", {"targetId": own})


def browser_command(channel, msg, guard=contextlib.nullcontext):
    """The reply to one command of an agent's CDP client (BrowserChannel.command, under `guard`). An answer of Chrome's
    above 8 MiB to that command was read past (SigninCdp.message) and gives CDP_MESSAGE_TOO_LARGE, with the command's
    own id and session, so that the client goes on (Wave 0: chrome-devtools-mcp 1.12.0 does); any other refusal
    CDP_COMMAND_FAILED, whose words name nothing of the page. A message of that size that answers no command, or one
    above 128 MiB, is raised: its connection ends."""
    try:
        with guard():
            return channel.command(msg)
    except CdpTooLarge as e:
        if not e.matched:
            raise
        error = {"code": -32000, "message": "CDP_MESSAGE_TOO_LARGE"}
    except Refused:
        if getattr(getattr(channel, "up", None), "broken", False):
            raise
        # An upstream diagnostic can include a URL, script or a file name.
        error = {"code": -32000, "message": "CDP_COMMAND_FAILED"}
    finally:
        up = getattr(channel, "up", None)
        if getattr(up, "_last_too_large", None) is not None:
            up._last_too_large = None
    reply = {"id": msg["id"], "error": error}
    if "sessionId" in msg:
        reply["sessionId"] = msg["sessionId"]
    return reply


def websocket_mask(data, mask):
    # Work in bounded words in C. Full chunks start at the same four-byte mask offset.
    size = 16384
    word = mask * ((min(len(data), size) + 3) // 4)
    full = int.from_bytes(word, "little")
    out = bytearray(len(data))
    for pos in range(0, len(data), size):
        part = memoryview(data)[pos:pos + size]
        key = full if len(part) == size else int.from_bytes(word[:len(part)], "little")
        out[pos:pos + len(part)] = (int.from_bytes(part, "little") ^ key).to_bytes(len(part), "little")
    return out


class BrowserClient(SigninCdp):
    """WebSocket server side. Accept bounded, masked text frames and handle control frames between fragments."""
    def __init__(self, sock):
        self.sock, self.rest, self.limit, self.broken = sock, b"", None, False

    def send(self, message, opcode=1):
        data = message if isinstance(message, (bytes, bytearray)) else json.dumps(message).encode()
        size = len(data)
        length = bytes([size]) if size < 126 else b"\x7e" + struct.pack(">H", size) if size < 65536 else \
            b"\x7f" + struct.pack(">Q", size)
        self.sock.sendall(bytes([0x80 | opcode]) + length + data)

    def message(self, end):
        body, started = bytearray(), False
        while True:
            first, second = self.take(2, end)
            op, size = first & 15, second & 127
            if first & 0x70 or not second & 128 or op not in (0, 1, 8, 9, 10) or op >= 8 and (
                    not first & 128 or size >= 126):
                raise Refused("invalid WebSocket frame")
            if size >= 126:
                size = int.from_bytes(self.take(2 if size == 126 else 8, end), "big")
            if len(body) + size > self.MOST:
                raise Refused("the CDP message is too large")
            mask = self.take(4, end)
            data = websocket_mask(self.take(size, end), mask)
            if op == 8:
                raise Refused("the CDP connection ended")
            if op == 9:
                self.send(data, 10)
            if op in (9, 10) and not started:
                # The MCP client can send a heartbeat while idle. Resume polling
                # both sockets once it has its pong.
                return None
            if op < 8:
                if (op == 0) != started:
                    raise Refused("invalid WebSocket continuation")
                body.extend(data)
                started = True
                if first & 128:
                    return json.loads(body.decode("utf-8"))


class BrowserUpstream(SigninCdp):
    """Retain events during a request so a CDP client also receives unsolicited events. An event above MOST ends the
    command that waits (SKIP_LARGE): the client is never left without an event that it may wait for."""
    SKIP_LARGE = False

    def call(self, method, params=None, session=None):
        self._last_too_large = None
        self.limit = time.monotonic() + self.timeout
        try:
            return super().call(method, params, session)
        except CdpTooLarge as e:
            # Keep a fresh unraised copy from the fields alone (no traceback, frames, or __context__).
            copy = CdpTooLarge(e.ident, over=e.over, session=e.session)
            copy.matched = e.matched
            self._last_too_large = copy
            raise
        finally:
            self.limit = None

    def message(self, end):
        # A partial event or a stream of tiny frames has the same deadline as a
        # whole message, even when the channel has no command waiting.
        limit = self.limit
        self.limit = min(end, limit) if limit is not None else end
        try:
            return super().message(end)
        finally:
            self.limit = limit

    def keep(self, event):
        self.track_context(event)
        self.kept += max(1024, self.size)
        if self.kept > self.MOST:
            raise Refused("too many pending browser events")
        self.events.append(event)


# chrome-devtools-mcp 1.12.0 (Puppeteer 25.16). Match complete function bodies, including
# the nested selector functions used by wait_for. The digest selects a fixed operation.
# No client function, sourceURL, context ID, or option is copied into a script.
LOCATOR_WAIT = object()
LOCATOR_OPERATIONS = {
    "80cac546cf33f74d929f2386b2af1fbaabbea015e3419ed5005ee3039f83f707": "view_pixels",
    "e097474efe343c5b29fbdc031004a9bcebbb3d6859530e1c8e0f331173e6d920": "page_pixels",
    "591975f5c5b2945e69efd38b5bcda97c0bded74dcdf183be63bb173c171b758d": "pixel_offset",
    "27157b457a102e2236c2cebeb97cd2e88a21e081d20d09cab2059fed14a550c9": "svg_root",
    "5590db5480854c4c64796aec8a85e7f25c7cf64c414c4f6c079478b18c478be7": "full_dimensions",
    "336135320b374fb0922608e066d63eb44ffcead4112e00df6a7ef1ffb0030bdf": "cast_size",
    "efcd4445fe111d7df7babe55e1e675931453753c703862621954c902c52b4747": "visual_offset",
    "90a2bf7d1b6ce3f531b8f517f99aaf509abc409d82f2e9f77803e11f6050319c": "parent_offset",
    "3800baea2e46b752534fdaf62e476e19a7598c3464575a06026fea5d5b83bfb6": "box",
    "120c0d41122b1709fbe6bdb06dc993ba774fed9995d10d08af9eaecd5770a325": "aria_query",
    "8ba1afb5c654b716f61bf033b1ba5d4d276348b857d606419a9376fe71d97ce9": "bind",
    "b99a114ade2ea84a7ef84eaf14c408a8e8cdb51906e7cf6156ac486d5b0281df": "clear_files",
    "8f2ade2b0a5d8ff6bdbb94a5dbfa9efa5850b37e166e3f1e4f6845ef5fc044d3": "connected",
    "a7787419e242420f35f7666f62b1014f62aed281718a49880721681dd438c0c2": "element",
    "0fd275b76aa6bfc8f29c075f41aa57f8c603132dda989a9995ffd370c416ae93": "enabled_query",
    "3e6c333a7e7ee754e5ffec413ad4d5b55d5bb41e9e0f259fa0024e6c63cd0d7c": "fill_direct",
    "eee9c1e5675e877a5bf13dbc6a599924c5cd0037a3861b7cd07f0dbbc07c9925": "find_query",
    "37b0ef838130d6cc8f00d0e4c9f6fa28052ef9f7ec00e8e521caeb03be47c2c6": "focus",
    "e5a091ad297e0210ba2124a16069bd292550b3ec4c80bd71c758adad4107f8ac": "input_kind",
    "ee634f0233822623af9501e7ee4eece3a5539b9afc997fb10a1a82ec9d483c7f": "intersects",
    "1d201f97f84dbd3c1ed49f279fdc6643fb565de9c3e09a3147e6889bc5ecb756": "json_node",
    "4d7aa51868f15e84c104b5fcbecfdf55e151143b9c7d9ccfbd9e3cc49857d554": "multiple",
    "14365ea1f4eae263b6d0fb102f0eba806944a07e249e70c6b64f85941d51b3e8": "mutation",
    "43916a2281a7b89f9a3079d8593669d744365ed5e8dbd1e7140ed083fdb7de7b": "observe",
    "324532e06670106c2a433f6e5c611f9ac4bf9b0b79d2422325b98ebb5199eb63": "option_value",
    "c2d57e932897b0e40bacdea0d29096a8904fdeb036b0551150a3a34ebdb99f37": "raf",
    "73431afa75138751d30413759880ff71f896c542f19d40b0fffaddd58c37a380": "rects",
    "5c4b2b2ecfe46276450fd1766df87a1daa611b3cf892786391ee85816c182787": "replace",
    "eacb4b0ddd935ef55db58d0bb00627087c33673e8aaeca0f9759d28d366e6b6d": "result",
    "97d5d9157f0b0cfd27c5ddec4577e56ed978e5242d87ea09c71baa7ba397b984": "select",
    "57c603fee3f61564956ebebe629fdc5c2babefd1eab0528f4a8e450d420ad336": "settled",
    "925ea08552067f6ec4627b64f0214f77f3c0316804873ffb10830ad971000260": "stable_rects",
    "0475b1390511d74d4a2337c355fa743a9f349db5363e96b64d9049d98569119b": "start",
    "3acfeb709dcd56491af51de518e8accafe1e3bf85f2801a110995120ad54306f": "stop",
    "2c8743b54d70539a636d7f6511108be55a7f6b293ab105ffa1ced5bc57ce276d": "svg",
    "c946e6e21d15dc6e7557e0e177a5438a9604ca581cb7c9c635b116f8d8b7f85d": "text_query",
    "7839ddc772156d760ac73810ecef222bc44cb5a741512c9f27e3744d9ea93c9c": "toggle",
    "dcaa1799f6a2ec54324ea6cc5c5e789084fdb8b570b90b65073baf96c628c68b": "toggle_state",
    "3fd8621d8166626a6ecd2e83ec078451801f9edc0f22c5028b3bf2e058fdb0d1": "utility",
    "d60d8f509ff0294d948233a57f146eb0da236a06614f17ca70e452b7059380f5": "viewport",
    "4db52556c0ef86f32e87817d700d09a5039e38108c5a11919da257a987a60a49": "visible",
}


def locator_operation(source):
    if not isinstance(source, str) or len(source) > 32768:
        return None
    source = re.sub(r"\n//# sourceURL=pptr:[^\r\n]*\Z", "", source.strip()).strip()
    return LOCATOR_OPERATIONS.get(hashlib.sha256(source.encode()).hexdigest())


# These fixed operations run only on a DOM node resolved in the broker's own isolated world.
# Read native DOM properties there. Never return the current contents of an input to a caller.
LOCATOR_NODE = {
    "element": "return this.nodeType===3 ? this.parentElement : this",
    "toggle": "return (this instanceof HTMLInputElement && ['checkbox','radio'].includes(this.type))"
              " || ['checkbox','radio','switch'].includes(Element.prototype.getAttribute.call(this,'role'))",
    "toggle_state": "const a=Element.prototype.getAttribute.call(this,'aria-checked');"
                    "return this instanceof HTMLInputElement ? (this.indeterminate?'mixed':this.checked)"
                    " : a==='mixed'?'mixed':a==='true'",
    "connected": "if(!this.isConnected || this.nodeType!==1) return 'Node is detached from document'",
    "svg": "return this instanceof SVGElement",
    "multiple": "return this instanceof HTMLInputElement && this.type==='file' && this.multiple",
    "box": "if(!(this instanceof Element) || !Element.prototype.getClientRects.call(this).length)return null;"
           "const {x,y,width,height}=Element.prototype.getBoundingClientRect.call(this);return {x,y,width,height}",
    "parent_offset": "if(!(this instanceof Element) || !Element.prototype.getClientRects.call(this).length)return null;"
                     "const r=Element.prototype.getBoundingClientRect.call(this),s=getComputedStyle(this);"
                     "return {left:r.left+parseInt(s.paddingLeft)+parseInt(s.borderLeftWidth),"
                     "top:r.top+parseInt(s.paddingTop)+parseInt(s.borderTopWidth)}",
    "svg_root": "return this instanceof SVGSVGElement?this:this.ownerSVGElement",
    "enabled": "return !Element.prototype.matches.call(this,':disabled')",
    "visible": "const r=Element.prototype.getBoundingClientRect.call(this);"
               "return (r.width>0 && r.height>0 && !['hidden','collapse'].includes(getComputedStyle(this).visibility))===v",
    "intersects": "const r=Element.prototype.getBoundingClientRect.call(this);"
                  "if(v===1)return r.width>0 && r.height>0 && r.left>=0 && r.top>=0 && r.right<=innerWidth && r.bottom<=innerHeight;"
                  "return r.width>0 && r.height>0 && r.right>0 && r.bottom>0 && r.left<innerWidth && r.top<innerHeight",
    "rects": "return Array.from(Element.prototype.getClientRects.call(this),({x,y,width,height})=>({x,y,width,height}))",
    "stable_rects": "const rect=()=>{const {x,y,width,height}=Element.prototype.getBoundingClientRect.call(this);"
                    "return {x,y,width,height}};const before=rect();"
                    "return new Promise(done=>setTimeout(()=>done([before,rect()]),32))",
    "input_kind": """
        if(this instanceof HTMLSelectElement)return 'select';
        if(this instanceof HTMLTextAreaElement)return this.readOnly?'unknown':'typeable-input';
        if(this instanceof HTMLInputElement){
            if(['checkbox','radio'].includes(this.type))return 'checkable-input';
            if(this.readOnly || this.type==='file')return 'unknown';
            return ['text','url','tel','search','password','number','email'].includes(this.type)?'typeable-input':'other-input'
        }
        if(['checkbox','radio','switch'].includes(Element.prototype.getAttribute.call(this,'role')))return 'checkable-input';
        return this instanceof HTMLElement && this.isContentEditable?'contenteditable':'unknown'""",
    "option_value": "if(this instanceof HTMLOptionElement)return this.value",
    "select": """
        if(!(this instanceof HTMLSelectElement))throw Error();
        const chosen=[];for(const opt of this.options){const yes=v.includes(opt.value) && (this.multiple||!chosen.length);
            opt.selected=yes;if(yes)chosen.push(opt.value)}
        EventTarget.prototype.dispatchEvent.call(this,new Event('input',{bubbles:true}));
        EventTarget.prototype.dispatchEvent.call(this,new Event('change',{bubbles:true}));return chosen""",
    "clear_files": """
        if(!(this instanceof HTMLInputElement) || this.type!=='file')throw Error();
        this.value=''; EventTarget.prototype.dispatchEvent.call(this,new Event('input',{bubbles:true}));
        EventTarget.prototype.dispatchEvent.call(this,new Event('change',{bubbles:true}))""",
}
LOCATOR_PAGE = {
    "pixel_offset": "return {x:scrollX,y:scrollY,devicePixelRatio}",
    "page_pixels": "return {width:Math.max(document.documentElement.scrollWidth,document.body?.scrollWidth||0),"
                   "height:Math.max(document.documentElement.scrollHeight,document.body?.scrollHeight||0),devicePixelRatio}",
    "view_pixels": "return {x:scrollX,y:scrollY,width:innerWidth,height:innerHeight,devicePixelRatio}",
    "visual_offset": "return [visualViewport.pageLeft,visualViewport.pageTop]",
    "full_dimensions": "return {width:document.documentElement.scrollWidth,height:document.documentElement.scrollHeight}",
    "cast_size": "return [Math.round(visualViewport.width*devicePixelRatio),Math.round(visualViewport.height*devicePixelRatio),devicePixelRatio]",
}
LOCATOR_SET_TEXT = """
    if(this instanceof HTMLInputElement || this instanceof HTMLTextAreaElement){
        if(this.readOnly || this.disabled || (this instanceof HTMLInputElement && this.type==='file')) throw Error();
        this.value=v
    } else if(this instanceof HTMLElement && this.isContentEditable) this.textContent=v;
    else throw Error();
    """


# Playwright 1.61 locator operations. Validate each nested call and reconstruct
# each result in the protocol's expected form. Browser JavaScript comes from
# the broker, including when a client reuses a known Playwright wrapper.
PW_OPERATIONS = {
    "9481118999553140bb29c500b352ef77504700f3b3899451b647f68439f38f44": "screenshot_prepare",
    "beef2b6d7896068e3ccffa208d0311d1a1ca2f43ae12aeec8d6e335957839e81": "query",
    "93825e5dd91410f8121b77355dca5e03119541cf7df9fb8d3084ebd1585141a0": "wait_query",
    "656bc65e65eb5f5d1b88eaf57fa2880a9068652ca0e62a68757b07a6dd0db799": "fill",
    "c7f708046f13d8abee20ac59feed058dd41c987b73fc4c6f27aa40d6c48f85d2": "states",
    "4029e8c7ff767ef93a9e82b83e55f007929e5c8ece48f220db6f88c94c384ca5": "viewport_wait",
    "6853be72f0e1a5eb5512aebe8549f7efd3342fb57e51395edf5140f427241065": "preview",
    "18199ce648296f6f8b1f795b33a75df910dc52a304db1b718a4551ff9d442ecd": "matched",
    "fc7979cb4b448adcdbfe2b2c5e67625006952f62dd51601b5dbb1de8a2fae297": "wait_matched",
    "bdd01e4db0ddc472370cd30a4db6baf4d4ae12dabad1059b4c57d88a4be29139": "element",
    "21cd1553bc5e27302d5681ac59b191dd00541c07e77d076a98e312b43fbdf580": "viewport",
    "79e936ac8f630aa519d628d5f18761cd4105a3e9ab3803dac166c5ebc1ff149d": "intercept",
    "8028c72dcb507bf6b4c9bfef4eb9e2daf2a6af0759ee731970646e8a9126681f": "stop",
    "3f85a97b5a0c3c734908f4e84a1d80d348a63deb166b4bc8dc81ffd782bab2a0": "await_viewport",
    "6d7ae019d615dc2bee34c1d35a5b4be2e1ca76ab5d03bbafd1f21a90880147e1": "screenshot_fonts",
    "ef0ac4fbea3b27be0737a24cdae9d426ce9ad6e006b2bb3bf094e1c3d212459a": "screenshot_restore",
    "06d9f0fd38c600b4a89525db7cc290c7cfec0dc4a825a8630b61f88c85ac8315": "viewport_json",
    "3fc2ec24a4359c88a30f650d4daf23c0554eda935fb19bf1fe81f687f65d8dcd": "pw_utility",
    "219b161932480469c7ebe3baf2d66a8101276625916b6a60ad4e57f4858eb6cc": "pw_injected",
    "77234fd3e290da3221d0e42a4eb155297de7064b613df42f0cf73f1895dc2224": "pw_injected",
    "2c197c7b3202c5dd44b5913b772cfb7bb8fe0ffba79fdf71945ababd1b3a9b1d": "pw_injected",
    "a4554e41304be444cef74b95d62db32fdb916f5750d3a372f175bed02585864b": "pw_injected",
}
PW_UTILITY_CALL = "(utilityScript, ...args) => utilityScript.evaluate(...args)"


def pw_value(data, handles, depth=0):
    """Decode bounded Playwright locator data. A handle must come from this CDP session."""
    if depth > 12:
        raise ValueError()
    if type(data) in (str, bool, int, float):
        if isinstance(data, str) and len(data) > 65536:
            raise ValueError()
        return data
    if not isinstance(data, dict):
        raise ValueError()
    if data == {"v": "undefined"} or data == {"v": "null"}:
        return None
    if set(data) == {"h"} and type(data["h"]) is int and 0 <= data["h"] < len(handles):
        return handles[data["h"]]
    if set(data) == {"id", "a"} and isinstance(data["a"], list) and len(data["a"]) <= 64:
        return [pw_value(v, handles, depth + 1) for v in data["a"]]
    if set(data) == {"id", "o"} and isinstance(data["o"], list) and len(data["o"]) <= 32:
        out = {}
        for pair in data["o"]:
            if not isinstance(pair, dict) or set(pair) != {"k", "v"} or not isinstance(pair["k"], str):
                raise ValueError()
            if pair["k"] in out or pair["k"] in ("__proto__", "prototype", "constructor"):
                raise ValueError()
            out[pair["k"]] = pw_value(pair["v"], handles, depth + 1)
        return out
    raise ValueError()


def pw_result(value):
    if isinstance(value, dict):
        value = {"o": [{"k": k, "v": v} for k, v in value.items()], "id": 1}
    if value is None:
        return {"result": {"type": "undefined"}}
    kind = {str: "string", bool: "boolean", int: "number", float: "number", dict: "object"}[type(value)]
    return {"result": {"type": kind, "value": value}}


def pw_digest(source):
    if isinstance(source, str) and len(source) <= 2 << 20:
        try:
            return PW_OPERATIONS.get(hashlib.sha256(source.encode()).hexdigest())
        except UnicodeEncodeError:
            return None


def pw_find(loc, session, frame, opts):
    """Resolve the public accessibility role/name or text from a simple Playwright locator."""
    info = opts["info"]
    selector, = info["parsed"]["parts"]
    source, kind = selector["body"], selector["name"]
    if not isinstance(source, str) or len(source) > 4096 or selector["source"] != source:
        raise ValueError()
    if kind == "internal:text":
        role = "StaticText"
        selector_text = source
    elif kind == "internal:role":
        m = re.fullmatch(r'([A-Za-z]+)(?:\[name=(".*"[is])\])?', source)
        if not m:
            raise ValueError()
        role, selector_text = m.groups()
    else:
        raise ValueError()
    name = None
    if selector_text is not None:
        if selector_text[-1:] not in ("i", "s"):
            raise ValueError()
        name = json.loads(selector_text[:-1])
        if not isinstance(name, str):
            raise ValueError()
    params = {"frameId": frame} if frame else {}
    nodes = loc.up.call("Accessibility.getFullAXTree", params, session).get("nodes", [])
    matches = []
    for ax in nodes:
        backend = ax.get("backendDOMNodeId")
        if not backend or ax.get("ignored") or ax.get("role", {}).get("value") != role:
            continue
        label = ax.get("name", {}).get("value", "")
        if name is None or (label == name if selector_text[-1] == "s" else name.casefold() in label.casefold()):
            matches.append(backend)
    if len(matches) > 1 and info.get("strict"):
        raise ValueError("ambiguous selector")
    if not matches:
        return None
    return frame, matches[0], role == "StaticText"


def pw_locator(loc, method, params, session):
    if method == "Runtime.evaluate" and set(params) == {"expression", "contextId"} and type(params.get("contextId")) is int:
        kind = pw_digest(params["expression"])
        if kind in ("pw_utility", "pw_injected"):
            context = session, params["contextId"]
            world = loc.up.world_ids.get(context, {})
            if not (world.get("auxData", {}).get("isDefault") is True or re.fullmatch(
                    r"__playwright_utility_world_page@[0-9a-f]{32}", world.get("name", ""))):
                return None
            frame = loc.frames.get(context)
            return loc.virtual(session, kind, frame) if frame else None
        return None
    if method != "Runtime.callFunctionOn" or params.get("functionDeclaration") != PW_UTILITY_CALL:
        return None
    if set(params) != {"functionDeclaration", "objectId", "arguments", "returnByValue", "awaitPromise", "userGesture"}:
        return None
    try:
        key, args = params["objectId"], params["arguments"]
        kind, frame = loc.handles[session, key]
        if kind != "pw_utility" or args[0] != {"objectId": key} or not 5 <= len(args) <= 16:
            return None
        if any(not isinstance(arg, dict) or set(arg) != {"value"} for arg in args[1:5]):
            return None
        is_func, by_value, source, count = [arg["value"] for arg in args[1:5]]
        op = pw_digest(source)
        if is_func is not (op not in ("screenshot_prepare", "screenshot_restore", "screenshot_fonts")):
            return None
        if by_value is not (op not in ("query", "wait_query", "element", "intercept", "viewport_wait", "await_viewport")):
            return None
        if not op or type(count) is not int or not 0 <= count <= len(args) - 5:
            return None
        if by_value is not params["returnByValue"] or type(by_value) is not bool:
            return None
        handles = []
        for arg in args[5 + count:]:
            if not isinstance(arg, dict) or set(arg) != {"objectId"} or not isinstance(arg["objectId"], str):
                return None
            held = arg["objectId"]
            handle_kind, payload = loc.handles[session, held]
            handles.append((handle_kind, held, payload))
        if any(not isinstance(arg, dict) or set(arg) != {"value"} for arg in args[5:5 + count]):
            return None
        vals = [pw_value(arg["value"], handles) for arg in args[5:5 + count]]
        return pw_operation(loc, session, frame, op, vals)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return None


def pw_operation(loc, session, frame, op, vals):
    def kind(arg, required):
        return isinstance(arg, tuple) and len(arg) == 3 and arg[0] == required

    if op in ("query", "wait_query") and len(vals) == 2 and kind(vals[0], "pw_injected"):
        if not isinstance(vals[1], dict) or vals[1].get("root") is not None:
            return None
        node = pw_find(loc, session, frame, vals[1])
        return loc.virtual(session, "pw_match", node)
    first = vals[0] if vals else None
    if op in ("matched", "wait_matched", "element") and vals[1:] in ([], [None]) and kind(first, "pw_match"):
        match = first[2]
        if op == "matched":
            return pw_result({"log": "", "success": bool(match)})
        if op == "element" and match:
            source_frame, backend, is_text = match
            res = loc.resolve(session, {"backendNodeId": backend}, source_frame)
            if res and is_text:
                original = res["result"]["objectId"]
                try:
                    return loc.fixed(session, source_frame, "return this.nodeType===3 ? this.parentElement : this",
                                     node=original, result_node=True)
                finally:
                    loc.dispatch("Runtime.releaseObject", {"objectId": original}, session)
            return res
        if op == "element":
            return loc.undefined()
        return pw_result({"log": "", "attached": bool(match), "visible": bool(match)})
    if op == "preview" and len(vals) == 2 and kind(first, "pw_injected") and kind(vals[1], "node"):
        return pw_result("JSHandle@element")
    if op == "viewport" and vals in ([], [None]):
        viewport = loc.up.call("Page.getLayoutMetrics", session=session)["cssLayoutViewport"]
        return pw_result({"width": viewport["clientWidth"], "height": viewport["clientHeight"]})
    if op in ("fill", "states", "intercept") and len(vals) == 1 and isinstance(first, list) and len(first) == 3:
        if not kind(first[0], "pw_injected") or not kind(first[1], "node"):
            return None
        node = first[1][1]
        if op == "states":
            opts = first[2]
            if not isinstance(opts, dict) or opts.get("elementStates") not in (
                    ["visible", "stable"], ["visible", "enabled", "stable"]):
                return None
            result = loc.fixed(session, frame, """
                if(!this.isConnected)return 'error:notconnected';
                const rect=()=>Element.prototype.getBoundingClientRect.call(this), a=rect();
                if(!a.width || !a.height || getComputedStyle(this).visibility==='hidden')return 'visible';
                if(v && Element.prototype.matches.call(this,':disabled'))return 'enabled';
                return new Promise(done=>{
                    const timer=setTimeout(()=>done('stable'),250);
                    requestAnimationFrame(()=>{
                        clearTimeout(timer);
                        const b=rect();
                        done(['x','y','width','height'].every(k=>a[k]===b[k])?'':'stable')
                    })
                })""", ["enabled" in opts["elementStates"]], node)
            if result is None:
                return None
            missing = result["result"]["value"]
            if missing.startswith("error:"):
                return pw_result(missing)
            return pw_result({"missingState": missing} if missing else None)
        opts = first[2]
        if not isinstance(opts, dict):
            return None
        if op == "fill" and isinstance(opts.get("value"), str):
            return loc.fixed(session, frame, LOCATOR_SET_TEXT + """
                EventTarget.prototype.dispatchEvent.call(this,new Event('input',{bubbles:true}));
                EventTarget.prototype.dispatchEvent.call(this,new Event('change',{bubbles:true}));
                return 'done'""", [opts["value"]], node)
        if op == "intercept":
            point = opts.get("hitPoint", {})
            if not all(type(point.get(v)) in (int, float) for v in ("x", "y")):
                return None
            result = loc.fixed(session, frame, """
                const hit=document.elementFromPoint(v.x,v.y);
                return hit && (this===hit || this.contains(hit)) ? 'done' : 'obstructed'""",
                [{"x": point["x"], "y": point["y"]}], node)
            if result and result["result"].get("value") == "done":
                return loc.virtual(session, "pw_hit")
            return pw_result("obstructed")
    if op == "stop" and vals[1:] in ([], [None]) and kind(first, "pw_hit"):
        return pw_result("done")
    if op == "viewport_wait" and len(vals) == 2 and kind(first, "pw_injected"):
        if not isinstance(vals[1], dict) or pw_digest(vals[1].get("expression")) != "viewport_json":
            return None
        viewport = loc.up.call("Page.getLayoutMetrics", session=session)["cssLayoutViewport"]
        return loc.virtual(session, "pw_view", json.dumps({"width": viewport["clientWidth"], "height": viewport["clientHeight"]}))
    if op == "await_viewport" and vals[1:] in ([], [None]) and kind(first, "pw_view"):
        return pw_result(first[2])
    if op in ("screenshot_prepare", "screenshot_restore", "screenshot_fonts") and vals in ([], [None]):
        return loc.undefined()
    return None


class LocatorCalls:
    def __init__(self, up):
        self.up = up
        self.world_name = "fleet-locator-" + secrets.token_hex(16)
        self.frames, self.handles = {}, {}

    def event(self, event):
        method, p, session = event.get("method"), event.get("params", {}), event.get("sessionId")
        if method == "Runtime.executionContextCreated":
            ctx = p.get("context", {})
            frame = (ctx.get("auxData") or {}).get("frameId")
            if frame and len(self.frames) < 4096:
                self.frames[session, ctx.get("id")] = frame
        elif method == "Runtime.executionContextDestroyed":
            self.frames.pop((session, p.get("executionContextId")), None)
        elif method in ("Runtime.executionContextsCleared", "Target.detachedFromTarget"):
            if method == "Target.detachedFromTarget":
                session = p.get("sessionId")
            for table in (self.frames, self.handles):
                for key in list(table):
                    if key[0] == session:
                        del table[key]

    def world(self, session, frame):
        if not frame:
            frame = self.up.call("Page.getFrameTree", session=session)["frameTree"]["frame"]["id"]
        return self.up.call("Page.createIsolatedWorld", {"frameId": frame, "worldName": self.world_name},
                            session)["executionContextId"]

    def handle(self, session, key, kind, value=None):
        if (session, key) not in self.handles and len(self.handles) >= 4096:
            raise ValueError("too many live locator handles")
        self.handles[session, key] = kind, value

    def virtual(self, session, kind, value=None):
        key = "locator-" + secrets.token_hex(16)
        self.handle(session, key, kind, value)
        return {"result": {"type": "object", "objectId": key}}

    @staticmethod
    def undefined():
        return {"result": {"type": "undefined"}}

    def node_result(self, session, remote):
        if remote.get("subtype") != "node" or not isinstance(remote.get("objectId"), str):
            return None
        self.handle(session, remote["objectId"], "node")
        return {"result": {k: remote[k] for k in ("type", "subtype", "objectId")}}

    def resolve(self, session, address, frame):
        params = dict(address, executionContextId=self.world(session, frame))
        return self.node_result(session, self.up.call("DOM.resolveNode", params, session).get("object", {}))

    def fixed(self, session, frame, body, args=(), node=None, result_node=False):
        target = {"objectId": node} if node else {"executionContextId": self.world(session, frame)}
        params = dict(target, functionDeclaration="function(v){" + body + "}",
                      arguments=[{"value": arg} for arg in args], returnByValue=not result_node,
                      awaitPromise=True)
        res = self.up.call("Runtime.callFunctionOn", params, session)
        if res.get("exceptionDetails"):
            # A JavaScript exception can contain DOM state, even in an error description.
            return None
        remote = res.get("result", {})
        if result_node:
            return self.node_result(session, remote)
        return {"result": {k: remote[k] for k in ("type", "value", "subtype") if k in remote}}

    def dispatch(self, method, params, session):
        if not session:
            return None
        if method == "Page.addScriptToEvaluateOnNewDocument":
            worlds = ("__puppeteer_utility_world__25.16.0", "__playwright_utility_world__")
            if (set(params) == {"source", "worldName"} and isinstance(params["worldName"], str) and
                    (params["worldName"] in worlds or re.fullmatch(r"__playwright_utility_world_page@[0-9a-f]{32}", params["worldName"])) and
                    isinstance(params["source"], str) and
                    params["source"].strip() in ("", "//# sourceURL=pptr:internal")):
                # Chrome creates this harmless world on each navigation. Puppeteer waits for its
                # executionContextCreated event before it can address the new document's nodes.
                return self.up.call(method, {"source": "//# sourceURL=pptr:internal", "worldName": params["worldName"]}, session)
            return None
        if method == "Runtime.addBinding":
            return {} if params.get("name") in ("puppeteer___ariaQuerySelector", "puppeteer___ariaQuerySelectorAll") else None
        if method == "Runtime.releaseObject":
            key = params.get("objectId")
            if not isinstance(key, str):
                return None
            held = self.handles.pop((session, key), None)
            if held and held[0] == "node":
                return self.up.call(method, {"objectId": key}, session)
            return {} if held else None
        context = params.get("executionContextId", params.get("contextId"))
        if context is not None and type(context) is not int:
            return None
        frame = self.frames.get((session, context))
        if method == "DOM.resolveNode":
            addr = {k: params[k] for k in ("nodeId", "backendNodeId") if type(params.get(k)) is int and params[k] > 0}
            if len(addr) != 1:
                return None
            result = self.resolve(session, addr, frame)
            return {"object": result["result"]} if result else None
        if method == "Runtime.evaluate" and not params.keys() - {
                "expression", "contextId", "returnByValue", "awaitPromise", "userGesture"}:
            return self.virtual(session, "utility") if locator_operation(params.get("expression")) == "utility" else None
        if method != "Runtime.callFunctionOn" or params.keys() - {
                "functionDeclaration", "executionContextId", "arguments", "returnByValue", "awaitPromise", "userGesture"}:
            return None
        op = locator_operation(params.get("functionDeclaration"))
        args = params.get("arguments", [])
        if (not op or not isinstance(args, list) or len(args) > 12 or
                not all(isinstance(a, dict) and (not a or set(a) in ({"objectId"}, {"value"})) for a in args)):
            return None

        def handle(i, kind):
            key = args[i].get("objectId") if i < len(args) else None
            if isinstance(key, str) and self.handles.get((session, key), (None,))[0] == kind:
                return key
            return None

        def value(i):
            return args[i].get("value") if i < len(args) else None

        if op == "bind" and len(args) == 3 and [value(i) for i in (0, 2)] == ["internal", "puppeteer_"] and value(1) in (
                "__ariaQuerySelector", "__ariaQuerySelectorAll"):
            return self.undefined()
        if op == "viewport" and not args:
            size = self.up.call("Page.getLayoutMetrics", session=session)["cssLayoutViewport"]
            return {"result": {"type": "object", "value": {"documentWidth": size["clientWidth"],
                                                           "documentHeight": size["clientHeight"]}}}
        if op in LOCATOR_PAGE and (not args or op == "visual_offset" and len(args) == 1 and handle(0, "node")):
            return self.fixed(session, frame, LOCATOR_PAGE[op])
        if op == "observe" and len(args) == 1 and type(value(0)) is int and 0 <= value(0) <= 1000:
            return self.virtual(session, "observer", value(0))
        if op == "settled" and len(args) == 1 and handle(0, "observer"):
            delay = self.handles[session, handle(0, "observer")][1]
            return self.fixed(session, frame, """
                return new Promise(done=>{
                    let timer;const end=()=>{o.disconnect();clearTimeout(timer);clearTimeout(limit);done()};
                    const tick=()=>{clearTimeout(timer);timer=setTimeout(end,v)};
                    const o=new MutationObserver(tick),limit=setTimeout(end,1000);
                    o.observe(document,{subtree:true,attributes:true,childList:true});tick()
                })""", [delay])
        if op in ("raf", "mutation") and handle(0, "utility"):
            i = 1 if op == "raf" else 2
            if op == "mutation" and args[1:2] != [{}]:
                return None
            query = locator_operation(value(i))
            if op == "raf" and query == "enabled_query" and len(args) == i + 2 and handle(i + 1, "node"):
                return self.virtual(session, "poller", ("enabled", handle(i + 1, "node"), frame))
            query_kind = locator_operation(value(i + 2))
            if (query == "find_query" and len(args) == i + 6 and handle(i + 1, "utility")
                    and query_kind in ("aria_query", "text_query") and isinstance(value(i + 3), str)
                    and len(value(i + 3)) <= 4096 and args[i + 4] == {} and args[i + 5] == {}):
                return self.virtual(session, "poller", (query_kind, value(i + 3), frame))
            return None
        if op in ("start", "stop", "result") and len(args) == 1 and handle(0, "poller"):
            key = handle(0, "poller")
            if op == "stop":
                self.handles[session, key] = ("stopped", None)
                return self.undefined()
            if op == "start":
                return self.undefined()
            return self.poll(session, *self.handles[session, key][1])
        if op == "visible" and (len(args) != 3 or not handle(1, "utility") or type(value(2)) is not bool):
            return None
        values = [arg.get("value") for arg in args[1:]]
        return self.node(session, frame, handle(0, "node"), op, values)

    def node(self, session, frame, node, op, args):
        count = {"visible": 2, "intersects": 1, "option_value": 1, "select": 1,
                 "input_kind": 1, "replace": 1, "fill_direct": 1}.get(op, 0)
        if not node or len(args) != count:
            return None
        value = args[-1] if args else None
        if op == "input_kind" and type(value) not in (str, bool):
            return None
        if op == "json_node":
            # Puppeteer's wait returns the JSON representation of a node, an empty object.
            return {"result": {"type": "object", "value": {}}}
        if op == "focus":
            self.up.call("DOM.focus", {"objectId": node}, session)
            return self.undefined()
        if op == "option_value" and value != "value":
            return None
        if op == "intersects" and (type(value) not in (int, float) or not 0 <= value <= 1):
            return None
        if op == "select" and not (isinstance(value, list) and len(value) <= 256
                                    and all(isinstance(x, str) and len(x) <= 4096 for x in value)):
            return None
        if op in ("replace", "fill_direct"):
            if not isinstance(value, str) or len(value) > (1 << 20):
                return None
            if op == "replace":
                # Never compute a suffix or compare with the current input: that could disclose a password.
                res = self.fixed(session, frame, LOCATOR_SET_TEXT, [""], node)
                return {"result": {"type": "string", "value": value}} if res else None
            return self.fixed(session, frame, LOCATOR_SET_TEXT + """
                EventTarget.prototype.dispatchEvent.call(this,new Event('input',{bubbles:true}));
                EventTarget.prototype.dispatchEvent.call(this,new Event('change',{bubbles:true}))""", [value], node)
        if op in LOCATOR_NODE and op != "enabled":
            values = [value] if op in ("intersects", "select", "visible") else []
            return self.fixed(session, frame, LOCATOR_NODE[op], values, node, result_node=op in ("element", "svg_root"))
        return None

    def poll(self, session, kind, value, frame):
        if kind == "enabled":
            if self.handles.get((session, value)) != ("node", None):
                return None
            res = self.fixed(session, frame, LOCATOR_NODE["enabled"], node=value)
            return res if res and res["result"].get("value") else LOCATOR_WAIT
        if kind == "aria_query":
            params = {"frameId": frame} if frame else {}
            nodes = self.up.call("Accessibility.getFullAXTree", params, session).get("nodes", [])
            for node in nodes:
                backend = node.get("backendDOMNodeId")
                if backend and not node.get("ignored") and node.get("name", {}).get("value") == value:
                    return self.resolve(session, {"backendNodeId": backend}, frame) or LOCATOR_WAIT
            return LOCATOR_WAIT
        # Inspect text nodes, including hidden text. Do not inspect scripts, styles, form values or attributes.
        res = self.fixed(session, frame, """
            const roots=[document];let n=0;
            while(roots.length){const tree=document.createTreeWalker(roots.pop(),NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);
                for(let e; (e=tree.nextNode()) && ++n<=20000;){
                    if(e.nodeType===1){if(e.shadowRoot)roots.push(e.shadowRoot);continue}
                    const p=e.parentElement;if(p && !Element.prototype.closest.call(p,'script,style,noscript,input,textarea') &&
                        e.nodeValue.includes(v))return p
                }if(n>=20000)break}return null""", [value], result_node=True)
        return res or LOCATOR_WAIT


BROWSER_TYPES = ("tab", "page", "iframe")


BROWSER_PAGE_CALLS = frozenset("""
    Runtime.enable Runtime.disable Runtime.runIfWaitingForDebugger Runtime.evaluate Runtime.callFunctionOn
    Runtime.releaseObject Runtime.releaseObjectGroup Runtime.getProperties Runtime.addBinding Runtime.removeBinding
    Page.enable Page.disable Page.getFrameTree Page.getNavigationHistory Page.getLayoutMetrics Page.reload
    Page.bringToFront Page.createIsolatedWorld Page.addScriptToEvaluateOnNewDocument Page.removeScriptToEvaluateOnNewDocument
    Page.setFontFamilies Page.setLifecycleEventsEnabled Page.handleJavaScriptDialog Page.captureScreenshot Page.navigateToHistoryEntry
    Page.startScreencast Page.stopScreencast Page.screencastFrameAck Page.getResourceTree
    DOM.enable DOM.disable DOM.getDocument DOM.describeNode DOM.resolveNode DOM.requestNode DOM.getBoxModel
    DOM.getContentQuads DOM.scrollIntoViewIfNeeded DOM.getNodeForLocation DOM.focus DOM.getOuterHTML
    DOM.getAttributes DOM.querySelector DOM.querySelectorAll DOM.requestChildNodes DOM.getFrameOwner
    DOM.pushNodesByBackendIdsToFrontend DOM.setFileInputFiles
    Accessibility.enable Accessibility.disable Accessibility.getFullAXTree Accessibility.getPartialAXTree
    Accessibility.getRootAXNode Accessibility.getChildAXNodes Accessibility.queryAXTree
    Input.dispatchMouseEvent Input.dispatchKeyEvent Input.dispatchTouchEvent Input.insertText Input.imeSetComposition
    Network.enable Network.disable Network.setUserAgentOverride Network.setCacheDisabled Network.setBypassServiceWorker
    Emulation.setDeviceMetricsOverride Emulation.clearDeviceMetricsOverride Emulation.setTouchEmulationEnabled
    Emulation.setEmulatedMedia Emulation.setFocusEmulationEnabled Emulation.setCPUThrottlingRate
    Emulation.setGeolocationOverride Emulation.clearGeolocationOverride Emulation.setUserAgentOverride
    Emulation.setTimezoneOverride Emulation.setLocaleOverride Emulation.setDefaultBackgroundColorOverride
    Emulation.setEmitTouchEventsForMouse Emulation.setIdleOverride Emulation.clearIdleOverride
    Network.emulateNetworkConditions Network.emulateNetworkConditionsByRule Network.overrideNetworkState
    Performance.enable Performance.getMetrics Log.enable Log.disable Audits.enable Audits.disable
    CSS.enable CSS.disable CSS.getComputedStyleForNode CSS.getMatchedStylesForNode Inspector.enable Page.setInterceptFileChooserDialog
    Fleet.visibility
""".split())


def browser_web_url(url):
    if url == "about:blank":
        return True
    if not isinstance(url, str) or not url.startswith(("https://", "http://")) or any(ord(c) < 33 or c == chr(92) for c in url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        return bool(parsed.hostname) and parsed.username is None and parsed.password is None and parsed.port != 0
    except ValueError:
        return False


def browser_public_url(url, signed, every=False):
    """A page's address as an agent may read it: its origin alone on a signed origin, or on each origin while a
    sign-in fills (`every`): the address of a redirect can hold a token (`#access_token=`, `?code=`)."""
    if not browser_web_url(url):
        return "about:blank"
    if url == "about:blank":
        return url
    return signin_origin(url) + "/" if every or origin_signed(signin_origin(url), signed) else url


def browser_dom(data, signed, every=False):
    """Filter nested documents as well as the top frame, including DOM/AX update events."""
    if isinstance(data, list):
        return [browser_dom(item, signed, every) for item in data]
    if not isinstance(data, dict):
        return data
    node = {k: browser_dom(v, signed, every) for k, v in data.items()}
    hidden = False
    for key in ("url", "documentURL", "baseURL", "unreachableUrl", "userTypedURL"):
        if isinstance(node.get(key), str):
            public = browser_public_url(node[key], signed, every)
            hidden = hidden or public != node[key]
            node[key] = public
    origin = node.get("securityOrigin")
    if "urlFragment" in node and (every or hidden or isinstance(origin, str) and browser_web_url(origin) and
                                  origin_signed(signin_origin(origin), signed)):
        # Page.Frame keeps the address's `#...` apart from its url
        del node["urlFragment"]
    if node.get("name") == "url" and isinstance(node.get("value"), dict):
        value = node["value"].get("value")
        if isinstance(value, str):
            node["value"]["value"] = browser_public_url(value, signed, every)
    attrs = node.get("attributes")
    if isinstance(attrs, list):
        pairs = list(zip(attrs[::2], attrs[1::2]))
        if any(k.lower() == "type" and v.lower() == "password" for k, v in pairs):
            node["attributes"] = [part for k, v in pairs if k.lower() != "value" for part in (k, v)]
            node.pop("shadowRoots", None)
            node.pop("children", None)
    return node


class BrowserChannel:
    """One filtered connection to the persistent profile of one dedicated browser UID."""
    def __init__(self, upstream, conf, user, uid):
        self.up, self.conf, self.user, self.uid = upstream, conf, user, uid
        self.sessions, self.targets, self.responses = {}, {}, {}
        self.root_session = None
        self.browser_session = None
        self.client_objects = set()
        self.staging = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), "staging")
        self.locators = LocatorCalls(upstream)

    def navigable(self, url):
        if not browser_web_url(url):
            return False
        parts = urllib.parse.urlsplit(url)
        if parts.port is None or parts.port != getattr(self.up, "port", None):
            return True
        host = parts.hostname.lower().rstrip(".")
        if host == "localhost" or host.endswith(".localhost"):
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            try:  # Numeric IPv4 spellings accepted by Chromium, including 127.1.
                ip = ipaddress.ip_address(socket.inet_aton(host))
            except OSError:
                return True
        address = getattr(ip, "ipv4_mapped", None) or ip
        return not (address.is_loopback or address.is_unspecified)

    def protected(self, target):
        return self.uid in SIGNING or not self.navigable(target.get("url")) or origin_signed(
            signin_origin(target["url"]), browser_mark(self.conf, self.user))

    def frame_signed(self, session, origins):
        tree = self.up.call("Page.getFrameTree", session=session).get("frameTree")
        if not isinstance(tree, dict):
            return True
        return origins_signed(browser_frame_origins(tree), origins)

    def client_runtime(self, method, params, session, signed, target):
        # A check of the target URL alone can race a navigation. Bind code to the
        # exact renderer world, or to an object previously issued by that world.
        object_id = params.get("objectId")
        args = params.get("arguments", [])
        if not isinstance(args, list) or not all(isinstance(a, dict) for a in args):
            return None
        handles = [a["objectId"] for a in args if "objectId" in a]
        if object_id is not None:
            handles.append(object_id)
        if any(not isinstance(key, str) or (session, key) not in self.client_objects for key in handles):
            return None
        if method in ("Runtime.evaluate", "Runtime.callFunctionOn"):
            tree = self.up.call("Page.getFrameTree", session=session)["frameTree"]
            origins = browser_frame_origins(tree)
            if origins_signed(origins, signed):
                return None
            if browser_web_url(target.get("url")) and target["url"] != "about:blank":
                origins.add(signin_origin(target["url"]))
        if not object_id and method in ("Runtime.evaluate", "Runtime.callFunctionOn"):
            self.up.call("Runtime.enable", session=session)
            top = tree["frame"]["id"]
            selectors = params.keys() & {"contextId", "executionContextId", "uniqueContextId"}
            if len(selectors) > 1:
                return None
            requested = params.get("contextId", params.get("executionContextId"))
            unique = params.get("uniqueContextId")
            matches = []
            for (owner, number), world in self.up.world_ids.items():
                if owner != session or str(world.get("name", "")).startswith("fleet-") or \
                        origin_signed(world.get("origin"), signed):
                    continue
                aux = world.get("auxData") or {}
                if (requested == number or unique is not None and unique == world["uniqueId"]
                        or not selectors and aux.get("isDefault") and aux.get("frameId") == top):
                    matches.append(world["uniqueId"])
            if len(matches) != 1:
                return None
            params = {k: v for k, v in params.items() if k not in selectors}
            params["uniqueContextId"] = matches[0]
        elif not object_id:
            return None
        if method in ("Runtime.evaluate", "Runtime.callFunctionOn"):
            browser_scripts(self.conf, self.user, add=origins)
        result = self.up.call(method, params, session)
        if method == "Runtime.releaseObject":
            self.client_objects.discard((session, object_id))
        else:
            if method == "Runtime.getProperties":
                remotes = [desc.get(key) for group in ("result", "internalProperties", "privateProperties")
                           for desc in result.get(group, []) for key in ("value", "get", "set", "symbol")]
            else:
                remotes = [result.get("result")]
            # A by-value result may contain any user-supplied key. Only the
            # protocol's RemoteObject fields can introduce a new object reference.
            for remote in remotes:
                if isinstance(remote, dict) and isinstance(remote.get("objectId"), str):
                    if len(self.client_objects) >= 8192:
                        raise Refused("too many live browser objects")
                    self.client_objects.add((session, remote["objectId"]))
        return result

    def refresh(self):
        infos = self.up.call("Target.getTargets", {"filter": [{"type": kind} for kind in BROWSER_TYPES] +
                                                           [{"exclude": True}]}).get("targetInfos", [])
        self.targets = {t["targetId"]: t for t in infos if t.get("type") in BROWSER_TYPES}
        return list(self.targets.values())

    def visible(self, target):
        info = {k: target[k] for k in ("targetId", "type", "title", "url", "attached", "openerId", "subtype",
                                        "browserContextId") if k in target}
        if self.protected(target):
            # URLs on a protected tab can contain tokens from a redirected login.
            info.update(url=signin_origin(info["url"]) + "/" if str(info.get("url")).startswith(("https://", "http://"))
                        else "about:blank", title="")
        return info

    @staticmethod
    def visible_browser(target):
        return {"targetId": target["targetId"], "type": "browser", "title": "", "url": "", "attached": True}

    def command(self, msg):
        mid = msg.get("id")
        session = msg.get("sessionId", self.root_session)
        if type(mid) is not int or session is not None and not isinstance(session, str):
            raise Refused("invalid CDP request")
        reply = {"id": mid}
        if "sessionId" in msg:
            reply["sessionId"] = session
        method, p = msg.get("method"), msg.get("params", {})
        result = self.dispatch(method, p, session) if isinstance(method, str) and isinstance(p, dict) else None
        if result is LOCATOR_WAIT:
            return LOCATOR_WAIT
        if result is None:
            return dict(reply, error=BROWSER_METHOD_BLOCKED)
        return dict(reply, result=result)

    def dispatch(self, method, p, session):
        if self.uid in SIGNING:
            return None
        parent_session = None
        if session and session == self.browser_session:
            # Playwright creates a browser session to attach a raw CDP client to a page.
            # Keep its attachment events on that parent and filter each child in this channel.
            if method not in ("Target.attachToTarget", "Target.detachFromTarget"):
                return None
            parent_session, session = session, None
        if session is not None and session not in self.sessions:
            return None
        up = self.up
        if method == "Target.attachToBrowserTarget" and not session and not p:
            if not self.browser_session:
                self.browser_session = up.call(method)["sessionId"]
            return {"sessionId": self.browser_session}
        if method == "Target.detachFromTarget" and self.browser_session and p.get("sessionId") == self.browser_session:
            result = up.call(method, {"sessionId": self.browser_session})
            self.browser_session = None
            return result
        if method == "Browser.getVersion":
            return up.call(method)
        if method == "Target.getBrowserContexts":
            return {"browserContextIds": []}    # its single ordinary context appears to the client as the default
        if method == "Target.getTargets":
            return {"targetInfos": [self.visible(t) for t in self.refresh() if t.get("type") == "page"]}
        if method == "Target.getTargetInfo" and not session and not p.get("targetId"):
            return {"targetInfo": {"targetId": up.browser, "type": "browser", "title": "", "url": "", "attached": True}}
        if method == "Target.setDiscoverTargets" and not session:
            return up.call(method, {"discover": p.get("discover") is True, "filter": [{}]})
        if method == "Target.setAutoAttach" and p.get("flatten") is True:
            # Puppeteer uses the tab -> page hierarchy. Playwright attaches pages directly.
            tabs = p.get("filter") or []
            kind = "tab" if not session and any(isinstance(x, dict) and x.get("type") == "page" and x.get("exclude")
                                                for x in tabs) else "page"
            return up.call(method, {"autoAttach": p.get("autoAttach") is True, "waitForDebuggerOnStart": False,
                                    "flatten": True, "filter": [{"type": kind}, {"type": "iframe"},
                                                               {"exclude": True}]}, session)
        if method == "Target.createTarget" and self.navigable(p.get("url")) and not session:
            return up.call(method, {"url": p["url"],
                                    "background": p.get("background") is True})
        if method == "Browser.setDownloadBehavior":
            if p.get("behavior") == "deny":
                return up.call(method, {"behavior": "deny"})
            if p.get("behavior") == "default" and p.get("downloadPath", self.staging) == self.staging:
                return up.call(method, {"behavior": "allow", "downloadPath": self.staging})
            if p.get("behavior") in ("allow", "allowAndName") and p.get("downloadPath") == self.staging:
                return up.call(method, {"behavior": p["behavior"], "downloadPath": self.staging})
            return None
        if method == "Target.detachFromTarget":
            child = p.get("sessionId")
            if isinstance(child, str) and child in self.sessions:
                result = up.call(method, {"sessionId": child}, parent_session)
                self.sessions.pop(child, None)
                return result
            return None
        if method not in BROWSER_PAGE_CALLS and method not in (
                "Target.getTargetInfo", "Target.attachToTarget", "Target.activateTarget", "Target.closeTarget",
                "Page.navigate", "Network.getResponseBody", "Browser.getWindowForTarget"):
            return None
        self.refresh()
        target = self.targets.get(self.sessions.get(session) if session else p.get("targetId"))
        if not target:
            return None
        if method == "Browser.getWindowForTarget":
            return up.call(method, {"targetId": target["targetId"]})
        if method == "Target.getTargetInfo":
            return {"targetInfo": self.visible(target)}
        if method in ("Target.attachToTarget", "Target.activateTarget", "Target.closeTarget") and not session:
            if method == "Target.attachToTarget":
                result = up.call(method, {"targetId": target["targetId"], "flatten": True}, parent_session)
                self.sessions[result["sessionId"]] = target["targetId"]
                return result
            return up.call(method, {"targetId": target["targetId"]})
        if not session:
            return None
        signed = browser_mark(self.conf, self.user)
        if method == "Page.navigate":
            return up.call(method, {"url": p["url"]}, session) if self.navigable(p.get("url")) else None
        if not self.navigable(target.get("url")):
            return None
        if method == "Page.navigateToHistoryEntry":
            entries = up.call("Page.getNavigationHistory", {}, session).get("entries", [])
            if any(e.get("id") == p.get("entryId") and self.navigable(e.get("url")) for e in entries):
                return up.call(method, {"entryId": p["entryId"]}, session)
            return None
        if method == "Page.reload":
            return up.call(method, {"ignoreCache": p.get("ignoreCache") is True}, session)
        if method == "Network.getResponseBody":
            rid = p.get("requestId")
            url = self.responses.get((session, rid)) if isinstance(rid, str) else None
            if (url and not self.protected(target) and not origin_signed(signin_origin(url), signed)
                    and not re.search(r"(?:auth|login|sign.?in|password|session|token|credential)", urllib.parse.unquote(url), re.I)):
                return up.call(method, {"requestId": rid}, session)
            return None
        if method == "Fleet.visibility":
            if hasattr(up, "_last_too_large"):
                up._last_too_large = None
            result = signin_run(up, session, "Object.getOwnPropertyDescriptor(Document.prototype,'visibilityState').get.call(document)")
            if getattr(up, "_last_too_large", None) is not None:
                err, up._last_too_large = up._last_too_large, None
                raise err
            if getattr(up, "broken", False):
                raise Refused("the agent's browser ended the DevTools connection")
            return {"visible": result == "visible"}
        if method == "Page.createIsolatedWorld":
            if str(p.get("worldName", "")).startswith("fleet-"):
                return None
            return up.call(method, {k: p[k] for k in ("frameId", "worldName") if k in p}, session)
        if method == "DOM.setFileInputFiles":
            return self.upload(p, session)
        if method in ("DOM.querySelector", "DOM.querySelectorAll"):
            selector = p.get("selector")
            # An attribute selector, or an escape that can spell one, tells a password field's value attribute one
            # character at a time by the node that it matches: input[type=password][value^="a"].
            if (not isinstance(selector, str) or "[" in selector or "\\" in selector) and (
                    self.protected(target) or signed and self.frame_signed(session, signed)):
                return None
        if method in ("DOM.getAttributes", "DOM.getOuterHTML"):
            if method == "DOM.getAttributes":
                node = up.call("DOM.describeNode", {"nodeId": p.get("nodeId")}, session).get("node", {})
                return {"attributes": browser_dom(node, signed).get("attributes", [])}
            from html.parser import HTMLParser
            class PasswordField(HTMLParser):
                found = False
                def handle_starttag(self, tag, attrs):
                    fields = dict(attrs)
                    if tag == "input" and (fields.get("type") or "").lower() == "password" and "value" in fields:
                        self.found = True
            result = up.call(method, p, session)
            parser = PasswordField()
            parser.feed(result.get("outerHTML", ""))
            parser.close()
            return None if parser.found else result
        if method in ("Runtime.evaluate", "Runtime.callFunctionOn", "Page.addScriptToEvaluateOnNewDocument",
                      "Runtime.addBinding", "Runtime.getProperties", "Runtime.releaseObject", "DOM.resolveNode"):
            result = self.locators.dispatch(method, p, session)
            if result is not None:
                return result
            # A preload survives a navigation onto a signed origin. Only the pinned
            # client's empty world bootstrap may be registered for future documents.
            if method in ("Page.addScriptToEvaluateOnNewDocument", "Runtime.addBinding"):
                return None
            if self.protected(target) or signed and self.frame_signed(session, signed):
                return pw_locator(self.locators, method, p, session)
            return self.client_runtime(method, p, session, signed, target)
        if method in BROWSER_PAGE_CALLS:
            result = up.call(method, p, session)
            if method.startswith("Accessibility."):
                return self.accessibility(result, session, signed)
            if method.startswith(("DOM.", "Page.get")):
                return browser_dom(result, signed)
            return result
        return None

    def accessibility(self, result, session, signed):
        for node in result.get("nodes", []) + ([result["node"]] if result.get("node") else []):
            if "value" not in node:
                continue
            backend = node.get("backendDOMNodeId")
            if not backend:
                node.pop("value", None)
            else:
                desc = self.up.call("DOM.describeNode", {"backendNodeId": backend}, session).get("node", {})
                attrs = desc.get("attributes", [])
                if any(k.lower() == "type" and v.lower() == "password" for k, v in zip(attrs[::2], attrs[1::2])):
                    node.pop("value", None)
        return browser_dom(result, signed)

    def upload(self, params, session):
        files = params.get("files")
        selector = {key: params[key] for key in ("nodeId", "backendNodeId", "objectId") if key in params}
        if not selector or not isinstance(files, list) or len(files) > 100:
            return None
        if not files:
            return self.up.call("DOM.setFileInputFiles", dict(selector, files=[]), session)
        if not all(isinstance(path, str) and path.startswith("/") and os.path.normpath(path) == path
                   and os.path.basename(path) not in ("", ".", "..") and "\x00" not in path for path in files):
            return None
        request = json.dumps(files).encode() + b"\n"
        if len(request) > 65536:
            return None
        directory = os.path.dirname(self.staging)
        uploads = os.path.join(directory, "uploads")
        # Chrome can open a selected file long after this command returns. Keep its basename and a private
        # snapshot until the unit stops. Only the broker can replace a snapshot. The broker never opens a
        # caller-supplied path. The source process has only this agent's home and file permissions.
        folders, copies = [], []
        try:
            with contextlib.ExitStack() as stack:
                root = os.open(uploads, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, root)
                info = os.fstat(root)
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o2750:
                    return None
                fcntl.flock(root, fcntl.LOCK_EX)
                previous = os.listdir(root)
                if len(previous) + len(files) > 1024:
                    return None
                # Bound the runtime filesystem use per browser, including repeated calls from different clients.
                available = 512 << 20
                for folder in previous:
                    for entry in os.scandir(os.path.join(uploads, folder)):
                        available -= entry.stat(follow_symlinks=False).st_size
                reader = stack.enter_context(socket.socket(socket.AF_UNIX))
                reader.settimeout(5)
                reader.connect(os.path.join(directory, "upload.sock"))
                reader.sendall(request)
                end = time.monotonic() + 30
                def read(size):
                    left = end - time.monotonic()
                    if left <= 0:
                        raise ValueError("upload timed out")
                    reader.settimeout(min(5, left))
                    data = reader.recv(size)
                    if not data:
                        raise ValueError("incomplete upload")
                    return data
                for path in files:
                    header = bytearray()
                    while len(header) < 8:
                        header.extend(read(8 - len(header)))
                    size = int.from_bytes(header, "big")
                    if size > available:
                        raise ValueError("browser upload storage is full")
                    available -= size
                    folder = tempfile.mkdtemp(prefix="file-", dir=uploads)
                    folders.append(folder)
                    copy = os.path.join(folder, os.path.basename(path))
                    with open(copy, "xb") as output:
                        while size:
                            data = read(min(size, 256 << 10))
                            output.write(data)
                            size -= len(data)
                        os.fchmod(output.fileno(), 0o640)
                    os.chmod(folder, 0o750)
                    copies.append(copy)
        except (OSError, ValueError):
            for folder in folders:
                shutil.rmtree(folder, ignore_errors=True)
            return None
        return self.up.call("DOM.setFileInputFiles", dict(selector, files=copies), session)

    def event(self, event):
        self.locators.event(event)
        # Some events arrived between requests, without passing through up.keep().
        if hasattr(self.up, "track_context"):
            self.up.track_context(event)
        if event.get("method") in ("Runtime.executionContextsCleared", "Target.detachedFromTarget"):
            ended = (event.get("params", {}).get("sessionId") if event["method"] == "Target.detachedFromTarget"
                     else event.get("sessionId"))
            self.client_objects = {key for key in self.client_objects if key[0] != ended}
        method = event.get("method")
        p, session = event.get("params", {}), event.get("sessionId")
        if method in ("Target.targetInfoChanged", "Target.targetCreated", "Target.attachedToTarget"):
            target = p.get("targetInfo") or {}
            if target.get("type") == "browser" and method == "Target.targetCreated":
                return {"method": method, "params": {"targetInfo": self.visible_browser(target)}}
            if target.get("type") not in BROWSER_TYPES:
                return None
            self.targets[target["targetId"]] = target
            p = dict(p, targetInfo=self.visible(target))
            if method == "Target.attachedToTarget":
                self.sessions[p["sessionId"]] = target["targetId"]
        elif method == "Target.detachedFromTarget":
            if self.sessions.pop(p.get("sessionId"), None) is None:
                return None
        elif method == "Target.targetDestroyed":
            self.targets.pop(p.get("targetId"), None)
        else:
            t = self.targets.get(self.sessions.get(session), {})
            if not t:
                return None
            if method == "Page.screencastFrame":
                last = self.conf.get("_last_fill", {}).get(self.uid)
                if self.uid in SIGNING or last is not None and p.get("metadata", {}).get("timestamp", 0) <= last:
                    # Chrome stops after a small number of unacknowledged frames. Acknowledge
                    # the withheld image here so the same stream resumes after the fill.
                    self.up.call("Page.screencastFrameAck", {"sessionId": p["sessionId"]}, session)
                    return None
            if self.uid in SIGNING and method not in (
                    "Runtime.executionContextCreated", "Runtime.executionContextDestroyed", "Runtime.executionContextsCleared",
                    "Page.frameAttached", "Page.frameDetached", "Page.frameNavigated", "Page.lifecycleEvent",
                    "Page.loadEventFired", "Page.domContentEventFired", "DOM.documentUpdated"):
                return None
            signed = browser_mark(self.conf, self.user)
            if method == "Runtime.executionContextCreated" and str(p.get("context", {}).get("name", "")).startswith("fleet-"):
                return None
            if method in ("Network.requestWillBeSent", "Network.responseReceived"):
                # Redirect and request metadata can contain authentication headers or POST bodies.
                obj = "request" if method == "Network.requestWillBeSent" else "response"
                fields = ("url", "method", "status", "statusText", "mimeType")
                info = {k: p[obj][k] for k in fields if k in p.get(obj, {})}
                key = session, p.get("requestId")
                self.responses.pop(key, None)
                if (obj == "response" and browser_web_url(info.get("url")) and not self.protected(t)
                        and not (signed and self.frame_signed(session, signed))):
                    if len(self.responses) >= 1024:
                        self.responses.pop(next(iter(self.responses)))
                    self.responses[key] = info["url"]
                address = info.get("url")
                if isinstance(address, str) and origin_signed(signin_origin(address), signed):
                    info["url"] = signin_origin(address) + "/"
                info["headers"] = {}
                p = {k: p[k] for k in ("requestId", "loaderId", "frameId", "timestamp", "wallTime", "type")
                     if k in p}
                p[obj] = info
            elif method in ("DOM.attributeModified", "DOM.characterDataModified"):
                if method == "DOM.characterDataModified" or str(p.get("name", "")).lower() == "value":
                    return None
            elif method in ("Accessibility.nodesUpdated", "Accessibility.loadComplete"):
                p = self.accessibility({"nodes": p.get("nodes", [p.get("root", {})])}, session, signed)
                if method.endswith("loadComplete"):
                    p = {"root": p["nodes"][0]}
            elif method in ("Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Runtime.bindingCalled",
                            "Page.javascriptDialogOpening", "Page.windowOpen"):
                if self.protected(t) or signed and self.frame_signed(session, signed):
                    return None
            elif not isinstance(method, str) or not method.startswith(("Page.", "Runtime.", "DOM.", "Inspector.",
                                                                        "Accessibility.")) and method not in (
                    "Network.loadingFinished", "Network.loadingFailed"):
                return None
            if method.startswith(("DOM.", "Page.")):
                # while a sign-in fills, its redirects reach origins that the mark does not hold yet
                p = browser_dom(p, signed, every=self.uid in SIGNING)
        if self.root_session and session != self.root_session:
            return None
        return dict({"method": method, "params": p}, **({"sessionId": session} if session and not self.root_session else {}))


def browser_ports(user):
    port = signin_port(user)
    data = egress_root_file(SIGNIN_PORTS, 65536)
    if not data:
        raise Refused("the browser port configuration is missing")
    rows = [line.split() for line in data.splitlines()]
    screens = [int(row[2]) for row in rows if len(row) == 3 and row[:2] == [user.encode(), str(port).encode()]
               and re.fullmatch(rb"59[1-9][0-9]", row[2])]
    if len(screens) != 1:
        raise Refused("the browser has no screen port")
    return port, screens[0]


def takeover_lease(conf, user):
    """The lease of the agent's last take-over (BrowserProxies.takeover), with each earlier end that no read took yet
    (takeover_unread). It lies in the broker's private state folder, beside the record of signed origins
    (browser_records), and never in BROWSER_RUN, which each boot empties: Chrome's profile keeps the owner's cookies
    and web storage across a restart of the server, so the end of a take-over stays to be read then too."""
    folder = state_folder(conf) if conf.get("store") else os.path.join(os.path.dirname(conf["socket"]), "signed")
    return os.path.join(folder, "takeover-" + user.removeprefix("fleet-"))


def takeover_boot():
    """The id of this boot of the server, which a lease keeps: after a restart, a process id and its start time (in
    clock ticks since the boot) can name another process, and time.monotonic() starts again. A system with no such file
    (macOS) gives None; each other fault of the read raises, so that a take-over counts as running (takeover_active)
    and none begins (takeover)."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read(64).strip()
    except FileNotFoundError:
        return None


def takeover_moved(conf, user):
    """Move the lease that a broker of before 2 December 2026 kept in BROWSER_RUN (each boot empties it, so the lease is
    of this boot) to takeover_lease, with each end that a lease in the state folder keeps already (takeover_unread): an
    update of the broker keeps the take-over that runs, and the end of one that no read took yet."""
    old = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), ".takeover")
    if not os.path.lexists(old):
        return
    try:
        with open(old, encoding="ascii") as f:
            lease = json.load(f)
        unread = takeover_unread(conf, user) + list(lease.get("unread", ()))
    except (ValueError, AttributeError, TypeError):
        raise Refused("the take-over reservation is invalid") from None
    keep_file(takeover_lease(conf, user), dict(lease, boot=takeover_boot(), unread=unread), "take-over reservation")
    os.unlink(old)


def takeover_process(pid):
    # Field 22, process start time. The executable changes from the fixed browser
    # runner to x11vnc with execv; the PID and start time stay the same.
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            return f.read(4096).rsplit(")", 1)[1].split()[19]
    except (FileNotFoundError, IndexError):
        return None


def takeover_active(conf, user, screen):
    # x11vnc -once can close its listener when it accepts the viewer. A lease of an earlier boot holds no viewer.
    try:
        with open(takeover_lease(conf, user), encoding="ascii") as f:
            lease = json.load(f)
            return (lease.get("boot") == takeover_boot() and takeover_process(lease["pid"]) == lease["start"] and
                    (lease.get("ready") or time.monotonic() < lease["until"]))
    except FileNotFoundError:
        return False
    except (OSError, ValueError, TypeError, KeyError):
        return True


def takeover_clean_page(cdp):
    """Check all open pages and keep the selected document in its current tab: (the selected tab, each page and
    `iframe` target as it shows then)."""
    def listed():
        infos = [t for t in cdp.call("Target.getTargets")["targetInfos"] if t.get("type") in ("page", "iframe")]
        for target in infos:
            url = target.get("url", "")
            if not browser_web_url(url):
                raise Refused("screen")
            if provider_site(urllib.parse.urlsplit(url).hostname):
                raise Refused("provider")
        return infos

    tabs = [t for t in listed() if t["type"] == "page"]
    if not 1 <= len(tabs) <= 64:
        raise Refused("screen")
    selected = tabs[0] if len(tabs) == 1 else None
    if not selected:
        focused, visible = [], []
        for t in tabs:
            session = cdp.call("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})["sessionId"]
            try:
                status = signin_run(cdp, session, "(()=>{const D=Document.prototype;"
                                    "const v=Object.getOwnPropertyDescriptor(D,'visibilityState').get.call(document);"
                                    "return v==='visible' && D.hasFocus.call(document)?'focus':v})()")
            finally:
                cdp.call("Target.detachFromTarget", {"sessionId": session})
            if status == "focus":
                focused.append(t)
            if status in ("focus", "visible"):
                visible.append(t)
        candidates = focused or visible
        if len(candidates) != 1:
            raise Refused("screen")
        selected = candidates[0]
    target = selected["targetId"]
    cdp.call("Target.activateTarget", {"targetId": target})
    current = listed()
    if not any(t["targetId"] == target and t["type"] == "page" for t in current):
        raise Refused("screen")
    return target, current


TAKEOVER_READ = 3.0    # seconds for one frame tree of a take-over, and for Chrome to close a page that gave none


def takeover_read(cdp, session):
    """A target's Page.getFrameTree within TAKEOVER_READ seconds. Its renderer answers it on its main thread, which a
    page's endless loop holds, and a crashed renderer ("Aw, Snap") never answers; the browser process answers
    Target.getTargets, Target.closeTarget and Storage.getCookies."""
    timeout = getattr(cdp, "timeout", None)
    if timeout is not None:
        cdp.timeout = min(timeout, TAKEOVER_READ)
    try:
        return cdp.call("Page.getFrameTree", session=session)["frameTree"]
    finally:
        if timeout is not None:
            cdp.timeout = timeout


def takeover_frames(cdp, targets):
    """({each of `targets` that still shows: its Page.getFrameTree}, [each of them that still shows and gave none]),
    each read in a session of the broker's own that ends before any agent client can see it."""
    trees, mute, ours = {}, [], set()
    try:
        for tid in targets:
            session = None
            try:
                session = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
                ours.add(session)
                trees[tid] = takeover_read(cdp, session)
            except Refused:
                # A tab or a frame that went away meanwhile took its document with it.
                if any(t.get("targetId") == tid for t in cdp.call("Target.getTargets")["targetInfos"]):
                    mute.append(tid)
            finally:
                if session is not None:
                    with contextlib.suppress(Refused):
                        cdp.call("Target.detachFromTarget", {"sessionId": session})
    finally:
        # The agent's own connection keeps each event for its client (BrowserUpstream): not those of these sessions.
        events = getattr(cdp, "events", None)
        if isinstance(events, list):
            events[:] = [e for e in events if not isinstance(e, dict) or e.get("sessionId") not in ours and
                         (e.get("params") if isinstance(e.get("params"), dict) else {}).get("sessionId") not in ours]
    return trees, mute


def takeover_close(cdp, targets):
    """Close each of `targets` by the browser process (Target.closeTarget), so that no frame of a renderer that gave no
    frame tree stays for the agent's scripts. The address of each that still shows after TAKEOVER_READ seconds. An empty
    page stays or comes first: the close of a frame closes its page, and Chrome ends with its last page, so that the
    task loses the sign-ins of that session."""
    if not any(t.get("type") == "page" and t.get("url") == "about:blank" and t.get("targetId") not in targets
               for t in cdp.call("Target.getTargets")["targetInfos"]):
        cdp.call("Target.createTarget", {"url": "about:blank", "background": True})
    for tid in targets:
        with contextlib.suppress(Refused):
            cdp.call("Target.closeTarget", {"targetId": tid})
    end = time.monotonic() + TAKEOVER_READ
    while True:
        left = [t.get("url", "") for t in cdp.call("Target.getTargets")["targetInfos"] if t.get("targetId") in targets]
        if not left or time.monotonic() >= end:
            return left
        time.sleep(0.1)


def takeover_site(url):
    """A domain mark (origin_signed) that holds each host of the site of the web address `url`, as Chrome's site
    isolation puts a site's frames in one renderer: its last two name labels (under a suffix of two labels, such as
    co.uk, that whole suffix), or an IP address or a name of one label alone. None for another address."""
    host = urllib.parse.urlsplit(url).hostname if browser_web_url(url) and url != "about:blank" else None
    return takeover_host_site(host) if host else None


def takeover_host_site(host):
    """The domain mark of the site of the host name `host` (takeover_site)."""
    try:
        ipaddress.ip_address(host)
        return "." + host
    except ValueError:
        return "." + ".".join(host.split(".")[-2:])


def takeover_cookie_sites(before, after):
    """The site (takeover_host_site) of each cookie of `after` that came or changed since `before` (the cookie_digest
    of each cookie then), HttpOnly ones too: page scripts cannot read such a cookie, but they run signed in where it
    goes, and a site holds the pages that a sign-in on it leads to."""
    sites = set()
    for c in after:
        bare = str(c.get("domain") or "").lower().removeprefix(".").strip("[]")
        if bare and cookie_digest(c) not in before:
            sites.add(takeover_host_site(bare))
    return sites


def takeover_targets(infos, tabs, before=None):
    """The origin of each page and `iframe` target of `infos` that shows a web address ({target: origin}), and the
    targets where the owner types in a take-over: those of `tabs`, of each tab whose origin is not the one that
    `before` holds for it, and the frames of other sites in those tabs (browser_frame_hosts) or in no known tab."""
    hosts = browser_frame_hosts(infos)
    shown = {t["targetId"]: signin_origin(t["url"]) for t in infos if t.get("type") in ("page", "iframe")
             and browser_web_url(t.get("url")) and t["url"] != "about:blank"}
    tabs = set(tabs) | {None} | {tid for tid, origin in shown.items() if before is not None and tid not in hosts
                                 and before.get(tid) != origin}
    return shown, [t["targetId"] for t in infos if t.get("type") in ("page", "iframe")
                   and hosts.get(t["targetId"], t["targetId"]) in tabs]


def takeover_marks(cdp, infos, tabs, before=None):
    """The origins of the targets of `infos` (takeover_targets), the origins where the owner types in a take-over
    (each origin in the frames of the targets that takeover_targets names), and the targets of those that gave no
    frame tree (takeover_frames). A frame of the same site but of another origin (a card field of secure.shop.example
    in www.shop.example) runs in its page's target, or in its `iframe` target's: only that target's frame tree shows
    it."""
    shown, marked = takeover_targets(infos, tabs, before)
    trees, mute = takeover_frames(cdp, marked)
    return shown, sorted({shown[tid] for tid in marked if tid in shown}.union(
        *(browser_frame_origins(tree) for tree in trees.values()))), mute


def takeover_prepare(conf, user, cdp):
    """The browser as the owner gets it: (the selected tab, the origin of each web tab and frame, a hash of each
    cookie)."""
    # A listener that the agent's code left in a page goes on running after its channel closed, and would read the
    # owner's keys: replace each page that shows an origin of the agent's scripts (browser_scripts), in its own
    # frames or in a frame of another site that it holds. A page that no agent script reached keeps what is typed in
    # it.
    scripted = browser_scripts(conf, user)
    if scripted:
        browser_scripts(conf, user, clear=browser_prepare_login(cdp, scripted))
    target, infos = takeover_clean_page(cdp)
    # A tab or a frame that gives no frame tree (a crashed tab, which the owner takes over to reload) is protected by
    # its address; the end of the take-over reads it again, or closes it.
    origins, marks, _ = takeover_marks(cdp, infos, {target})
    if marks:
        browser_records(conf, user, "takeover", {"origins": marks, "cookies": []})
    # Each cookie as it is now, by a hash and never its value: the return protects the domains of the cookies that
    # the owner's own sign-in gives page scripts (signin_scopes).
    return target, origins, sorted({cookie_digest(c) for c in signin_cookies(cdp)})


def takeover_unread(conf, user):
    """The end of each earlier take-over that no read took yet (its viewer ended before an agent's connection, a close
    or a clear read it), oldest first, each with its own start: what a new take-over's lease keeps (takeover_return)."""
    try:
        with open(takeover_lease(conf, user), encoding="ascii") as f:
            lease = json.load(f)
    except FileNotFoundError:
        return []
    ends = list(lease.get("unread", ()))
    if lease.get("ready"):
        ends.append({key: lease[key] for key in ("target", "origins", "cookies", "browser") if key in lease})
    return ends


def takeover_return(conf, user, cdp, tabs=()):
    """The end of the last take-over on the agent's Chrome `cdp`, before any agent client can run a script in what the
    owner left there (BrowserProxies.returned), and of each earlier one that its lease keeps unread (takeover_unread),
    also where that take-over failed: each against its own start (takeover_end). `tabs`: the address of each tab that
    the last close of its Chrome showed (BrowserProxies.tab_urls). The lease goes only after a whole read, so that the agent's
    next connection reads again what is left."""
    path = takeover_lease(conf, user)
    try:
        with open(path, encoding="ascii") as f:
            lease = json.load(f)
    except FileNotFoundError:
        return
    stays = False
    for end in list(lease.get("unread", ())) + ([lease] if lease.get("ready") else []):
        stays = takeover_end(conf, user, cdp, end, tabs) or stays
    if stays:
        raise Refused("a page that gives no frame tree stays open")
    os.unlink(path)


def takeover_end(conf, user, cdp, lease, tabs):
    """The end of one take-over (`lease`: its selected tab, the origin of each tab and frame at its start, a hash of
    each cookie then, and the id of its Chrome) on `cdp`. A viewer can finish on a different site, or in a frame of
    another origin (a login's or a payment's) in the selected tab: each is protected. What it found is kept also where
    it then fails. True where a page that gives no frame tree stays open."""
    infos, before = cdp.call("Target.getTargets")["targetInfos"], set(lease.get("cookies", ()))
    seen, scopes, stays = set(), set(), False
    try:
        if lease.get("browser") != cdp.browser:
            # Chrome started again before this end was read (it crashed, or its unit stopped): the take-over's pages
            # are gone, or Chrome's own restore brings them back. Each page and frame that this Chrome shows and each
            # tab of the last close protects its origin and its site; each page and frame where the take-over
            # began protects its site (a sign-in there can keep its token in localStorage, with no cookie of that
            # site); each cookie that came or changed since the take-over began protects its whole site, HttpOnly too.
            urls = [t.get("url") for t in infos if t.get("type") in ("page", "iframe")] + list(tabs)
            seen = {signin_origin(u) for u in urls if browser_web_url(u) and u != "about:blank"}
            scopes = {takeover_site(u) for u in urls} | {takeover_site(o) for o in lease.get("origins", {}).values()}
            scopes |= takeover_cookie_sites(before, signin_cookies(cdp))
        else:
            shown, marked = takeover_targets(infos, {lease.get("target")}, lease.get("origins", {}))
            seen = {shown[tid] for tid in marked if tid in shown}
            trees, mute = takeover_frames(cdp, marked)
            seen = seen.union(*(browser_frame_origins(tree) for tree in trees.values()))
            # One that gave no frame tree can hold a frame of its own site but of another origin, which no mark
            # names, and that site's cookies stay in the profile: its whole site is protected, before it closes.
            # Where Chrome keeps one that shows no web address, no site holds it, and the lease stays.
            scopes = {takeover_site(t.get("url")) for t in infos if t.get("targetId") in mute}
            kept = takeover_close(cdp, mute) if mute else []
            stays = any(takeover_site(url) is None for url in kept)
            scopes |= {takeover_site(url) for url in kept}
            scopes |= set(signin_scopes(before, signin_cookies(cdp)))
    finally:
        scopes.discard(None)
        if seen or scopes:
            browser_records(conf, user, "takeover", {"origins": sorted(seen), "cookies": [], "scopes": sorted(scopes)})
    return stays


class BrowserProxies:
    """One listener per private agent group. Root creates the parent directory and assigns
    its group. SO_PEERCRED checks the individual agent even if a group changes later."""
    def __init__(self):
        self.listeners, self.contexts, self.connections = {}, {}, {}
        self.returning = set()          # each agent whose connection runs the end of a take-over now (context)
        self.lock = threading.Condition()
        self.active_commands = {}
        self.room = threading.BoundedSemaphore(32)
        self.control_room = threading.BoundedSemaphore(8)

    @contextlib.contextmanager
    def agent_command(self, uid):
        with self.lock:
            self.active_commands[uid] = self.active_commands.get(uid, 0) + 1
        try:
            yield
        finally:
            with self.lock:
                self.active_commands[uid] -= 1
                if not self.active_commands[uid]:
                    del self.active_commands[uid]
                    self.lock.notify_all()

    def before_fill(self, uid):
        # SIGNING already blocks new dispatches. Let earlier Chrome commands finish
        # before any credential can enter the page or an in-flight screenshot.
        with self.lock:
            if not self.lock.wait_for(lambda: uid not in self.active_commands, 15):
                raise Refused("the browser is still processing a command")

    def start(self, conf, user, uid):
        path = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), "cdp.sock")
        parent = os.lstat(os.path.dirname(path))
        account = pwd.getpwuid(uid)
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_gid != account.pw_gid or \
                stat.S_IMODE(parent.st_mode) != 0o2750:
            raise Refused("the browser socket directory is missing or has unsafe permissions")
        _, owner = browser_pair(uid)
        browser_records(conf, user)    # restore the runtime marker before either socket accepts connections
        takeover_moved(conf, user)     # and the lease of a take-over that a broker of before began
        for name, peer, mode in (("cdp.sock", uid, 0o660), ("vnc.sock", owner, 0o666)):
            self.bind(conf, user, uid, os.path.join(os.path.dirname(path), name), peer, mode, account.pw_gid)

    def bind(self, conf, user, uid, path, peer, mode, gid):
        with self.lock:
            if path in self.listeners:
                old, inode = self.listeners[path]
                try:
                    if os.lstat(path).st_ino == inode:
                        return
                except FileNotFoundError:
                    pass
                old.close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            sock = socket.socket(socket.AF_UNIX)
            try:
                sock.bind(path)
                node = os.lstat(path)
                if node.st_gid != gid:
                    raise Refused("the browser socket has the wrong private group")
                os.chmod(path, mode)
                sock.listen(16)
                sock.settimeout(5)
                thread = threading.Thread(target=self.listen, args=(conf, user, uid, sock, path, node.st_ino, peer),
                                          daemon=True)
                thread.start()
            except BaseException:
                sock.close()
                raise
            self.listeners[path] = sock, node.st_ino

    def listen(self, conf, user, uid, sock, path, inode, peer):
        try:
            while os.lstat(path).st_ino == inode:
                try:
                    client, _ = sock.accept()
                except socket.timeout:
                    continue
                room = self.room if peer == uid else self.control_room
                if peer_uid(client) != peer or caller_user(uid) != user or not room.acquire(False):
                    client.close()
                    continue
                try:
                    threading.Thread(target=self.connection, args=(conf, user, uid, client, peer), daemon=True).start()
                except RuntimeError:
                    client.close()
                    room.release()
        except OSError:
            pass
        finally:
            sock.close()

    def takeover(self, conf, user, uid, sock):
        sock.settimeout(5)
        req = json.loads(read_line(sock, 512))
        if not isinstance(req, dict) or req.get("op") != "browser_takeover":
            return
        try:
            pair, owner = browser_pair(uid)
            if pair != user or peer_uid(sock) != owner:
                return
            port, screen = browser_ports(user)
            pid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
            start = takeover_process(pid)
            if not start:
                raise Refused("screen")
            lease = {"pid": pid, "start": start, "until": time.monotonic() + 30, "boot": takeover_boot()}
            # The end of the last take-over, which an agent's connection, a close or a clear may run now (returned),
            # ends first: with no lock of the broker's held while it waits, and the reservation refuses while one runs.
            with self.lock:
                self.lock.wait_for(lambda: user not in self.returning, 5)
            # The broker serializes this reservation with sign-in's decision to start.
            with conf.get("_lock") or contextlib.nullcontext():
                with self.lock:
                    if uid in SIGNING or user in self.returning or takeover_active(conf, user, screen):
                        raise Refused("screen")
                    # An earlier take-over's end that no read took yet stays in this lease, also where this take-over
                    # then fails, and is read with its end, against its own start (takeover_return).
                    unread = takeover_unread(conf, user)
                    if unread:
                        lease["unread"] = unread
                    keep_file(takeover_lease(conf, user), lease, "take-over reservation")
                    for client, upstream in self.connections.get(user, {}).items():
                        for conn in (client, upstream):
                            if conn is not None:
                                with contextlib.suppress(OSError):
                                    conn.shutdown(socket.SHUT_RDWR)
                    drained = self.lock.wait_for(lambda: not self.connections.get(user), 5)
            if not drained:
                raise Refused("screen")
            with SigninCdp(port, owner, limit=time.monotonic() + 15) as cdp:
                target, origins, cookies = takeover_prepare(conf, user, cdp)
                browser = cdp.browser       # a Chrome that starts again has another id: its end is read otherwise
            keep_file(takeover_lease(conf, user), dict(lease, ready=True, target=target, origins=origins,
                                                       cookies=cookies, browser=browser), "take-over reservation")
            reply = {"ok": True, "v": PROTOCOL}
        except (Refused, KeyError, TypeError, OSError, ValueError) as e:
            reply = {"ok": False, "error": "provider" if str(e) == "provider" else "screen"}
        sock.sendall((json.dumps(reply) + "\n").encode())

    def restore(self, conf):
        # A broker update closes Unix listeners. Recreate each endpoint that root
        # provisioned, so a running tool can reconnect without a new task.
        try:
            agents = os.listdir(BROWSER_RUN)
        except OSError:
            return
        for agent in agents:
            if AGENT_NAME.fullmatch(agent):
                try:
                    uid = pwd.getpwnam("fleet-" + agent).pw_uid
                    user, _ = browser_pair(uid)
                    signin_port(user)
                    self.start(conf, user, uid)
                except (KeyError, Refused, OSError):
                    continue

    @staticmethod
    def tab_files(user):
        folder = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), ".session")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        info = os.lstat(folder)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("the browser session directory is unsafe")
        return os.path.join(folder, "saved"), os.path.join(folder, "resume")

    def tab_urls(self, user):
        """The address of each tab that the last close of the agent's Chrome showed (tab_files), for the end of a
        take-over: the next Chrome brings them back."""
        urls = []
        for path in self.tab_files(user):
            if os.path.exists(path):
                urls += [u for u in json.loads(read_private(path, "browser tabs"))["urls"] if isinstance(u, str)]
        return urls

    def returned(self, conf, user, cdp):
        """The end of the last take-over (takeover_return) on the agent's Chrome `cdp`, before the broker gives that
        Chrome to an agent client, saves its tabs, closes it or clears a login in it. The end reads the agent's own
        pages, and a page can hold that for seconds: it runs outside the lock that every agent's browser needs, one at
        a time for each agent, and never beside a new take-over's reservation (takeover)."""
        with self.lock:
            if not self.lock.wait_for(lambda: user not in self.returning, 60) or \
                    takeover_active(conf, user, browser_ports(user)[1]):
                raise Refused("screen")
            tabs = self.tab_urls(user)
            self.returning.add(user)
        try:
            takeover_return(conf, user, cdp, tabs)
        finally:
            with self.lock:
                self.returning.discard(user)
                self.lock.notify_all()

    def returned_in_op(self, conf, user, uid, cdp):
        """The end of the last take-over (returned) in a vault op of the agent's user `uid`, which the broker's lock
        holds: that lock is free while the end is read (signin_free), so that every other agent's vault calls go on,
        and the op refuses where a sign-in or a take-over of this browser started meanwhile."""
        with signin_free(conf):
            self.returned(conf, user, cdp)
        if uid in SIGNING or takeover_active(conf, user, browser_ports(user)[1]):
            raise Refused("the browser is in use")

    def pages(self, user, request, cdp=None, conf=None, uid=None):
        task = request.get("task")
        valid = isinstance(task, list) and len(task) == 2 and all(isinstance(s, str) and 0 < len(s) <= 128 for s in task)
        if cdp is not None and conf is not None:
            # A close saves the addresses of the pages that a take-over left: they are protected first.
            self.returned_in_op(conf, user, uid, cdp)
        with self.lock:
            saved, resume = self.tab_files(user)
            active = browser_pages_file(user, create=True)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(resume)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(active)
            if cdp is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(saved)
                if valid:
                    urls = [t["url"] for t in cdp.call("Target.getTargets")["targetInfos"] if t.get("type") == "page"
                            and browser_web_url(t.get("url"))
                            and len(t["url"]) <= 8192]
                    keep_file(saved, {"task": task, "urls": urls[:100]}, "browser tabs")
                cdp.send({"id": cdp.last + 1, "method": "Browser.close"})
            else:
                if valid:
                    keep_file(active, {"db": task[0], "task": task[1]}, "browser pages task")
                if os.path.exists(saved):
                    if valid and request.get("keep") is True and json.loads(read_private(saved, "browser tabs")).get("task") == task:
                        os.replace(saved, resume)
                    else:
                        os.unlink(saved)

    def context(self, cdp, user, conf=None):
        # Chrome gives the default context an opaque ID on some versions. Commands
        # that omit browserContextId always address this agent's persistent profile.
        if conf is not None:
            self.returned(conf, user, cdp)
        with self.lock:
            if self.contexts.get(user) == cdp.browser:
                return
            # Chrome itself brings a task's pages back (fleet.Helper.browser_start's `keep`): the broker opens no copy of
            # them beside those. The list was for the end of a take-over (returned), which is read by now.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.tab_files(user)[1])
            staging = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), "staging")
            cdp.call("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": staging})
            pages = [t for t in cdp.call("Target.getTargets")["targetInfos"] if t.get("type") == "page"]
            self.contexts[user] = cdp.browser
        try:
            self.load(cdp, pages)       # not under the lock that every agent's browser needs
        except BaseException:           # the next connection goes on with the pages that are left
            with self.lock:
                self.contexts.pop(user, None)
            raise

    @staticmethod
    def load(cdp, pages):
        """Each page of a Chrome that just started takes the agent's commands, in 20 s at most. Chrome loads some of the
        pages that it brings back, and each other one answers nothing until it was in front: the page that the close
        left in front comes last. Where no page came back, Chrome shows its own new tab, which the agent does not reach:
        an empty page takes its place."""
        end, ids = time.monotonic() + 20, [t["targetId"] for t in pages]
        if all(t.get("url") == "chrome://newtab/" for t in pages):
            cdp.call("Target.createTarget", {"url": "about:blank"})
            method = "Target.closeTarget"
        elif len(ids) > 1:
            method = "Target.activateTarget"
            with contextlib.suppress(OSError, ValueError):
                ids = [t["id"] for t in reversed(cdp.version(cdp.port, end, "list")) if t.get("type") == "page"]
        else:
            return
        for tid in ids:
            if time.monotonic() > end:
                raise Refused("the pages of the agent's browser did not load in time")
            with contextlib.suppress(Refused):              # a page that closed meanwhile
                cdp.call(method, {"targetId": tid})
        cdp.call("Target.getTargets")                       # it raises where a take-over ended this connection

    def connection(self, conf, user, uid, sock, peer):
        with sock:
            try:
                if peer != uid:
                    self.takeover(conf, user, uid, sock)
                else:
                    with self.lock:
                        if len(self.connections.get(user, {})) >= 8 or \
                                takeover_active(conf, user, browser_ports(user)[1]):
                            return
                        self.connections.setdefault(user, {})[sock] = None
                    self.serve_client(conf, user, uid, sock)
            except (Refused, OSError, ValueError, UnicodeError, KeyError, TypeError, RecursionError, OverflowError):
                pass
            finally:
                with self.lock:
                    if user in self.connections:
                        self.connections[user].pop(sock, None)
                        if not self.connections[user]:
                            del self.connections[user]
                    self.lock.notify_all()
                (self.room if peer == uid else self.control_room).release()

    def serve_client(self, conf, user, uid, sock):
        client = BrowserClient(sock)
        end = time.monotonic() + 5
        while b"\r\n\r\n" not in client.rest:
            part = client.recv(end)
            if not part or len(client.rest) + len(part) > 16384:
                return
            client.rest += part
        header, client.rest = client.rest.split(b"\r\n\r\n", 1)
        lines = header.decode("ascii").split("\r\n")
        method, path, proto = lines[0].split(" ")
        if method != "GET" or proto != "HTTP/1.1":
            return
        fields = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if not sep or name.lower() in fields:
                return
            fields[name.lower()] = value.strip()
        host = fields.get("host", "")
        if not re.fullmatch(r"(?:localhost|127\.0\.0\.1|fleet-browser\.invalid)(?::[0-9]{1,5})?", host) or \
                "origin" in fields:
            return
        paired, owner = browser_pair(uid)
        port, screen = browser_ports(user)
        if paired != user or takeover_active(conf, user, screen):
            return
        with BrowserUpstream(port, owner, timeout=12) as up:
            with self.lock:
                if takeover_active(conf, user, screen):
                    return
                self.connections[user][sock] = up.sock
            self.context(up, user, conf)
            channel = BrowserChannel(up, conf, user, uid)
            base = "ws://" + host + "/devtools/"
            discovery = path.rstrip("/")
            if discovery in ("/json", "/json/list", "/json/version"):
                if discovery == "/json/version":
                    data = {"Browser": up.call("Browser.getVersion").get("product"), "Protocol-Version": "1.3",
                            "webSocketDebuggerUrl": base + "browser/" + up.browser}
                else:
                    data = []
                    for t in channel.refresh():
                        if t.get("type") != "page":
                            continue
                        info = channel.visible(t)
                        data.append({"id": t["targetId"], "type": "page", "url": info["url"], "title": info["title"],
                                     "webSocketDebuggerUrl": base + "page/" + t["targetId"]})
                body = json.dumps(data).encode()
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                             + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                return
            if fields.get("upgrade", "").lower() != "websocket" or fields.get("sec-websocket-version") != "13":
                return
            key = fields.get("sec-websocket-key", "")
            if len(base64.b64decode(key, validate=True)) != 16:
                return
            if path not in ("/devtools/browser/fleet", "/devtools/browser/" + up.browser):
                match = re.fullmatch(r"/devtools/page/([A-Za-z0-9-]{1,64})", path)
                if not match:
                    return
                attached = channel.dispatch("Target.attachToTarget", {"targetId": match.group(1)}, None)
                if not attached:
                    return
                channel.root_session = attached["sessionId"]
            digest = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: " + digest + b"\r\n\r\n")
            def flush_events():
                events, up.events, up.kept = up.events, [], 0
                for event in events:
                    out = channel.event(event)
                    if out is not None:
                        client.send(out)

            pending = {}
            def answer(msg, deadline):
                reply = browser_command(channel, msg, lambda: self.agent_command(uid))
                if reply is LOCATOR_WAIT:
                    if time.monotonic() < deadline and len(pending) < 32:
                        pending[msg.get("sessionId"), msg["id"]] = (msg, deadline)
                        return
                    reply = {"id": msg["id"], "error": BROWSER_METHOD_BLOCKED}
                    if "sessionId" in msg:
                        reply["sessionId"] = msg["sessionId"]
                if takeover_active(conf, user, screen):
                    raise Refused("screen")
                flush_events()  # Puppeteer expects attachedToTarget before its command reply.
                client.send(reply)

            retry = time.monotonic()
            try:
                while True:
                    if takeover_active(conf, user, screen) or getattr(up, "broken", False):
                        return
                    flush_events()
                    if pending and time.monotonic() >= retry:
                        for key in list(pending):
                            msg, deadline = pending.pop(key)
                            answer(msg, deadline)
                        retry = time.monotonic() + 0.15
                    ready = [] if client.rest or up.rest else select.select(
                        [sock, up.sock], [], [], max(0, retry - time.monotonic()) if pending else 30)[0]
                    if up.rest or up.sock in ready:
                        event = up.message(time.monotonic() + 15)
                        out = channel.event(event)
                        if out is not None:
                            client.send(out)
                    if client.rest or sock in ready:
                        msg = client.message(time.monotonic() + 15)
                        if msg is not None:
                            if not isinstance(msg, dict) or type(msg.get("id")) is not int:
                                return
                            answer(msg, time.monotonic() + 60)
            except CdpTooLarge:
                # a message above 8 MiB that answers no command of the client (an event), or one above 128 MiB: the
                # client could not tell what it missed, so its connection ends, with the close of a message too big
                with contextlib.suppress(OSError):
                    client.send(struct.pack(">H", 1009), 8)



def signin_keep(conf, job, record):
    """The hub keeps a sign-in's record with the agent's use of the login (POST /helper/vault/<agent>/signed). Refused
    where it did not say that it kept it."""
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}/signed", dict(record, job=job))
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != job:
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not keep the record of this sign-in" +
                      (f": {reason}" if isinstance(reason, str) else ""))


SIGNIN_NOT_MINE = ("the agent's browser does not hold this task's pages, so sign_in typed nothing: it fills only a tab "
                   "of this task's own browser. Open the site's sign-in page in this task's browser, then ask again.")


def browser_pages_file(user, create=False):
    folder = os.path.join(BROWSER_RUN, user.removeprefix("fleet-"), ".session")
    if create:
        os.makedirs(folder, mode=0o700, exist_ok=True)
    try:
        info = os.lstat(folder)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused("the browser session directory is unsafe")
    return os.path.join(folder, "active")


def browser_pages_task(user):
    """The (db, task) pair recorded by browser_pages for `user`, or None when missing or invalid."""
    path = browser_pages_file(user)
    if path is None or not os.path.exists(path):
        return None
    try:
        data = json.loads(read_private(path, "browser pages task"))
    except (Refused, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    db, task = data.get("db"), data.get("task")
    if not (isinstance(db, str) and 0 < len(db) <= 128 and isinstance(task, str) and 0 < len(task) <= 128):
        return None
    return db, task


def signin_check_pages(conf, user, confirmed):
    """Second-layer broker check on Linux: the browser's recorded (db, task) from browser_pages must match the hub's
    confirmed sign-in job. No db-seen ratchet and no extra state: when the hub's confirm carries db, both db and task
    must match; when an older hub sends no db, task alone must match with one value-free log line; a missing record, a
    record without db, or any mismatch refuses with SIGNIN_NOT_MINE."""
    proxies = conf.get("_browser_proxies")
    with proxies.lock if proxies is not None else contextlib.nullcontext():
        recorded = browser_pages_task(user)
    conf_task = confirmed.get("task")
    if recorded is None or not isinstance(conf_task, str) or not conf_task:
        raise Refused(SIGNIN_NOT_MINE)
    rec_db, rec_task = recorded
    if "db" in confirmed and confirmed["db"] is not None:
        if not isinstance(confirmed["db"], str) or confirmed["db"] != rec_db or conf_task != rec_task:
            raise Refused(SIGNIN_NOT_MINE)
    else:
        if conf_task != rec_task:
            raise Refused(SIGNIN_NOT_MINE)
        log("hub confirm had no db")


def signin(conf, job, uid, ports=None, tables=None):
    """sign_in on a Linux server (plan 04, S5): the job's login, opened inside the broker, filled in the calling
    agent's own Chrome. The caller's OS user names the port (root's ports file), and the connection to that agent's
    browser comes first, so that an agent with no browser running uses up no job. Then the hub confirms the job and
    the grant and checks that the request came from the agent's own user (confirm_job, with the caller fields that
    `handle` requires). Before the fill the hub keeps the login's own origin, so that the end of the login's use clears
    at least that site, and a seed that makes no code refuses before anything is typed; after the fill, the whole
    record, also after an error. The broker's lock is free while the browser works (signin_free), one sign-in of an
    agent at a time, and the whole fill has SIGNIN_TOTAL seconds. The answer has the origin, the login's name and
    whether a code was used, as the Mac's vault helper answers: never a value."""
    if not isinstance(job, int) or isinstance(job, bool) or job < 1:
        raise Refused("a sign-in needs a job number")
    if uid in SIGNING:
        raise Refused("a sign-in of this agent runs already")
    store = LocalStore(conf)            # a store that does not open refuses before the hub's job is used
    user, browser_uid = browser_pair(uid)
    port = signin_port(user, ports)
    if conf.get("_browser_proxies") is not None and takeover_active(conf, user, browser_ports(user)[1]):
        raise Refused("the owner is using this browser")
    SIGNING.add(uid)
    try:
        with signin_free(conf):
            if conf.get("_browser_proxies"):
                conf["_browser_proxies"].before_fill(uid)
            cdp = SigninCdp(port, browser_uid, tables=tables, limit=time.monotonic() + SIGNIN_TOTAL)
        with cdp:
            confirmed = confirm_job(conf, job, "signin")
            signin_check_pages(conf, user, confirmed)
            login, label, source = open_login(conf, confirmed["login"], confirmed.get("task"), store)
            if login.get(MADE):         # before the hub keeps an origin and before the browser gets a byte of it
                raise Refused(MADE_NO_SIGNIN)
            if confirmed.get("source") is not None and source != confirmed["source"]:
                raise Refused("the hub and the copy name different source logins, so the login is not used")
            protect(conf, confirmed, login)
            if login.get("totp"):
                totp_now(login["totp"])
            origin = signin_origin(login["url"])
            browser_records(conf, user, confirmed["login"], {"origins": [origin], "cookies": []})
            signin_keep(conf, job, {"origins": [origin], "cookies": []})

            def keep(record):
                browser_records(conf, user, confirmed["login"], record)
                # the hub keeps what the clear needs: never the broker's scopes
                signin_keep(conf, job, {key: record[key] for key in ("origins", "cookies")})
            with signin_free(conf):
                scripted = browser_scripts(conf, user)
                if origin in scripted or "*" in scripted:
                    browser_prepare_login(cdp, {origin})
                    browser_scripts(conf, user, clear={origin})
                signed, with_code = signin_page(cdp, login, (lambda: totp_now(login["totp"])) if login.get("totp")
                                                else None, keep)
    finally:
        conf.setdefault("_last_fill", {})[uid] = time.time()
        SIGNING.discard(uid)
    if not signed:
        raise Refused(f"the sign-in on {origin} could not be confirmed: the page still asks for the login, or it went "
                      f"to another site" + (", after the authenticator code" if with_code else "") +
                      ". The password was never shown to you.")
    if signed == "password_only":
        log(f"filled new-password fields for {conf['agent']} on {origin} with {label!r} for job {job} (not submitted)")
        return {"ok": True, "v": PROTOCOL, "job": job, "origin": origin, "label": label, "authenticator": False,
                "password_only": True}
    log(f"signed {conf['agent']} in on {origin} with {label!r} for job {job}" + (" and a code" if with_code else ""))
    return {"ok": True, "v": PROTOCOL, "job": job, "origin": origin, "label": label, "authenticator": with_code}


# ---------------------------------------------------------------- the fleet's own store

def plain_values(value):
    """The secret values inside one stored item, for the check that the locked store holds none of them: the password
    and the authenticator seed of an item of ours, else the text itself. A value under 8 characters is left out,
    because such a text can stand in any file by chance (as a handover leaves it out)."""
    try:
        item = json.loads(value)
        if isinstance(item, dict) and isinstance(item.get(MADE), dict):     # a key that the fleet made (made_login)
            item = item[MADE]
        found = [item[k] for k in ("password", "totp") if isinstance(item.get(k), str)] if isinstance(item, dict) else []
    except ValueError:
        found = []
    return [v for v in (found or [value]) if len(v) >= 8]


class LocalStore:
    """The fleet's own store: the owner's logins and keys in one file on this machine, which the agents' user can
    neither read nor open. No account, no organization and no network.

    The file holds {"v": 1, "items": {id: {key, value, note, made_at}}} — an item of the shape that the rest of the
    broker already reads — encrypted with the configured age program (X25519 and ChaCha20-Poly1305) to the public
    half of the store key, and opened with that key. A value goes to age on its standard input, never in an argument
    or the environment, and a locked store that still holds a value in plain is not written. The store is read again
    for every request, so a removed key or a replaced file counts at once, and a save takes the store's lock, because
    two requests of the broker can write this one file at the same time.
    """
    LIMIT = 4 * 1024 * 1024         # the most bytes of the opened store, as the journal's limit

    def __init__(self, conf):
        self.conf = conf
        self.recipient = public_key(conf["store_key"], "store key")     # owner and mode are checked before age reads it
        self.opened()               # a store that does not open counts before the hub's job is used up

    def opened(self):
        """The store's items, inside the broker only."""
        text = read_private(self.conf["store"], "store")
        if ARMOR not in text:
            raise Refused("the vault store is not a locked file")
        read_private(self.conf["store_key"], "store key")
        r = run([self.conf["age"], "-d", "-i", self.conf["store_key"]], text)
        if r is None or r.returncode != 0:
            raise Refused("the vault store cannot be opened with this machine's store key")
        try:
            if len(r.stdout) > self.LIMIT:
                raise ValueError()
            data = json.loads(r.stdout)
            items = data["items"] if isinstance(data, dict) and data.get("v") == STORE else None
            good = isinstance(items, dict) and all(
                canonical_id(i) == i and isinstance(x, dict) and set(x) == {"key", "value", "note", "made_at"}
                and plain_line(x["key"], 200) and isinstance(x["value"], str) and isinstance(x["note"], str)
                and isinstance(x["made_at"], (int, float)) and not isinstance(x["made_at"], bool)
                for i, x in items.items())
            if not good:
                raise ValueError()
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise Refused("the vault store cannot be read") from None
        return items

    def keep(self, items):
        """Lock the store and put it in the place of the old one: a new file of mode 600, made complete beside it."""
        data = json.dumps({"v": STORE, "items": items}, sort_keys=True)
        if len(data) > self.LIMIT:
            raise Refused("the vault store is full, so nothing was saved")
        r = run([self.conf["age"], "-a", "-r", self.recipient], data)
        if r is None or r.returncode != 0 or ARMOR not in r.stdout:
            raise Refused("the vault store could not be locked, so nothing was saved")
        for item in items.values():         # a store that is not locked is not written, as a copy that is not
            for value in plain_values(item["value"]):       # locked is not sent (handover)
                if value in r.stdout:
                    raise Refused("the vault store was not locked, so nothing was saved")
        path, temp = self.conf["store"], self.conf["store"] + ".new"
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(r.stdout)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, path)
        except OSError:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise Refused("the vault store could not be saved") from None
        try:
            sync_folder(os.path.dirname(os.path.abspath(path)))     # the save stays also after a loss of power
        except OSError:
            pass                    # the new store is already in its place: this is no failure of the save

    def locked(self):
        """The store's lock, as a file descriptor: one writer at a time. Closing it gives the lock back."""
        fd = os.open(self.conf["store"] + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                     getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            os.close(fd)
            raise Refused("the vault store is in use, so nothing was saved") from None
        return fd

    def add(self, name, value, note=""):
        """Save one item and give its id. The store is read and written under its lock."""
        if not plain_line(name, 200) or not isinstance(value, str) or not isinstance(note, str):
            raise Refused("the vault store needs a name of 1 to 200 characters for an item")
        fd = self.locked()
        try:
            items = self.opened()
            sid = str(uuid.uuid4())
            while sid in items:
                sid = str(uuid.uuid4())
            items[sid] = {"key": name, "value": value, "note": note, "made_at": time.time()}
            self.keep(items)
        finally:
            os.close(fd)
        return sid

    def put(self, sid, name, value, note="", replace=False):
        """Save one item under the id that it has in the owner's vault (deposit): "new", or "same" when the store holds
        that value under that id already. Another value under that id is refused, because one reference names one
        value in every vault of the fleet: a delivery never changes what a name already means here.

        replace: the owner replaced the value of this reference (the central vault's signed replace, and the hub's
        word with a delivery of it). Then another value goes into the place of the stored one, "replaced", but only
        over an item with this same note: a delivery replaces what a delivery saved, never a login that this vault
        made or that the owner saved here himself. The store is one file that is made whole beside the old one and
        then takes its place (keep), so a replace that fails leaves the old value whole."""
        if canonical_id(sid) != sid or not plain_line(name, 200) or not isinstance(value, str) or \
                not isinstance(note, str):
            raise Refused("the vault store needs an id and a name of 1 to 200 characters for an item")
        fd = self.locked()
        try:
            items = self.opened()
            if sid in items:
                try:
                    same = json.loads(items[sid]["value"]) == json.loads(value)
                except ValueError:
                    same = items[sid]["value"] == value
                if same:
                    return "same"
                if not replace:
                    raise Refused("this machine's vault store holds another value under this reference, so nothing "
                                  "was saved")
                if items[sid]["note"] != note:
                    raise Refused("the value under this reference did not come here from the owner's vault, so it is "
                                  "not replaced")
            saved = "replaced" if sid in items else "new"
            items[sid] = {"key": name, "value": value, "note": note, "made_at": time.time()}
            self.keep(items)
        finally:
            os.close(fd)
        return saved

    def remove(self, sid, note):
        """Remove the item with this id when its note is exactly `note` (withdraw): "removed", or "absent" when the
        store holds no such item. An item with another note is refused and stays. The note is read and the item
        removed under the store's lock, so no save comes between them."""
        if canonical_id(sid) != sid:
            raise Refused("the vault store needs the id of an item")
        fd = self.locked()
        try:
            items = self.opened()
            if sid not in items:
                return "absent"
            if items[sid]["note"] != note:
                raise Refused("this login was not delivered here, so it is not removed")
            del items[sid]
            self.keep(items)
        finally:
            os.close(fd)
        return "removed"

    def item(self, sid):
        """One item of the store: {id, key (its name), value, note}."""
        found = self.opened().get(str(sid).lower())
        if not found:
            raise Refused("this machine's vault store has no such login")
        return dict(found, id=str(sid).lower())

    def probe(self, ref):
        """Can this vault open this login? The fixed codes of a probe: no part of a login leaves."""
        def result(state, reason):
            return {"login": ref, "state": state, "reason": reason}
        try:
            item = self.item(SECRET_REF.fullmatch(ref).group(1))
        except Refused as e:
            return result("not_readable", "not_found" if "no such login" in str(e) else "error")
        try:
            value = made_login(item["value"]) or json.loads(item["value"])     # a key that the fleet made, or other
            good = isinstance(value, dict) and isinstance(value.get("username", ""), str) and \
                isinstance(value.get("password"), str) and value["password"]
        except (ValueError, TypeError, Refused):
            good = False
        return result("readable", "ok") if good else result("not_readable", "bad_format")

    # What create() asks of the store for a new login: one save, and a look-up by its name and its mark.
    def named(self, name):
        """The ids of the items with exactly this name."""
        return sorted(i for i, x in self.opened().items() if x["key"] == name)

    def notes(self, ids):
        items = self.opened()
        return {i: items[i]["note"] for i in ids if i in items}

    def create(self, name, value, note):
        """Exactly one save: ("created", id), or ("refused", None) when nothing was made. The store is one file on
        this machine, which is made complete beside the old one and then takes its place, so a save that fails leaves
        the store as it was."""
        try:
            return "created", self.add(name, value, note)
        except Refused:
            return "refused", None

    def login(self, item):
        """The broker's own new item, read again: its values are fingerprinted from the store, not from memory."""
        return check_login(self.item(item)["value"])


# ---------------------------------------------------------------- new logins (create_login)

def sync_folder(path):
    """Make a new name in this folder safe against a loss of power: the file's own sync does not keep its name."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Journal:
    """This broker's record of every new login that it was asked to make, in its private state folder. A broker can
    end between its one save and the record of what came of it, and a look-up that finds nothing does not prove that
    an earlier save failed. So the journal decides: a request_id gets a create call only while it has no record, the
    record is kept before the call, and a save with an unknown outcome is only looked for by its mark. No record is
    ever dropped. One exclusive lock, held for the life of the broker, gives the journal to one process."""
    LIMIT, RESERVE = 4 * 1024 * 1024, 256
    STATES = ("creating", "created", "registered", "unknown", "failed", "discarded")
    FIELDS = {"request_id", "title", "hub", "db", "state", "login", "started_at", "updated_at", "binding", "mark"}

    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        folder = os.path.dirname(os.path.abspath(path))
        info = os.stat(folder)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("the vault's state folder must belong to the vault user and have mode 700")
        self.lock = os.open(path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.records = self.load()
            if any(r["state"] == "creating" for r in self.records):     # a broker that ended during its create call
                for r in self.records:
                    if r["state"] == "creating":
                        r.update(state="unknown", updated_at=self.clock())
                self.save(self.records)
        except (OSError, ValueError, Refused):
            os.close(self.lock)
            raise Refused("the vault's record of its saves cannot be read, so it makes no login") from None

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > self.LIMIT:
                raise ValueError()
            records = json.loads(f.read().decode())
        good = isinstance(records, list) and all(
            isinstance(r, dict) and set(r) == self.FIELDS and canonical_id(r["request_id"]) == r["request_id"]
            and r["state"] in self.STATES and isinstance(r["binding"], str) and isinstance(r["mark"], str)
            and (r["login"] is None or (isinstance(r["login"], str) and SECRET_REF.fullmatch(r["login"]))) for r in records)
        if not good or len({r["request_id"] for r in records}) != len(records):
            raise ValueError()
        return records

    def save(self, records, reserve=0):
        """Keep the journal: a new file of mode 600, made complete beside the old one and then put in its place."""
        data = json.dumps(records, sort_keys=True).encode()
        if len(data) > self.LIMIT - reserve:
            raise Refused(NO_RECORD)
        temp = self.path + ".new"
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.path)
            sync_folder(os.path.dirname(os.path.abspath(self.path)))    # the record stays also after a loss of power
        except OSError:
            raise Refused(NO_RECORD) from None

    def get(self, request_id):
        return next((r for r in self.records if r["request_id"] == request_id), None)

    def begin(self, record):
        """The record of a new save, kept before its create call. A journal without room refuses, and nothing is sent."""
        self.save(self.records + [record], reserve=self.RESERVE)
        self.records.append(record)

    def change(self, record, must=False, **changes):
        """A later state of a record. `must`: a state that the next step depends on."""
        record.update(changes, updated_at=self.clock())
        try:
            self.save(self.records)
        except Refused:
            if must:
                raise

    def made(self, request_id, binding, login):
        """True when this broker made this login for this request: the hub's word alone is not enough to use it."""
        record = self.get(request_id)
        return bool(record and record["binding"] == binding and record["login"] == str(login).lower()
                    and record["state"] in ("created", "registered"))

    def close(self):
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None


def plain_line(value, most):
    """One line of 1 to `most` characters with no space at either end and no control character, as the hub gives it."""
    return isinstance(value, str) and 1 <= len(value) <= most and value == value.strip() and \
        not re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", value)


def creation(data, agent):
    """What a new login is bound to, from the hub's fields: the request, the hub generation, the agent, the task, its
    attempt and the input. `binding` is the checksum that the journal keeps with the save, so the same request cannot
    come back with other values."""
    request = canonical_id(data.get("request_id"))
    task, attempt, db, url = (data.get(k) for k in ("task", "attempt", "db", "url"))
    try:
        parts = urllib.parse.urlsplit(url) if plain_line(url, 500) else None
        address = bool(parts) and parts.scheme in ("https", "http") and bool(parts.hostname) and \
            parts.username is None and parts.password is None
    except ValueError:
        address = False
    if not (request and isinstance(task, str) and 0 < len(task) < 64 and isinstance(attempt, int)
            and not isinstance(attempt, bool) and attempt > 0
            and isinstance(db, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", db)
            and plain_line(data.get("label"), 60) and plain_line(data.get("username"), 200) and address):
        raise Refused("The hub did not confirm this vault job.")
    if provider_site(urllib.parse.urlsplit(url).hostname):
        raise Refused("this login would be for a model provider's own site, and Fleet makes none: the owner signs in "
                      "to their own account in their own session")
    made = {"db": db, "agent": agent, "task": task, "attempt": attempt, "label": data["label"],
            "username": data["username"], "url": url}
    canonical = json.dumps(made, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return dict(made, request_id=request, binding=hashlib.sha256(canonical).hexdigest(),
                mark=f"fleet-create:{agent}:{request}")


def confirm_create(conf, job):
    """The hub's confirmation of a create job: every value of the new login comes from this answer, never from the
    request. It can be asked again while the job is open and gives the same values."""
    code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}", {"job": job, "kind": "create"})
    if code != 200 or not isinstance(data, dict) or data.get("ok") is not True or data.get("job") != job \
            or data.get("kind") != "create":
        reason = data.get("error") if isinstance(data, dict) else None
        raise Refused("the hub did not confirm this job" + (f": {reason}" if isinstance(reason, str) else ""))
    made = creation(data, conf["agent"])
    if data.get("mark") != made["mark"] or data.get("selector") is not None or data.get("source_url") is not None:
        raise Refused("The hub did not confirm this vault job.")       # the mark of this agent and this request only
    return made


UPPER, LOWER, DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"


def new_password(length=24):
    """A password with a capital letter, a small letter and a digit, each character with the same probability, from
    the system's source of random numbers (the form that the Mac vault makes)."""
    alphabet = UPPER + LOWER + DIGITS
    for _ in range(64):
        text = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in part for c in text) for part in (UPPER, LOWER, DIGITS)):
            return text
    raise Refused("the vault could not make a password")


def create(conf, job):
    """create_login: one new login for a confirmed job of the calling agent, with a password that this broker makes,
    saved in this machine's own store. The answer is the login's name, or one fixed sentence. `unknown` says that the
    item can exist: the same request again only looks for it by its mark, or finishes the hub's steps, and never makes
    a second save."""
    def unknown(text):
        return {"ok": False, "v": PROTOCOL, "unknown": True, "error": text}
    journal = conf.get("_journal")
    if journal is None:                 # the machine's own setup comes first: without it, nothing is asked
        raise Refused(NOT_SET_UP)
    store = LocalStore(conf)            # a store that does not open refuses here: no job is used and nothing is made
    made = confirm_create(conf, job)
    record = journal.get(made["request_id"])
    if record is not None and record["binding"] != made["binding"]:
        raise Refused(SAVE_CHANGED)
    if record is None:
        value = json.dumps({"username": made["username"], "password": new_password(), "url": made["url"]},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        now = journal.clock()
        record = {"request_id": made["request_id"], "title": made["label"], "hub": conf["hub"], "db": made["db"],
                  "state": "creating", "login": None, "started_at": now, "updated_at": now,
                  "binding": made["binding"], "mark": made["mark"]}
        journal.begin(record)           # kept before the call
        try:
            outcome, item = store.create(made["label"], value, made["mark"])
        except Exception:               # the save can have been made: an error here proves nothing
            outcome, item = "unknown", None
        del value
        # A record that stays `creating` in the file becomes `unknown` at the next start.
        journal.change(record, state={"created": "created", "refused": "failed"}.get(outcome, "unknown"),
                       login=f"bws://{item}" if outcome == "created" else None)
    elif record["state"] == "unknown":
        # Only looked for by its mark. An item that is not found leaves the record, and the request gets no second save.
        try:
            ids = store.named(record["title"])
            notes = store.notes(ids) if ids else {}
        except Refused:
            return unknown(SAVE_UNKNOWN)
        found = next((i for i in sorted(ids) if notes.get(i) == record["mark"]), None)
        if found:
            journal.change(record, state="created", login=f"bws://{found}")
    if record["state"] in ("failed", "discarded"):
        raise Refused(SAVE_REFUSED)
    if record["state"] not in ("created", "registered") or not record["login"]:
        return unknown(SAVE_UNKNOWN)
    if record["state"] == "created":
        # The hub learns the name and gets the fingerprints before the helper gets the answer. The item exists
        # now, so every failure here stays unknown: the same request again finishes these steps.
        try:
            code, data = hub(conf, "POST", f"/helper/vault/{conf['agent']}/created", {"job": job, "login": record["login"]})
            salts = data.get("fingerprint_salts") if isinstance(data, dict) else None
            if code != 200 or data.get("ok") is not True or data.get("job") != job or data.get("login") != record["login"] \
                    or not isinstance(salts, dict) or set(salts) != {"password", "totp"} \
                    or not all(re.fullmatch(r"[0-9a-f]{32}", str(v)) for v in salts.values()):
                return unknown(SAVE_UNREGISTERED)
            protect(conf, {"job": job, "fingerprint_salts": salts}, store.login(record["login"][6:]))
            journal.change(record, must=True, state="registered")
        except Refused as e:
            return unknown(str(e) if "agent's key" in str(e) else SAVE_UNREGISTERED)
    return {"ok": True, "v": PROTOCOL, "job": job, "login": record["login"]}


# ---------------------------------------------------------------- API requests (call_api)

def request_of(data):
    """What the hub asks this broker to send, from the fields of its confirmation of a request job. Each field is
    checked again here with a full match, so that no line end and no other host comes through."""
    request = canonical_id(data.get("request_id"))
    db, task, attempt, method, path, auth, body = (data.get(k) for k in ("db", "task", "attempt", "method", "path",
                                                                         "auth", "body"))
    named = API_HEADER.fullmatch(auth) if isinstance(auth, str) else None
    headers = data.get("headers") or {}
    taken = {named.group(1).lower()} if named else set()
    if not (isinstance(headers, dict) and len(headers) <= API_HEADERS_MAX and all(
            isinstance(n, str) and API_NAME.fullmatch(n) and n.lower() not in API_FIXED and n.lower() not in taken
            and isinstance(v, str) and API_VALUE.fullmatch(v) for n, v in headers.items())
            and len({n.lower() for n in headers}) == len(headers)):
        raise Refused("The hub did not confirm this vault job.")
    try:
        size = 0 if body is None else len(body.encode()) if isinstance(body, str) else -1
    except UnicodeError:
        size = -1
    if not (data.get("kind") == "request" and request and isinstance(db, str) and GENERATION.fullmatch(db)
            and plain_line(task, 63) and isinstance(attempt, int) and not isinstance(attempt, bool) and attempt > 0
            and isinstance(method, str) and method in API_METHODS and isinstance(path, str) and API_PATH.fullmatch(path)
            and (auth in ("bearer", "basic") or (named and named.group(1).lower() not in API_AUTH_FIXED))
            and 0 <= size <= API_BODY):
        raise Refused("The hub did not confirm this vault job.")
    limit = data.get("timeout")         # plan C7: the agent's own time for the service's answer
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, (int, float)) or not 0 < limit < 1e7):
        raise Refused("The hub did not confirm this vault job.")
    return {"request_id": request, "db": db, "task": task, "attempt": attempt, "method": method, "path": path,
            "auth": auth, "headers": dict(sorted(headers.items())),
            "body": body.encode() if size else None,      # no body: absent, null or empty
            "limit": limit}


def private_host(host):
    """True for an address of the hub's private range (100.64.0.0/10) in plain dotted form: four decimal parts with
    no leading zero. It is the one place that the broker reaches without TLS."""
    parts = host.split(".")
    return len(parts) == 4 and all(re.fullmatch(r"0|[1-9][0-9]{0,2}", p) and int(p) < 256 for p in parts) \
        and parts[0] == "100" and 64 <= int(parts[1]) <= 127


def origin(url):
    """(the scheme, the host, scheme://host[:port]) of a saved login's address, written again from its parts and
    without the scheme's own port. None when that text is not visible ASCII without a quote and a backslash, or the
    port is no number."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    site = f"{parts.scheme}://" + (f"[{host}]" if ":" in host else host) + \
        (f":{port}" if port not in (None, {"https": 443, "http": 80}.get(parts.scheme)) else "")
    return (parts.scheme, host, site) if host and re.fullmatch(r"[!#-\[\]-~]+", site) else None


def quoted(text):
    """A value in curl's config format: in double quotes, with a backslash before each backslash and quote, and \\t
    for a tab."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t") + '"'


def unescaped(text):
    """The text with the JSON string escapes undone, in one pass from the left: `\\\\u00e9` stays a backslash and the
    text u00e9. The two halves of one character (a surrogate pair) are joined; a half alone stays as it is."""
    text = ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else UNDO.get(m.group(2), m.group(2)), text)
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass")


def gives_back(body, values):
    """True when an answer's body has one of the login's secret values: as it is, or as a JSON string writes it."""
    undone = unescaped(body.decode("utf-8", "replace"))
    return any(value.encode() in body or value in undone for value in values)


def curl_config(call, login, body=None):
    """(what the curl child reads on its standard input, the secret values that its answer must not show). The key is
    only in this text: no argument and no environment variable has it. The text first permits no protocol and its
    last line permits the one of the address, so a text that is cut short sends nothing. curl follows no redirect and
    tries one time. The address is the origin of the saved login only, with HTTPS; without TLS only in the hub's
    private range. The agent's own headers are written as they were confirmed, after the body's default type so that
    a type of its own wins, and before the one that carries the key, which no header of the agent's may name.
    `body`: the number of the open file that has the body. The values: the login's password and
    seed, and the Basic value that the request sends. A short value can appear in any text by chance, so it is not
    looked for (as in a locked copy)."""
    scheme, host, site = origin(login["url"]) or (None, None, None)
    if not site:
        raise Refused(BAD_ADDRESS)
    if scheme not in ("http", "https") or (scheme != "https" and not private_host(host)):
        raise Refused(NOT_HTTPS)
    basic = None
    if call["auth"] == "basic":         # base64 carries every value
        basic = base64.b64encode(f"{login['username']}:{login['password']}".encode()).decode()
        header = "Authorization: Basic " + basic
    elif re.search(r"[\x00-\x08\x0a-\x1f\x7f]", login["password"]):
        raise Refused(NO_HEADER)        # a line end or another control character cannot be in a header line
    else:
        header = ("Authorization: Bearer " if call["auth"] == "bearer" else call["auth"][7:] + ": ") + login["password"]
    limit = call.get("limit") or REQUEST_LIMIT
    lines = ['proto = "-all"', "silent", "globoff", "include", "no-buffer", "http1.1", 'noproxy = "*"', "max-redirs = 0",
             f"max-time = {limit}", f"connect-timeout = {min(limit, 15)}",
             f'request = "{call["method"]}"', 'header = "Accept: application/json"',
             f'user-agent = "{USER_AGENT}"']         # an agent's own User-Agent header, below, wins
    own = call.get("headers") or {}
    if body is not None:
        if not any(n.lower() == "content-type" for n in own):   # the agent's own type wins; JSON when it named none
            lines.append('header = "Content-Type: application/json"')
        lines.append(f'data-binary = "@/dev/fd/{body}"')
    elif call["method"] in ("POST", "PUT", "PATCH"):
        lines.append('header = "Content-Length: 0"')        # a method with a body: an empty one, said so
    lines += ["header = " + quoted(f"{name}: {value}") for name, value in sorted(own.items())]
    lines += ["header = " + quoted(header), "url = " + quoted(site + call["path"]), f'proto = "={scheme}"']
    values = [v for v in (login["password"], login.get("totp")) if v and len(v) >= 8]
    if basic and len(login["password"]) >= 8:
        values.append(basic)
    return ("\n".join(lines) + "\n").encode(), values


def head(data):
    """(the status of the service's answer, where its body begins) in the output of curl with headers, or None while
    the head is not complete. An interim answer (1xx) comes before the real one and is not the answer."""
    at = 0
    while True:
        m = HEAD.match(data, at)
        if not m:
            return None
        if int(m.group(1)) >= 200:
            return int(m.group(1)), m.end()
        at = m.end()


class Child:
    """The curl child of one request, in a process group of its own, so that all of it ends at once. Its arguments are
    the same for every request and it gets no environment of the broker: the options, with the address and the key,
    come on its standard input. `body`: the number of the open file with the request's body, which the child reads."""
    def __init__(self, program, request_id, scope, body=None):
        self.request_id, self.scope, self.canceled = request_id, scope, False
        self.taking, self.gone = threading.Lock(), threading.Event()
        self.proc = subprocess.Popen([program, "-q", "--config", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
                                     start_new_session=True, pass_fds=() if body is None else (body,))

    def end(self):
        """End the child and all of its process group. Until the broker has taken the child's status (`status`), the
        pid is the child's own, also when the child has ended: the signal never goes to another process."""
        with self.taking:
            if self.proc.returncode is None:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except OSError:
                    pass

    def status(self):
        """Wait for the end of the child and take its status: curl's exit status, or a negative number for a signal.
        Only then is `gone` set: a cancel answers after it."""
        while True:
            with self.taking:
                if self.proc.poll() is not None:
                    self.gone.set()
                    return self.proc.returncode
            time.sleep(0.01)

    def answer(self, config, most, limit=None):
        """Give the child its options and read its output: (the child's status, the status of the service's answer or
        None, at most `most` bytes of its body). The broker ends the child when the body has `most` bytes, when the
        head is longer than a head can be, and at the time limit. It never reads more and never waits longer."""
        limit = threading.Timer(limit or REQUEST_LIMIT, self.end)
        limit.daemon = True
        limit.start()
        data, found = b"", None
        try:
            try:
                with self.proc.stdin as options:
                    options.write(config)
            except OSError:
                pass                    # the child ended first: its status says how
            while True:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                data += chunk
                found = found or head(data)
                if (len(data) - found[1] >= most) if found else (len(data) > HEAD_LIMIT):
                    self.end()          # enough: the rest is not read
                    break
        except Exception:
            self.end()                  # never leave a child; its status then says that a signal ended it
        code = self.status()
        limit.cancel()
        self.proc.stdout.close()
        return (code,) + ((found[0], data[found[1]:found[1] + most]) if found else (None, b""))


class Requests:
    """This broker's requests (call_api): the identity of each request that it started, in its private state folder;
    the children that run now; and the task attempts whose requests a cancel stopped (in memory). The record decides
    that a request is sent once: a request_id gets a child only while it has no record, and the record is kept before
    the child starts. It has no answer and no body. The newest KEEP records of ended requests stay. One exclusive
    lock, held for the life of the broker, gives the record to one process. `lock`: the broker's own lock, which a
    request gives up while it waits for its child; `running` and `stopped` change only with that lock."""
    LIMIT, KEEP, GUARDS = 262144, 256, 1024
    FIELDS = {"request_id", "agent", "db", "task", "attempt", "job", "started_at"}

    def __init__(self, path, lock):
        self.path, self.lock, self.running, self.stopped = path, lock, [], []
        info = os.stat(os.path.dirname(os.path.abspath(path)))
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("the vault's state folder must belong to the vault user and have mode 700")
        self.file = os.open(path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.records = self.load()
        except (OSError, ValueError, Refused):
            os.close(self.file)
            raise Refused("the vault's record of its requests cannot be read, so it sends none") from None

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > self.LIMIT:
                raise ValueError()
            records = json.loads(f.read().decode())
        if not isinstance(records, list) or not all(isinstance(r, dict) and set(r) == self.FIELDS
                                                    and canonical_id(r["request_id"]) == r["request_id"] for r in records):
            raise ValueError()
        return records

    def get(self, request_id):
        return next((r for r in self.records if r["request_id"] == request_id), None)

    def begin(self, record):
        """The record of a new request, kept before its child starts: a new file of mode 600, made complete beside the
        old one and then put in its place. The oldest records of ended requests go; a request that runs keeps its
        record. Without the record, nothing is sent."""
        live = {child.request_id for child in self.running}
        ended = [r["request_id"] for r in self.records if r["request_id"] not in live]
        old = set(ended[:max(0, len(ended) - self.KEEP + 1)])
        records = [r for r in self.records if r["request_id"] not in old] + [record]
        temp = self.path + ".new"
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(records, sort_keys=True).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.path)
            sync_folder(os.path.dirname(os.path.abspath(self.path)))    # the record stays also after a loss of power
        except OSError:
            raise Refused(NO_REQUEST_RECORD) from None
        self.records = records

    def stop(self, scope):
        """A cancel of one task attempt: from now on no request of that scope starts, and each of its children that
        runs is ended. The count of those children, or None when the broker cannot prove that the attempt has no
        child: one did not end in time, or one of the attempt came with another key and is not ended."""
        if scope not in self.stopped:
            self.stopped = (self.stopped + [scope])[-self.GUARDS:]
        mine = [child for child in self.running if child.scope == scope]
        for child in mine:
            child.canceled = True
            child.end()
        until = time.monotonic() + PATIENCE
        # The thread of each request takes its child's status without the broker's lock, and sets `gone` after it.
        gone = all([child.gone.wait(max(0, until - time.monotonic())) for child in mine])
        other = any(child.scope != scope and child.scope[1:] == scope[1:] for child in self.running)
        return len(mine) if gone and not other else None

    def close(self):
        """End each child that runs, and give the record to the next process."""
        for child in list(self.running):
            child.end()
        if self.file is not None:
            os.close(self.file)
            self.file = None


def send(conf, job):
    """call_api: one HTTP request for a confirmed job of the calling agent, to the origin of the saved login and with
    its key, which never leaves the broker. The answer is the status of the service's answer and a bounded body. A
    refusal says that nothing went out. `unknown` says that the request can have gone out: it is never sent again,
    and the broker keeps no answer."""
    def unknown(text, **more):
        return dict({"ok": False, "v": PROTOCOL, "unknown": True, "error": text}, **more)
    calls = conf.get("_requests")
    if calls is None:                   # the machine's own setup comes first: without it, nothing is asked
        raise Refused(NO_REQUESTS)
    store = LocalStore(conf)            # a broken vault must not use up the job
    confirmed = confirm_job(conf, job, "request")
    call = request_of(confirmed)
    if not SECRET_REF.fullmatch(confirmed["login"]):
        raise Refused(SAVED_ONLY)
    # What a cancel names: the key that came with the request (its checksum only), the agent, and the hub's
    # generation, task and attempt.
    scope = (hashlib.sha256(conf["agent_key"].encode()).hexdigest(), conf["agent"], call["db"], call["task"], call["attempt"])
    # The known identity comes first: a request that was started before can have gone out, also when its task attempt
    # was stopped afterwards. Only a request that never started is refused by the guard of a cancel.
    if calls.get(call["request_id"]):   # started before, also by a broker process that has ended
        log(f"request job={job}: started before, not sent again")
        return unknown(REPEATED)
    if scope in calls.stopped:          # a cancel named this task attempt: no login is read
        raise Refused(STOPPED)
    login = open_login(conf, confirmed["login"], call["task"], store)[0]
    if not swap_call(conf, confirmed, call, login):
        raise Refused(SWAP_CALL)
    if not mint_fits(confirmed, login):
        raise Refused(MINT_SITE)
    protect(conf, confirmed, login)
    body = None
    try:
        if call["body"] is not None:    # a private file without a name in the state folder, complete before the child starts
            body = tempfile.TemporaryFile(dir=os.path.dirname(os.path.abspath(calls.path)))
            body.write(call["body"])
            body.flush()
            body.seek(0)
        config, values = curl_config(call, login, body and body.fileno())
        calls.begin({"request_id": call["request_id"], "agent": conf["agent"], "db": call["db"], "task": call["task"],
                     "attempt": call["attempt"], "job": job, "started_at": time.time()})       # kept before the child
        child = Child(conf[REQUEST_KEY], call["request_id"], scope, body and body.fileno())
    except OSError:
        raise Refused(NOT_STARTED) from None
    finally:
        if body is not None:
            body.close()
    calls.running.append(child)
    # The body that is read: the part that can be shown, and enough after it that a secret value which begins in that
    # part is whole, also as JSON writes it at its longest (six bytes for each UTF-16 unit).
    most = ANSWER_LIMIT + max((3 * len(value.encode("utf-16-le")) for value in values), default=1)
    calls.lock.release()                # only here: a cancel and a status are served while the child runs
    try:
        code, status, got = child.answer(config, most, call["limit"])
    finally:
        calls.lock.acquire()
        calls.running.remove(child)
    del config, login
    if status is not None and status <= 599 and (code == 0 or len(got) >= most):
        log(f"request job={job}: HTTP {status}")
        reply = {"ok": True, "v": PROTOCOL, "job": job, "status": status}
        if gives_back(got, values):     # looked for in all that was read, before any cut: no part of the body is shown
            return dict(reply, withheld="key")
        cut = len(got) > ANSWER_LIMIT
        try:                            # a cut can be inside one character: its first bytes are then left out
            text = codecs.getincrementaldecoder("utf-8")().decode(got[:ANSWER_LIMIT], not cut)
        except UnicodeDecodeError:
            text = "\x00"
        if "\x00" in text:
            return dict(reply, withheld="binary")
        return dict(reply, body=text, truncated=cut)
    if code in NOT_SENT:
        raise Refused(UNREACHABLE)
    if child.canceled and code < 0:
        log(f"request job={job}: stopped by a cancel")
        return unknown(CANCELED, canceled=True)
    log(f"request job={job}: outcome not known")
    return unknown(SENT_UNKNOWN)


def cancel(conf, req):
    """cancel: end each request of one task attempt that came with this caller's key, and refuse a later one. The hub
    is not asked: the end of a request is always safe. `stopped` is said only after the broker took the status of
    each child that it ended."""
    calls = conf.get("_requests")
    if calls is None:
        raise Refused(NO_REQUESTS)
    db, task, attempt = req.get("db"), req.get("task"), req.get("attempt")
    if not (isinstance(db, str) and GENERATION.fullmatch(db) and plain_line(task, 63) and isinstance(attempt, int)
            and not isinstance(attempt, bool) and attempt > 0):
        raise Refused("a cancel request needs db, task and attempt")
    ended = calls.stop((hashlib.sha256(conf["agent_key"].encode()).hexdigest(), conf["agent"], db, task, attempt))
    if ended is None:
        raise Refused(NO_PROOF)
    log(f"cancel {task} attempt {attempt}: ended {ended}")
    return {"ok": True, "v": PROTOCOL, "task": task, "attempt": attempt, "stopped": True, "ended": ended}


# ---------------------------------------------------------------- the owner's signature (central vault)
#
# The central vault seals a copy only to a machine key that the owner signed, and its backup only to a recovery key
# that the owner signed, so that a hub that is broken into cannot add a machine of its own. The owner's key is an ECDSA
# P-256 key of his Mac (CryptoKit), and the standard library has no ECDSA, so its verification is here, in plain
# Python, and nothing else of it: no key is made and nothing is signed. Every value that it reads is public -- the
# statement, the signature and the owner's public key -- so it needs no protection against timing.

# NIST P-256 (FIPS 186-4 D.1.2.3; SEC 2 secp256r1): the curve y^2 = x^3 + a*x + b over the field of the prime p, and
# its base point G of the prime order n. The cofactor is 1: every point of the curve but infinity has the order n.
P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_A = P256_P - 3
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
          0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def on_curve(point):
    """A point (x, y) of P-256: two numbers of the field that solve the curve's equation."""
    x, y = point
    return 0 <= x < P256_P and 0 <= y < P256_P and (y * y - x * x * x - P256_A * x - P256_B) % P256_P == 0


def point_add(one, two):
    """The sum of two points of the curve, in affine coordinates. None is the point at infinity."""
    if one is None:
        return two
    if two is None:
        return one
    (x1, y1), (x2, y2) = one, two
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:         # a point and its negative (and P-256 has no point with y = 0)
            return None
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P          # one point twice: the tangent
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P256_P, -1, P256_P) % P256_P          # two points: the line through them
    x3 = (slope * slope - x1 - x2) % P256_P
    return x3, (slope * (x1 - x3) - y1) % P256_P


def point_times(k, point):
    """k times a point of the curve: double and add, from the highest bit of k."""
    result = None
    for bit in bin(k)[2:]:
        result = point_add(result, result)
        if bit == "1":
            result = point_add(result, point)
    return result


def ecdsa_verified(point, digest, r, s):
    """True when (r, s) is an ECDSA signature by the public key `point` over this SHA-256 digest (FIPS 186-4 6.4.2).
    r and s must both be in 1..n-1. There is no low-s rule: CryptoKit makes either s, and both are valid."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    e = int.from_bytes(digest, "big")   # SHA-256 is exactly as long as n (256 bits), so all of it is used
    w = pow(s, -1, P256_N)
    found = point_add(point_times(e * w % P256_N, P256_G), point_times(r * w % P256_N, point))
    return found is not None and found[0] % P256_N == r


def der_signature(raw):
    """(r, s) of a signature in DER, read strictly: one SEQUENCE of two INTEGERs, each positive and in its shortest
    form, and nothing after it. None for anything else. A P-256 signature is at most 72 bytes, so every length in it
    has its one-byte form, and a longer form is refused as not the shortest."""
    if len(raw) < 2 or raw[0] != 0x30 or raw[1] >= 0x80 or raw[1] != len(raw) - 2:
        return None
    body, numbers = raw[2:], []
    for _ in range(2):
        if len(body) < 3 or body[0] != 0x02 or body[1] >= 0x80 or not 1 <= body[1] <= len(body) - 2:
            return None
        size, number = body[1], body[2:2 + body[1]]
        if number[0] & 0x80 or (size > 1 and number[0] == 0 and not number[1] & 0x80):
            return None                 # a negative number, or a zero byte in front that the number does not need
        numbers.append(int.from_bytes(number, "big"))
        body = body[2 + size:]
    if body or not all(numbers):        # more after the two numbers, or a number that is zero
        return None
    return numbers[0], numbers[1]


def owner_key(text):
    """The point of one owner key: the standard base64, padded, of 65 bytes 04 || X || Y (CryptoKit's
    x963Representation), which must be a point of the curve. ValueError for anything else. The cofactor is 1, so a
    point of the curve needs no other check of its order."""
    if not isinstance(text, str):
        raise ValueError("not an owner key")
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode() != text or len(raw) != 65 or raw[0] != 4:
        raise ValueError("not an owner key")
    point = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
    if not on_curve(point):
        raise ValueError("not an owner key")
    return point


def p256_public_b64(scalar):
    """Uncompressed P-256 public point (base64 of 04 || X || Y) for a private scalar in 1..P256_N-1."""
    if not (isinstance(scalar, int) and 1 <= scalar < P256_N):
        raise ValueError("invalid P-256 scalar")
    x, y = point_times(scalar, P256_G)
    return base64.b64encode(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).decode("ascii")


def p256_sign_der_b64(scalar, text):
    """RFC 6979 deterministic ECDSA P-256 signature (DER base64) over UTF-8 `text`, verifiable by owner_signed_twice."""
    h1 = hashlib.sha256(text.encode("utf-8")).digest()
    e = int.from_bytes(h1, "big")
    x_bytes = scalar.to_bytes(32, "big")
    h1_mod = (e % P256_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = hmac.new(k_mac, v + b"\x00" + x_bytes + h1_mod, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    k_mac = hmac.new(k_mac, v + b"\x01" + x_bytes + h1_mod, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P256_N:
            r = point_times(cand, P256_G)[0] % P256_N
            s = (pow(cand, -1, P256_N) * (e + r * scalar)) % P256_N
            if r and s:
                def _der_int(n):
                    body = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
                    return b"\x02" + bytes([len(body)]) + body
                seq = _der_int(r) + _der_int(s)
                return base64.b64encode(b"\x30" + bytes([len(seq)]) + seq).decode("ascii")
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()


# A second opinion on the owner's signature (the owner's "OpenSSL as a second check" of 20 November 2026, for "each
# release and the vault's owner signatures"): a statement that the central vault or a machine broker takes
# (signed_statement: the central vault's pin, unpin, recovery, grant, ungrant, pool, unpool and replace, its list's
# client-add, client-end and client-first, and a broker's
# handover pin) counts only when our ECDSA above and this machine's OpenSSL both take its signature
# (owner_signed_twice), wherever the machine has an OpenSSL that passes the probe: RFC 6979 A.2.5's signature of
# "sample", and the same signature with one bit changed. Every supported Linux
# system has OpenSSL (its ca-certificates depends on it). The door (door.owner_signed, since c7ca3a0e2) and the hub
# (hub.phone_signed, since 20 November 2026) take owner_signed_twice too, and each keeps a statement's answer for
# its process, because the door checks each of the owner's yeses again at each fetch, and the hub asks before it
# takes its one lock for a phone's yes; owner_signed alone is our ECDSA, which the apps' test vectors and the tests
# call.
# releases.py makes a second check of the same kind for each release; this file stands alone, so it has its own, made
# for a check that must end within its caller's wait.
# Our own code decides alone where no OpenSSL place holds a program that passes the probe: no program there, one that
# cannot be started, or one that runs and does not take the probe's signature or takes its changed copy. So a forged
# statement that our ECDSA took would still pass where OpenSSL breaks in that way on the fixed probe: twice in one
# check while a program is kept (after its no, and in the new probe), and once in a check that has none kept (the
# first check of a process, or the one after a check that found none). That is the price of a vault that keeps
# working with a broken OpenSSL, as on a machine with none. An OpenSSL that is there and could not be asked (it ran
# out of time, a signal ended it, its files could not be written, no process could be started for it) refuses that
# one statement with its own words (owner_statement) and a line in the log, and the kept program stays kept, so the
# next check asks it again: nobody turns the second check off, or opens a probe, by loading the machine.
# All the runs of one check share OPENSSL_WAIT seconds, and a run that is not done when they end is ended, so one
# check stays within the hub's 10-second wait for the central vault's answer (hub.CENTRAL_WAIT).
OPENSSL_PLACES = ("/usr/bin/openssl", "/opt/homebrew/opt/openssl@3/bin/openssl",
                  "/usr/local/opt/openssl@3/bin/openssl")
OPENSSL_WAIT = 5                    # seconds for all the runs of one check (about 15 ms each run): the central vault
#                                     makes them under its one request lock
ABSENT = "absent"                   # what a run says when no program can be started at that place
UNKNOWN = "unknown"                 # what the probe says when a run of it could not be asked
OPENSSL_SAYS = "Verified OK"        # what `openssl dgst -verify` says of a good signature, beside its status 0
_P256_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")   # the DER head of a P-256 key
_OWNER_PROBE = ((0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
                 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299), b"sample",
                (0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8))
_openssl = []                       # [the program] once one is found in this process; empty before, or with none


def der_of(r, s):
    """(r, s) as a DER signature in its shortest form: what der_signature reads back."""
    def number(n):
        raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
        raw = b"\0" + raw if raw[0] & 0x80 else raw
        return b"\x02" + bytes([len(raw)]) + raw
    body = number(r) + number(s)
    return b"\x30" + bytes([len(body)]) + body


def openssl_verify_p256(program, point, message, signature, until=None):
    """What the OpenSSL program at this path says of `signature` (DER) as an ECDSA signature of `message` (over its
    SHA-256) by the P-256 key `point`: True for its status 0 with its line, False when it ran and did not take it,
    ABSENT when no program can be started at this path, None when it could not be asked otherwise (its files could not
    be written, it ran out of time, a signal ended it). The run ends by `until`, a time.monotonic() value, else
    OPENSSL_WAIT seconds from now. Its files go to the service's own runtime directory where systemd gives one (a
    tmpfs), else to the temporary folder."""
    folder = None
    try:
        folder = tempfile.mkdtemp(prefix="fleet-p256-",
                                  dir=(os.environ.get("RUNTIME_DIRECTORY") or "").split(":")[0] or None)
        x, y = point
        key = base64.b64encode(_P256_HEAD + b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))
        pem = b"-----BEGIN PUBLIC KEY-----\n" + b"\n".join(key[i:i + 64] for i in range(0, len(key), 64)) + \
            b"\n-----END PUBLIC KEY-----\n"
        names = ("key.pem", "message", "signature")
        for name, data in zip(names, (pem, bytes(message), bytes(signature))):
            with open(os.path.join(folder, name), "wb") as f:
                f.write(data)
        key_file, text_file, signature_file = (os.path.join(folder, name) for name in names)
        wait = OPENSSL_WAIT if until is None else until - time.monotonic()
        if wait <= 0:
            return None             # the check's time is gone: OpenSSL could not be asked
        try:
            done = subprocess.run([program, "dgst", "-sha256", "-verify", key_file, "-signature", signature_file,
                                   text_file], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=wait)
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.EACCES, errno.ENOEXEC):
                return ABSENT       # no program can be started here
            return None             # it could not be started now (no process, no memory)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return False                # a value that no key or signature is
    except (OSError, subprocess.SubprocessError):
        return None                 # no folder or file of ours, no time: OpenSSL could not be asked
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
    if done.returncode < 0:
        return None                 # a signal ended it
    return done.returncode == 0 and done.stdout.decode("utf-8", "replace").strip() == OPENSSL_SAYS


def owner_verifier(again=False, until=None):
    """The first OpenSSL of OPENSSL_PLACES that takes RFC 6979's P-256 signature of "sample" and refuses it with one
    bit changed; None when no place has such a program (then our own ECDSA decides alone); UNKNOWN when a run of the
    probe could not be asked (then this check refuses). The kept program changes only at a definite end: a program
    that it found is kept for the process, with none found it looks again at the next check, and UNKNOWN leaves what
    was kept as it was. `again` probes anew in any case; `until` is the end of the check's time
    (openssl_verify_p256)."""
    held = _openssl[:1]             # one read: another thread can empty the list between a test and an index
    if held and not again:
        return held[0]
    point, message, (r, s) = _OWNER_PROBE
    good = der_of(r, s)
    forged = good[:-1] + bytes([good[-1] ^ 1])
    for program in OPENSSL_PLACES:
        if not (os.path.isfile(program) and os.access(program, os.X_OK)):
            continue
        takes = openssl_verify_p256(program, point, message, good, until)
        if takes is None:
            return UNKNOWN
        if takes is not True:       # no program here after all, or one that does not verify P-256
            continue
        refuses = openssl_verify_p256(program, point, message, forged, until)
        if refuses is None:
            return UNKNOWN
        if refuses is False:
            _openssl[:] = [program]
            return program
    _openssl[:] = []                # none: the next check looks again
    return None


def _unasked():
    """What a check says when OpenSSL could not be asked: None, which refuses this one statement with its own words
    (owner_statement), with a line in the log. The kept program stays kept: the next check asks it again, and only its
    definite no on the probe's good signature, or its absence, starts a new probe."""
    log("owner statement refused once: this machine's OpenSSL could not be asked (the next check asks it again)")
    return None


def openssl_takes(point, message, signature):
    """True when this machine has no OpenSSL that passes the probe, or when its OpenSSL takes this signature too;
    False when it refuses it; None when OpenSSL could not be asked (_unasked). After OpenSSL's no, the same program is
    given the probe's good signature: when it takes it, the program works and its no stands; when it does not, or the
    program is gone, every place is probed anew, so a program that stopped working refuses nothing by itself, and with
    none left our own ECDSA decides, as on a machine with none. All its runs share OPENSSL_WAIT seconds."""
    until = time.monotonic() + OPENSSL_WAIT
    program = owner_verifier(until=until)
    if program is None:
        return True
    if program == UNKNOWN:
        return _unasked()
    said = openssl_verify_p256(program, point, message, signature, until)
    if said is True:
        return True
    if said is None:
        return _unasked()
    if said is False:
        probe_point, probe_message, (r, s) = _OWNER_PROBE
        still = openssl_verify_p256(program, probe_point, probe_message, der_of(r, s), until)
        if still is True:
            return False            # a program that works refused this signature
        if still is None:
            return _unasked()
    program = owner_verifier(again=True, until=until)      # the program no longer works, or is gone
    if program is None:
        return True
    if program == UNKNOWN:
        return _unasked()
    said = openssl_verify_p256(program, point, message, signature, until)
    if said is True or said is False:
        return said
    return _unasked()               # it could not be asked, or it went away within this check


def owner_signer(conf, statement, signature):
    """The first of the owner's keys that signed exactly these statement bytes (UTF-8), by our own ECDSA, as its point
    with the signature's DER bytes; None when none did. signature is the standard base64, padded, of the DER form
    (CryptoKit's derRepresentation), over SHA-256 of the statement."""
    try:
        raw = base64.b64decode(signature, validate=True)
        digest = hashlib.sha256(statement.encode("utf-8")).digest()
    except ValueError:                  # also a UnicodeError: a text that is not UTF-8 was signed by nobody
        return None
    found = der_signature(raw) if base64.b64encode(raw).decode() == signature else None
    if found is None:
        return None
    for text in conf["owner_keys"]:
        try:
            point = owner_key(text)
            if ecdsa_verified(point, digest, *found):
                return point, raw
        except ValueError:              # load_config refused such a key; this reads them again for one request
            continue
    return None


def owner_signed(conf, statement, signature):
    """True when one of the owner's keys signed exactly these statement bytes, by our own ECDSA alone (owner_signer):
    the first of owner_signed_twice's two checks, which the door and the hub take since 20 November 2026."""
    return owner_signer(conf, statement, signature) is not None


def owner_signed_twice(conf, statement, signature):
    """owner_signed with this machine's OpenSSL as a second check (openssl_takes): True when both take the signature,
    False when one of them refuses it, None when OpenSSL could not be asked. The first key that our ECDSA takes
    decides, so one call makes one check of OpenSSL, however often a key is listed."""
    return owner_signed_by(conf, statement, signature)[0]


def owner_signed_by(conf, statement, signature):
    """(owner_signed_twice's answer, the hash of the key that signed): the hash is key_hash's of that key, and None
    when no key of conf signed these bytes by our own ECDSA."""
    found = owner_signer(conf, statement, signature)
    if found is None:
        return False, None
    (x, y), raw = found
    by = hashlib.sha256(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).hexdigest()
    return openssl_takes((x, y), statement.encode("utf-8"), raw), by


def key_hash(text):
    """The name of one public key in an end and in a record: the SHA-256 of its 65 bytes, in lowercase hex."""
    return hashlib.sha256(base64.b64decode(text)).hexdigest()


def canonical(value):
    """The one text of a JSON value that the vault and the owner's app both sign."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def client_fields(said, kind):
    """True when the own fields of a statement about the owner's devices have their form (F17, 1.2). An end names 1 to
    END_KEYS different keys by their hashes, sorted, as one text with commas. A device has a name, a kind (an iPhone
    never by client-first: no iPhone's key is one of owner_keys), one line as its label, and keys that are points of
    the curve and all different: a list key that is the sign key too would sign with no touch."""
    if kind == "client-end":
        named = said["keys"].split(",") if isinstance(said["keys"], str) else []
        return 1 <= len(named) <= END_KEYS and all(KEY_HASH.fullmatch(k) for k in named) and \
            named == sorted(set(named))
    if not (isinstance(said["device"], str) and CLIENT_DEVICE.fullmatch(said["device"]) and said["os"] in CLIENT_OS
            and plain_line(said["label"], CLIENT_LABEL)) or (kind == "client-first" and said["os"] == "iphone"):
        return False
    try:
        points = [owner_key(said[name]) for name in ("sign", "list", "save") if name in said]
    except ValueError:
        return False
    return len(set(points)) == len(points)


def launch_fields(said):
    """True when the own fields of a launch statement have their strict canonical form: `expires` is a whole Unix
    second strictly after `at` and at most LAUNCH_MAX_TTL (1 hour) after it, and `machines` is 1 to LAUNCH_MACHINES
    distinct valid machine names (never DOOR_MACHINE), sorted and joined by commas."""
    if type(said.get("expires")) is not int:
        return False
    ttl = said["expires"] - said["at"]
    if ttl <= 0 or ttl > LAUNCH_MAX_TTL:
        return False
    raw = said.get("machines")
    if not isinstance(raw, str) or not raw:
        return False
    names = raw.split(",")
    return 1 <= len(names) <= LAUNCH_MACHINES \
        and all(MACHINE.fullmatch(m) is not None and m != DOOR_MACHINE for m in names) \
        and names == sorted(set(names))


def owner_statement(conf, req, kind):
    """The owner's statement of this kind ({v, kind, fleet, at, and its machine, recipient, login, agent and sha256 as
    STATEMENTS says}), signed by a key that signs his decisions (decision_keys, signed_statement)."""
    return signed_statement(conf, req, kind, decision_keys(conf))[0]


def signed_statement(conf, req, kind, keys, whose="the owner"):
    """(a statement of this kind, the hash of the key that signed it), after its form, its fleet and a signature of one
    of `keys`, by both checks (owner_signed_by). The statement must be the canonical text of what it holds, so the
    vault checks the very bytes that the app signed; and it must name this fleet, so a statement of another fleet is no
    use here. `whose` names the holder of the keys in the refusal."""
    statement, signature = req.get("statement"), req.get("signature")
    if not isinstance(statement, str) or not isinstance(signature, str):
        raise Refused("a signed statement needs its statement and its signature")
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        said = None
    if not isinstance(said, dict) or canonical(said) != statement:
        raise Refused("the statement is not in its canonical form")
    fields = STATEMENTS[kind] | ({"save"} if kind == "client-add" and said.get("os") == "iphone" else set())
    if set(said) != fields or said["kind"] != kind or type(said["v"]) is not int or said["v"] != 1 \
            or type(said["at"]) is not int or said["at"] < 0 or not isinstance(said["fleet"], str) \
            or not all(isinstance(said.get(k, ""), str)
                       for k in ("machine", "recipient", "login", "agent", "sha256", "site")) \
            or ("sha256" in said and not re.fullmatch(r"[0-9a-f]{64}", said["sha256"])) \
            or ("machine" in said and not MACHINE.fullmatch(said["machine"])) \
            or ("recipient" in said and not RECIPIENT.fullmatch(said["recipient"])) \
            or ("login" in said and not (SECRET_REF.fullmatch(said["login"]) and said["login"] == said["login"].lower())) \
            or ("agent" in said and not AGENT_NAME.fullmatch(said["agent"])) \
            or (kind in ("client-add", "client-end", "client-first") and not client_fields(said, kind)) \
            or (kind == "launch" and not launch_fields(said)):
        raise Refused(f"the statement is not a valid {kind} statement")
    if said["fleet"] != conf["fleet"]:
        raise Refused("the statement is for another fleet")
    signed, by = owner_signed_by({"owner_keys": keys}, statement, signature)
    if signed is None:
        raise Refused("the vault could not check the owner's signature this time, so the statement is not taken; it "
                      "can be sent again")
    if not signed:
        raise Refused(f"the statement does not carry a valid signature of {whose}")
    return said, by


def not_ahead(said, kind):
    """Refused when the statement is dated more than PIN_AHEAD after this vault's clock (choice C50)."""
    if said["at"] - time.time() > PIN_AHEAD:
        raise Refused(f"the owner's {kind} is dated more than a day after this vault's clock, so it is not kept")


# ---------------------------------------------------------------- the central vault

def central_config(conf):
    """A central vault's configuration (load_config): its own keys and no other."""
    if conf.get("central") is not True or set(conf) != CENTRAL_KEYS:
        raise SystemExit("A central vault's configuration needs exactly: " + ", ".join(sorted(CENTRAL_KEYS)) +
                         ", with central true; no hub, no worker_uid or worker_group, no agent, no Bitwarden key and "
                         "no curl, ssh or write key")
    uid = conf["hub_uid"]
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0 or uid == os.getuid():
        raise SystemExit("hub_uid must be the user ID of the hub's user, never the vault user's")
    if not isinstance(conf["fleet"], str) or not FLEET_ID.fullmatch(conf["fleet"]):
        raise SystemExit("fleet must be the fleet's ID: 16 lowercase hex characters")
    keys = conf["owner_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= OWNER_KEYS:
        raise SystemExit(f"owner_keys must list 1 to {OWNER_KEYS} public keys of the owner")
    for text in keys:
        try:
            owner_key(text)
        except ValueError:
            raise SystemExit("each of owner_keys must be the base64 of an uncompressed P-256 public key (65 bytes: "
                             "04, X, Y) that is a point of the curve") from None
    for key in ("age", "age_key", "store", "store_key", "socket", "state"):
        if not isinstance(conf[key], str) or not os.path.isabs(conf[key]):
            raise SystemExit(f"{key} must be an absolute path")
    unchangeable(conf["age"], "The age program")
    return conf


def kept_record(record, unpinned=False):
    """One record of the state: {recipient, at}. An unpin keeps its machine's record with no recipient."""
    return isinstance(record, dict) and set(record) == {"recipient", "at"} and type(record["at"]) is int and (
        isinstance(record["recipient"], str) and RECIPIENT.fullmatch(record["recipient"]) is not None
        or unpinned and record["recipient"] is None)


def kept_grant(record):
    """One grant record of the state: {machine, at}, with no machine after an ungrant."""
    return isinstance(record, dict) and set(record) == {"machine", "at"} and type(record["at"]) is int and (
        record["machine"] is None or isinstance(record["machine"], str) and MACHINE.fullmatch(record["machine"]))


def kept_pool(record):
    """One pool record of the state: {in, at}."""
    return isinstance(record, dict) and set(record) == {"in", "at"} and type(record["at"]) is int and \
        isinstance(record["in"], bool)


def central_state(conf):
    """The owner's signed records, read again for every request: {"v": 1, "pins": {machine: {recipient, at}},
    "recovery": {recipient, at} or None, "grants": {login: {agent: {machine, at}}}, "pool": {login: {in, at}},
    "removed": {login: at}, "values": {login: {sha256, at}}}. An unpin keeps its machine's record, with no recipient,
    and an ungrant and an unpool keep theirs too, so a statement older than them, which the hub could send again, is
    refused as old. "removed" is not the owner's: it names each login that remove took out, so that no value comes in
    under its name again (intake). "values" has the owner's newest replace statement of each login: the checksum of
    the copy that it is about, and its time, so an older copy cannot come back (intake). No file is no record, and a
    state of the format before grants, before remove or before replace has none."""
    if not os.path.lexists(conf["state"]):
        return {"v": STATE, "pins": {}, "recovery": None, "grants": {}, "pool": {}, "removed": {}, "values": {}}
    try:
        data = json.loads(read_private(conf["state"], "state"))
        if isinstance(data, dict):
            data.setdefault("grants", {})
            data.setdefault("pool", {})
            data.setdefault("removed", {})
            data.setdefault("values", {})
        good = isinstance(data, dict) and set(data) == {"v", "pins", "recovery", "grants", "pool", "removed", "values"} \
            and data["v"] == STATE and isinstance(data["pins"], dict) \
            and all(MACHINE.fullmatch(m) and kept_record(x, unpinned=True) for m, x in data["pins"].items()) \
            and (data["recovery"] is None or kept_record(data["recovery"])) \
            and isinstance(data["grants"], dict) and all(
                SECRET_REF.fullmatch(ref) and isinstance(held, dict) and all(
                    KEPT_AGENT.fullmatch(agent) and kept_grant(x) for agent, x in held.items())
                for ref, held in data["grants"].items()) \
            and isinstance(data["pool"], dict) and all(SECRET_REF.fullmatch(ref) and kept_pool(x)
                                                       for ref, x in data["pool"].items()) \
            and isinstance(data["removed"], dict) and all(SECRET_REF.fullmatch(ref) and ref == ref.lower()
                                                          and type(at) is int for ref, at in data["removed"].items()) \
            and isinstance(data["values"], dict) and all(
                SECRET_REF.fullmatch(ref) and ref == ref.lower() and isinstance(x, dict) and set(x) == {"sha256", "at"}
                and isinstance(x["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", x["sha256"]) is not None
                and type(x["at"]) is int for ref, x in data["values"].items())
    except (ValueError, RecursionError):
        good = False
    if not good:
        raise Refused("the central vault's state cannot be read")
    return data


def keep_state(conf, state):
    """Write the central vault's state whole (keep_file). "values" is written only when it has a record: until the
    owner's first replace, the file is one that the program from before replace reads."""
    keep_file(conf["state"], {k: v for k, v in state.items() if k != "values" or v}, "state")


def keep_file(path, data, what):
    """Write one file of the central vault's whole: a new file of mode 600, made complete beside the old one and then
    put in its place, as the store is kept."""
    temp = path + ".new"
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)        # also when a file of an earlier failure was there
            f.write(json.dumps(data, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    except OSError:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise Refused(f"the central vault's {what} could not be saved, so nothing changed") from None
    try:
        sync_folder(os.path.dirname(os.path.abspath(path)))
    except OSError:
        pass                            # the new file is already in its place: this is no failure of the save


def new_file(path, text):
    """Make a file of mode 600 that nothing replaces, and give True; False when a file is there already, which stays.
    It is written whole beside the name and synced, then linked to the name, which fails over a file that is there, and
    the folder is synced, so the file is on the disk before anybody uses what it says. OSError when it cannot be made."""
    temp, made = f"{path}.{secrets.token_hex(8)}.new", True
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(temp, path)
        except FileExistsError:
            made = False
        sync_folder(os.path.dirname(os.path.abspath(path)))
    finally:
        try:
            os.unlink(temp)
        except OSError:
            pass
    return made


# ---- the signer of each kept record (F17, design A, 1.1 and 1.5)
#
# The state keeps what the owner signed and the statement's own time, and no signer. So this vault keeps, in a file of
# its own, who signed each record that is in force and when it took the statement, by its own clock: after the end of a
# device, the app shows what that device gave. The kinds that have it: pin, unpin, grant, ungrant, model_grant (as a
# grant), pool, unpool, default_pool and replace; client-add and client-end keep the same two in the list itself.
# `recovery` has none: a vault with a list takes none and makes no backup (central_signed, export). A pool record that
# this vault ended itself (a key that moves money came into a pooled secret, intake) keeps the signer of the pool
# statement before it: that record then names who pooled the secret, not who ended it, and only this vault's log says
# that it left the pool.

def beside(conf, name):
    """A file of the central vault's own folder, which its state is in."""
    return os.path.join(os.path.dirname(os.path.abspath(conf["state"])), name)


def kept_signer(record):
    """One record of the signers' file: {at, by, when}. `at` is the time that the statement names."""
    return isinstance(record, dict) and set(record) == {"at", "by", "when"} and type(record["at"]) is int and \
        type(record["when"]) is int and isinstance(record["by"], str) and KEY_HASH.fullmatch(record["by"]) is not None


def held_signers(conf):
    """{"v": 1, "pins": {machine: record}, "grants": {login: {agent: record}}, "pool": {login: record}, "values":
    {login: record}}, the state's own places. A record says who signed the state's record only while the two have one
    `at`; else the signer is not known, as for each record from before this file and for one that the program from
    before it took after a put-back. So a file that cannot be read stops nothing: each signer in it is not known."""
    none = {"v": CLIENT_LIST, "pins": {}, "grants": {}, "pool": {}, "values": {}}
    path = beside(conf, SIGNERS)
    if not os.path.lexists(path):
        return none
    try:
        data = json.loads(read_private(path, "signers"))
        good = isinstance(data, dict) and set(data) == set(none) and data["v"] == CLIENT_LIST \
            and all(isinstance(data[part], dict) for part in ("pins", "grants", "pool", "values")) \
            and all(kept_signer(x) for part in ("pins", "pool", "values") for x in data[part].values()) \
            and all(isinstance(held, dict) and all(kept_signer(x) for x in held.values())
                    for held in data["grants"].values())
    except (ValueError, Refused):
        good = False
    if not good:
        log("signers: the file cannot be read, so the signer of each record in it is not known")
    return data if good else none


def keep_signer(conf, kind, said, by):
    """Keep who signed a statement that this vault takes now, before the state keeps the statement's record: a vault
    that cannot keep the signer takes no statement. When the state's write fails after this one, the old record's
    signer is not known until a statement of that record is taken again."""
    signers = held_signers(conf)
    record = {"at": said["at"], "by": by, "when": int(time.time())}
    if kind in ("grant", "ungrant", "model_grant"):
        signers["grants"].setdefault(said["login"], {})[said["agent"]] = record
    elif kind in ("pool", "unpool", "default_pool"):
        signers["pool"][said["login"]] = record
    elif kind == "replace":
        signers["values"][said["login"]] = record
    else:
        signers["pins"][said["machine"]] = record
    keep_file(beside(conf, SIGNERS), signers, "record of who signed")


# ---- the list of the owner's devices (F17, design A, 1.2)
#
# An entry is one device of the owner's: its name, its kind, its label and its public keys. Its sign key signs the
# owner's decisions (an iPhone's save key, which asks for the face, in its place), and its list key signs only
# client-add and client-end. `by` is the hash of the key that signed the entry in, and `when` this vault's own time of
# it. The ended set is the hashes of each key that ended, with the same two: it only grows, and a key in it never
# comes back. Each statement counts by itself: no time and no order decides between two, so an end counts at once, for
# ever, and by whatever way it came, also before the add of its device, which the hub could hold back.
#
# The list is in force from the moment when its file is there, and then this vault reads no owner_keys of its
# configuration any more: root's step that changes them changes nothing here. The file is made with the list's first
# list key (first_list_key), and by nothing else. So a fleet whose devices have no list key stays as it was before the
# list: its owner_keys count, root's install changes them, and its recovery key opens its backup (N10: the rule turns on
# by the fleet's own state, and never by a release).
# Not built here, and their places: the ends and the new list of `founderizer-reclaim` (F17 4.2 and 1.4) go through
# `owner` too, and its write needs a lock of this file's writers, because the process that serves writes the same file
# (F8-vault-read.md R3.4, point 6); the list intake (4.6), which gives several statements in one request (1.2 rule 6);
# the signed status (1.3), which gives the whole ended set and the signers; keeper.age and keeper.json (1.1).

def client_keys(entry):
    """The public keys of one device: its sign key, its list key when it has one, and an iPhone's save key."""
    return [entry[name] for name in ("sign", "list", "save") if entry.get(name)]


def kept_key(text):
    """True for the text of a public key that is a point of the curve."""
    try:
        owner_key(text)
    except ValueError:
        return False
    return True


def kept_by(record):
    """The signer and the time of a kept entry or end: the hash of a key, or None for what root gave with no
    statement."""
    return (record["by"] is None or isinstance(record["by"], str) and KEY_HASH.fullmatch(record["by"]) is not None) \
        and type(record["when"]) is int


def kept_client(entry):
    """One entry of the list. An entry that is only one of owner_keys has no kind, no label and no list key: nobody
    told this vault more of it, until a listed device adds it (client_add)."""
    if not isinstance(entry, dict) or set(entry) - {"save"} != {"device", "os", "label", "sign", "list", "by", "when"} \
            or ("save" in entry) != (entry["os"] == "iphone"):
        return False
    bare = (entry["os"], entry["label"], entry["list"]) == (None, "", None)
    return (bare or entry["os"] in CLIENT_OS and bool(plain_line(entry["label"], CLIENT_LABEL))) \
        and isinstance(entry["device"], str) and CLIENT_DEVICE.fullmatch(entry["device"]) is not None \
        and all(kept_key(entry[name]) for name in ("sign", "list", "save") if name in entry
                and not (bare and name == "list")) and kept_by(entry)


def kept_end(record):
    """One key of the ended set: {by, when, held}; held: an entry of the list had it, so it counts for no signer."""
    return isinstance(record, dict) and set(record) == {"by", "when", "held"} and isinstance(record["held"], bool) and \
        kept_by(record)


def held_clients(conf):
    """The list of the owner's devices, read again for every request: {"v": 1, "entries": [entry], "ended": {hash:
    {by, when, held}}}, or None while this vault has no list. A list that cannot be read is refused, and owner_keys
    never take its place: else the damage of one file would bring back each key that ended."""
    path = beside(conf, CLIENTS)
    if not os.path.lexists(path):
        return None
    try:
        data = json.loads(read_private(path, "list of devices"))
        good = isinstance(data, dict) and set(data) == {"v", "entries", "ended"} and data["v"] == CLIENT_LIST \
            and isinstance(data["entries"], list) and all(kept_client(e) for e in data["entries"]) \
            and isinstance(data["ended"], dict) \
            and all(KEY_HASH.fullmatch(k) and kept_end(x) for k, x in data["ended"].items())
    except (ValueError, RecursionError):
        good = False
    if not good:
        raise Refused("the central vault's list of the owner's devices cannot be read")
    return data


def decision_keys(conf):
    """The public keys that sign the owner's decisions: a broker's owner_keys, and those of a central vault with no
    list; with a list, the sign key of each entry, and an iPhone's save key in its place (F17, 1.3)."""
    clients = held_clients(conf) if conf.get("central") is True else None
    if clients is None:
        return conf["owner_keys"]
    return [e["save"] if e["os"] == "iphone" else e["sign"] for e in clients["entries"]]


def client_statement(conf, req, kind):
    """(the list, the statement, the hash of its signer) of one client-add or client-end: the checks of 1.2, rules 1 and
    2. Only a list key of an entry signs one, and an entry leaves the list with its end."""
    clients = held_clients(conf)
    if clients is None:
        raise Refused("this vault has no list of the owner's devices yet, so it takes no change of one")
    said, by = signed_statement(conf, req, kind, [e["list"] for e in clients["entries"] if e["list"]],
                                "a list key of the owner's devices")
    not_ahead(said, kind)
    return clients, said, by


def client_entry(said, by):
    """The entry of a device that a statement adds now."""
    return dict({name: said[name] for name in ("device", "os", "label", "sign", "list", "save") if name in said},
                by=by, when=int(time.time()))


def same_client(entry, said):
    """True when this entry is the device of the statement, with the same keys, kind and label."""
    return all(entry.get(name) == said.get(name) for name in ("device", "os", "label", "sign", "list", "save"))


def client_add(conf, req):
    """client-add: one device of the owner's into the list, signed by a list key of the list (F17, 1.2). The same
    statement again answers "same", so a retry is no error and changes no record. A device with a key that ended is
    refused, for ever: so is the add that the hub held back until after the end. A key or a name that another entry has
    is refused. A device whose sign key is one of owner_keys (an entry with no list key) takes the place of that entry:
    a fleet's second Mac gets its list key so, because root's way gives only the first one.

    The list holds at most OWNER_KEYS devices, and an add is refused while the ended set, the keys of the entries and
    this device's keys are more than ENDED_KEYS: then each key of the list can still end inside the cap (rule 4)."""
    clients, said, by = client_statement(conf, req, "client-add")
    saved = "same"
    if not any(same_client(e, said) for e in clients["entries"]):
        bare = next((e for e in clients["entries"] if not e["list"] and e["sign"] == said["sign"]), None)
        others = [e for e in clients["entries"] if e is not bare]
        entry = client_entry(said, by)
        keys = client_keys(entry)
        if any(key_hash(k) in clients["ended"] for k in keys):
            raise Refused("a key of this device ended, and a key that ended never comes back, so it is not added")
        if any(k in client_keys(e) for e in others for k in keys):
            raise Refused("another device of the list has a key of this device, so it is not added")
        if any(e["device"] == entry["device"] for e in others):
            raise Refused("another device of the list has this name, so this device is not added")
        if len(others) >= OWNER_KEYS:
            raise Refused(f"the list holds {OWNER_KEYS} devices, which is the most, so this device is not added")
        if len(clients["ended"]) + sum(len(client_keys(e)) for e in others) + len(keys) > ENDED_KEYS:
            raise Refused("the list has no more room for the end of a new device, so this device is not added")
        saved = "replaced" if bare else "new"
        clients["entries"] = others + [entry]
        keep_file(beside(conf, CLIENTS), clients, "list of the owner's devices")
    log(f"client-add statement of the owner's devices: {saved}")
    return {"ok": True, "kind": "client-add", "saved": saved, "device": said["device"]}


def client_end(conf, req):
    """client-end: the keys of one or more devices end, at once and for ever, signed by a list key of the list (F17,
    1.2). Each device of the list that has a key of the statement ends whole: its entry leaves the list, and each of its
    keys is in the ended set, also one that the signing device did not know. A key that this vault never held ends too
    (rule 4), so that its add, which the hub holds back, comes too late: at most UNKNOWN_ENDED of them for one signer,
    and never in the room that the ends of the list's own keys need. The end of a device of the list is never counted
    and never refused by a cap. No end names the device that signs it (rule 5): a fleet cannot shut itself out so."""
    clients, said, by = client_statement(conf, req, "client-end")
    named, ended = said["keys"].split(","), clients["ended"]
    held = {key_hash(k): e for e in clients["entries"] for k in client_keys(e)}
    if any(held[k] is held[by] for k in named if k in held):
        raise Refused("an end never names the device that signs it, so nothing ended")
    gone = [e for e in clients["entries"] if any(held.get(k) is e for k in named)]
    stay = [e for e in clients["entries"] if not any(e is g for g in gone)]
    now = {key_hash(k): {"by": by, "when": int(time.time()), "held": True} for e in gone for k in client_keys(e)}
    unknown = [k for k in named if k not in held and k not in ended]
    room = min(UNKNOWN_ENDED - sum(1 for x in ended.values() if x["by"] == by and not x["held"]),
               ENDED_KEYS - len(ended) - len(now) - sum(len(client_keys(e)) for e in stay))
    taken = unknown[:max(0, room)]
    now.update((k, {"by": by, "when": int(time.time()), "held": False}) for k in taken)
    if not now and len(taken) < len(unknown):
        raise Refused("this list key ended as many keys that this vault never held as it may, so nothing ended")
    if now:
        clients["entries"] = stay
        ended.update(now)
        keep_file(beside(conf, CLIENTS), clients, "list of the owner's devices")
    saved = "ended" if now else "same"
    log(f"client-end statement of the owner's devices: {saved}, {len(gone)} device(s) and {len(taken)} other key(s)")
    return {"ok": True, "kind": "client-end", "saved": saved, "devices": [e["device"] for e in gone],
            "left_out": len(unknown) - len(taken)}


def first_list_key(conf, req):
    """client-first, by root's way alone (`owner`, F17 1.2 rule 9): the list's first list key. The device's own sign key
    signs the statement, and it must be one of owner_keys: so it takes root on the hub's server and the owner's key, and
    neither of the two makes a list key alone. The list's file is made with it: this device with its list key, and each
    other key of owner_keys as an entry with no name of its own, no kind and no list key, which signs the owner's
    decisions as before. **A second first list key is refused** (R2-2), so nobody at the owner's unlocked Mac uses its
    root to put a list key of his own into the list: each later device comes by client-add. The same statement again
    answers "same": a lost answer is no error."""
    clients = held_clients(conf)
    said, by = signed_statement(conf, req, "client-first", conf["owner_keys"] if clients is None else
                                [e["sign"] for e in clients["entries"]])
    not_ahead(said, "client-first")
    if by != key_hash(said["sign"]):
        raise Refused("the statement names another key than the one that signed it, so nothing changed")
    if clients is None:
        keys = list(dict.fromkeys(conf["owner_keys"]))
        if said["list"] in keys:
            raise Refused("the list key is a key that signs the owner's decisions, so nothing changed")
        entries = [client_entry(said, by)] + [
            {"device": f"computer-{key_hash(k)[:8]}", "os": None, "label": "", "sign": k, "list": None, "by": None,
             "when": int(time.time())} for k in keys if k != said["sign"]]
        if len({e["device"] for e in entries}) < len(entries):
            raise Refused("another key of the owner's has this name in the list, so nothing changed")
        text = json.dumps({"v": CLIENT_LIST, "entries": entries, "ended": {}}, sort_keys=True)
        try:
            if new_file(beside(conf, CLIENTS), text):
                log("client-first statement of the owner's devices, by root's way: new")
                return {"ok": True, "kind": "client-first", "saved": "new", "device": said["device"]}
        except OSError:
            raise Refused("the central vault's list of the owner's devices could not be saved, so nothing "
                          "changed") from None
        clients = held_clients(conf)            # another run made the list first: that one counts
    if any(e["by"] == by and same_client(e, said) for e in clients["entries"]):
        return {"ok": True, "kind": "client-first", "saved": "same", "device": said["device"]}
    raise Refused("the list of the owner's devices has its first list key, so a second one is refused")


def pins(state):
    """The machines that have a key the owner signed now, and that key: the records of unpins are left out."""
    return {m: dict(x) for m, x in sorted(state["pins"].items()) if x["recipient"]}


def central_door_sign_key(conf):
    """(private_scalar, public_base64) of this central vault's P-256 key that signs Door envelopes, kept beside the
    central state at mode 600 and never exported or handed to the hub."""
    path = beside(conf, DOOR_SIGN_KEY)
    if not os.path.lexists(path):
        scalar = secrets.randbelow(P256_N - 1) + 1
        try:
            new_file(path, f"{scalar:064x}\n")
        except OSError:
            raise Refused("the central vault's door signing key could not be made") from None
    text = read_private(path, "door signing key").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise Refused("the central vault's door signing key is damaged")
    scalar = int(text, 16)
    if not 1 <= scalar < P256_N:
        raise Refused("the central vault's door signing key is out of range")
    return scalar, p256_public_b64(scalar)


def central_status(conf):
    """What the hub reads of the central vault: its keys, the owner's records and how many items it holds. Never a
    value and never a title."""
    state, store, clients = central_state(conf), LocalStore(conf), held_clients(conf)
    items = store.opened()
    return {"ok": True, "v": PROTOCOL, "central": True, "recipient": public_key(conf["age_key"], "key"),
            "store_recipient": store.recipient, "fleet": conf["fleet"], "owner_keys": len(decision_keys(conf)),
            "door_sign_public": central_door_sign_key(conf)[1],
            "pins": pins(state), "recovery": state["recovery"]["recipient"] if state["recovery"] else None,
            "grants": granted(state), "pool": pooled(state), "items": len(items),
            # each secret whose value moves money (MONEY_KEYS): the hub keeps it with the owner, and no default_pool
            # puts it into the pool; the reference only, never a value
            "money": sorted("bws://" + sid for sid, item in items.items() if moves_money(item)),
            # each reference that the store holds a value of: the hub owes no default_pool of any other, which this
            # program refuses (central_signed), so one name with no value never holds the app's round
            "stored": sorted("bws://" + sid for sid in items),
            # each secret that a signed unpool took out, which no default_pool puts back, and that this program serves
            # default_pool: the hub owes the owner's app no default_pool of these, and none to an older program
            "unpooled": sorted(ref for ref, x in state["pool"].items() if not x["in"]), "default_pools": True,
            "removes": True, "replaces": True,      # this program serves remove, and replace in intake (the hub asks)
            "key_addresses": True,                  # and key_addresses: the hub asks it only when this says so
            "hub_keys": True,                       # and hub_key, the key of the hub's Google file: the same rule
            # and scan_tags, with hub_key of the scan key, the same rule: its tags of this version (the hub asks only
            # one of its own), while its functions give their known answer (scan_sound)
            "scan_tags": SCAN_VERSION if SCAN_SOUND else None,
            "hub_key_ids": hub_key_ids(conf),       # the id of each key that hub_key gave: the hub asks again on news
            # the checksum of the copy of the newest replace of each login: no secret. A hub that stopped between
            # this vault's write and its own record of a replace reads here that a value changed.
            "values": {ref: x["sha256"] for ref, x in sorted(state["values"].items())},
            # this program serves make (the hub asks), and each key that this vault made: the hash of the value that the
            # store holds now, which opens nothing, and the request that made that value. A hub that stopped between
            # this vault's write and its own record reads here that a key or a new value was made, and the same request
            # again gives it the answer that it lost.
            "makes": True, "made": {"bws://" + sid: {k: value["requests"][-1][k] for k in ("hash", "request_id")}
                                    for sid, value in sorted(made_keys(items).items())},
            "lists": True,                          # this program takes client-add and client-end (the hub asks)
            # the list of the owner's devices, public keys alone, or None while this vault has none; the count of the
            # ended set. A list in force ends the recovery key's work (central_signed, export).
            "clients": {"entries": clients["entries"], "ended": len(clients["ended"])} if clients else None,
            "launches": True,
            "launch_pins": launch_claimed_pins(conf, state),
            "source": conf.get("_source")}


def fingerprint_list(items):
    """The fingerprints that the owner registered under one reference, of the form that fingerprints() makes: {kind,
    hash (64 lowercase hex), len}. A reference that was registered more than once has more than one value's rows."""
    return isinstance(items, list) and len(items) <= 32 and all(
        isinstance(x, dict) and set(x) == {"kind", "hash", "len"} and x["kind"] in ("password", "totp")
        and isinstance(x["hash"], str) and re.fullmatch(r"[0-9a-f]{64}", x["hash"]) is not None
        and type(x["len"]) is int for x in items)


def intake(conf, req):
    """intake: save in the central store one value that the owner sealed to this vault's key in his app. The hub
    gives the salts and the fingerprints that the owner registered under that reference, and the value is saved only
    when each of its own fingerprints is one of those, and its password's is there when the owner registered one: the
    rule of a deposit (the hub's helper_deposit_check), so the hub cannot put another value under a name that the
    owner gave. It is saved under the same reference, and another value under it is refused, as a deposit is. A name
    that remove took out takes no value again: else a hub that is broken into could remove a value that nobody holds
    yet and put its own under the owner's name, for his next grant to send.

    replace: with a statement that the owner signed (STATEMENTS "replace") about this login and this very copy (the
    SHA-256 of the sealed text), another value goes into the place of the one that the store holds: "replaced". Only
    the owner's key can say that, so the rule above stands: no hub puts a value of its own under his name. The
    statement must be newer than the newest one of this login, so that an older copy, which a hub can keep, cannot
    come back; the very same statement again is a retry. Its record is kept first and the store is written after it,
    one file that takes the place of the old one whole: a replace that stops between the two leaves the old value
    whole, and the same statement again ends it. With a statement, a login that the store does not hold is saved as
    new. A new value that names no address keeps the address of the stored one (kept_address). A title of another kind
    of key than the door target that the secret is bound to is refused: the statement does not sign the title. The
    answer names the fingerprints of the value that the store holds now, which are no secret: the hub compares a
    delivered copy with them (its helper_deposit_check).

    A reference whose key this vault made (make) takes no value from here, with or without a statement: only make puts
    a new value under it."""
    ref, title, item, text, salts, given = (req.get(k) for k in ("login", "title", "item", "ciphertext", "salts",
                                                                 "fingerprints"))
    m = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not (m and plain_line(title, 200) and item in ("login", "api_key") and isinstance(text, str)
            and ARMOR in text and len(text) <= COPY_MAX and isinstance(salts, dict)
            and all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp"))
            and fingerprint_list(given)):
        raise Refused("the intake request is not valid")
    state = central_state(conf)
    if ref.lower() in state["removed"]:
        raise Refused("this login was removed from the fleet, so no value is taken under its name again")
    said = None
    if "statement" in req or "signature" in req:
        said, by = signed_statement(conf, req, "replace", decision_keys(conf))
        if said["login"] != ref.lower():
            raise Refused("the statement is about another login")
        if said["sha256"] != hashlib.sha256(text.encode("utf-8")).hexdigest():
            raise Refused("the statement is about another copy than this one")
        record, last = {"sha256": said["sha256"], "at": said["at"]}, state["values"].get(ref.lower())
        if last is not None and last != record and said["at"] <= last["at"]:
            raise Refused("the vault holds a statement that is as new or newer, so nothing changed")
    store = LocalStore(conf)
    held = store.opened().get(m.group(1).lower())
    if held is not None and held["note"] == MADE:   # before the record of a statement: nothing changes here
        raise Refused("this vault made the key under this reference, so it takes no other value under it")
    if said is not None:
        # The title is the hub's word: the owner's replace signs the copy, never the title. One of another kind than the
        # door target that this secret is bound to (door_copy_text) is refused here, and no title ends that binding:
        # else a hub that is broken into names a provider's or a database's key an app's setting at its next replace.
        pin, named = held_door_targets(conf)["targets"].get(ref.lower()), door_title_prefix(title)
        if pin is not None and named is not None and not (
                pin == named or (named.endswith(":") and pin.startswith(named))):
            raise Refused("this secret is bound to another door target than its title names, so its value is not "
                          "replaced")
    read_private(conf["age_key"], "key")            # owner and mode are checked before age reads it
    r = run([conf["age"], "-d", "-i", conf["age_key"]], text)
    if r is None or r.returncode != 0:
        raise Refused("the owner's copy cannot be opened with the central vault's key")
    value = delivered(r.stdout, item)
    mine = {(x["kind"], x["hash"], x["len"]) for x in fingerprints(value, salts)}
    registered = {(x["kind"], x["hash"], x["len"]) for x in given}
    if not (mine <= registered and (all(k[0] != "password" for k in registered)
                                    or any(k[0] == "password" for k in mine))):
        raise Refused("the value does not match what the owner registered")
    if said is not None:
        # kept_address preserves the stored service origin on URL-less key rotation (Add secret); model_grant_value_ok
        # still revokes any model_grant whose rotated value became a login/money key or changed to another origin.
        value = kept_address(value, held)           # the key changes, its address stays
        if state["values"].get(ref.lower()) != record:
            keep_signer(conf, "replace", said, by)
            state["values"][ref.lower()] = record   # first: from here no older statement of this login is taken
            keep_state(conf, state)
    saved = store.put(m.group(1).lower(), title, canonical(value), TAKEN, replace=said is not None)
    pool = state["pool"].get(ref.lower())
    if pool and pool["in"] and moves_money({"value": canonical(value)}):
        # a key that moves money came into a secret of the pool (a replace): out of the pool, which only the owner's own
        # pool statement ends, so no seal reaches it by a pool from before (the Door area's read of the pool default).
        # The signers file keeps the signer of that earlier pool (keep_signer): no key of the owner's signed this end
        state["pool"][ref.lower()] = {"in": False, "at": pool["at"]}
        keep_state(conf, state)
        log(f"intake: {ref.lower()} moves money, so it left the pool")
    if said is not None:
        revoke_invalid_model_grants(conf, state, ref.lower(), canonical(value))
    log(f"intake: {ref.lower()} {saved}" + (", with the owner's replace statement" if said is not None else ""))
    return {"ok": True, "login": ref.lower(), "saved": saved,
            "fingerprints": [{"kind": k, "hash": h, "len": n} for k, h, n in sorted(mine)]}


def kept_address(value, held):
    """The value that a replace saves: the new one, with the address of the stored one when the new one names no
    address. A replace puts a new key in the place of the old one, and the address of the key's service is no part of
    the key: an API key that the owner saved with an address keeps it when his new save names none, so that an agent
    whose vault sends the key for it (call_api) still has the place to send it to. An address in the new value takes
    the place of the old one. The user name and the seed come from the new value only (C11): a replace by Add secret,
    which saves an API key with no user name and no seed, so repairs a key whose stored item had a login's user name,
    and that key reaches a session again. held: the stored item, or None."""
    try:
        old = json.loads(held["value"]) if held else None
    except ValueError:
        old = None
    if "url" in value or not isinstance(old, dict) or not isinstance(old.get("url"), str):
        return value
    try:
        return check_login(dict(value, url=old["url"]))
    except Refused:
        return value                    # an address that is no address any more: the new value as it came


# ---- the keys that this vault makes itself
#
# A made key guards a route that an agent of the fleet built for other agents. No person types it, and the hub never has
# its value: the route's checker gets the key's hash, and each reader's vault gets a sealed copy. The key is an item of
# the store with a note of its own (MADE), so that a seal, an export and a restore of the store carry it, and the note
# decides what is a made key: no request can put it on an item or take it off.
#
# The item's value is {"made": {"password", "url"}, "requests"}: the key inside the mark, as in each copy of it
# (copy_text) and in a broker's store (made_login). `url` is the route's site, because call_api sends a stored key only
# to the address that its item has; there is no user name, so the item has not the shape of a login (login_shaped).
# A program that is put back over this store finds no key where it reads one: the program from before make seals the
# value as it is, and no older broker and no Fleet Vault reads a key from such a copy; piece 1's program reads a
# password at the top, finds none and seals nothing. `requests` is the record of each value that the key had, the
# oldest first and the value of now last:
# {"request_id", "hash", "fingerprints"}, what the answer to that request said. It is in the item and not in the state
# file, because a made value is random: a record in a second file could name a value that the store never held, or miss
# one that it holds. Here the value and its record are one write of one file, a backup of the store carries both, and
# the state stays a file that the program from before reads. A made value never comes back: none comes in from outside
# (intake refuses the reference), and a request that has its record makes nothing again, also when a later one came
# after it.

def new_key():
    """A new made key: MADE_BYTES random bytes of the system's source, as base64url text with no padding. One text in
    some 10^14 has the shape of a key that moves money (MONEY_KEYS), which no default_pool takes: it is drawn again."""
    while True:
        secret = base64.urlsafe_b64encode(secrets.token_bytes(MADE_BYTES)).decode().rstrip("=")
        if not MONEY_KEYS.fullmatch(secret):
            return secret


def sha_form(secret):
    """The hash of a made key in the form `{SHA}` of a web server's password file, the base64 of the SHA-1 of the key,
    as nginx reads it (auth_basic_user_file). It opens nothing: nobody finds 256 random bits from their hash. SHA-1's
    known weakness is two texts with one hash, and not the finding of a text from its hash."""
    return "{SHA}" + base64.b64encode(hashlib.sha1(secret.encode(), usedforsecurity=False).digest()).decode()


def made_site(site):
    """True for the site of a made key: an origin in the one written form that the hub's lifecycle.key_site gives,
    `https://<host>` or `https://<host>:<port>` (swap_site), whose host is a DNS name with a dot, because the swap proxy
    checks a certificate of a public CA, and a public CA signs no name of one word. Not localhost.<x> nor <x>.localhost
    (RFC 6761 sends it to the loopback), and no
    label of hex digits after 0x, which some resolvers read as an address (0x7f.1 is 127.0.0.1)."""
    where = swap_site(site)
    if not where or "." not in where[0] or site != "https://" + swap_origin(*where):
        return False
    labels = where[0].split(".")
    return "localhost" not in (labels[0], labels[-1]) and not any(re.fullmatch(r"0x[0-9a-f]*", l) for l in labels)


def made_key(item):
    """The value of a key that this vault made, as {password, url, requests}; None for each other item. The note says
    which it is, and never the value. The store keeps it as {"made": {"password", "url"}, "requests"}."""
    if item["note"] != MADE:
        return None
    value = json.loads(item["value"])
    return dict(value[MADE], requests=value["requests"])


def made_keys(items):
    """{id: the value} of each key of the store's items that this vault made."""
    return {sid: made_key(item) for sid, item in items.items() if item["note"] == MADE}


def make(conf, req):
    """make: a new key of 256 random bits under a reference that the hub names, or, with `replaces`, a new value of a
    key that this vault made. The answer has the key's hash (sha_form) and the fingerprints made with the hub's salts,
    as an intake gives them, and never the value: the value leaves this vault only in a sealed copy (seal), with the
    mark "made".

    A new key needs its site (made_site), which is the item's address, and a reference that is new: this vault holds
    no value under it, removed none under it, and has no statement of the owner's about it. A statement from before
    would else count for the key: a grant would send it, and an old unpool would let it be removed. A new value needs
    an item that this vault made, so that nothing types over a value of the owner's. The site stays.

    One request_id gives one answer: the same request again gives the same reference, hash and fingerprints and makes
    nothing ("same"; "old" when a later request put a newer value in the place of its own). The hub names the reference
    of a new key, so the same request can come with another one after an answer that the hub lost: the answer names the
    reference of the first time. A request_id that comes back with another site, or about another key or a new value, is
    refused. Nothing that a hub that is broken into sends here can do more than make keys that open nothing yet, or
    put a new random value in the place of one that this vault made (VAULT.md, limit 34)."""
    ref, site, salts, again = req.get("login"), req.get("site"), req.get("salts"), req.get("replaces", False)
    m, request = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None, canonical_id(req.get("request_id"))
    if not (m and request and type(again) is bool and isinstance(salts, dict)
            and all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp"))
            and not (again and site is not None)):
        raise Refused("the make request is not valid")
    if not again and not made_site(site):
        raise Refused("the site of a key that this vault makes must be https://<host> or https://<host>:<port>, with a "
                      "DNS name as its host")
    sid, ref, state, store = m.group(1).lower(), ref.lower(), central_state(conf), LocalStore(conf)
    items = store.opened()

    def answer(login, record, saved):
        log(f"make: {login} {saved}")
        return {"ok": True, "login": login, "saved": saved, "hash": record["hash"],
                "fingerprints": record["fingerprints"]}

    for other, value in made_keys(items).items():
        for record in value["requests"]:
            if record["request_id"] != request:
                continue
            first, last = record is value["requests"][0], record is value["requests"][-1]
            if "bws://" + other in state["removed"]:
                raise Refused("the key of this request was removed from the fleet")
            if first == again or (other != sid if again else site != value["url"]):
                raise Refused("a request with this request_id made something else, so nothing is made for this one")
            return answer("bws://" + other, record, "same" if last else "old")
    if ref in state["removed"]:
        raise Refused("this login was removed from the fleet, so no key is made under its name again")
    held = items.get(sid)
    if again:
        value = made_key(held) if held is not None else None
        if value is None:
            raise Refused("this vault made no key under this reference, so it makes no new value for it")
    else:
        if held is not None:
            raise Refused("the vault holds a value under this reference, so it makes no key under it")
        if any(ref in state[part] for part in ("grants", "pool", "values")):
            raise Refused("the owner signed a statement about this reference, so it is no new one")
        value = {"url": site, "requests": []}
    key = {"password": new_key(), "url": value["url"]}
    check_login(key)                # as each vault that opens a copy of it checks it
    record = {"request_id": request, "hash": sha_form(key["password"]), "fingerprints": fingerprints(key, salts)}
    kept = value["requests"] + [record]          # the birth record stays first: a retry is told by its place
    item = {MADE: key, "requests": kept[:1] + kept[1:][-(MADE_REQUESTS - 1):]}
    title = held["key"] if again else swap_origin(*swap_site(site))[:200]
    return answer(ref, record, store.put(sid, title, canonical(item), MADE, replace=again))


def central_signed(conf, req, kind):
    """pin, unpin, recovery, grant, ungrant, pool and unpool: keep one statement that the owner signed. A statement must
    be newer (its `at`) than the record of its machine, of the recovery key, of its grant (one secret to one agent) or
    of its secret in the pool, so an old one cannot be sent again; the exact statement of the record answers "same",
    so a retry is no error. A statement dated more than PIN_AHEAD after this vault's clock is not kept, of any of
    these kinds, and the record before it stays. A pin's key is what seal locks a copy to, a grant or the pool is what
    lets seal lock that secret at all, and the recovery key is what export locks the store's key to. Who signed each
    record that this keeps, and when by this vault's clock, is kept beside it (keep_signer).

    A model_grant is kept as a grant, with the same record and the same rules, once its own checks pass
    (check_model_grant): its answer says model_grant.

    A vault with a list of the owner's devices takes no recovery key (F17, K6's end): after the loss of all devices
    the way back is at the server's console, and no key that an ended device signed opens a copy of the store."""
    if kind == "recovery" and held_clients(conf) is not None:
        raise Refused("this vault has the list of the owner's devices, so it takes no recovery key any more")
    said, by = signed_statement(conf, req, kind, decision_keys(conf))
    not_ahead(said, kind)           # package 4 and C50: no statement of these kinds kept from the future
    state = central_state(conf)
    if kind in ("grant", "ungrant", "model_grant"):
        if kind == "model_grant":
            check_model_grant(conf, state, said)
        held = state["grants"].setdefault(said["login"], {})
        new, old = {"machine": said.get("machine"), "at": said["at"]}, held.get(said["agent"])
        was = old is not None and old["machine"] is not None
    elif kind in ("pool", "unpool", "default_pool"):
        new, old = {"in": kind != "unpool", "at": said["at"]}, state["pool"].get(said["login"])
        was = old is not None and old["in"]
        if kind == "default_pool" and any(x.get("machine") == DOOR_MACHINE
                                          for x in state["grants"].get(said["login"], {}).values()):
            # a key that the owner gave the door (its providers, a production app's settings): no agent's box gets its
            # value, so no default pools it, also when a hub that is broken into says otherwise. Before the check of an
            # ended pool, which that grant also makes (below), so that the refusal names the door while it holds the key
            raise Refused("the owner gave this secret to the door, so only their own pool statement puts it into the "
                          "pool")
        if kind == "default_pool" and old is not None and not old["in"]:
            raise Refused("the owner took this secret out of the pool, so only their own pool statement puts it back")
        if kind == "default_pool":
            held = LocalStore(conf).opened().get(SECRET_REF.fullmatch(said["login"]).group(1).lower())
            if held is None:        # else a later intake could put a key that moves money under a pooled name
                raise Refused("this vault holds no value of this secret yet, so no default_pool is kept for it")
            if moves_money(held):
                raise Refused("this secret moves money, so only the owner's own pool statement puts it into the pool")
    else:
        new = {"recipient": said.get("recipient"), "at": said["at"]}       # an unpin keeps its time, with no recipient
        old = state["recovery"] if kind == "recovery" else state["pins"].get(said["machine"])
        was = old is not None and old["recipient"] is not None
    if old == new:          # the same record is the same statement: its v, kind, fleet and the rest are fixed
        saved = "same"
    elif old is not None and new["at"] <= old["at"]:
        raise Refused("the vault holds a statement that is as new or newer, so nothing changed")
    else:
        saved = "removed" if kind in ("unpin", "ungrant", "unpool") else "replaced" if was else "new"
        if kind != "recovery":
            keep_signer(conf, kind, said, by)
        if kind == "recovery":
            state["recovery"] = new
        elif kind in ("grant", "ungrant", "model_grant"):
            if kind == "grant":             # a model_grant never goes to the door (check_model_grant)
                keep_door_grant(conf, said, req)
            if kind == "model_grant":       # record before keep_state so a crash never leaves an untracked model_grant
                keep_model_grant(conf, kind, said)
            state["grants"][said["login"]][said["agent"]] = new
            if kind == "grant" and said["machine"] == DOOR_MACHINE:
                # A secret given to the door may never stay authorized by a model_grant (INV-14B / AUD-06).
                mg = held_model_grants(conf)["grants"].get(said["login"]) or {}
                for agent, entry in mg.items():
                    if agent == said["agent"]:
                        continue
                    cur = state["grants"][said["login"]].get(agent)
                    if cur and cur.get("machine") is not None and cur.get("at") == entry["at"]:
                        state["grants"][said["login"]][agent] = {"machine": None, "at": cur["at"]}
                        log(f"grant: {said['login']} went to the door, so the model_grant for {agent} ended")
                # Nor by a pool from before (sealable): it ends here, in the same write as the grant, so the owner's
                # later ungrant of the door gives it back to no agent's machine. Only their own pool, newer than this
                # grant, puts it back: no default_pool, and no pool statement of theirs from before the grant, which a
                # hub can hold back. The signers file keeps the signer of the earlier pool: no owner key signed this end
                pool = state["pool"].get(said["login"])
                if pool and pool["in"]:
                    state["pool"][said["login"]] = {"in": False, "at": max(pool["at"], said["at"])}
                    log(f"grant: {said['login']} went to the door, so it left the pool")
        elif kind in ("pool", "unpool", "default_pool"):
            state["pool"][said["login"]] = new
        else:
            state["pins"][said["machine"]] = new
        keep_state(conf, state)
        if kind == "ungrant":
            keep_door_grant(conf, said, req)
        if kind in ("grant", "ungrant"):    # clear after keep_state so a crash never upgrades a model_grant
            keep_model_grant(conf, kind, said)
    if saved == "same" and ((kind == "grant" and said.get("machine") == DOOR_MACHINE) or kind == "ungrant"):
        keep_door_grant(conf, said, req)
    if saved == "same" and kind in ("grant", "ungrant", "model_grant"):
        keep_model_grant(conf, kind, said)
    log(f"{kind} statement of the owner: {saved}")
    answer = {"ok": True, "kind": kind, "saved": saved}
    answer.update({k: said[k] for k in ("machine", "recipient", "login", "agent") if k in said})
    return answer


def check_model_grant(conf, state, said):
    """Refused unless the vault may keep this model_grant as a grant (the typed model-key grant, 1 December 2026). The
    hub names the key of a model account, and a hub that is broken into can name any secret there. So the vault reads
    the truth that no hub writes, the value that it holds: its site must be one of MODEL_SITES, the address that the
    owner's secure form saved with the value must have that origin, the value is no sign-in login (login_shaped), it
    moves no money, and the owner gave it to no door. The hub also names the account's provider, so such a hub chooses
    which provider's site the app signs: the bound is a key that the owner saved for one of the model providers'
    sites, not only a key of the same provider, and never a login saved with a user name or an authenticator seed; a
    login saved with neither has a key's shape, and the vault cannot tell it apart (it keeps no item type: intake's
    "login" or "api_key" is the hub's word). That login, and a key saved for such a site that is no model key (an
    OpenRouter provisioning key, a provider's admin key), also pass, until a "use": "model" stamp of the value or a
    refusal of known management shapes lands. A model_grant never names the door's machine either: the door's grants
    are the owner's own, which keep_door_grant records."""
    if said["site"] not in MODEL_SITES:
        raise Refused("the site of this model_grant is not a model provider's, so it is not kept")
    if said["machine"] == DOOR_MACHINE:     # the door's grants are the owner's own (keep_door_grant)
        raise Refused("a model_grant gives a key to an agent's server, never to the door")
    held = LocalStore(conf).opened().get(SECRET_REF.fullmatch(said["login"]).group(1).lower())
    if held is None:
        raise Refused("this vault holds no value of this secret yet, so no model_grant is kept for it")
    try:
        value = json.loads(held.get("value") or "")
    except (ValueError, TypeError):
        value = None
    url = value.get("url") if isinstance(value, dict) else None
    where = origin(url) if isinstance(url, str) else None
    if where is None or where[2] != said["site"]:
        raise Refused("this secret was not saved for the site of this model_grant, so it is not kept")
    if login_shaped(held.get("value")):     # openrouter.ai, opencode.ai and ollama.com take a saved sign-in
        raise Refused("this secret is a sign-in login, not a key, so no model_grant gives it")
    if moves_money(held):
        raise Refused("this secret moves money, so only the owner's own grant gives it")
    if any(x.get("machine") == DOOR_MACHINE for x in state["grants"].get(said["login"], {}).values()):
        raise Refused("the owner gave this secret to the door, so only their own grant gives it")


def moves_money(item):
    """True when this item of the store holds a key that moves money (MONEY_KEYS): its key, as the value's password."""
    try:
        value = json.loads(item.get("value") or "")
    except (ValueError, TypeError, AttributeError):
        return False
    secret = value.get("password") if isinstance(value, dict) else None
    return isinstance(secret, str) and MONEY_KEYS.fullmatch(secret.strip()) is not None


def granted(state):
    """[{login, agent, machine}]: the grants that the owner signed and has not taken back, in a fixed order."""
    return [{"login": ref, "agent": agent, "machine": x["machine"]} for ref, held in sorted(state["grants"].items())
            for agent, x in sorted(held.items()) if x["machine"]]


def pooled(state):
    """The secrets that the owner signed into the grantable pool and has not taken out, sorted."""
    return sorted(ref for ref, x in state["pool"].items() if x["in"])


def sealable(state, ref, machine):
    """True when the owner signed that this secret may reach this machine: a grant of it to an agent there, or the
    secret in the grantable pool, which the manager may hand to an agent on any machine. A secret that they gave the
    door goes only by a grant, never by the pool, whichever came first: no agent's box gets a key of the door's
    (the Door area's read of the pool default, 24 November 2026)."""
    grants = granted(state)
    if any(g["login"] == ref and g["machine"] == DOOR_MACHINE for g in grants):
        return any(g["login"] == ref and g["machine"] == machine for g in grants)
    return any(g["login"] == ref and g["machine"] == machine for g in grants) or ref in pooled(state)


def held_model_grants(conf):
    """Sidecar recording which active grants originated from a typed model_grant (and their bound site), keeping
    central_state backward-compatible while letting intake(replace) and seal re-verify model_grant invariants.
    Fails closed (Refused) if the sidecar exists but cannot be read or fails schema validation; does not reject
    retired MODEL_SITES entries here so retiring one provider only invalidates that provider's model_grants."""
    none = {"v": 1, "grants": {}}
    path = beside(conf, MODEL_GRANTS)
    if not os.path.lexists(path):
        return none
    try:
        data = json.loads(read_private(path, "model grants"))
    except ValueError:
        raise Refused("the vault's model_grants file cannot be parsed")
    good = isinstance(data, dict) and set(data) == {"v", "grants"} and data["v"] == 1 \
        and isinstance(data["grants"], dict) and all(
            isinstance(ref, str) and ref == ref.lower() and SECRET_REF.fullmatch(ref) and isinstance(held, dict) and all(
                isinstance(agent, str) and AGENT_NAME.match(agent) and isinstance(x, dict)
                and set(x) == {"at", "site"} and type(x["at"]) is int and isinstance(x["site"], str)
                and origin(x["site"]) is not None and origin(x["site"])[2] == x["site"]
                for agent, x in held.items())
            for ref, held in data["grants"].items())
    if not good:
        raise Refused("the vault's model_grants file cannot be trusted")
    return data


def keep_model_grant(conf, kind, said):
    """Record a model_grant's bound site or clear it when superseded by grant/ungrant (or a door grant on the login)."""
    path = beside(conf, MODEL_GRANTS)
    if kind != "model_grant" and not os.path.lexists(path):
        return
    held = held_model_grants(conf)
    login, agent = said["login"], said["agent"]
    if kind == "model_grant":
        entry = {"at": said["at"], "site": said["site"]}
        if held["grants"].get(login, {}).get(agent) == entry:
            return
        held["grants"].setdefault(login, {})[agent] = entry
    else:
        agents = held["grants"].get(login)
        if not agents:
            return
        if kind == "grant" and said.get("machine") == DOOR_MACHINE:
            del held["grants"][login]
        elif agent in agents:
            del agents[agent]
            if not agents:
                del held["grants"][login]
        else:
            return
    keep_file(path, held, "model grants")


def model_grant_value_ok(raw_value, site):
    """True when `site` is still a MODEL_SITES provider and the stored value still satisfies model_grant bounds."""
    if site not in MODEL_SITES:
        return False
    try:
        val = json.loads(raw_value or "")
    except (ValueError, TypeError):
        return False
    url = val.get("url") if isinstance(val, dict) else None
    where = origin(url) if isinstance(url, str) else None
    if where is None or where[2] != site:
        return False
    return not login_shaped(raw_value) and not moves_money({"value": raw_value})


def revoke_invalid_model_grants(conf, state, ref, raw_value):
    """Revoke any model_grant on `ref` whose replaced value no longer matches its site or became a login/money key."""
    held = held_model_grants(conf)
    agents = held["grants"].get(ref)
    if not agents:
        return
    live = state["grants"].get(ref) or {}
    changed_state = False
    changed_sidecar = False
    for agent, entry in list(agents.items()):
        cur = live.get(agent)
        if not cur or cur.get("at") != entry["at"] or cur.get("machine") is None:
            del agents[agent]
            changed_sidecar = True
            continue
        if not model_grant_value_ok(raw_value, entry["site"]):
            state["grants"][ref][agent] = {"machine": None, "at": cur["at"]}
            del agents[agent]
            changed_state = True
            changed_sidecar = True
            log(f"intake: {ref} no longer matches model_grant for {agent}, so the model_grant ended")
    if not agents and ref in held["grants"]:
        del held["grants"][ref]
    if changed_state:
        keep_state(conf, state)
    if changed_sidecar:
        keep_file(beside(conf, MODEL_GRANTS), held, "model grants")


def held_door_grants(conf):
    """The owner's signed grant statements for the door, kept beside the state so that each copy sealed for the door
    carries the owner's own signature and cannot be forged or replayed by the hub."""
    none = {"v": 1, "grants": {}}
    path = beside(conf, DOOR_GRANTS)
    if not os.path.lexists(path):
        return none
    try:
        data = json.loads(read_private(path, "door grants"))
        good = isinstance(data, dict) and set(data) == {"v", "grants"} and data["v"] == 1 \
            and isinstance(data["grants"], dict) and all(
                SECRET_REF.fullmatch(ref) and isinstance(held, dict) and all(
                    KEPT_AGENT.fullmatch(agent) and isinstance(x, dict)
                    and set(x) == {"at", "statement", "signature"} and type(x["at"]) is int
                    and isinstance(x["statement"], str) and isinstance(x["signature"], str)
                    for agent, x in held.items())
                for ref, held in data["grants"].items())
    except (ValueError, Refused):
        good = False
    return data if good else none


def keep_door_grant(conf, said, req):
    """Record or clear the owner's signed grant statement when a grant touches DOOR_MACHINE."""
    path = beside(conf, DOOR_GRANTS)
    is_door = said.get("machine") == DOOR_MACHINE
    if not is_door and not os.path.lexists(path):
        return
    held = held_door_grants(conf)
    login, agent = said["login"], said["agent"]
    if is_door:
        entry = {"at": said["at"], "statement": req["statement"], "signature": req["signature"]}
        if held["grants"].get(login, {}).get(agent) == entry:
            return
        held["grants"].setdefault(login, {})[agent] = entry
    else:
        agents = held["grants"].get(login)
        if not agents or agent not in agents:
            return
        del agents[agent]
        if not agents:
            del held["grants"][login]
    keep_file(path, held, "door grants")


def copy_text(item):
    """What a sealed copy of this item of the store holds: its value, byte for byte. A key that this vault made goes
    with no record of its requests, as one member and nothing beside it: {"made": {"password": ..., "url": ...}}. So
    each vault that opens the copy reads that the fleet made the key, and a vault program from before this form (an
    older vault.py, Fleet Vault on a Mac) finds no password and refuses the copy (vault.py made_login). The form comes
    from the item's note, never from a request."""
    value = made_key(item)
    if value is None:
        return item["value"]
    return canonical({MADE: {"password": value["password"], "url": value["url"]}})


def held_door_targets(conf):
    """The first-seen Door target (`db:<name>`, `app:<app>:<NAME>`, `<provider>:<account>`) pinned per login beside the
    central state, so a compromised hub cannot later re-seal a `db:` or provider secret as an `app:` setting."""
    none = {"v": 1, "targets": {}}
    path = beside(conf, DOOR_TARGETS_FILE)
    if not os.path.lexists(path):
        return none
    try:
        data = json.loads(read_private(path, "door targets"))
        good = isinstance(data, dict) and set(data) == {"v", "targets"} and data["v"] == 1 \
            and isinstance(data["targets"], dict) and all(
                SECRET_REF.fullmatch(ref) and ref == ref.lower() and isinstance(t, str) and DOOR_TARGET.fullmatch(t)
                for ref, t in data["targets"].items())
    except (ValueError, Refused):
        good = False
    return data if good else none


def pin_door_target(conf, ref, target):
    held = held_door_targets(conf)
    if held["targets"].get(ref) == target:
        return
    held["targets"][ref] = target
    keep_file(beside(conf, DOOR_TARGETS_FILE), held, "door targets")


def clear_door_target(conf, ref):
    path = beside(conf, DOOR_TARGETS_FILE)
    if not os.path.lexists(path):
        return
    held = held_door_targets(conf)
    if held["targets"].pop(ref, None) is not None:
        keep_file(path, held, "door targets")


def door_title_prefix(title):
    """Expected target prefix inferred from a stored item's title (`DOOR_DB_...`, `DOOR_APP_...`, `DOOR_CLOUDFLARE_...`),
    or exact target when the title itself matches DOOR_TARGET; None when the title is a free-text human label."""
    if not isinstance(title, str):
        return None
    if DOOR_TARGET.fullmatch(title):
        return title
    if title.startswith("DOOR_DB_"):
        return "db:"
    if title.startswith("DOOR_APP_"):
        return "app:"
    for prov in DOOR_PROVIDERS:
        if title.startswith("DOOR_" + prov.upper() + "_"):
            return prov + ":"
    return None


def door_copy_text(conf, state, ref, found, req):
    """What a copy sealed for DOOR_MACHINE holds: the stored item with `door_envelope` binding (fleet, machine, login,
    pinned target, value sha256, central_vault's P-256 signature over those fields, and the owner's signed grant
    statement when held). Keeping `password` at the top level lets a pre-R06 door open the copy during initial rollout
    while an R06 door verifies `central_sig` and rejects unsigned or replayed copies."""
    req_target = req.get("target")
    if req_target is not None and not (isinstance(req_target, str) and DOOR_TARGET.fullmatch(req_target)):
        raise Refused("a door seal target must be db:<name>, app:<app>:<NAME> or <provider>:<account>")
    title = found["key"] if isinstance(found["key"], str) else ""
    pinned = held_door_targets(conf)["targets"].get(ref)
    if pinned is not None:
        if req_target is not None and req_target != pinned:
            raise Refused("this secret is already bound to another door target")
        target = pinned
    else:
        target = req_target if req_target is not None else (title if DOOR_TARGET.fullmatch(title) else None)
    expected = door_title_prefix(title)
    if expected is not None and target is not None:
        if (":" in expected and not expected.endswith(":") and target != expected) \
                or (expected.endswith(":") and not target.startswith(expected)):
            raise Refused("the door seal target does not match the secret's kind")
    if target is not None and pinned != target:
        pin_door_target(conf, ref, target)
    raw = copy_text(found)
    try:
        item = json.loads(raw)
    except ValueError:
        item = None
    has_password = isinstance(item, dict) and "made" not in item and isinstance(item.get("password"), str) \
        and bool(item["password"].strip())
    secret = item["password"] if has_password else raw
    value_sha256 = hashlib.sha256(secret.strip().encode("utf-8")).hexdigest()
    item_sha256 = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    grant_rec = None
    live_grants = state["grants"].get(ref) or {}
    saved_grants = held_door_grants(conf)["grants"].get(ref) or {}
    for agent, live in sorted(live_grants.items()):
        cand = saved_grants.get(agent)
        if live.get("machine") == DOOR_MACHINE and cand and cand["at"] == live.get("at"):
            grant_rec = {"statement": cand["statement"], "signature": cand["signature"]}
            break
    now_ts = int(time.time())
    # The title and the login's shape are signed too: a copy with no target (a database's or a GitHub App's key, which
    # the hub seals before the door names it) can then go into no app's setting (door.py, open_door_copy, setting).
    signed_obj = {"v": 1, "kind": "door-envelope", "fleet": conf["fleet"], "machine": DOOR_MACHINE, "login": ref,
                  "sha256": value_sha256, "item_sha256": item_sha256, "at": now_ts, "title": title,
                  "login_shaped": login_shaped(raw)}
    if target is not None:
        signed_obj["target"] = target
    sign_stmt = canonical(signed_obj)
    scalar, pub_b64 = central_door_sign_key(conf)
    sig_b64 = p256_sign_der_b64(scalar, sign_stmt)
    envelope = {"v": 1, "fleet": conf["fleet"], "machine": DOOR_MACHINE, "login": ref, "title": title,
                "sha256": value_sha256, "item_sha256": item_sha256, "at": now_ts,
                "central_pub": pub_b64, "central_statement": sign_stmt, "central_sig": sig_b64}
    if target is not None:
        envelope["target"] = target
    if grant_rec is not None:
        envelope["grant"] = grant_rec
    if has_password:
        return canonical(dict(item, **{DOOR_ENVELOPE: envelope}))
    return canonical({"password": raw, DOOR_ENVELOPE: envelope})


def seal(conf, req):
    """seal: one stored value, locked to the key that the owner pinned for one machine, for the hub to carry to that
    machine's broker (a deposit). Nothing is sealed to a machine without a pin, nor without the owner's signed grant
    of that value to an agent of that machine or his signed word that it is in the grantable pool (sealable), and a
    copy that holds a value in plain is not given.

    made_keys: the hub's word that the vault which takes this copy keeps a key that the fleet made out of each session
    and check (hub keeps_made_keys). A key that this vault made is sealed only with it. A hub from before that word
    never says it, nor does a hub for the door, so neither gets a copy of a made key from here. And a made key is never
    sealed for the door, also with the word: made keys are for the routes of agents. The door also refuses a copy with
    a `made` member (door.py item_secret), and this refusal keeps a hub that is broken into from having one sealed for
    the door at all."""
    ref, machine = req.get("login"), req.get("machine")
    m = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not (m and isinstance(machine, str) and MACHINE.fullmatch(machine)):
        raise Refused("a seal request needs a login and a machine")
    state = central_state(conf)
    pin = pins(state).get(machine)
    if not pin:
        raise Refused("the owner has not pinned a key for this machine, so nothing is sealed for it")
    if not sealable(state, ref.lower(), machine):
        raise Refused("the owner has signed no grant of this secret to an agent of this machine and has not put it "
                      "into the grantable pool, so nothing is sealed for it")
    found = LocalStore(conf).opened().get(m.group(1).lower())
    if not found:
        raise Refused("the central vault has no such login")
    # Defense-in-depth (Z3 INV-14B): if only a model_grant authorizes this machine, re-check value invariants
    # and never let a model_grant authorize a secret that has a door grant (which also disables pool authorization).
    live = state["grants"].get(ref.lower()) or {}
    has_door = any(rec.get("machine") == DOOR_MACHINE for rec in live.values())
    pool_authorizes = ref.lower() in pooled(state) and not has_door
    mg = held_model_grants(conf)["grants"].get(ref.lower()) or {}
    if mg and not pool_authorizes:
        valid_grant = False
        for agent, rec in live.items():
            if rec.get("machine") != machine:
                continue
            mrec = mg.get(agent)
            if mrec and mrec.get("at") == rec.get("at"):
                if not has_door and model_grant_value_ok(found["value"], mrec["site"]):
                    valid_grant = True
            else:
                valid_grant = True
        if not valid_grant:
            raise Refused("the owner has signed no valid grant of this secret to an agent of this machine, so nothing "
                          "is sealed for it")
    if found["note"] == MADE and machine == DOOR_MACHINE:
        raise Refused("this vault made this key for a route of the agents, and the door takes no such key, so it is "
                      "not sealed")
    if found["note"] == MADE and req.get("made_keys") is not True:
        raise Refused("this vault made this key, and the request does not say that the vault which takes the copy "
                      "keeps such a key out of sessions, so it is not sealed")
    plain = door_copy_text(conf, state, ref.lower(), found, req) if machine == DOOR_MACHINE else copy_text(found)
    r = run([conf["age"], "-a", "-r", pin["recipient"]], plain)
    if r is None or r.returncode != 0 or ARMOR not in r.stdout:
        raise Refused("the login could not be sealed for this machine")
    if any(value in r.stdout for value in plain_values(found["value"])):
        raise Refused("the sealed copy was not locked, so it is not given")
    log(f"seal: {ref.lower()} for {machine}")
    return {"ok": True, "login": ref.lower(), "machine": machine, "recipient": pin["recipient"], "title": found["key"],
            "ciphertext": r.stdout, "sha256": hashlib.sha256(r.stdout.encode("utf-8")).hexdigest()}


def export(conf):
    """export: the backup of the central store. The store file as it is (it holds no value in plain), and the store's
    key locked to the recovery key that the owner signed, so only the owner's recovery code opens the two. Nothing is
    exported without that key, and nothing by a vault with a list of the owner's devices (F17, K6's end): a recovery
    key has no signer in the state, and the device that signed it can be one that ended."""
    if held_clients(conf) is not None:
        raise Refused("this vault has the list of the owner's devices, so it makes no copy of its store any more")
    recovery = central_state(conf)["recovery"]
    if not recovery:
        raise Refused("the owner has not signed a recovery key, so nothing is exported")
    store = LocalStore(conf)
    fd = store.locked()                 # the file and its count are of one store: no save comes between them
    try:
        text = read_private(conf["store"], "store")
        items = store.opened()
    finally:
        os.close(fd)
    key = read_private(conf["store_key"], "store key")
    r = run([conf["age"], "-a", "-r", recovery["recipient"]], key)
    if r is None or r.returncode != 0 or ARMOR not in r.stdout:
        raise Refused("the store's key could not be locked to the recovery key, so nothing is exported")
    secret = [line.strip() for line in key.splitlines() if line.strip() and not line.startswith("#")]
    if any(len(line) >= 8 and line in r.stdout for line in secret):
        raise Refused("the store's key was not locked, so nothing is exported")
    log(f"export: {len(items)} item(s), for the recovery key")
    return {"ok": True, "v": 1, "made_at": time.time(), "items": len(items), "store_recipient": store.recipient,
            "recovery": recovery["recipient"], "store": text, "key": r.stdout}


def remove(conf, req):
    """remove: take out of the central store one value that the owner took out of the fleet (Remove from Founderizer,
    which takes it out of the hub's catalog). The hub asks only when no machine's vault holds a copy of it any more,
    because it takes a copy back from a machine only while this vault still lists the secret (hub.py central_plan).

    It needs no statement of the owner's: a removal gives no value to anybody, so it cannot weaken what his signatures
    guard, which is where a value may go. But it is refused while a grant or the pool that he signed names the
    secret, so a hub that is broken into cannot take away a secret that the owner gives to an agent or to the door.
    And the name is kept first ("removed" of the state), so no value comes in under it again (intake), and no key is
    made under it (make). "absent" when the store holds no such value, so a request that is asked again ends the same
    way.

    A key that this vault made needs more: a signed unpool of it, also when no pool named it, so that each removal of
    one is in the owner's signed record. It does not stop a hub that is broken into: the owner's Mac signs the unpool
    of each secret that the hub lists as due out of the pool, with no step of the owner's (VAULT.md, limit 34); the harm
    is a route that fails until a new key is made. The unpool stays for good, because no default_pool ends one, and the
    reference is not used again."""
    ref = req.get("login")
    m = SECRET_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not m:
        raise Refused("a remove request needs a login")
    ref, state, store = ref.lower(), central_state(conf), LocalStore(conf)
    if any(g["login"] == ref for g in granted(state)) or ref in pooled(state):
        raise Refused("a grant or the pool that the owner signed still names this login, so it is not removed")
    held = store.opened().get(m.group(1).lower())
    note = MADE if held is not None and held["note"] == MADE else TAKEN
    if note == MADE and ref not in state["pool"]:       # not in the pool (above), so a record of it is an unpool
        raise Refused("this vault made this key, so it removes it only after the owner's signed unpool of it")
    if ref not in state["removed"]:     # first: a removal that stops halfway still takes no new value under this name
        state["removed"][ref] = int(time.time())
        keep_state(conf, state)
    removed = store.remove(m.group(1).lower(), note)
    clear_door_target(conf, ref)
    log(f"remove: {ref} {removed}")
    return {"ok": True, "login": ref, "removed": removed}


KEY_TABLE_HOST = re.compile(r"(?=.{1,240}$)(?![0-9.]+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                            r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")      # lifecycle.KEY_SITE_HOST


def key_table_row(address):
    """The name of the one row of KEY_TABLE_PLACES that this address selects, or None, by the rule of
    lifecycle.key_table_row (test_key_table gives both the same addresses): an https address of at most 300
    characters with no space and no user part, a plain ASCII host in any case with or without one dot at its end, no
    port or 443; an API host with any path; a page by its exact host and its exact path, with or without one slash at
    its end."""
    if not isinstance(address, str) or len(address) > 300 or any(c.isspace() for c in address):
        return None
    try:
        parts = urllib.parse.urlsplit(address)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username is not None or parts.password is not None or port not in (None, 443):
        return None
    host = host[:-1] if host.endswith(".") else host
    if not KEY_TABLE_HOST.fullmatch(host):
        return None
    path = parts.path[:-1] if parts.path.endswith("/") and parts.path != "/" else parts.path
    found = {name for name, row in KEY_TABLE_PLACES.items()
             if host in row["hosts"] or any(host == page_host and path == page_path for page_host, page_path in row["pages"])}
    return found.pop() if len(found) == 1 else None


def key_addresses(conf):
    """key_addresses (the changed key swap, Part C): for each stored item (not a login, login_shaped) whose value has an
    address (its `url`) that selects one row of this vault's own copy of the table (key_table_row), that row's name.
    No value, no address, no path and no host goes out, and no host comes in: so a hub that is broken into learns
    from it only which stored keys have an address of a row, and which row."""
    rows = {}
    for sid, item in sorted(LocalStore(conf).opened().items()):
        try:
            url = json.loads(item.get("value") or "").get("url")
        except (ValueError, TypeError, AttributeError):
            continue
        if login_shaped(item.get("value")):
            continue                    # a login never swaps (C11): its address is not the table's to know
        row = key_table_row(url)
        if row:
            rows["bws://" + sid] = row
    log(f"key_addresses: {len(rows)} stored item(s) with an address of a row")
    return {"ok": True, "rows": rows}


def hub_key_path(conf, name):
    """The key file of one of the hub's files: `hub-<name>.key` in this vault's state folder."""
    return os.path.join(os.path.dirname(os.path.abspath(conf["state"])), f"hub-{name}.key")


def hub_key_ids(conf):
    """{name: the id of the key that hub_key keeps}, for each key file that is there and holds one key: 16 hex
    characters of a SHA-256 of the key, as the hub's atrest.key_id makes them, which open nothing. The hub reads them
    with each status, and asks hub_key again when the key that it holds has another id: a running hub then seals its
    file with the key that this vault keeps now. A status makes no key."""
    ids = {}
    for name in HUB_KEYS:
        try:
            text = read_private(hub_key_path(conf, name), f"{name} key").strip()
        except Refused:
            continue
        if re.fullmatch(r"[0-9a-f]{64}", text):
            ids[name] = hashlib.sha256(b"founderizer key id\x00" + bytes.fromhex(text)).hexdigest()[:16]
    return ids


def hub_key(conf, req):
    """hub_key: the key of one of the hub's own files (HUB_KEYS), which this vault keeps for the hub (UI-API.md 1.202):
    32 random bytes in `hub-<name>.key` of this vault's state folder, which only this vault's user reads, made at the
    hub's first request and never replaced. The hub seals its Google file with it, so a copy of the hub user's files
    does not open that file. It is no value of the owner's and opens nothing of the store, and no export carries it.
    The socket's rule gives it to the hub's user alone (admitted), and each request is a line of this vault's log."""
    name = req.get("name")
    if name not in HUB_KEYS:
        raise Refused("name must be one of: " + ", ".join(HUB_KEYS))
    path = hub_key_path(conf, name)
    if not os.path.lexists(path):
        hub_key_make(path)
    text = hub_key_text(path, name)
    log(f"hub_key: the key of the hub's {name} file" if name != SCAN_KEY else "hub_key: the hub's scan key")
    return {"ok": True, "key": text}


def hub_key_text(path, name):
    """The one key in a key file of hub_key, as 64 hex characters, or a Refused."""
    text = read_private(path, f"{name} key").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise Refused(f"the vault {name} key file does not hold one key")
    return text


def scan_tags(conf, req):
    """scan_tags (R14): the tag of each value that the store holds under the logins that the hub names (scan_tag), with
    the fingerprint that names the hub's row of it, so that the hub's search finds those logins in one pass over a
    text. The hub gives the salts of each login, as for intake, and gets {login, kind, hash, len, tag} for each
    eligible value of it: its password, and its seed in both forms (fingerprints). A login that the store does not
    hold gives none, and a value that scan_tag gives no tag gives none (the hub finds it by its hash). Under the scan
    key that hub_key gave the hub: none is made here, so before the hub's first hub_key of it this refuses. A tag opens
    nothing without that key, and no value or title is in the answer."""
    logins = req.get("logins")
    if not (isinstance(logins, dict) and 1 <= len(logins) <= SCAN_TAGS_MOST and all(
            isinstance(ref, str) and SECRET_REF.fullmatch(ref) and isinstance(salts, dict) and
            all(re.fullmatch(r"[0-9a-f]{32}", str(salts.get(k))) for k in ("password", "totp"))
            for ref, salts in logins.items())):
        raise Refused(f"scan_tags names 1 to {SCAN_TAGS_MOST} logins, each with the salts of its password and its "
                      f"seed")
    if not SCAN_SOUND:
        raise Refused(f"this vault's tags do not give the known answer of {SCAN_VERSION}: the hub finds each login by "
                      f"its hash")
    path = hub_key_path(conf, SCAN_KEY)
    if not os.path.lexists(path):
        raise Refused("the hub has no scan key from this vault yet: hub_key comes first")
    key = bytes.fromhex(hub_key_text(path, SCAN_KEY))
    items, tags = LocalStore(conf).opened(), []
    for ref, salts in sorted(logins.items()):
        held = items.get(SECRET_REF.fullmatch(ref).group(1).lower())
        try:
            value = json.loads(held["value"]) if held is not None else None
            made = fingerprints(value, salts, key) if isinstance(value, dict) else []
        except (KeyError, TypeError, ValueError, UnicodeError):      # a value of no login's form: no tag of it
            made = []
        tags += [dict(x, login=ref.lower()) for x in made if x["tag"]]
    log(f"scan_tags: {len(tags)} tag(s) for {len(logins)} login(s)")
    return {"ok": True, "tags": tags}


def hub_key_make(path):
    """A new key file that nothing replaces (new_file): when another request made it first, that one is the key."""
    try:
        new_file(path, secrets.token_hex(32) + "\n")
    except OSError:
        raise Refused("the key of the hub's file could not be made") from None


def launch_clock():
    """(boot_id, monotonic_seconds): wall-clock-independent clock for launch window expiry (MF-1).
    On Linux uses /proc/sys/kernel/random/boot_id and CLOCK_BOOTTIME (falling back to CLOCK_MONOTONIC);
    elsewhere uses a per-process identifier and time.monotonic()."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            boot = f.read().strip() or f"pid:{os.getpid()}"
    except OSError:
        boot = f"pid:{os.getpid()}"
    clock_id = getattr(time, "CLOCK_BOOTTIME", None)
    mono = time.clock_gettime(clock_id) if clock_id is not None else time.monotonic()
    return boot, int(mono)


def kept_launch(entry):
    """One launch authorization record in launches.json beside state.json."""
    if not isinstance(entry, dict) or set(entry) != {"at", "expires", "machines", "claimed", "by", "when",
                                                     "boot", "mono", "budget"}:
        return False
    if type(entry["at"]) is not int or entry["at"] < 0 or type(entry["expires"]) is not int:
        return False
    ttl = entry["expires"] - entry["at"]
    if ttl <= 0 or ttl > LAUNCH_MAX_TTL:
        return False
    if not isinstance(entry["boot"], str) or not entry["boot"] or len(entry["boot"]) > 128 \
            or type(entry["mono"]) is not int or entry["mono"] < 0 \
            or type(entry["budget"]) is not int or not (1 <= entry["budget"] <= LAUNCH_MAX_TTL):
        return False
    machines = entry["machines"]
    if not isinstance(machines, list) or not (1 <= len(machines) <= LAUNCH_MACHINES) \
            or not all(isinstance(m, str) and MACHINE.fullmatch(m) and m != DOOR_MACHINE for m in machines) \
            or machines != sorted(set(machines)):
        return False
    claimed = entry["claimed"]
    if not isinstance(claimed, dict) or not all(
            isinstance(m, str) and m in machines and isinstance(rec, dict)
            and set(rec) == {"recipient", "pin_at", "when"}
            and isinstance(rec["recipient"], str) and RECIPIENT.fullmatch(rec["recipient"]) is not None
            and type(rec["pin_at"]) is int and rec["pin_at"] >= 0
            and type(rec["when"]) is int
            for m, rec in claimed.items()):
        return False
    return isinstance(entry["by"], str) and KEY_HASH.fullmatch(entry["by"]) is not None and type(entry["when"]) is int


def kept_launch_pin(rec):
    """One persisted launch-origin pin marker so central_status can report unconfirmed launch pins even after expiry."""
    return isinstance(rec, dict) and set(rec) == {"recipient", "pin_at", "launch"} \
        and isinstance(rec["recipient"], str) and RECIPIENT.fullmatch(rec["recipient"]) is not None \
        and type(rec["pin_at"]) is int and rec["pin_at"] >= 0 \
        and isinstance(rec["launch"], str) and KEY_HASH.fullmatch(rec["launch"]) is not None


def held_launches(conf):
    """Active owner-signed launch statements, persisted high-water wall clock, and launch-origin pin markers, kept
    beside state.json so state.json stays backward-compatible. Fails closed if the file exists and cannot be read."""
    path = beside(conf, LAUNCHES)
    if not os.path.lexists(path):
        return {"v": LAUNCH_VERSION, "high_water": 0, "launches": {}, "pins": {}}
    try:
        data = json.loads(read_private(path, "launch statements"))
        good = isinstance(data, dict) and set(data) == {"v", "high_water", "launches", "pins"} \
            and data["v"] == LAUNCH_VERSION \
            and type(data["high_water"]) is int and data["high_water"] >= 0 \
            and isinstance(data["launches"], dict) \
            and all(isinstance(lid, str) and KEY_HASH.fullmatch(lid) is not None and kept_launch(e)
                    for lid, e in data["launches"].items()) \
            and isinstance(data["pins"], dict) \
            and all(isinstance(m, str) and MACHINE.fullmatch(m) and m != DOOR_MACHINE and kept_launch_pin(rec)
                    for m, rec in data["pins"].items())
    except (ValueError, RecursionError):
        good = False
    if not good:
        raise Refused("the central vault's launch statements cannot be read")
    return data


def launch_claimed_pins(conf, state):
    """Sorted machine names currently pinned in state.json whose pin came from a launch statement and has not yet
    been replaced or removed by an explicit owner pin/unpin. Returns None if launches.json cannot be read so
    central_status never fails on a damaged launches file."""
    try:
        data = held_launches(conf)
    except Refused:
        return None
    out = []
    for machine, rec in data["pins"].items():
        if state["pins"].get(machine) == {"recipient": rec["recipient"], "at": rec["pin_at"]}:
            out.append(machine)
    return sorted(out)


def launch_entry_active(entry, now, boot, mono, active_signers):
    """True only when a launch entry is unexpired on BOTH the wall clock and the monotonic/boot clock, with no clock
    rollback relative to intake, and its signing key is still in decision_keys(conf)."""
    if entry["by"] not in active_signers:
        return False
    if now < entry["when"]:
        return False
    if entry["expires"] <= now or entry["at"] - now > LAUNCH_CLOCK_SKEW \
            or entry["expires"] - now > LAUNCH_MAX_TTL:
        return False
    if entry["boot"] != boot:
        return False
    elapsed = mono - entry["mono"]
    return 0 <= elapsed < entry["budget"]


def launch_add(conf, req):
    """launch: keep one owner-signed 1-hour launch authorization naming brand-new machines that may pin themselves
    once while the owner's Mac is closed. Enforces a strict <= 3600 s window against BOTH this vault's wall clock
    (with persisted high_water rollback guard) and its monotonic boot clock, refuses any machine that already has a
    pin or unpin record, and never allows DOOR_MACHINE.

    Trust boundary & cancellation:
    - During the <= 60-minute window, a compromised hub can supply an arbitrary recipient for a named brand-new
      machine, once per machine.
    - Launch-pinned machines can receive any secret reachable via `sealable` (secrets in the grantable pool —
      including an owner-pooled money key, while `default_pool` never pools money keys — or secrets explicitly
      granted to that machine; Door-granted secrets are never reachable, and `owner_pinned` broker handovers still
      require an explicit owner-signed `pin` statement).
    - Ending the signing device via `client-end` immediately invalidates all unclaimed names in its active launches;
      pins already claimed stay in `state["pins"]` until the owner signs an `unpin` (and are reported in
      `central_status()["launch_pins"]` so the app can prompt the owner to confirm or revoke them).
    - A reboot of the central vault's host closes all open launch windows (boot_id mismatch fails closed).
    - To cancel an active launch early, the owner signs an `unpin` for each listed machine name (which permanently
      blocks `launch_pin` for those names) or ends the signing device."""
    said, by = signed_statement(conf, req, "launch", decision_keys(conf))
    now = time.time()
    boot, mono = launch_clock()
    launches = held_launches(conf)
    if now < launches["high_water"]:
        raise Refused("the vault's wall clock moved backward, so the launch statement is refused")
    if said["at"] - now > LAUNCH_CLOCK_SKEW:
        raise Refused("the owner's launch statement is dated too far after this vault's clock, so it is not kept")
    if said["expires"] <= now:
        raise Refused("the owner's launch statement has already expired, so it is not kept")
    if said["expires"] - now > LAUNCH_MAX_TTL:
        raise Refused("the owner's launch statement expires more than an hour from now, so it is not kept")
    launch_id = hashlib.sha256(req["statement"].encode("utf-8")).hexdigest()
    if launch_id in launches["launches"]:
        entry = launches["launches"][launch_id]
        if not launch_entry_active(entry, now, boot, mono, {by}):
            raise Refused("this launch statement is no longer active on this vault's clock")
        log(f"launch statement of the owner: same ({launch_id[:12]})")
        return {"ok": True, "kind": "launch", "saved": "same", "launch": launch_id,
                "machines": list(entry["machines"]), "expires": entry["expires"]}
    state = central_state(conf)
    names = said["machines"].split(",")
    already = [m for m in names if m in state["pins"]]
    if already:
        raise Refused("launch cannot include machine(s) that already have a pin record: " + ", ".join(already))
    active = {lid: e for lid, e in launches["launches"].items() if e["expires"] > now and e["boot"] == boot}
    if len(active) >= LAUNCH_ACTIVE_MAX:
        raise Refused("the vault already holds the maximum number of active launch statements")
    budget = min(LAUNCH_MAX_TTL, max(1, int(said["expires"] - now)))
    active[launch_id] = {"at": said["at"], "expires": said["expires"], "machines": names,
                         "claimed": {}, "by": by, "when": int(now),
                         "boot": boot, "mono": mono, "budget": budget}
    kept_pins = {m: rec for m, rec in launches["pins"].items()
                 if state["pins"].get(m) == {"recipient": rec["recipient"], "at": rec["pin_at"]}}
    keep_file(beside(conf, LAUNCHES),
              {"v": LAUNCH_VERSION, "high_water": max(launches["high_water"], int(now)),
               "launches": active, "pins": kept_pins},
              "launch statements")
    log(f"launch statement of the owner: new ({launch_id[:12]}, {len(names)} machine(s))")
    return {"ok": True, "kind": "launch", "saved": "new", "launch": launch_id,
            "machines": names, "expires": said["expires"]}


def launch_pin(conf, req):
    """launch_pin: pin one brand-new joining server under an active, unexpired owner-signed launch statement whose
    signing key is still in decision_keys(conf). Enforces BOTH wall-clock high-water and monotonic/boot expiry
    (closing clock-rollback attacks), records pin `at = min(launch.at, int(now))` so an owner unpin is never blocked
    by future clock skew, never overwrites an existing pin or unpin, never pins DOOR_MACHINE, refuses recipients
    already pinned to another live machine, and recovers cleanly if retried with the exact same (machine, recipient)
    after a partial write."""
    machine, recipient = req.get("machine"), req.get("recipient")
    wanted_id = req.get("launch")
    if not (isinstance(machine, str) and MACHINE.fullmatch(machine) and machine != DOOR_MACHINE):
        raise Refused("launch_pin needs a valid machine name (never the door)")
    if not (isinstance(recipient, str) and RECIPIENT.fullmatch(recipient)):
        raise Refused("launch_pin needs a valid age recipient key")
    if wanted_id is not None and not (isinstance(wanted_id, str) and KEY_HASH.fullmatch(wanted_id)):
        raise Refused("launch_pin launch id must be a 64-character lowercase hex digest")
    launches = held_launches(conf)
    state = central_state(conf)
    now = time.time()
    boot, mono = launch_clock()
    if now < launches["high_water"]:
        raise Refused("the vault's wall clock moved backward, so launch auto-pinning is closed")
    active_signers = {key_hash(k) for k in decision_keys(conf)}
    matching = []
    for lid, entry in launches["launches"].items():
        if wanted_id is not None and lid != wanted_id:
            continue
        if machine not in entry["machines"]:
            continue
        if not launch_entry_active(entry, now, boot, mono, active_signers):
            continue
        matching.append((lid, entry))
    if not matching:
        raise Refused("no active, unexpired owner launch statement authorizes this machine")
    # Check idempotent retry or crash recovery for a launch that already recorded this exact claim
    for lid, entry in matching:
        claimed = entry["claimed"].get(machine)
        if claimed is not None and claimed["recipient"] == recipient:
            pin_at = claimed["pin_at"]
            held_pin = state["pins"].get(machine)
            if held_pin == {"recipient": recipient, "at": pin_at}:
                log(f"launch_pin {machine}: same ({lid[:12]})")
                return {"ok": True, "kind": "launch_pin", "saved": "same", "machine": machine, "recipient": recipient}
            if held_pin is None:
                # Crash recovery: launches.json recorded the claim before state.json wrote the pin.
                # Re-persist the launch_pins marker too (N-1: an intervening launch write may have pruned it while
                # state.json did not yet hold `machine`).
                if any(p.get("recipient") == recipient for p in state["pins"].values()):
                    raise Refused("this recipient key is already pinned to another live machine")
                active = {k: v for k, v in launches["launches"].items() if v["expires"] > now and v["boot"] == boot}
                kept_pins = {m: rec for m, rec in launches["pins"].items()
                             if state["pins"].get(m) == {"recipient": rec["recipient"], "at": rec["pin_at"]}}
                kept_pins[machine] = {"recipient": recipient, "pin_at": pin_at, "launch": lid}
                keep_file(beside(conf, LAUNCHES),
                          {"v": LAUNCH_VERSION, "high_water": max(launches["high_water"], int(now)),
                           "launches": active, "pins": kept_pins},
                          "launch statements")
                keep_signer(conf, "pin", {"machine": machine, "at": pin_at}, entry["by"])
                state["pins"][machine] = {"recipient": recipient, "at": pin_at}
                keep_state(conf, state)
                log(f"launch_pin {machine}: new (recovered {lid[:12]})")
                return {"ok": True, "kind": "launch_pin", "saved": "new", "machine": machine, "recipient": recipient}
            if held_pin.get("recipient") == recipient and held_pin["at"] > pin_at:
                raise Refused("this machine already has a newer explicit owner pin")
            raise Refused("this machine's pin record was changed after launch, so launch_pin cannot overwrite it")
    # Never overwrite any existing pin or unpin, and never re-claim a machine with a different recipient
    if machine in state["pins"]:
        raise Refused("this machine already has a pin record, so a launch statement cannot change it")
    if any(machine in e["claimed"] for _, e in matching):
        raise Refused("this machine was already pinned under an active launch statement")
    if any(p.get("recipient") == recipient for p in state["pins"].values()):
        raise Refused("this recipient key is already pinned to another live machine")
    lid, entry = max(matching, key=lambda item: (item[1]["at"], item[0]))
    pin_at = min(entry["at"], int(now))
    active = {k: v for k, v in launches["launches"].items() if v["expires"] > now and v["boot"] == boot}
    active[lid]["claimed"][machine] = {"recipient": recipient, "pin_at": pin_at, "when": int(now)}
    kept_pins = {m: rec for m, rec in launches["pins"].items()
                 if state["pins"].get(m) == {"recipient": rec["recipient"], "at": rec["pin_at"]}}
    kept_pins[machine] = {"recipient": recipient, "pin_at": pin_at, "launch": lid}
    keep_file(beside(conf, LAUNCHES),
              {"v": LAUNCH_VERSION, "high_water": max(launches["high_water"], int(now)),
               "launches": active, "pins": kept_pins},
              "launch statements")
    keep_signer(conf, "pin", {"machine": machine, "at": pin_at}, entry["by"])
    state["pins"][machine] = {"recipient": recipient, "at": pin_at}
    keep_state(conf, state)
    log(f"launch_pin {machine}: new ({lid[:12]})")
    return {"ok": True, "kind": "launch_pin", "saved": "new", "machine": machine, "recipient": recipient}


def central(conf, req):
    """One request to the central vault (handle): its own operations and status, and nothing of a machine's broker."""
    op = req.get("op")
    if op == "status":
        return central_status(conf)
    if op == "intake":
        return intake(conf, req)
    if op in ("pin", "unpin", "recovery", "grant", "ungrant", "pool", "unpool", "default_pool", "model_grant"):
        return central_signed(conf, req, op)
    if op == "launch":
        return launch_add(conf, req)
    if op == "launch_pin":
        return launch_pin(conf, req)
    if op == "client-add":
        return client_add(conf, req)
    if op == "client-end":
        return client_end(conf, req)
    if op == "seal":
        return seal(conf, req)
    if op == "inventory":
        return {"ok": True, "logins": sorted("bws://" + sid for sid in LocalStore(conf).opened())}
    if op == "key_addresses":
        return key_addresses(conf)
    if op == "hub_key":
        return hub_key(conf, req)
    if op == "scan_tags":
        return scan_tags(conf, req)
    if op == "export":
        return export(conf)
    if op == "remove":
        return remove(conf, req)
    if op == "make":
        return make(conf, req)
    raise Refused("unknown operation")


def caller_user(uid):
    """The OS user of the process at the other end of the socket, by its uid (peer_uid), as the hub reads it in
    X-Fleet-Caller-User; the uid in digits where the system has no name for it."""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def caller(req):
    """The calling agent and its key (shared broker callers): both or neither. The key is used for the hub calls of
    this request only: never stored, logged or answered."""
    if "agent" not in req and "agent_key" not in req:      # a field that is there, also as null, needs the other one
        return None
    agent, key = req.get("agent"), req.get("agent_key")
    if not (isinstance(agent, str) and AGENT_NAME.fullmatch(agent) and isinstance(key, str) and CALLER_KEY.fullmatch(key)):
        raise Refused("the caller fields are not valid")
    return agent, key


def handle(conf, line, uid):
    if not admitted(conf, uid):
        raise Refused("only the hub's user may ask the central vault" if conf.get("central") is True else
                      "only an agent user of this machine may ask this broker")
    try:
        req = json.loads(line)
    except ValueError:
        raise Refused("send one JSON request line") from None
    if not isinstance(req, dict) or req.get("v") != PROTOCOL:
        raise Refused("unsupported protocol version")
    op = req.get("op")
    if conf.get("central") is True:     # the central vault serves its own operations and nothing of a machine's broker,
        return central(conf, req)
    if op in CENTRAL_OPERATIONS and not (op == "ungrant" and "machine" not in req and "statement" not in req
                                         and "signature" not in req):
        raise Refused("unknown operation")
    if op == "status":
        # backend: the store that this broker opens, which is always the fleet's own now. fleet.py's doctor and the
        # Mac app read the field, so it stays. The fleet's own store takes a secret that the owner delivers (deposits),
        # and gives it back when no agent of the machine holds it (withdrawals). A delivery that the hub marks so
        # replaces the value that an earlier one saved (replaces): the hub sends such a delivery only to a broker
        # that says this word.
        # made_keys: this program keeps a key that the fleet made out of each session and check (read, swap_value),
        # gives it to no sign-in and no handover, and says so in each request of a delivery (deposit). The hub plans
        # such a key only for a vault whose report says this word (hub keeps_made_keys).
        status = {"ok": True, "v": PROTOCOL, "agent": conf.get("agent"), "store": "user", "backend": "store",
                  "user": pwd.getpwuid(os.getuid()).pw_name, "recipient": recipient(conf), "callers": True,
                  "source": conf.get("_source"), "deposits": True, "withdrawals": True, "replaces": True,
                  "made_keys": True}
        if conf.get("_journal") is not None:        # this broker can make a login: its record of saves is open
            status["creates"] = True
        if conf.get("_requests") is not None:       # only with a curl program: this broker can send a request
            status["requests"] = True
        if conf.get("_swaps") is not None:          # only with the part "swap": this broker keeps keys out of sessions
            status["swaps"] = True
        return status
    if op in ("browser_proxy", "browser_clear", "browser_close", "browser_pages"):
        user, browser_uid = browser_pair(uid)
        port = signin_port(user)
        if op == "browser_pages":
            conf["_browser_proxies"].pages(user, req)
        elif op == "browser_close":
            if uid in SIGNING or takeover_active(conf, user, browser_ports(user)[1]):
                raise Refused("the browser is in use")
            def forget(chrome_failed):
                # The record goes whether Chrome answered or not. When Chrome's call failed, its error stays the one
                # raised, and a refusal of the record's folder is only logged.
                try:
                    with conf["_browser_proxies"].lock:
                        active = browser_pages_file(user)
                        if active is not None:
                            with contextlib.suppress(FileNotFoundError):
                                os.unlink(active)
                except Refused as e:
                    if not chrome_failed:
                        raise
                    log("browser_close: the task record stays: %s" % e)
            try:
                with SigninCdp(port, browser_uid) as cdp:
                    conf["_browser_proxies"].pages(user, req, cdp, conf, uid)
            except BaseException:
                forget(True)
                raise
            forget(False)
        elif op == "browser_clear":
            if uid in SIGNING or takeover_active(conf, user, browser_ports(user)[1]):
                raise Refused("the browser is in use")
            with SigninCdp(port, browser_uid, limit=time.monotonic() + 60) as cdp:
                conf["_browser_proxies"].returned_in_op(conf, user, uid, cdp)    # a clear can close a page it left
                browser_revoke(conf, user, cdp, req.get("clear"))
        else:
            conf["_browser_proxies"].start(conf, user, uid)
        return {"ok": True, "v": PROTOCOL}
    who = caller(req)
    if who:                             # this request acts for its caller; the store does not change
        # One OS user for each agent: every hub call of this request names the user that it came from, read from
        # the socket, so that a key that another agent's user read from a shared home opens nothing (hub
        # Handler.broker_allowed).
        conf = dict(conf, agent=who[0], agent_key=who[1], caller_user=caller_user(uid))
    elif conf.get("agent") is None:     # a broker of a machine, not of one agent: nothing else says who asked
        raise Refused("this broker serves the agents of its machine, so a request must name its caller")
    if op == "create":
        job = req.get("job")
        if not who:
            raise Refused("a create request needs the caller fields")
        if not isinstance(job, int) or isinstance(job, bool) or job < 1:
            raise Refused("a create request needs a job number")
        return create(conf, job)
    if op in ("request", "cancel"):     # the key that comes with a request is also what a cancel of it must name
        job = req.get("job")
        if not who:
            raise Refused(f"a {op} needs the caller fields")
        if op == "cancel":
            return cancel(conf, req)
        if not isinstance(job, int) or isinstance(job, bool) or job < 1:
            raise Refused("a request needs a job number")
        return send(conf, job)
    if op == "deposit":
        job = req.get("job")
        if not who:
            raise Refused("a deposit needs the caller fields")
        if not isinstance(job, int) or isinstance(job, bool) or job < 1:
            raise Refused("a deposit needs the number of its delivery")
        return deposit(conf, job)
    if op == "withdraw":
        job = req.get("job")
        if not who:
            raise Refused("a withdrawal needs the caller fields")
        if not isinstance(job, int) or isinstance(job, bool) or job < 1:
            raise Refused("a withdrawal needs the number of its job")
        return withdraw(conf, job)
    if op == "signin":                  # plan 04, S5: the agent's own Chrome on this Linux server
        if not who:                     # the hub checks the caller's OS user only with them (Handler.broker_allowed)
            raise Refused("a sign-in needs the caller fields")
        return signin(conf, req.get("job"), uid)
    if op == "read":
        return read(conf, req.get("for"), uid)
    if op == "ungrant":
        ref = req.get("login")
        if not (isinstance(ref, str) and SECRET_REF.fullmatch(ref)):
            raise Refused("an ungrant needs a login")
        swaps = conf.get("_swaps")
        cleared = swaps.ungrant(uid, conf["agent"], ref.lower()) if swaps is not None else 0
        return {"ok": True, "v": PROTOCOL, "login": ref.lower(), "agent": conf["agent"], "cleared": cleared}
    if op == "probe":
        job = req.get("job")
        if not isinstance(job, int) or isinstance(job, bool) or job < 1:
            raise Refused("a probe request needs a job number")
        return probe(conf, job)
    if op != "handover":
        raise Refused("unknown operation")
    job = req.get("job")
    if not isinstance(job, int) or isinstance(job, bool) or job < 1:
        raise Refused("a handover request needs a job number")
    return handover(conf, job)


def described(req):
    """The operation, the job and the caller's name for the log: known forms only, never the caller's key."""
    if not isinstance(req, dict):
        return "request"
    op, job, who = req.get("op"), req.get("job"), req.get("agent")
    text = f"{op if op in OPERATIONS else 'request'} job={job if isinstance(job, int) and not isinstance(job, bool) else None}"
    return text + (f" for {who}" if isinstance(who, str) and AGENT_NAME.fullmatch(who) else "")


def read_line(conn, limit=8192):
    data = b""
    while not data.endswith(b"\n") and len(data) < limit:
        chunk = conn.recv(limit - len(data))
        if not chunk:
            break
        data += chunk
    return data.decode("utf-8", "replace")


def with_writes(conf):
    """The configuration with the broker's journal (`_journal`), which it needs to make a login; the store writes
    itself, so nothing more is needed. Else, when the journal cannot be opened (another process has it, or it cannot
    be read), the configuration as it is, and the reason in the log: that broker reads and makes no login."""
    try:
        return dict(conf, _journal=Journal(os.path.join(state_folder(conf), JOURNAL)))
    except Refused as e:
        log(f"no new logins: {e}")
        return conf


def with_source(conf):
    """The configuration with the SHA-256 of the broker program's own file (`_source`), or without it and the reason
    in the log.

    A release never reaches this file. The broker runs a root-owned copy outside every checkout that a helper
    updates (WORKER-INSTALL.md, "Vault broker"), and `lifecycle.OWNER_ONLY` lists vault.py among the files a helper
    never loads, so a commit that changes only this program advances the revision that every machine reports and
    reaches no broker. A machine's revision therefore says nothing about its vault, and this checksum is the one
    thing that does.

    It is read once, at the start, because what the broker runs is the file as it was then: a copy installed under
    a broker that was not restarted has not reached the running code, and the status must go on saying the old one
    until the service restarts."""
    try:
        with open(os.path.realpath(__file__), "rb") as f:
            return dict(conf, _source=hashlib.sha256(f.read()).hexdigest())
    except OSError as e:
        log(f"no program checksum: {e}")         # the status then says nothing, which is not the same as current
        return conf


def with_requests(conf, lock):
    """The configuration with the broker's requests (`_requests`) when it names a curl program and the record of the
    started requests can be read; else the configuration as it is, and the reason in the log. A broker without it
    sends no request."""
    if REQUEST_KEY not in conf:
        return conf
    try:
        return dict(conf, _requests=Requests(os.path.join(state_folder(conf), REQUESTS), lock))
    except Refused as e:
        log(f"no requests: {e}")
        return conf


class Broker:
    def __init__(self, conf):
        # One request works at a time, as before. Only a request's wait for its curl child is outside this lock, so
        # that a cancel and a status are served meanwhile.
        self.lock, self.room = threading.Lock(), threading.BoundedSemaphore(SERVED)
        if conf.get("central") is True:     # the central vault makes no login, sends no request and has no target key
            self.conf = with_source(conf)
        else:
            self.conf = with_source(with_swaps(with_requests(with_writes(conf), self.lock)))
        self.conf, self.sock = dict(self.conf, _lock=self.lock, _browser_proxies=BrowserProxies()), None
        self.swap_sock, self.swap_room = None, threading.BoundedSemaphore(SWAP_ROOM)

    def open(self):
        path = self.conf["socket"]
        if os.stat(os.path.dirname(path)).st_uid != os.getuid():
            raise SystemExit("The socket folder must belong to the vault user (systemd RuntimeDirectory).")
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o117)           # 0660: the vault user and the worker's group (the service Group)
        try:
            self.sock.bind(path)
        finally:
            os.umask(old)
        self.sock.listen(8)
        if not self.conf.get("central") and sys.platform == "linux":
            self.conf["_browser_proxies"].restore(self.conf)
        if self.conf.get("_swaps") is not None:
            self.open_swaps()
        return self

    def open_swaps(self):
        """The broker's second socket, for the swap proxy, only on a machine whose configuration has the part "swap".
        The proxy's user is in no group of the broker's, so the broker's runtime folder is made passable (mode 751:
        no other user lists it or makes a file in it) and the socket is open for each user (mode 666). What keeps
        each other user out is swap_served: it reads the caller's user from the kernel before it reads a byte.
        When the socket cannot be opened, the broker serves without it, and a key with a site is not given."""
        path = self.conf["_swap"]["broker"]
        try:
            os.chmod(os.path.dirname(path), 0o751)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old = os.umask(0o111)
            try:
                sock.bind(path)
            finally:
                os.umask(old)
            sock.listen(64)
        except OSError as e:
            log(f"no key swap: the socket for the proxy could not be opened ({type(e).__name__})")
            self.conf = {k: v for k, v in self.conf.items() if k != "_swaps"}
            return
        self.swap_sock = sock
        threading.Thread(target=self.serve_swaps, daemon=True).start()

    def serve_swaps(self):
        while True:
            self.swap_room.acquire()
            try:
                conn, _ = self.swap_sock.accept()
            except OSError:
                return                  # closed
            try:
                threading.Thread(target=self.swap_served, args=(conn,), daemon=True).start()
            except RuntimeError:        # no new thread now: this question gets no answer, and the loop goes on
                conn.close()
                self.swap_room.release()

    def swap_served(self, conn):
        """One question of the swap proxy. Only the proxy's own user is answered, and nothing is read from another
        one. The broker's one lock is not taken: a swap must not wait for the hub call of another operation."""
        try:
            with conn:
                conn.settimeout(10)
                if peer_uid(conn) != self.conf["_swap"]["uid"]:
                    return
                try:
                    reply = swap_handle(self.conf, read_line(conn))
                except Refused as e:
                    reply = {"ok": False, "error": str(e)}
                except Exception as e:          # never pass details on
                    reply = {"ok": False, "error": f"the vault broker hit an error ({type(e).__name__})"}
                    log(f"swap: error {type(e).__name__}")
                if reply.get("code"):
                    log(f"swap refused: {reply['code']}")
                if self.conf.get("_source"):    # the program that this broker runs: a proxy on another one moves to it
                    reply["program"] = self.conf["_source"]
                conn.sendall((json.dumps(reply) + "\n").encode())
        except OSError:
            pass
        finally:
            self.swap_room.release()

    def serve(self):
        while True:
            self.room.acquire()         # at most SERVED connections at one time; the next ones wait, as before
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return                  # closed
            threading.Thread(target=self.served, args=(conn,), daemon=True).start()

    def served(self, conn):
        """One connection, in a thread of its own: a cancel does not wait for a request that runs."""
        try:
            with conn:
                self.answer(conn)
        finally:
            self.room.release()

    def answer(self, conn):
        conn.settimeout(10)
        what = "request"
        try:
            line = read_line(conn, CENTRAL_LINE) if self.conf.get("central") is True else read_line(conn)
            try:
                req = json.loads(line) if line.strip() else {}
            except ValueError:
                req = {}
            what = described(req)
            with self.lock:
                reply = handle(self.conf, line, peer_uid(conn))
            log(f"{what}: ok")
        except Refused as e:
            reply = {"ok": False, "v": PROTOCOL, "error": str(e)}
            log(f"{what} refused: {e}")
        except Exception as e:          # never pass details on
            reply = {"ok": False, "v": PROTOCOL, "error": f"the vault broker hit an error ({type(e).__name__})"}
            log(f"error {type(e).__name__}")
        try:
            conn.sendall((json.dumps(reply) + "\n").encode())
        except OSError:
            pass

    def close(self):
        if self.sock:
            self.sock.close()
        if self.swap_sock:
            self.swap_sock.close()
        if self.conf.get("_journal") is not None:
            self.conf["_journal"].close()
            self.conf = {k: v for k, v in self.conf.items() if k != "_journal"}
        if self.conf.get("_requests") is not None:
            self.conf["_requests"].close()
            self.conf = {k: v for k, v in self.conf.items() if k != "_requests"}


# ---------------------------------------------------------------- the key swap
#
# An API key that an agent reads can stay out of its sessions (VAULT.md, "The key swap"). The session holds a
# placeholder, and this machine's vault puts the real key into an outgoing HTTPS request: only in the Authorization
# header, and only for that key's own site. Two processes do it, as two OS users:
#
#   the broker (above, the vault user)   keeps the list of placeholders (Swaps), and gives the swap proxy the header
#                                        value of one placeholder, for one OS user and one host, after the hub said
#                                        that the grant is live now;
#   the swap proxy (`vault.py swap`)     a user of its own, which reads neither the store nor its key. A session's
#                                        HTTPS_PROXY names it. It passes a connection to any other host as it is,
#                                        unread. For a key's site it ends TLS with a certificate of a CA of its own
#                                        that is limited to that host name, reads the head of one request, replaces
#                                        the placeholder in its Authorization header or in the one header that the
#                                        key's form names, and sends it on a TLS
#                                        connection of its own to the site.
#
# Root switches it on for a machine with one part of the broker's own configuration, "swap" (SWAP_KEYS,
# hubsetup.swap_install). With that part, a key that the hub names with a site reaches a session as a placeholder or
# not at all, never as the key. Without it, nothing here runs, and each key is a variable as before. No agent can
# change the configuration. A release cannot switch it off either: a vault.py from before the swap refuses a
# configuration with a part that it does not know, so it does not start, and the machine keeps the program that was
# serving (hubsetup.vault_program_script).
#
# The proxy reads hostile bytes, so it is small and it reads strictly. It reads the CONNECT line, and for a key's
# site one request head, and the answer of a request into which it put a key, to put each echoed byte of the key back
# as its placeholder (swap_relay_down): no byte of a request after its head, and no byte of another answer. A fault in
# it does not open the store: what it can get is the keys that swap on this machine, and the traffic to their sites.
SWAP_KEY = "swap"                           # optional, in the broker's configuration: this machine swaps keys
SWAP_USER = "founderizer-swap"              # the proxy's own user. Not a fleet-* name: the service user can change
                                            # each fleet-* user (fleet-agent-user)
SWAP_KEYS = {"user", "vault", "port", "openssl"}    # the proxy's OS user, the broker's, the proxy's port, a program
SWAP_SOCKET = "swap.sock"                   # the broker's socket for the proxy, beside its own
SWAP_STATE = "/var/lib/fleet-vault-swap"    # the keys of the proxy's CAs and certificates: the proxy's user alone
SWAP_RUN = "/run/fleet-vault-swap"          # the public certificate of each site's CA, <host>.pem, for the sessions
SWAPS = "swaps.json"                        # the broker's list of placeholders, in its state folder
PLACEHOLDER = re.compile(r"vaultswap_[0-9a-f]{40}")
PLACEHOLDER_BYTES = re.compile(rb"vaultswap_[0-9a-f]{40}")
SWAP_TOKEN = re.compile(r"[0-9a-f]{64}")    # the hub's token of one agent and key: it asks "is this grant live?" only
# The one form in which a key goes into a request, which the key's catalog entry names (the hub gives it with the
# site): the key is the whole credential, and never text beside other text of the agent's choice. These are forms of
# the Authorization header (key: `Key <key>`); header:<name> is the whole value of the one request header of that
# name. The same rule as lifecycle.key_form, in this program's own code (it stands alone as a root-owned program);
# test_key_swap holds the two equal.
SWAP_FORMS = ("bearer", "token", "basic-user", "basic-password", "key")
SWAP_HEADER_FORM = "header:"
SWAP_HEADER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SWAP_FORM_WORD = re.compile(r"[a-z][a-z0-9-]{0,39}")       # the shape of a word form, also of a later release's
SWAP_HEADER_WORDS = ("key", "token", "secret", "auth")
SWAP_HEADER_NEVER = ("authorization", "proxy-authorization", "connection", "proxy-connection", "keep-alive", "upgrade")
SWAP_HEADER_NEVER_PARTS = ("idempoten", "csrf", "xsrf", "authenticat")
# A site's host: a DNS name of small letters, digits, dots and hyphens, at most 240 characters and never an IP
# address, so that it is safe in a file name and in openssl's files, and so that its CA has one kind of limit.
SWAP_HOST = re.compile(r"(?=.{1,240}$)(?![0-9.]+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                       r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
SWAP_BEARER = re.compile(rb"((?i:bearer|token|key)) (vaultswap_[0-9a-f]{40})")
SWAP_BASIC = re.compile(rb"(?:([^:]*):(vaultswap_[0-9a-f]{40})|(vaultswap_[0-9a-f]{40}):(.*))", re.S)
SWAP_LOW_PORTS = "/proc/sys/net/ipv4/ip_unprivileged_port_start"    # the first port that each user can listen on
SWAP_HEAD = 65536                           # bytes of one request head
SWAP_HEADERS = 100
SWAP_PATIENCE = 15                          # seconds for a CONNECT line, a TLS handshake, a request head, a connect
SWAP_PER_USER = 256                         # connections of one OS user at one time. No limit for all users
                                            # together: some agents must not hold each place of the others
SWAP_CONNECT = re.compile(rb"CONNECT (?:\[([0-9A-Fa-f:.]{2,45})\]|([A-Za-z0-9.-]{1,253})):([0-9]{1,5}) HTTP/1\.[01]")
SWAP_REQUEST = re.compile(rb"([A-Z]{1,16}) (/[!-~]{0,8000}|\*) HTTP/1\.1")
SWAP_HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}):[ \t]*"
                         rb"((?:[!-~\x80-\xff](?:[ \t!-~\x80-\xff]*[!-~\x80-\xff])?)?)[ \t]*")
# One request for each connection to a key's site, so these headers of the client are not passed: the proxy says
# `Connection: close` itself, and no upgrade to another protocol goes through it. Nor TE, a field of one hop (RFC 9110
# 10.1.4): a site that it asks for a transfer coding other than chunked sends an answer that the proxy cannot read.
SWAP_NOT_PASSED = (b"connection", b"proxy-connection", b"proxy-authorization", b"keep-alive", b"upgrade", b"te")
# No key goes into a request with one of these methods: a server answers TRACE (and the older TRACK) with the request
# that it got, headers and all, and many servers have it on.
SWAP_NO_KEY_METHODS = (b"TRACE", b"TRACK", b"CONNECT")
SWAP_ASKS = 8                               # questions for a key that one OS user has open at the broker at one time
SWAP_CANDIDATE = 60                         # seconds in which the proxy of a new program says that it serves
SWAP_SERVES = b"serves\n"                   # that word, on the pipe of a hand-over
SWAP_GRACE = 5                              # seconds that the old process lives at least after that word: systemd must
                                            # know the new main process before the old one ends, or it starts the service again
SWAP_NO_UNIT = ("this process has no word for systemd (no NOTIFY_SOCKET), so it cannot give way: after the root step "
                "`hubsetup.py vault --swap`, `systemctl restart fleet-vault-swap` starts the proxy under the unit that "
                "lets it")
SWAP_MARK = b"X-Founderizer-Vault: key-swap\r\n"
# The proxy's own answers. Each one is a sentence for the agent's program, and none has a value.
SWAP_ONLY_CONNECT = "The vault's proxy takes only CONNECT for HTTPS. Plain HTTP is refused."
SWAP_BAD_TARGET = "The CONNECT line names no host and port that the vault's proxy can reach."
SWAP_UNREACHABLE = "The vault's proxy could not reach this host."
SWAP_BAD_SITE = ("The vault's proxy could not reach this key's site with a certificate that is the site's own. "
                 "Nothing was sent.")
SWAP_BAD_HEAD = "The vault's proxy does not pass this request to a key's site: {why}. Nothing was sent."
SWAP_PLACE = ("The vault puts a key only into a request to the key's own site, as the whole credential and in the one "
              "form of that key: in the Authorization header as `Bearer <placeholder>`, `token <placeholder>`, "
              "`Key <placeholder>`, or Basic with the placeholder as the user name or as the password, or as the whole "
              "value of the one header that the key's form names, in one header of that name. This request has a "
              "placeholder in another place or form. Nothing was sent.")
SWAP_REFUSED = ("The vault did not put the key into this request: this placeholder is not a key that this agent holds "
                "for this host now, or this is not the key's own form. Nothing was sent. If the work needs the key, "
                "ask your requester.")
SWAP_NO_HUB = ("The vault did not put the key into this request: the hub did not confirm the grant now. Nothing was "
               "sent. Try again.")
SWAP_NO_VAULT = "The vault's proxy got no answer from this machine's vault. Nothing was sent. Try again."
SWAP_BUSY = "The vault's proxy has too many connections of this user. Close some, and try again."
SWAP_UNSCRUBBED = ("The vault's proxy could not check this answer of the key's site for the key, so it passed "
                   "none of it.")
SWAP_CALL = ("On this machine the vault sends this key only to the key's own site, in the key's own form, as its proxy "
             "does. Nothing was sent.")
MINT_SITE = ("This saved item's address is not at the site of its key, where the hub makes this token only. Nothing was "
             "sent.")         # the helper finds lifecycle.MINT_OFF_SITE in it, and leaves only that server out
SWAP_ROOM = 256                             # questions of the proxy that the broker answers at one time
SWAP_KEPT = 5                               # seconds: the hub's yes to a use of a placeholder counts while the hub
                                            # does not answer, from the moment that its question left (Swaps.said)
SWAP_SITES_MAX = 16                         # hosts that one placeholder may bind at most
SWAP_SCRUB_MIN = 8                          # minimum byte length of a real key scrubbed from echoed response bodies
SWAP_SCRUB_MAX = 4 * 1024 * 1024            # bytes of an answer's body that the proxy reads whole to scrub it: one
                                            # with a length up to it, and a gzip or deflate one (no larger one goes)
SWAP_SCRUB_IDLE = 300                       # seconds in which a scrubbed request and its answer move no byte: it ends


def swap_shape(part):
    """True for the part "swap" of a broker's configuration in its form: {"user", "vault", "port", "openssl"}.
    load_config asks this, so that a configuration whose part is not in this form stops the broker as each other
    wrong key does. What a machine can lose later (a user, a program) is read by swap_part, and stops only the swap."""
    return isinstance(part, dict) and set(part) == SWAP_KEYS and all(
        isinstance(part[k], str) and part[k] for k in ("user", "vault", "openssl")) \
        and os.path.isabs(part["openssl"]) and type(part["port"]) is int and 0 < part["port"] < 65536


def swap_part(conf):
    """The part "swap" of this configuration as the broker and the proxy use it: its own fields, with "uid" and
    "vault_uid" (the user IDs of the proxy and of the broker), "group" (the group of this machine's agent users) and
    "broker" (the broker's socket for the proxy). Refused when the machine does not have what it names: the proxy's
    own user, which is not root, not the broker's user and no agent user; the broker's user; the group; and an
    openssl program that no agent can change."""
    part, group = conf[SWAP_KEY], conf.get("worker_group")
    try:
        who, keeper = pwd.getpwnam(part["user"]), pwd.getpwnam(part["vault"])
        members = grp.getgrnam(group) if isinstance(group, str) else None
    except KeyError:
        who = keeper = members = None
    if not (who and keeper and members) or who.pw_uid in (0, keeper.pw_uid) or who.pw_name in members.gr_mem \
            or who.pw_gid == members.gr_gid:
        raise Refused("the key swap needs the proxy's own OS user (not root, not the vault's user and no agent "
                      "user), the vault's user, and worker_group, the group of this machine's agent users")
    try:
        unchangeable(part["openssl"], "The openssl program")       # no agent can put another program in its place
    except (SystemExit, OSError) as e:
        raise Refused(str(e) or "the openssl program is not there") from None
    return dict(part, uid=who.pw_uid, vault_uid=keeper.pw_uid, group=group,
                broker=os.path.join(os.path.dirname(conf["socket"]), SWAP_SOCKET))


def swap_site(value):
    """(host, port) of a key's site as the hub names it, an https address, or None: the host in small letters, a
    plain ASCII DNS name and no IP address; the port of the address, or 443."""
    try:
        parts = urllib.parse.urlsplit(value) if isinstance(value, str) and len(value) <= 300 else None
        host, port = (parts.hostname or "", parts.port) if parts else ("", None)
    except ValueError:
        return None
    if not parts or parts.scheme != "https" or parts.username is not None or parts.password is not None:
        return None
    host = host[:-1] if host.endswith(".") else host
    return (host, port or 443) if SWAP_HOST.fullmatch(host) else None


def _swap_site_item(item, allow_host=False):
    if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str) \
            and SWAP_HOST.fullmatch(item[0]) and type(item[1]) is int and 0 < item[1] < 65536:
        return (item[0], item[1])
    if not isinstance(item, str):
        return None
    text = item.strip()
    if not text:
        return None
    if allow_host and "://" not in text:
        text = "https://" + text
    return swap_site(text)


def swap_sites(site=None, sites=None):
    """[(host, port), ...] of one or more swap sites (1..SWAP_SITES_MAX, deduplicated in order), or None when invalid.
    `site` accepts a single https URL, a comma-separated list of sites/hosts, or a list of sites/hosts; `sites`
    accepts a list or comma-separated string of https URLs or host[:port] names."""
    parsed = []
    if site is not None:
        if isinstance(site, (list, tuple)):
            if not site:
                return None
            raw = [_swap_site_item(x, allow_host=True) for x in site]
        elif isinstance(site, str) and "," in site:
            parts = [p.strip() for p in site.split(",")]
            if not parts or any(not p for p in parts):
                return None
            raw = [_swap_site_item(p, allow_host=True) for p in parts]
        else:
            raw = [swap_site(site)]
        if any(x is None for x in raw):
            return None
        parsed.extend(raw)
    if sites is not None:
        if isinstance(sites, str):
            parts = [p.strip() for p in sites.split(",")] if sites.strip() else []
            if not parts or any(not p for p in parts):
                return None
            raw = [_swap_site_item(p, allow_host=True) for p in parts]
        elif isinstance(sites, (list, tuple)) and sites:
            raw = [_swap_site_item(x, allow_host=True) for x in sites]
        else:
            return None
        if any(x is None for x in raw):
            return None
        parsed.extend(raw)
    out = list(dict.fromkeys(parsed))
    return out if 1 <= len(out) <= SWAP_SITES_MAX else None


def entry_sites(entry):
    """[(host, port), ...] bound to one placeholder entry."""
    if "sites" in entry:
        return [(h, p) for h, p in entry["sites"]]
    return [(entry["host"], entry["port"])]


def swap_form(form, full=False):
    """True for a form of a key (SWAP_FORMS, or header:<name>), for any value and with no exception: lifecycle.key_form
    in this program's own code. full: the whole rule, which the read of a session's keys and the proxy keep (a header's
    name holds a word of SWAP_HEADER_WORDS, and is no name of SWAP_HEADER_NEVER, no sec-* name and holds no part of
    SWAP_HEADER_NEVER_PARTS). Without full, its shape only, which the load of the list of placeholders keeps
    (Swaps.load), so that a later release that refuses one more name, or that adds a word of the Authorization header
    (any plain word is a shape), never makes a broker refuse its whole list."""
    if not isinstance(form, str):
        return False
    if form in SWAP_FORMS or not full and SWAP_FORM_WORD.fullmatch(form):
        return True
    name = form[len(SWAP_HEADER_FORM):] if form.startswith(SWAP_HEADER_FORM) else None
    if name is None or not SWAP_HEADER_NAME.fullmatch(name):
        return False
    return not full or (any(w in name for w in SWAP_HEADER_WORDS) and name not in SWAP_HEADER_NEVER and
                        not name.startswith("sec-") and not any(p in name for p in SWAP_HEADER_NEVER_PARTS))


def swap_origin(host, port):
    """host[:port] as a session reads it: the port only when it is not 443."""
    return host if port == 443 else f"{host}:{port}"


def swap_user(uid):
    """The name of this OS user now, or None. An entry of the list of placeholders is for an OS user by number and by
    name: when a user is removed and a new user gets its number, the first user's entries open nothing for it."""
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError, OverflowError):
        return None


class Swaps:
    """The broker's list of placeholders, in its private state folder: {placeholder: {uid, user, agent, login, host,
    port, form, token}}, with "off": true in an entry that is switched off. One placeholder for one OS user, agent and
    key of this machine: it is the same in each session of that agent. It is kept on disk, so that a session that runs
    goes on after a restart of the broker. No entry has a value, and an entry opens nothing by itself: each use asks
    the hub (swap_value). An entry that is off opens no connection and gives no value; it keeps its name, so a key
    that the hub names again gets the same placeholder (place).

    The hub's answers to the uses of each placeholder are in memory only (`answers`; said, kept_yes): its last yes,
    and the time of its newest no. When no answer of the hub comes, that yes counts for SWAP_KEPT seconds from the
    moment that its question left, for the entry as a whole and while the entry stays on and the same. Nothing of it
    goes to disk, so a new broker process has no yes.

    Each switch is the hub's own word, and none is the agent's. Off: a read of the agent's keys that names the key
    with a site no more (only); the hub's no to a use (refused); the hub's take-back of the value from this machine
    (taken). On: the agent's next read that names the key with a site (place); a delivery of the value, for an entry
    that the hub then calls live for the entry's own OS user (waiting, on). "off" has one form, true, so a list that
    this version wrote is one that the first version reads."""
    FIELDS = {"uid", "user", "agent", "login", "host", "port", "form", "token"}
    LIMIT = 4 * 1024 * 1024

    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.answers = {}       # {placeholder: ({(host, port): (the entry of the kept yes, when its question
                                #                left)} or None, when the question of the newest no left, or None)}
        info = os.stat(os.path.dirname(os.path.abspath(path)))
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("the vault's state folder must belong to the vault user and have mode 700")
        try:
            self.entries = self.load()
        except (OSError, ValueError):
            raise Refused("the vault's list of placeholders cannot be read") from None

    @staticmethod
    def _valid_sites_field(sites, host, port):
        return (isinstance(sites, list) and 2 <= len(sites) <= SWAP_SITES_MAX
                and all(isinstance(s, list) and len(s) == 2 and isinstance(s[0], str)
                        and SWAP_HOST.fullmatch(s[0]) and type(s[1]) is int
                        and 0 < s[1] < 65536 for s in sites)
                and len({(s[0], s[1]) for s in sites}) == len(sites)
                and sites[0] == [host, port])

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 \
                    or info.st_size > self.LIMIT:
                raise ValueError()
            entries = json.loads(f.read().decode())
        if not isinstance(entries, dict) or not all(
                isinstance(p, str) and PLACEHOLDER.fullmatch(p) and isinstance(e, dict)
                and set(e) - {"off", "sites"} == self.FIELDS and e.get("off", True) is True
                and type(e["uid"]) is int and isinstance(e["user"], str) and 0 < len(e["user"]) <= 64
                and isinstance(e["agent"], str) and AGENT_NAME.fullmatch(e["agent"])
                and isinstance(e["login"], str) and SECRET_REF.fullmatch(e["login"]) and isinstance(e["host"], str)
                and SWAP_HOST.fullmatch(e["host"]) and type(e["port"]) is int and 0 < e["port"] < 65536
                and swap_form(e["form"]) and isinstance(e["token"], str) and SWAP_TOKEN.fullmatch(e["token"])
                and ("sites" not in e or self._valid_sites_field(e["sites"], e["host"], e["port"]))
                for p, e in entries.items()):
            raise ValueError()
        sites_path = self.path + ".sites"
        if os.path.lexists(sites_path):
            sfd = os.open(sites_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(sfd, "rb") as sf:
                sinfo = os.fstat(sf.fileno())
                if not stat.S_ISREG(sinfo.st_mode) or sinfo.st_uid != os.getuid() or sinfo.st_mode & 0o077 \
                        or sinfo.st_size > self.LIMIT:
                    raise ValueError()
                extra = json.loads(sf.read().decode())
            if not isinstance(extra, dict) or not all(isinstance(p, str) and PLACEHOLDER.fullmatch(p) for p in extra):
                raise ValueError()
            # The sites file is written first: after a stop between the two writes, or a release back and forth, a
            # list there can name another first site than its entry. Such a list binds nothing (the entry keeps its
            # one site), and the other placeholders stay.
            for p, s in extra.items():
                if p in entries and self._valid_sites_field(s, entries[p]["host"], entries[p]["port"]):
                    entries[p] = dict(entries[p], sites=s)
        return entries

    def keep(self, entries):
        """Write the list whole: `swaps.json` keeps only `FIELDS | {"off"}` so a one-release rollback loads cleanly,
        while optional multi-host `sites` lists go in `swaps.json.sites` (mode 600). A kept yes ends here when its
        entry changes or goes off."""
        now = time.monotonic()
        self.answers = {n: (None, now) if self.entries.get(n) != entries[n] else a
                        for n, a in self.answers.items() if n in entries}
        self.answers.update((n, (None, now)) for n, e in entries.items()
                            if n not in self.answers and n in self.entries and self.entries[n] != e)
        plain_entries = {p: {k: v for k, v in e.items() if k != "sites"} for p, e in entries.items()}
        extra_sites = {p: e["sites"] for p, e in entries.items() if "sites" in e}
        temp = self.path + ".new"
        sites_path = self.path + ".sites"
        sites_temp = sites_path + ".new"
        try:
            if extra_sites:
                sfd = os.open(sites_temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(sfd, "wb") as sf:
                    sf.write(json.dumps(extra_sites, sort_keys=True).encode())
                    sf.flush()
                    os.fsync(sf.fileno())
                os.replace(sites_temp, sites_path)
            else:
                try:
                    os.unlink(sites_path)
                except FileNotFoundError:
                    pass
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(plain_entries, sort_keys=True).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.path)
        except OSError:
            raise Refused("the vault could not keep its list of placeholders") from None
        self.entries = entries

    def place(self, uid, agent, login, host, port, form, token, sites=None):
        """The placeholder of this OS user, agent and key, with the site(s), the form and the token that the hub names
        now. A new one is made only when the list has none for them; one that was switched off is on again."""
        user = swap_user(uid)
        if not user:
            raise Refused("the vault does not know the OS user that asks for this key")
        norm = [(host, port)] if sites is None else swap_sites(sites=sites)
        if not norm:
            raise Refused("the vault got no valid sites for this key")
        entry = {"uid": uid, "user": user, "agent": agent, "login": login, "host": norm[0][0], "port": norm[0][1],
                 "form": form, "token": token}
        if len(norm) > 1:
            entry["sites"] = [[h, p] for h, p in norm]
        with self.lock:
            for name, old in self.entries.items():
                if (old["uid"], old["agent"], old["login"]) == (uid, agent, login):
                    if old != entry:
                        self.keep(dict(self.entries, **{name: entry}))
                    return name
            name = "vaultswap_" + secrets.token_hex(20)
            self.keep(dict(self.entries, **{name: entry}))
            return name

    def only(self, uid, agent, logins):
        """Switch off each placeholder of this OS user that is not for one of `logins`: the keys that the hub names
        with a site for this agent now. Without this, the proxy would go on opening the connections of that user to
        the site of a key that it reads no more, with a certificate that its new sessions do not trust. An entry of
        another agent name is switched off too: an OS user has one agent, so such an entry is from before the agent
        got a new name. An entry of this user number with another user name is removed: it is of a user that is
        gone, and nothing can switch it on again. (Nothing is removed while the name of this user number cannot be
        read.)"""
        user = swap_user(uid)
        with self.lock:
            kept = {name: e for name, e in self.entries.items() if e["uid"] != uid or not user or e["user"] == user}
            off = {name for name, e in kept.items()
                   if e["uid"] == uid and not e.get("off") and (e["agent"] != agent or e["login"] not in logins)}
            if off or len(kept) != len(self.entries):
                self.keep({name: dict(e, off=True) if name in off else e for name, e in kept.items()})

    def refused(self, name, entry):
        """The hub said no to a use of this placeholder: its agent does not read its key at its site now. Off, with
        no read of the agent: an agent with no read grant left makes none. Only when the entry is still the one
        that the hub was asked about: a read can give it another token in between."""
        with self.lock:
            if self.entries.get(name) == entry and not entry.get("off"):
                self.keep(dict(self.entries, **{name: dict(entry, off=True)}))

    def taken(self, login):
        """The hub took the value of this key back from this machine, because no agent here holds it: each
        placeholder of the key is off, of each user."""
        with self.lock:
            off = {name: dict(e, off=True) for name, e in self.entries.items()
                   if e["login"] == login and not e.get("off")}
            if off:
                self.keep(dict(self.entries, **off))

    def ungrant(self, uid, agent, login):
        """Immediately switch off and clear any cached SWAP_KEPT answer for `(agent, login)` of this OS user."""
        user = swap_user(uid)
        with self.lock:
            matched = [name for name, e in self.entries.items()
                       if e["login"] == login and e["agent"] == agent
                       and (e["uid"] == uid or (user is not None and e["user"] == user))]
            off = {name: dict(self.entries[name], off=True) for name in matched if not self.entries[name].get("off")}
            if off:
                self.keep(dict(self.entries, **off))
            stamp = time.monotonic()
            for name in matched:
                self.answers[name] = (None, stamp)
            return len(matched)

    def waiting(self, login):
        """The placeholders of this key that are off, as copies: {placeholder: entry}."""
        with self.lock:
            return {name: dict(e) for name, e in self.entries.items() if e["login"] == login and e.get("off")}

    def on(self, name, entry):
        """Switch this placeholder on again, when it is still the entry that the hub was asked about. That opens
        nothing by itself: each use still asks the hub."""
        with self.lock:
            if self.entries.get(name) == entry and entry.get("off"):
                self.keep(dict(self.entries, **{name: {k: v for k, v in entry.items() if k != "off"}}))

    def site(self, uid, host, port):
        """True when this host and port are a site of a placeholder of this OS user that is not switched off."""
        user = swap_user(uid)
        with self.lock:
            return any((e["uid"], e["user"]) == (uid, user) and not e.get("off") and (host, port) in entry_sites(e)
                       for e in self.entries.values())

    def get(self, name):
        with self.lock:
            entry = self.entries.get(name)
            return dict(entry, **({"sites": [list(s) for s in entry["sites"]]} if "sites" in entry else {})) \
                if entry else None

    def said(self, name, entry, asked, yes, host=None, port=None):
        """The hub's answer to a use of this placeholder at one origin (host, port: the entry's own when None), whose
        question left at `asked` (time.monotonic()). Each answer that is not a yes ends every kept yes of the
        placeholder, whatever the age of its question and its origin. A yes is kept for its own origin only, for the
        entry as it was asked about, when the list still has it so, and only when its question left after the question
        of each no to this placeholder: so a slow yes does not come back after the hub's no to a newer question, and a
        yes for one site of a key of several sites counts for no other site."""
        where = (entry["host"], entry["port"]) if host is None else (host, port)
        with self.lock:
            kept, no = self.answers.get(name, (None, None))
            kept = kept or {}
            if not yes:
                self.answers[name] = (None, asked if no is None else max(no, asked))
            elif (no is None or asked > no) and (where not in kept or asked >= kept[where][1]) \
                    and self.entries.get(name) == entry:
                self.answers[name] = ({**kept, where: (dict(entry), asked)}, no)

    def kept_yes(self, name, entry, host=None, port=None):
        """The seconds since the question of the hub's kept yes for this placeholder at this origin (host, port: the
        entry's own when None) left, when that yes counts now: it is for this origin, for this entry as a whole (uid,
        user, agent, login, host, port, form, token), the list has the entry so and on, and it is less than SWAP_KEPT
        seconds old. Else None. A use of it does not renew it."""
        where = (entry["host"], entry["port"]) if host is None else (host, port)
        with self.lock:
            kept, now = (self.answers.get(name, (None, None))[0] or {}).get(where), time.monotonic()
            if kept and kept[0] == entry == self.entries.get(name) and 0 <= now - kept[1] < SWAP_KEPT:
                return now - kept[1]
            return None


def with_swaps(conf):
    """The configuration of a broker that swaps keys: `_swap`, its part "swap" as swap_part reads it, and `_swaps`,
    the list of placeholders. A configuration without the part comes back as it is: each key is given as before.
    When the machine does not have what the part names, or the list cannot be read, `_swap` is {} and `_swaps` is
    not there: the broker serves each other operation, and a key that the hub names with a site is not given (read)."""
    if SWAP_KEY not in conf:
        return conf
    try:
        swap = swap_part(conf)
        if swap["vault_uid"] != os.getuid():
            raise Refused("the part swap names another vault user than the one that this broker runs as")
        return dict(conf, _swap=swap, _swaps=Swaps(os.path.join(state_folder(conf), SWAPS)))
    except Refused as e:
        log(f"no key swap: {e}")
        return dict(conf, _swap={})


def swap_asks(conf, entry, use=True, host=None, port=None):
    """Ask the hub now whether the agent of this placeholder reads its key at its site and in its form: (the code,
    whether the hub named the agent's OS user). 200 for the hub's exact yes, the hub's code for each other answer (0
    for a yes that is not exact, a body that is not JSON, and the hub's refusal of an agent key), None only when no
    answer of the hub came (HubSilent: a refused connection, a reset, a timeout). Only None lets a kept yes count
    (swap_value). With no agent key: the token is what the hub knows this question by. use=False says that no request
    of a session waits for the answer (swap_given), so the hub writes no line about a refused use.

    The hub knows an agent by its name, and this list knows an entry by its OS user. A name can change hands on one
    machine (the owner renames an agent, and then gives its old name to another one), and then the hub's yes for
    the name is a yes for the new holder. So a yes that names another OS user than the entry's is the hub's no for
    this entry (409). A hub from before this answer names none."""
    ask_host = entry["host"] if host is None else host
    ask_port = entry["port"] if port is None else port
    asked = {"login": entry["login"], "site": "https://" + swap_origin(ask_host, ask_port),
             "form": entry["form"], "swap": entry["token"]}
    if not use:
        asked["use"] = False
    try:
        code, data = hub(dict(conf, agent=entry["agent"], agent_key=None), "POST",
                         f"/helper/vault/{entry['agent']}/swap", asked)
    except HubSilent:
        return None, False
    except Refused:                     # an answer that is not a yes: hub() raises it for a 403 with "auth" and for a
        return 0, False                 # body that is not JSON
    if code != 200:
        return code, False
    if not (isinstance(data, dict) and data.get("ok") is True and data.get("login") == entry["login"]):
        return 0, False
    if data.get("user") is None:
        return 200, False
    if data["user"] == entry["user"]:
        return 200, True
    # the hub's log has no line for this (it said yes), so this one says why the placeholder gets nothing
    log(f"swap: the hub names another OS user for the agent {entry['agent']} than {entry['user']}, whose "
        f"placeholder this is: the name is another agent's now")
    return 409, True


def swap_given(conf, login):
    """The key swap's part of a delivery of this key's value to this machine (deposit): each placeholder of the key
    that is off comes on again when the hub says now that its agent reads the key at its site, and names the
    entry's own OS user as that agent's. So a session that still runs gets the key again with no new start, and the
    placeholder of an agent that does not hold the key stays off, also when its name is another agent's now. A hub
    that names no OS user switches nothing on: the agent's next read does. Nothing on a broker that does not swap,
    and nothing here stops the delivery: the value is saved, and the broker holds its lock, so the first question
    with no answer of the hub is the last one. No kept yes is used or written here: a placeholder that is off has
    none (Swaps.keep), and one that comes on again gets its next yes from the hub at its next use."""
    swaps = conf.get("_swaps")
    if swaps is None:
        return
    try:
        for name, entry in sorted(swaps.waiting(login).items()):
            # each site that the placeholder binds: one on again opens all of them, so the hub's yes is for each one
            said = []
            for h, pt in entry_sites(entry):
                said.append(swap_asks(conf, entry, use=False, host=h, port=pt))
                if said[-1] != (200, True):
                    break
            if (None, False) in said:
                return                  # the hub does not answer now: the agent's next read switches it on
            if all(one == (200, True) for one in said):
                try:
                    swaps.on(name, entry)
                except Refused:
                    pass                # the list could not be written: the agent's next read switches it on
    except Exception as e:              # never a fault of this part in the answer of a delivery that is saved
        log(f"deposit: the placeholders of {login} stay as they are ({type(e).__name__})")


def swap_taken(conf, login):
    """The key swap's part of a take-back of this key's value from this machine (withdraw): each placeholder of the
    key is off, with no read of an agent. Nothing on a broker that does not swap."""
    swaps = conf.get("_swaps")
    if swaps is None:
        return
    try:
        swaps.taken(login)
    except Refused:
        pass                            # the list could not be written: each use still asks the hub


def swap_value(conf, uid, host, port, name, form):
    """The header value of this placeholder, for the swap proxy: it must be a placeholder of this OS user (by number
    and by name) and of this host that is not switched off, the proxy must have found it in the form of that key, and
    the hub must say now that its agent still reads its key at this site. When no answer of the hub comes (a hub that
    restarts for a release is silent for 2 to 3.4 seconds), its yes to an earlier use of this placeholder at this same
    origin (host and port) counts for SWAP_KEPT seconds from the moment that the question of that yes left, for this
    entry as a whole and while the entry stays on and the same (Swaps.said, kept_yes). A use of it does not renew it,
    and each answer of the hub that is not a yes ends it. With no such yes, a hub that does not answer is a refusal.
    Then the value is read from the store. No lock of the broker is held here: the hub call must not wait for another
    operation, and the store is one file that a save puts in place whole. A refusal has one fixed code and no value:
    "refused" or "hub"."""
    entry = conf["_swaps"].get(name) if isinstance(name, str) and PLACEHOLDER.fullmatch(name) else None
    if not entry or entry.get("off") or (entry["uid"], entry["user"], entry["form"]) != (
            uid, swap_user(uid), form) or (host, port) not in entry_sites(entry):
        return {"ok": False, "code": "refused"}
    swaps, asked = conf["_swaps"], time.monotonic()
    code, _named = swap_asks(conf, entry, host=host, port=port)
    if code is None:
        age = swaps.kept_yes(name, entry, host, port)       # a yes for this origin: one for another site counts not
        if age is None:
            return {"ok": False, "code": "hub"}
        # the proof at a release reads this line: the agent, the key's reference and the age, and no value, no token
        # and no placeholder
        log(f"swap: the hub did not answer, so its yes of {age:.1f} seconds ago counts for the agent {entry['agent']} "
            f"and the key {entry['login']}")
    else:
        swaps.said(name, entry, asked, code == 200, host, port)     # in memory, before the list is written: a no
        # ends each kept yes of the placeholder
        if code != 200:
            # Only the hub's 409 switches off: this agent does not read this key so now, or its name is another OS
            # user's agent now. Not a 404: a hub that does not know the route gives one too, and so would switch off
            # each placeholder that is used.
            if code == 409:
                try:
                    swaps.refused(name, entry)
                except Refused:
                    pass                # the list could not be written: each use still asks the hub
            return {"ok": False, "code": "refused" if code in (403, 404, 409) else "hub"}
    try:
        stored = LocalStore(conf).item(SECRET_REF.fullmatch(entry["login"]).group(1))["value"]
        if login_shaped(stored):
            # C11, the second wall of `read`: the proxy puts no login's value into a request. This is the swap way of
            # a session only; call_api with a login ("Uses it") goes through `send` as before.
            return {"ok": False, "code": "refused"}
        made = made_login(stored)
        if made is not None and (entry_sites(entry) != [(host, port)] or swap_site(made["url"]) != (host, port)):
            # A key that the fleet made, the second wall of `read`: only into a request to its own site. A delivery
            # can put such a value under the reference of a placeholder that a read made for another site.
            return {"ok": False, "code": "refused"}
        value = made["password"] if made is not None else check_value(stored)["password"]
    except Refused:
        # Also when the store has the item no more: at the end of the last grant of a machine the hub takes the value
        # back (withdraw), and a grant that is given again brings it back (deposit). In between, there is no key.
        return {"ok": False, "code": "refused"}
    if re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):      # a line end or another control character: no header value
        return {"ok": False, "code": "refused"}
    if form == "basic-user" and ":" in value:       # a site cuts the user name at the first colon: not the whole key
        return {"ok": False, "code": "refused"}
    return {"ok": True, "value": value}


def mint_fits(confirmed, login):
    """May this broker send this mint? The hub names `mint_site` (https://host[:port]) for the token of an MCP server
    that the fleet manager saved, whose url is at its key's site: the request goes only when the origin of the saved
    item's address is that site, so the token is made at the host that it is sent to. True when the hub names none
    (an owner's server, and a hub of a release before), as before. On every machine, also one that swaps no keys."""
    site = confirmed.get("mint_site")
    if site is None:
        return True
    where = origin(login.get("url") or "")
    return bool(isinstance(site, str) and where and where[0] == "https" and where[2] == site)


def swap_call(conf, confirmed, call, login):
    """May this broker send this call_api request with this key? On a machine that swaps keys, a key that the hub
    names with a site goes into a request only as the proxy puts it there: to that site, and in the key's own form. So
    call_api is no second road with looser rules (a header of the agent's choice, the address of the saved item).
    `bearer` is call_api's bearer, `basic-password` its basic, whose user name is the saved item's own, and a header
    form its `header:<Name>` of the same name in any case (the form's name has no `_`, so `xi_api_key` is not
    `header:xi-api-key`), by the whole rule as the read and the proxy keep it (a stored form that only its shape lets
    through goes nowhere), and with no header of the agent's that a site reads as the key's own (`_` read as `-`), which
    it could join to the key. A key of another form goes through the proxy only. True on a machine that does not swap,
    and for a key that the hub names no site for: as before."""
    if "_swap" not in conf or (confirmed.get("site") is None and confirmed.get("sites") is None):
        return True
    sites = swap_sites(confirmed.get("site"), confirmed.get("sites"))
    where = origin(login.get("url") or "")
    form, auth = confirmed.get("form"), call["auth"]
    named = form[len(SWAP_HEADER_FORM):] if isinstance(form, str) and form.startswith(SWAP_HEADER_FORM) else None
    fits = ({"bearer": "bearer", "basic-password": "basic"}.get(form) == auth or
            named is not None and swap_form(form, full=True) and isinstance(auth, str) and auth.lower() == form and
            not any(str(n).lower().replace("_", "-") == named for n in (call.get("headers") or {})))
    return bool(sites and where and any(where[2] == "https://" + swap_origin(*s) for s in sites) and fits)


def swap_handle(conf, line):
    """One request of the swap proxy on the broker's second socket: site (is this host a site of a placeholder of
    this OS user?) and swap (the header value of one placeholder). The caller is the proxy's user, which
    Broker.swap_served read from the kernel before this."""
    try:
        req = json.loads(line)
    except ValueError:
        raise Refused("send one JSON request line") from None
    if not isinstance(req, dict):
        raise Refused("send one JSON request line")
    uid, host, port = req.get("uid"), req.get("host"), req.get("port")
    if not (type(uid) is int and uid > 0 and isinstance(host, str) and SWAP_HOST.fullmatch(host)
            and type(port) is int and 0 < port < 65536):
        raise Refused("a swap request needs uid, host and port")
    if req.get("op") == "site":
        return {"ok": True, "site": conf["_swaps"].site(uid, host, port)}
    if req.get("op") == "swap":
        return swap_value(conf, uid, host, port, req.get("name"), req.get("form"))
    raise Refused("unknown operation")


# ---- the swap proxy's own code: nothing below reads the store, and the proxy's user cannot

# The kernel's tables of TCP sockets, and whether a row has an IPv4 address in its form of IPv6.
SWAP_TABLES = (("/proc/net/tcp", False), ("/proc/net/tcp6", True))


def swap_peer(conn):
    """The user ID that owns the other end of this TCP connection on this machine, from the kernel's own lookup or
    its table of sockets, or None. The socket must have exactly this connection's two addresses and ports, which
    egress_diag checks in the kernel's reply. A program with one socket for both IP versions (.NET,
    Java) is in the IPv6 table, with the IPv4 address in its mapped form."""
    try:
        (peer_ip, peer_port), (own_ip, own_port) = conn.getpeername()[:2], conn.getsockname()[:2]
        one, two = socket.inet_aton(peer_ip), socket.inet_aton(own_ip)
    except (OSError, ValueError):
        return None
    # the kernel's exact lookup first (egress_diag): a scan of /proc for each connection would let an agent with many
    # idle sockets slow every other agent's (the fourth review round); /proc only where that lookup cannot run
    found = egress_diag(socket.AF_INET, socket.IPPROTO_TCP, (peer_ip, peer_port), (own_ip, own_port))
    if found is not False:
        return found

    def form(raw, port, mapped):
        four = "%08X" % int.from_bytes(raw, sys.byteorder)
        return ("0000000000000000" + ("FFFF0000" if sys.byteorder == "little" else "0000FFFF") + four
                if mapped else four) + ":%04X" % port
    for table, mapped in SWAP_TABLES:
        local, remote = form(one, peer_port, mapped), form(two, own_port, mapped)
        try:
            with open(table, encoding="ascii") as f:
                for row in f:
                    parts = row.split()
                    if len(parts) > 7 and parts[1] == local and parts[2] == remote and parts[7].isdigit():
                        return int(parts[7])
        except OSError:
            continue
    return None


def swap_head(sock, limit):
    """(the bytes before the first empty line, the bytes that came after it), or (None, b"") for a head that is longer
    than `limit` or that ends early."""
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > limit:
            return None, b""
        chunk = sock.recv(8192)
        if not chunk:
            return None, b""
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return (head, rest) if len(head) <= limit else (None, b"")


def swap_request(head, host, port):
    """(method, target, [(name, value)]) of one request head for this host, read strictly, or the words of why it is
    not passed. Strict, so that the line that this proxy reads as the Authorization header is that header for the site
    too, and not a part of another header that the site gives back: each line ends with CR LF and has no other CR, LF
    or NUL; the request line is `METHOD /path HTTP/1.1`; a header is `name: value` with no space before the colon and
    no fold; and exactly one Host header, which is this host."""
    lines = head.split(b"\r\n")
    if any(b"\r" in x or b"\n" in x or b"\0" in x for x in lines):
        return "a line does not end with CR LF"
    found = SWAP_REQUEST.fullmatch(lines[0])
    if not found:
        return "its first line is not `METHOD /path HTTP/1.1`"
    headers = []
    for line in lines[1:]:
        h = SWAP_HEADER.fullmatch(line)
        if not h:
            return "a header line is not `name: value`"
        headers.append((h.group(1), h.group(2)))
    if len(headers) > SWAP_HEADERS:
        return "it has too many headers"
    hosts = [v.lower() for n, v in headers if n.lower() == b"host"]
    own = [b"%s:%d" % (host.encode(), port)] + ([host.encode()] if port == 443 else [])
    if len(hosts) != 1 or hosts[0] not in own:
        return "its Host header is not this host"
    return found.group(1), found.group(2), headers


def swap_basic(value):
    """The text of Basic credentials in an Authorization value, or None for another form."""
    if value[:6].lower() != b"basic ":
        return None
    try:
        return base64.b64decode(value[6:].strip(), validate=True)
    except ValueError:
        return None


def swap_found(target, headers):
    """(the placeholder that this request head asks a key for, or None; the form in which it stands, one of
    SWAP_FORMS or header:<name>; True when the head has a placeholder in a place or a form where no key goes). A key
    goes in as the whole credential only: in the one Authorization header as `Bearer <placeholder>`,
    `token <placeholder>`, `Key <placeholder>`, or Basic credentials that are exactly `<placeholder>:<text>`
    (basic-user) or `<text>:<placeholder>` (basic-password); or as the whole value of one other header whose name a
    header form can have (swap_form, full), in the one header of that name. The broker gives the value only for the one
    form of that key (swap_value): with other text beside the placeholder, or with the key on the wrong side of a Basic
    credential, an agent could make the key a refused credential on purpose, and a site that writes one into its error
    would give it back. The request line, a header name, any other header, a second header of a named header's name
    with any value (also one with _ for -, which CGI and WSGI sites read as the same header, and which a site can join
    to the first), a second Authorization header, and two placeholders that each could be a key are no place for one
    (design key-swap-two-more-forms.md, version 2)."""
    grants = [v for n, v in headers if n.lower() == b"authorization"]
    elsewhere = bool(PLACEHOLDER_BYTES.search(target)) or any(PLACEHOLDER_BYTES.search(n) for n, _v in headers)
    same = {}               # each header's name as a site may read it: in small letters, with _ as -
    for n, _v in headers:
        read_as = n.lower().replace(b"_", b"-")
        same[read_as] = same.get(read_as, 0) + 1
    found = []
    for n, v in headers:
        low = n.lower()
        if low == b"authorization" or not PLACEHOLDER_BYTES.search(v):
            continue
        form = SWAP_HEADER_FORM + low.decode("ascii")       # SWAP_HEADER takes only ASCII token characters
        if PLACEHOLDER_BYTES.fullmatch(v) and swap_form(form, full=True) and same[low] == 1:
            found.append((v.decode(), form))
        else:
            elsewhere = True
    for value in grants:
        plain = swap_basic(value)
        word = SWAP_BEARER.fullmatch(value)
        basic = SWAP_BASIC.fullmatch(plain) if plain is not None else None
        if word:
            found.append((word.group(2).decode(), word.group(1).decode().lower()))
        elif basic and len(PLACEHOLDER_BYTES.findall(plain)) == 1:
            found.append((basic.group(3).decode(), "basic-user") if basic.group(3) else
                         (basic.group(2).decode(), "basic-password"))
        elif PLACEHOLDER_BYTES.search(value) or (plain is not None and PLACEHOLDER_BYTES.search(plain)):
            elsewhere = True
    if (found or elsewhere) and len(grants) > 1 or len(found) > 1:
        elsewhere = True
    name, form = found[0] if len(found) == 1 else (None, None)
    return name, form, elsewhere


def swap_put(headers, name, value, form=None):
    """The headers with the placeholder `name` replaced by `value` in the one place of the form that swap_found
    accepted: the Authorization header for a form of SWAP_FORMS (form None is one of them), else the whole value of
    the one header that the form header:<name> names, and no other header."""
    old, new = name.encode(), value.encode()
    named = form[len(SWAP_HEADER_FORM):].encode() if isinstance(form, str) and form.startswith(SWAP_HEADER_FORM) \
        else None
    out = []
    for header, text in headers:
        if named is None and header.lower() == b"authorization":
            plain = swap_basic(text)
            text = b"Basic " + base64.b64encode(plain.replace(old, new)) if plain is not None else text.replace(old, new)
        elif named is not None and header.lower() == named and text == old:
            text = new
        out.append((header, text))
    return out


def swap_scrub_pairs(name, value, form=None, before=None, after=None):
    """[(needle_bytes, replacement_bytes), ...] for a real secret of >= SWAP_SCRUB_MIN bytes, longest needle first."""
    raw = value.encode("utf-8")
    if len(raw) < SWAP_SCRUB_MIN:
        return []
    place = name.encode("ascii")
    found = {raw: place}
    escaped = json.dumps(value)[1:-1].encode("utf-8")
    if len(escaped) >= SWAP_SCRUB_MIN and escaped != raw:
        found[escaped] = place
    if "/" in value:
        for slash_form in (escaped.replace(b"/", b"\\/"), raw.replace(b"/", b"\\/")):
            if len(slash_form) >= SWAP_SCRUB_MIN and slash_form != raw:
                found[slash_form] = place
    quoted = urllib.parse.quote(value, safe="").encode("ascii")
    if len(quoted) >= SWAP_SCRUB_MIN and quoted != raw:
        found[quoted] = place
    if form in ("basic-user", "basic-password") and before and after:
        orig_auth = next((v[6:].strip() for n, v in before if n.lower() == b"authorization"
                          and v[:6].lower() == b"basic "), None)
        sent_auth = next((v[6:].strip() for n, v in after if n.lower() == b"authorization"
                          and v[:6].lower() == b"basic "), None)
        if orig_auth and sent_auth and len(sent_auth) >= SWAP_SCRUB_MIN and sent_auth != orig_auth:
            found[sent_auth] = orig_auth
            if b"/" in sent_auth:       # base64 has "/", which JSON may write as "\/"
                found[sent_auth.replace(b"/", b"\\/")] = orig_auth.replace(b"/", b"\\/")
    return sorted(found.items(), key=lambda kv: -len(kv[0]))


def swap_accept_encoding(values):
    """The Accept-Encoding of a request whose answer the proxy scrubs, from the client's own (`values`, its header
    lines): `identity` whenever the client takes an answer with no coding (RFC 9110 12.5.3: no field, or no
    `identity;q=0`, nor `*;q=0` without an entry for identity), which the proxy scrubs as it streams, at any size;
    else the codings among gzip, x-gzip and deflate that the client takes, which the proxy reads whole up to
    SWAP_SCRUB_MAX. None when it takes none of those: no answer could be checked, and the request does not go."""
    weights = {}
    for value in values:
        for part in value.decode("latin-1").split(","):
            token, _, params = part.partition(";")
            token = token.strip().lower()
            if not token or token in weights:
                continue
            q = 1.0
            for param in params.split(";"):
                key, _, number = param.partition("=")
                if key.strip().lower() == "q":
                    found = re.fullmatch(r"\s*(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\s*", number)
                    q = float(found.group(1)) if found else 1.0
            weights[token] = q
    if weights.get("identity", weights.get("*", 1.0)) > 0:
        return "identity"
    taken = [coding for coding in ("gzip", "x-gzip", "deflate") if weights.get(coding, weights.get("*", 0.0)) > 0]
    return ", ".join(taken) or None


def swap_scrub_bytes(data, pairs):
    out = data
    for needle, repl in pairs:
        if needle in out:
            out = out.replace(needle, repl)
    return out


def swap_tail_keep(data, needles):
    """Longest trailing byte count of `data` that is a proper prefix of any needle in `needles`."""
    if not data or not needles:
        return 0
    most = min(len(data), max(len(n) - 1 for n in needles))
    for k in range(most, 0, -1):
        suffix = data[-k:]
        if any(n.startswith(suffix) for n in needles):
            return k
    return 0


def swap_inflate(data, encoding):
    """The whole decoded body of a gzip or deflate answer (each member of a gzip body), or None when it is not whole
    streams of that coding, or decodes to more than SWAP_SCRUB_MAX bytes: such a body cannot be checked for the key."""
    if not data:
        return b""
    tries = (16 + zlib.MAX_WBITS,) if encoding in ("gzip", "x-gzip") else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    for wbits in tries:                 # deflate: zlib's format, or a raw stream as some servers send it
        plain, rest = bytearray(), data
        try:
            while True:
                dec = zlib.decompressobj(wbits)
                plain += dec.decompress(rest, SWAP_SCRUB_MAX + 1 - len(plain))
                if dec.unconsumed_tail or len(plain) > SWAP_SCRUB_MAX:
                    return None
                plain += dec.flush()
                if len(plain) > SWAP_SCRUB_MAX:
                    return None
                if not dec.eof:
                    raise zlib.error("the stream ends early")
                rest = dec.unused_data
                if not rest:
                    return bytes(plain)
                if wbits != 16 + zlib.MAX_WBITS:
                    raise zlib.error("bytes after the stream")
        except zlib.error:
            continue
    return None


def swap_scrub_compressed(data, encoding, pairs):
    """A gzip or deflate body (swap_inflate) with each echoed byte of the key put back as its placeholder, coded again;
    the body as it came when it holds none. None when it cannot be decoded whole: then none of it goes on."""
    plain = swap_inflate(data, encoding)
    if plain is None:
        return None
    scrubbed = swap_scrub_bytes(plain, pairs)
    if scrubbed == plain:
        return data
    return gzip.compress(scrubbed) if encoding in ("gzip", "x-gzip") else zlib.compress(scrubbed)


def swap_stream_chunks(site, client, rest, pairs):
    """Decode HTTP/1.1 chunked body on the fly, scrub echoed secrets across chunk boundaries, and emit valid chunks.
    On premature upstream EOF or oversized trailers, return without emitting `0\\r\\n\\r\\n` so the client sees truncation."""
    buf = bytearray(rest)
    needles = [n for n, _ in pairs]
    carry = b""

    def read_line():
        while b"\r\n" not in buf:
            if len(buf) > 16384:
                return None
            more = site.recv(65536)
            if not more:
                return None
            buf.extend(more)
        idx = buf.index(b"\r\n")
        line = bytes(buf[:idx])
        del buf[:idx + 2]
        return line

    def read_exact(n):
        while len(buf) < n:
            more = site.recv(min(65536, max(4096, n - len(buf))))
            if not more:
                out = bytes(buf)
                buf.clear()
                return out
            buf.extend(more)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    while True:
        line = read_line()
        if line is None:
            return
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            return
        if size < 0:
            return
        if size == 0:
            if carry:
                flushed = swap_scrub_bytes(carry, pairs)
                if flushed:
                    client.sendall((b"%x\r\n" % len(flushed)) + flushed + b"\r\n")
            trailers = []
            trailer_bytes = 0
            while True:
                tline = read_line()
                if tline is None:
                    return
                if tline == b"":
                    break
                if len(trailers) >= 64 or trailer_bytes + len(tline) + 2 > 16384:
                    return
                trailer_bytes += len(tline) + 2
                trailers.append(swap_scrub_bytes(tline, pairs) + b"\r\n")
            client.sendall(b"0\r\n" + b"".join(trailers) + b"\r\n")
            return
        remaining = size
        while remaining > 0:
            want = min(65536, remaining)
            piece = read_exact(want)
            if not piece:
                return
            remaining -= len(piece)
            scrubbed = swap_scrub_bytes(carry + piece, pairs)
            keep = swap_tail_keep(scrubbed, needles)
            emit, carry = (scrubbed[:-keep], scrubbed[-keep:]) if keep else (scrubbed, b"")
            if emit:
                client.sendall((b"%x\r\n" % len(emit)) + emit + b"\r\n")
            if len(piece) < want:
                return
        if read_exact(2) != b"\r\n":
            return


def swap_decode_chunks_bounded(site, rest, limit):
    """Read a complete chunked body up to `limit` bytes: (decoded_bytes, trailers_bytes) or (None, raw_seen)."""
    buf = bytearray(rest)
    raw_seen = bytearray(rest)
    decoded = bytearray()
    wire_cap = limit + 65536

    def more_bytes():
        if len(raw_seen) > wire_cap:
            return b""
        chunk = site.recv(65536)
        if chunk:
            buf.extend(chunk)
            raw_seen.extend(chunk)
        return chunk

    while True:
        if len(raw_seen) > wire_cap:
            return None, bytes(raw_seen)
        while b"\r\n" not in buf:
            if len(buf) > 16384 or not more_bytes():
                return None, bytes(raw_seen)
        idx = buf.index(b"\r\n")
        line = bytes(buf[:idx])
        del buf[:idx + 2]
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            return None, bytes(raw_seen)
        if size < 0 or len(decoded) + size > limit:
            return None, bytes(raw_seen)
        if size == 0:
            trailers = bytearray()
            trailer_lines = 0
            while True:
                while b"\r\n" not in buf:
                    if len(buf) > 16384 or not more_bytes():
                        return None, bytes(raw_seen)
                tidx = buf.index(b"\r\n")
                tline = bytes(buf[:tidx])
                del buf[:tidx + 2]
                if not tline:
                    return bytes(decoded), bytes(trailers)
                trailer_lines += 1
                if trailer_lines > 64 or len(trailers) + len(tline) + 2 > 16384:
                    return None, bytes(raw_seen)
                trailers.extend(tline + b"\r\n")
        while len(buf) < size + 2:
            if len(raw_seen) > wire_cap or not more_bytes():
                return None, bytes(raw_seen)
        if buf[size:size + 2] != b"\r\n":
            return None, bytes(raw_seen)
        decoded.extend(buf[:size])
        del buf[:size + 2]


def swap_relay_down(site, client, method, pairs):
    """Pass one HTTP/1.1 answer from `site` to `client` with each echoed byte of the real key put back as its
    placeholder: the status line, every header line and the body, of any type. A body that comes with no coding
    (`identity`, which the proxy asks for: swap_accept_encoding) is scrubbed as it streams, at any size; a gzip or
    deflate body is read whole, up to SWAP_SCRUB_MAX decoded bytes, and scrubbed. An answer that cannot be scrubbed
    whole (another content coding, a transfer coding other than `chunked` alone, a compressed body that does not decode
    or is larger, a head that is cut) passes none of its body: the client gets the proxy's own 502 when no byte of the
    answer went yet, else an answer that ends early. So does a head with a bare LF or CR, or a folded header line
    (one that starts with a space or a tab). The values of Transfer-Encoding, Content-Length and Content-Encoding are
    read as the site sent them and passed on scrubbed, as each other header is."""
    needles = [n for n, _ in pairs]
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                if len(buf) > HEAD_LIMIT:
                    return
                chunk = site.recv(65536)
                if not chunk:
                    return              # a head that ends early can end in a part of the key: none of it goes on
                buf += chunk
            raw_head, _, rest = buf.partition(b"\r\n\r\n")
            lines = raw_head.split(b"\r\n")
            found = re.match(rb"HTTP/1\.[01]\s+([0-9]{3})\b", lines[0])
            if not found or any(b"\n" in line or b"\r" in line for line in lines) or \
                    any(line[:1] in (b" ", b"\t") for line in lines[1:]):
                # a lenient client takes a bare LF or CR as a line end and a folded line as a part of the line
                # before it, and this split does not: a Content-Encoding there would reach the client unseen, with a
                # body that was never scrubbed
                return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
            code = int(found.group(1))
            if 100 <= code < 200 and code != 101:
                client.sendall(swap_scrub_bytes(raw_head, pairs) + b"\r\n\r\n")
                buf = rest
                continue
            break

        status = swap_scrub_bytes(lines[0], pairs)
        headers = []
        tenc = []
        cenc_parts = []
        clen_vals = []
        for line in lines[1:]:
            name_b, sep, val_b = line.partition(b":")
            if not sep:
                headers.append((swap_scrub_bytes(line, pairs), None))
                continue
            low = name_b.strip().lower()
            raw_val = val_b.lstrip(b" \t")
            if low == b"transfer-encoding":
                tenc.append(raw_val.decode("latin-1").lower())
            elif low == b"content-encoding":
                for part in raw_val.decode("latin-1").lower().split(","):
                    tok = part.strip()
                    if tok and tok != "identity":
                        cenc_parts.append(tok)
            elif low == b"content-length":
                clen_vals.append(raw_val.strip())
            headers.append((swap_scrub_bytes(name_b, pairs), b" " + swap_scrub_bytes(raw_val, pairs)))
        cenc = ",".join(cenc_parts)

        def serialize_head(hdrs):
            out_lines = [status]
            for n_b, v_b in hdrs:
                out_lines.append(n_b if v_b is None else n_b + b":" + v_b)
            return b"\r\n".join(out_lines) + b"\r\n\r\n"

        def close_delimited_head(hdrs):
            kept_hdrs = [(n_b, v_b) for n_b, v_b in hdrs
                         if v_b is None or n_b.strip().lower() not in (b"content-length", b"connection")]
            kept_hdrs.append((b"Connection", b" close"))
            return kept_hdrs

        if method == b"HEAD" or code in (101, 204, 304) or 100 <= code < 200:
            client.sendall(serialize_head(headers))
            return
        if cenc not in ("", "gzip", "x-gzip", "deflate"):
            return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)     # a coding that the proxy cannot read
        codings = [part.strip() for value in tenc for part in value.split(",")]
        if tenc and codings != ["chunked"]:
            return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)     # a transfer coding that it cannot read

        is_chunked = bool(tenc)
        clen = None
        if not is_chunked and len(clen_vals) == 1 and clen_vals[0].isdigit():
            clen = int(clen_vals[0])

        if is_chunked:
            if cenc:
                decoded, extra = swap_decode_chunks_bounded(site, rest, SWAP_SCRUB_MAX)
                rebuilt = swap_scrub_compressed(decoded, cenc, pairs) if decoded is not None else None
                if rebuilt is None:
                    return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
                client.sendall(serialize_head(headers))
                if rebuilt:
                    client.sendall((b"%x\r\n" % len(rebuilt)) + rebuilt + b"\r\n")
                client.sendall(b"0\r\n" + swap_scrub_bytes(extra, pairs) + b"\r\n")
                return
            client.sendall(serialize_head(headers))
            swap_stream_chunks(site, client, rest, pairs)
            return

        if clen is not None and clen <= SWAP_SCRUB_MAX:
            data = bytearray(rest)
            while len(data) < clen:
                more = site.recv(min(65536, clen - len(data)))
                if not more:
                    break
                data.extend(more)
            if len(data) < clen:
                # Premature upstream EOF: never rewrite Content-Length down to len(data); keep < clen bytes & close.
                partial = b"" if cenc else swap_scrub_bytes(bytes(data), pairs)[:max(0, clen - 1)]
                client.sendall(serialize_head(headers) + partial)    # a cut compressed body: none of it goes on
                return
            body = bytes(data[:clen])
            body = swap_scrub_compressed(body, cenc, pairs) if cenc else swap_scrub_bytes(body, pairs)
            if body is None:
                return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
            updated = [(n_b, (b" " + str(len(body)).encode("ascii"))
                        if v_b is not None and n_b.strip().lower() == b"content-length" else v_b)
                       for n_b, v_b in headers]
            client.sendall(serialize_head(updated) + body)
            return

        if cenc == "":
            if clen is not None:
                updated = [(n_b, v_b) for n_b, v_b in headers
                           if not (v_b is not None and n_b.strip().lower() == b"content-length")]
                updated.append((b"Transfer-Encoding", b" chunked"))
                client.sendall(serialize_head(updated))
                carry = b""
                left = clen
                pending = rest
                while left > 0:
                    if pending:
                        piece, pending = pending[:left], pending[left:]
                    else:
                        piece = site.recv(min(65536, left))
                        if not piece:
                            break
                    left -= len(piece)
                    scrubbed = swap_scrub_bytes(carry + piece, pairs)
                    keep = swap_tail_keep(scrubbed, needles)
                    emit, carry = (scrubbed[:-keep], scrubbed[-keep:]) if keep else (scrubbed, b"")
                    if emit:
                        client.sendall((b"%x\r\n" % len(emit)) + emit + b"\r\n")
                if left > 0:
                    return
                if carry:
                    flushed = swap_scrub_bytes(carry, pairs)
                    if flushed:
                        client.sendall((b"%x\r\n" % len(flushed)) + flushed + b"\r\n")
                client.sendall(b"0\r\n\r\n")
                return

            client.sendall(serialize_head(close_delimited_head(headers)))
            carry = b""
            pending = rest
            while True:
                if pending:
                    piece, pending = pending, b""
                else:
                    piece = site.recv(65536)
                    if not piece:
                        break
                scrubbed = swap_scrub_bytes(carry + piece, pairs)
                keep = swap_tail_keep(scrubbed, needles)
                emit, carry = (scrubbed[:-keep], scrubbed[-keep:]) if keep else (scrubbed, b"")
                if emit:
                    client.sendall(emit)
            if carry:
                client.sendall(swap_scrub_bytes(carry, pairs))
            return

        # A compressed body larger than SWAP_SCRUB_MAX by its length: it cannot be read whole, so none of it goes on
        if clen is not None:
            return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
        # A compressed close-delimited body: read whole up to SWAP_SCRUB_MAX, else none of it goes on
        data = bytearray(rest)
        while len(data) <= SWAP_SCRUB_MAX:
            more = site.recv(65536)
            if not more:
                body = swap_scrub_compressed(bytes(data), cenc, pairs)
                if body is None:
                    return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
                client.sendall(serialize_head(close_delimited_head(headers)) + body)
                return
            data.extend(more)
        return swap_say(client, "502 Bad Gateway", SWAP_UNSCRUBBED)
    except (OSError, ValueError):
        pass
    finally:
        try:
            client.shutdown(socket.SHUT_WR)
        except (OSError, ValueError):
            pass


SWAP_PIPE_ROOM = 1 << 20                    # bytes that wait in one direction between the pump and the answer's reader


class SwapPipe:
    """One direction of a scrubbed request between its pump (swap_pump), the one thread that reads and writes both TLS
    connections, and the reader of its answer (swap_relay_down), which sees it as a socket: recv, sendall and
    shutdown. `wake` tells the pump that the reader took bytes, gave some, or ended."""
    def __init__(self, wake):
        self.cond, self.data, self.wake = threading.Condition(), bytearray(), wake
        self.ended = self.broken = False

    def recv(self, size):
        with self.cond:
            while not self.data and not self.ended and not self.broken:
                self.cond.wait()
            if self.broken:
                return b""
            out = bytes(self.data[:size])
            del self.data[:size]
        self.wake()
        return out

    def sendall(self, data):
        with self.cond:
            while len(self.data) >= SWAP_PIPE_ROOM and not self.broken:
                self.cond.wait()
            if self.broken or self.ended:
                raise BrokenPipeError("the scrubbed connection ended")
            self.data += data
        self.wake()

    def shutdown(self, how=None):
        with self.cond:
            self.ended = True
            self.cond.notify_all()
        self.wake()

    def room(self):
        with self.cond:
            return not self.ended and len(self.data) < SWAP_PIPE_ROOM

    def put(self, data):
        with self.cond:
            self.data += data
            self.cond.notify_all()

    def take(self, size):
        """(the bytes that wait, up to size, without taking them; whether the reader ended)"""
        with self.cond:
            return bytes(self.data[:size]), self.ended

    def drop(self, count):
        with self.cond:
            del self.data[:count]
            self.cond.notify_all()

    def close(self):
        with self.cond:
            self.broken = True
            self.cond.notify_all()


def swap_io(call, wait, *args):
    """One read or write of a non-blocking socket, TLS or not: (its result, None), or (None, "r" or "w") when it must
    wait until the socket can be read or written (`wait`: what a plain socket waits for)."""
    try:
        return call(*args), None
    except ssl.SSLWantReadError:
        return None, "r"
    except ssl.SSLWantWriteError:
        return None, "w"
    except BlockingIOError:
        return None, wait


def swap_pump(client, site, inbound, outbound, up, wake, stays):
    """swap_scrub_both's loop, the one owner of both connections' I/O: the client's bytes (`up`, the request's body
    first) go to the site, the site's to the answer's reader (`inbound`), and the reader's to the client (`outbound`). A
    TLS socket keeps bytes that it decrypted, which select does not see, so each step reads until the socket says that
    it waits; a write that waits is tried again with the same bytes, as OpenSSL needs. It ends when the reader's answer
    went whole (the request's other direction ends with it), when the client is gone, or when no byte moved in
    SWAP_SCRUB_IDLE seconds; with `stays`, that last end comes only once the client said its end, or while the site
    takes nothing of a full `up`, so a silent stream stays and a client that went away leaves nothing. It waits with the
    system's own selector (epoll on Linux), not select.select: this process can have more than 1024 open files, and
    select takes no descriptor from 1024 on."""
    for sock in (client, site):
        sock.setblocking(False)
    with selectors.DefaultSelector() as look:
        swap_pump_steps(client, site, inbound, outbound, up, wake, look, stays)


def swap_pump_steps(client, site, inbound, outbound, up, wake, look, stays):
    """swap_pump's loop, with its selector (`look`)."""
    moved = time.monotonic()
    client_open = site_open = True
    up_ended = False
    to_site = to_client = None              # the bytes of a write that waits, sent again as they are
    while True:
        busy, reads, writes = False, [wake], []
        if client_open and len(up) < SWAP_PIPE_ROOM:
            try:
                data, wait = swap_io(client.recv, "r", 65536)
            except OSError:
                data, wait = b"", None      # a client that fails to send ends its direction, as swap_relay does
            if wait:
                (reads if wait == "r" else writes).append(client)
            elif data:
                up += data
                busy, moved = True, time.monotonic()
            else:
                client_open, busy, moved = False, True, time.monotonic()
        if to_site is None and up:
            to_site = bytes(up[:65536])
        if to_site is not None:
            try:
                sent, wait = swap_io(site.send, "w", to_site)
            except OSError:
                up.clear()                  # the site takes no more: this direction ends, the answer goes on
                to_site, client_open, up_ended, sent, wait = None, False, True, None, None
            if wait:
                (reads if wait == "r" else writes).append(site)
            elif sent:
                del up[:sent]
                to_site = None
                busy, moved = True, time.monotonic()
        elif not client_open and not up_ended:
            up_ended = True
            try:
                socket.socket.shutdown(site, socket.SHUT_WR)
            except (OSError, ValueError):
                pass
        if site_open and inbound.room():
            try:
                data, wait = swap_io(site.recv, "r", 65536)
            except OSError:
                data, wait = b"", None      # the reader sees the end, and a body that ends early stays cut
            if wait:
                (reads if wait == "r" else writes).append(site)
            elif data:
                inbound.put(data)
                busy, moved = True, time.monotonic()
            else:
                site_open, busy = False, True
                inbound.shutdown()
        if to_client is None:
            chunk, ended = outbound.take(65536)
            if chunk:
                to_client = chunk
            elif ended:
                return                      # the answer went whole: the other direction ends with it
        if to_client is not None:
            sent, wait = swap_io(client.send, "w", to_client)      # a client that is gone ends it all (raises)
            if wait:
                (reads if wait == "r" else writes).append(client)
            elif sent:
                outbound.drop(sent)
                to_client = None
                busy, moved = True, time.monotonic()
        if busy:
            continue
        want = {}
        for sides, event in ((reads, selectors.EVENT_READ), (writes, selectors.EVENT_WRITE)):
            for side in sides:
                want[side] = want.get(side, 0) | event
        for key in list(look.get_map().values()):
            if key.fileobj not in want:
                look.unregister(key.fileobj)
        for side, events in want.items():
            if side in look.get_map():
                look.modify(side, events)
            else:
                look.register(side, events)
        waits = stays and client_open and len(up) < SWAP_PIPE_ROOM      # a full `up`: the client's end is not seen
        ready = look.select(None if waits else 1)
        if any(key.fd == wake for key, _events in ready):
            try:
                while os.read(wake, 4096):
                    pass
            except BlockingIOError:
                pass
        if not ready and not waits and time.monotonic() - moved >= SWAP_SCRUB_IDLE:
            return


def swap_scrub_both(client, site, method, pairs, first=b""):
    """Pass the request's body up and the answer down, through swap_relay_down, which puts each echoed byte of the key
    back as its placeholder. With no `pairs` (no key, or one too short to look for) the answer goes down as it came,
    with no reader, and a silent connection stays open while its client is there. This thread alone reads and writes
    both TLS connections (swap_pump), so no TLS state has two threads in it at one time: OpenSSL's SSL object is not
    safe for that, nor is Python's SSLSocket, whose shutdown drops the TLS layer under another thread's read. The
    answer's reader has a thread of its own and sees each direction as a SwapPipe. Both sockets are non-blocking here,
    and nothing else uses them while it runs. When no byte of a request with a key moved in SWAP_SCRUB_IDLE seconds,
    both connections end. Whatever ends it, a fault too: both sockets are shut at the socket, below TLS, and the
    reader's thread is joined before this returns."""
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)

    def wake():
        try:
            os.write(wake_w, b"\0")
        except OSError:
            pass                            # the pipe is full: the pump wakes for the bytes in it
    inbound = SwapPipe(wake)
    outbound = SwapPipe(wake) if pairs else inbound

    def down():
        try:
            swap_relay_down(inbound, outbound, method, pairs)
        except Exception as e:      # noqa: BLE001  never a value in the log, and the pump ends with it
            log(f"swap: the answer of a scrubbed request failed ({type(e).__name__})")
        finally:
            outbound.shutdown()
    reader = threading.Thread(target=down, name="swap-scrub", daemon=True)
    try:
        if pairs:
            reader.start()
        swap_pump(client, site, inbound, outbound, bytearray(first), wake_r, stays=not pairs)
    finally:
        inbound.close()
        outbound.close()
        for sock in (client, site):
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass
        if reader.ident is not None:
            reader.join()
        os.close(wake_r)
        os.close(wake_w)


def swap_relay(source, target):
    """Pass the bytes of one direction until its end, unread, then say the end to the other side."""
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            target.sendall(data)
    except (OSError, ValueError):
        pass
    try:
        target.shutdown(socket.SHUT_WR)
    except (OSError, ValueError):
        pass


def swap_both(client, site):
    """Pass the bytes of both directions of a tunnel until both ended. Plain sockets only: each has two threads here,
    and a TLS connection takes one (swap_scrub_both)."""
    back = threading.Thread(target=swap_relay, args=(client, site), daemon=True)
    back.start()
    swap_relay(site, client)
    for sock in (client, site):         # the answer ended: the other direction ends with it
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass
    back.join()


def swap_say(sock, status, text):
    """One answer of the proxy's own: a status, one sentence as JSON, and the header that says who answers."""
    body = (json.dumps({"error": text}) + "\n").encode()
    try:
        sock.sendall(b"HTTP/1.1 " + status.encode() + b"\r\nContent-Type: application/json\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\nConnection: close\r\n" + SWAP_MARK + b"\r\n" + body)
    except (OSError, ValueError):
        pass


def swap_reach(host, port, uid=None, rules=None, gate=None):
    """A TCP connection to this host and port, or None. On a machine with the outgoing gate (its root-owned rules
    file, EGRESS_RULES), through the gate's relay port, with the UID of the agent user whose connection this is: the
    kernel lets this proxy's user reach nothing else, and the gate decides and counts as for the agent itself (the
    proposal's section 5.9). The gate looks the host up, so this proxy asks no DNS question there. Elsewhere it
    connects by itself, as before. rules, gate: a test's own path and address."""
    if os.path.exists(rules or EGRESS_RULES):
        return swap_through_gate(host, port, uid, gate or ("127.0.0.1", EGRESS_PORTS["relay"]))
    try:
        sock = socket.create_connection((host, port), timeout=SWAP_PATIENCE)
    except (OSError, UnicodeError):
        return None
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    return sock


def swap_through_gate(host, port, uid, gate):
    """One tunnel through the gate's relay port: a CONNECT head with the agent user's UID, and the gate's 200. None
    when the gate refuses or does not answer: the proxy then says that it could not reach the host."""
    if not isinstance(uid, int) or isinstance(uid, bool):
        return None
    try:
        sock = socket.create_connection(gate, timeout=SWAP_PATIENCE)
    except OSError:
        return None
    try:
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{EGRESS_UID_HEADER}: {uid}\r\n\r\n"
                     .encode("ascii"))
        head, rest = swap_head(sock, 4096)
    except (OSError, UnicodeError):
        sock.close()
        return None
    if not head or not re.match(rb"HTTP/1\.[01] 200 ", head) or rest:
        sock.close()
        return None
    sock.settimeout(None)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    return sock


class SwapAuthority:
    """The proxy's certificates. For each host that is a key's site: one CA that critical X.509 name constraints limit
    to that one DNS name (permitted: the name; excluded: each name under it, and each IPv4 and IPv6 address), and that
    host's certificate, which the CA signs. A session trusts only the CAs of its own keys' sites, so nothing here can
    speak for another host to it. The openssl program makes them: the standard library makes no certificate. The keys
    are in the proxy's state folder, which only its user reads. The public certificate of each CA goes to
    `public`/<host>.pem, where a session's start reads it. A host name has only small letters, digits, dots and
    hyphens (SWAP_HOST), so it is safe in a file name and in openssl's files. The same commands run with OpenSSL 3
    and with LibreSSL."""
    DAYS, LEAF_DAYS, AGAIN = 3650, 90, 30 * 86400

    def __init__(self, folder, public, openssl):
        self.folder, self.public, self.openssl = folder, public, openssl
        self.lock, self.made, self.held = threading.Lock(), {}, None
        self.leaf_key = os.path.join(folder, "leaf.key")
        if not os.path.exists(self.leaf_key):
            self.run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.leaf_key)

    def run(self, *args):
        r = subprocess.run([self.openssl, *args], capture_output=True, timeout=60, cwd=self.folder,
                           env={"PATH": "/usr/bin:/bin"})
        if r.returncode != 0:
            raise OSError("openssl " + args[0] + " failed")

    def authority(self, host):
        """(the key, the certificate) of this host's own CA, made at the first use and kept."""
        key, cert, conf = (os.path.join(self.folder, f"{host}.ca.{end}") for end in ("key", "pem", "cnf"))
        if not (os.path.exists(key) and os.path.exists(cert)):
            with open(conf, "w", encoding="ascii") as f:
                f.write("[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\n"
                        f"CN=Founderizer key swap, {host[:40]}\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
                        "keyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n"
                        f"nameConstraints=critical,permitted;DNS:{host},excluded;DNS:.{host},"
                        "excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0\n")
            self.run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key + ".new")
            self.run("req", "-x509", "-new", "-key", key + ".new", "-sha256", "-days", str(self.DAYS), "-config", conf,
                     "-out", cert + ".new")
            os.replace(key + ".new", key)
            os.replace(cert + ".new", cert)
        return key, cert

    def context(self, host):
        """The TLS server context for this host name: its certificate, made at the first use in this process and
        again when it is 30 days old. HTTP/1.1 only. The public certificate of its CA is in place before this
        returns."""
        with self.lock:
            have = self.made.get(host)
            if have and time.time() - have[0] < self.AGAIN:
                return have[1]
            # Two processes of the proxy run for as long as the old one has connections (a hand-over to a new
            # program): one at a time makes the files of a site. The lock ends with this process.
            if self.held is None:
                self.held = open(os.path.join(self.folder, "making"), "a")
            fcntl.flock(self.held, fcntl.LOCK_EX)
            try:
                return self.context_made(host)
            finally:
                fcntl.flock(self.held, fcntl.LOCK_UN)

    def context_made(self, host):
        """context, with this process's lock and the lock between processes held."""
        key, cert = self.authority(host)
        ext, csr, leaf = (os.path.join(self.folder, f"{host}.leaf.{end}") for end in ("cnf", "csr", "pem"))
        with open(ext, "w", encoding="ascii") as f:
            # the two key identifiers by name: a client that checks strictly asks for them, and an openssl
            # before 3.2 does not add them by itself
            f.write(f"subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\n"
                    "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
                    "authorityKeyIdentifier=keyid:always\n")
        self.run("req", "-new", "-key", self.leaf_key, "-subj", "/CN=Founderizer key swap", "-out", csr)
        self.run("x509", "-req", "-in", csr, "-CA", cert, "-CAkey", key, "-set_serial",
                 "0x" + secrets.token_hex(16), "-days", str(self.LEAF_DAYS), "-sha256", "-extfile", ext, "-out", leaf)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(leaf, self.leaf_key)
        ctx.set_alpn_protocols(["http/1.1"])
        with open(cert, "rb") as f:
            text = f.read()
        shown = os.path.join(self.public, host + ".pem")
        try:
            with open(shown, "rb") as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:                # readable by each user: it is the public half
            with open(shown + ".new", "wb") as f:
                f.write(text)
            os.chmod(shown + ".new", 0o644)
            os.replace(shown + ".new", shown)
        self.made[host] = (time.time(), ctx)
        return ctx


def swap_ask(swap, request):
    """One question to the broker on its socket for the proxy: the answer, or None when the broker gives none. The
    other end must be the vault's own user, so that no other program answers in its place."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30)
            s.connect(swap["broker"])
            if peer_uid(s) != swap["vault_uid"]:
                return None
            s.sendall((json.dumps(request) + "\n").encode())
            data = b""
            while not data.endswith(b"\n") and len(data) < 65536:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        reply = json.loads(data)
    except (OSError, ValueError):
        return None
    return reply if isinstance(reply, dict) else None


class SwapProxy:
    """The swap proxy: one listener on 127.0.0.1, and two threads for each connection.

    swap: the part "swap" of the configuration (swap_part). authority: a SwapAuthority. ask: one question to the
    broker, a dict in and a dict or None out (swap_ask). site: the TLS client context for the connection to a key's
    site, which checks the site's certificate against the system's CAs. peer: the OS user of a connection
    (swap_peer). reach: a connection to a host (swap_reach). A test gives its own of the last four, and a port."""
    def __init__(self, swap, authority, ask=None, site=None, peer=swap_peer, reach=swap_reach, port=None, sock=None,
                 program=None, spawn=None, parent=None):
        """sock: a listener that another process of the proxy made (a hand-over), in the place of a new one.
        program: the SHA-256 of the program file that this process runs. spawn(program, sock): start the installed
        program as the process that takes over (swap_candidate); it gives that process when it serves, None when it
        is not the time, else the reason as text. Without the last two, this process never gives way. parent: the
        process that this one took over from, or None."""
        self.swap, self.authority, self.peer, self.reach = swap, authority, peer, reach
        self.asked = ask or (lambda request: swap_ask(swap, request))
        self.site = site or ssl.create_default_context()
        self.site.set_alpn_protocols(["http/1.1"])
        self.lock, self.open, self.asking = threading.Lock(), {}, {}
        self.program, self.spawn, self.parent = program, spawn, parent
        # each connection of this process: False while it waits, True when it passes bytes, None when this process
        # closed it at a hand-over
        self.conns = {}
        self.tls = {}                           # and the TLS socket that took it over, for a key's site
        self.ending, self.heir = False, None    # a new process serves, and that process
        self.trying, self.failed = False, None  # a candidate runs; (the program that failed, its tries, answers to skip)
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", swap["port"] if port is None else port))
            sock.listen(128)
        self.sock = sock
        self.port = self.sock.getsockname()[1]

    def ask(self, request):
        """One question to the broker. Its answer also says which program the broker runs: when that is not this
        process's own, the installed program gets its try to take over (consider)."""
        said = self.asked(request)
        if said and self.program and said.get("program") != self.program:
            self.consider(said.get("program"))
        return said

    def consider(self, program):
        """The broker runs another program than this process. Start that program as a candidate: one at a time, and
        never from a process that ends. A program that failed gets its next try only after more answers of the broker
        (4, then 16, 64, 256 and then each 1024): a fault of one moment does not keep the old program for ever, and
        a fault that stays does not start a process at each connection."""
        if not (self.spawn and isinstance(program, str) and re.fullmatch(r"[0-9a-f]{64}", program)):
            return
        with self.lock:
            if self.ending or self.trying:
                return
            if self.failed and self.failed[0] == program and self.failed[2] > 0:
                self.failed = (program, self.failed[1], self.failed[2] - 1)
                return
            self.trying = True
        try:
            threading.Thread(target=self.candidate, args=(program,), daemon=True).start()
        except RuntimeError:
            with self.lock:
                self.trying = False

    def candidate(self, program):
        """Let the installed program take over. When it serves, this process takes no new connection and ends with
        the connections that it has (serve). When it does not, nothing changes here: this process goes on with the
        program that it runs."""
        try:
            taken = self.spawn(program, self.sock)
        except Exception as e:              # never a detail
            taken = f"the try failed ({type(e).__name__})"
        with self.lock:
            self.trying = False
            if taken is None:
                return                      # not the time: the installed file is not what the broker runs
            if isinstance(taken, str):
                tries = self.failed[1] + 1 if self.failed and self.failed[0] == program else 1
                self.failed = (program, tries, min(4 ** tries, 1024))
            else:
                self.heir, self.ending = taken, True
        if isinstance(taken, str):
            log(f"swap: the proxy of the new vault program did not start ({taken}): this proxy goes on with the "
                f"program that it runs, and tries that program again later (try {tries})")
            return
        log("swap: the proxy of a new vault program serves now")
        # At most one old process: the one that this process took over from ends now, with what it still holds.
        if self.parent and self.parent > 1 and os.getppid() == self.parent:
            try:
                os.kill(self.parent, signal.SIGTERM)
            except OSError:
                pass

    def reads_users(self):
        """True when this process reads the OS user of a connection on this machine: its own, for a connection to a
        listener of its own. A machine where it cannot (a /proc that it does not read) must not serve, because then
        it knows no caller. Not on the proxy's own listener: in a hand-over another process accepts there too."""
        if os.path.exists(EGRESS_RULES):
            # The outgoing gate's table lets this user reach the gate's relay port and nothing else: so the check is
            # the row of its own connection to that port, which no listener of its own needs. With no gate running,
            # the check fails, and the unit starts the proxy again in 2 seconds: it could reach no host anyway.
            try:
                with socket.create_connection(("127.0.0.1", EGRESS_PORTS["relay"]), timeout=5) as client:
                    return egress_tcp_uid(client.getsockname()[:2], ("127.0.0.1", EGRESS_PORTS["relay"])) == \
                        os.getuid()
            except OSError:
                return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as own:
                own.bind(("127.0.0.1", 0))
                own.listen(8)
                own.settimeout(5)
                with socket.create_connection(own.getsockname(), timeout=5) as client:
                    for _ in range(8):      # another program of this machine can connect here too: only this one counts
                        conn, _ = own.accept()
                        with conn:
                            if conn.getpeername() == client.getsockname():
                                return self.peer(conn) == os.getuid()
        except OSError:
            pass
        return False

    def serve(self):
        """Accept until the listener closes, or until a new process serves (ending). Then this process takes no new
        connection, and this returns when its last connection ended (gives_way)."""
        try:
            self.sock.settimeout(1)     # a look at `ending` each second: for that second both processes accept
        except OSError:
            return                      # closed
        while not self.ending:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.sock.fileno() < 0:
                    return              # closed
                time.sleep(0.2)         # no free file or no memory now: no new connection, and the proxy goes on
                continue
            conn.settimeout(SWAP_PATIENCE)
            with self.lock:
                self.conns[conn] = False
            try:
                threading.Thread(target=self.served, args=(conn,), daemon=True).start()
            except RuntimeError:        # no new thread now: this connection is not served
                conn.close()
                self.ended(conn)
        try:
            self.sock.close()           # this process's copy: the new process has its own
        except OSError:
            pass
        self.gives_way()

    def gives_way(self):
        """The end of a process that a new one took over from. It goes on with each connection that passes bytes, to
        that connection's own end. A connection that did not get that far in SWAP_PATIENCE seconds is closed: the
        old program does no new work for it, and its thread sends nothing to a site after that (passes). This
        returns after the last connection, and not before SWAP_GRACE seconds: systemd must know the new main process
        first, or it would start the service again.

        The new process is this one's child, so systemd does not see its end while this process lives. When it
        ends with a fault, this process ends too (fails): with no process left, systemd starts the service again."""
        with self.lock:
            has = len(self.conns)
        log(f"swap: this process takes no new connection, and ends with the {has} that it has")
        since = time.monotonic()
        while True:
            code = self.heir.poll() if hasattr(self.heir, "poll") else None
            if code not in (None, 0):
                log(f"swap: the process that took over ended with a fault ({code}): this one ends too, so that the "
                    f"service starts again")
                return self.fails()
            waited = time.monotonic() - since
            with self.lock:
                if not self.conns and waited >= SWAP_GRACE:
                    return
                waiting = []
                if waited >= SWAP_PATIENCE:
                    # The mark is made in the lock that passes() takes: a connection is closed here or it passes
                    # bytes, never both. At each turn, not one time: a connection can get its TLS socket between
                    # two turns.
                    for conn, passes in self.conns.items():
                        if not passes:
                            self.conns[conn] = None
                            waiting.append(self.tls.get(conn, conn))
            for sock in waiting:
                try:
                    # the socket's own end, not the TLS socket's shutdown: that one takes the TLS state away from
                    # the connection's thread, which still reads it
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except (OSError, ValueError):
                    pass
            time.sleep(0.5)

    def fails(self):
        os._exit(1)

    def wrapped(self, conn, client):
        """This connection is to a key's site: `client` is the TLS socket that took it over."""
        with self.lock:
            if conn in self.conns:
                self.tls[conn] = client

    def passes(self, conn):
        """This connection passes bytes from now on (a tunnel, or a request to a key's site and its answer), and
        this process keeps it to its end: True. False when this process closed it at a hand-over (gives_way): its
        thread then sends nothing to a site, so no request and no key go there for a caller that hears no answer."""
        with self.lock:
            if self.conns.get(conn) is None:
                return False
            self.conns[conn] = True
            return True

    def ended(self, conn):
        """One connection of this process ended."""
        with self.lock:
            self.conns.pop(conn, None)
            self.tls.pop(conn, None)

    def close(self):
        self.sock.close()

    def agent_user(self, uid):
        """True for a user of the group of this machine's agent users, as the broker reads it (admitted)."""
        try:
            who, members = pwd.getpwuid(uid), grp.getgrnam(self.swap["group"])
        except KeyError:
            return False
        return who.pw_name in members.gr_mem or who.pw_gid == members.gr_gid

    def served(self, conn):
        uid = None
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            who = self.peer(conn)
            if who is None or not self.agent_user(who):
                return                  # no agent user of this machine: no answer
            with self.lock:
                if self.open.get(who, 0) >= SWAP_PER_USER:
                    return swap_say(conn, "503 Service Unavailable", SWAP_BUSY)
                self.open[who] = self.open.get(who, 0) + 1
                uid = who
            self.one(conn, uid)
        except (OSError, ValueError):       # a connection that ended, a TLS error: this connection only
            pass
        except Exception as e:              # never a detail of a request
            log(f"swap: error {type(e).__name__}")
        finally:
            if uid is not None:
                with self.lock:
                    self.open[uid] -= 1
                    if not self.open[uid]:
                        del self.open[uid]
            try:
                conn.close()
            except OSError:
                pass
            self.ended(conn)

    def one(self, conn, uid):
        head, rest = swap_head(conn, 8192)
        found = SWAP_CONNECT.fullmatch(head.split(b"\r\n")[0]) if head is not None else None
        if not found:
            return swap_say(conn, "405 Method Not Allowed", SWAP_ONLY_CONNECT) if head is not None else None
        literal = found.group(1) is not None            # an IPv6 address in brackets: a tunnel only
        host = (found.group(1) or found.group(2)).decode().lower()
        host, port = (host[:-1] if host.endswith(".") and not literal else host), int(found.group(3))
        if rest or not 0 < port < 65536 or not host:
            return swap_say(conn, "400 Bad Request", SWAP_BAD_TARGET)
        if not literal and SWAP_HOST.fullmatch(host):
            # No answer of the broker (it starts again): a tunnel. The site then gets the placeholder, and nothing
            # else of the session fails.
            said = self.ask({"op": "site", "uid": uid, "host": host, "port": port})
            if said and said.get("site") is True:
                return self.opened(conn, uid, host, port)
        site = self.reach(host, port, uid)
        if site is None:
            return swap_say(conn, "502 Bad Gateway", SWAP_UNREACHABLE)
        with site:
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            conn.settimeout(None)
            site.settimeout(None)
            if self.passes(conn):
                swap_both(conn, site)   # not read, and no line in the log

    def opened(self, conn, uid, host, port):
        """A connection to a key's site: TLS ends here, the head of one request is read, and the placeholder of its
        Authorization header, or of the one header that the key's form names, is replaced. The request goes to the
        site on a TLS connection that checks the site's
        own certificate. A connection that ends before its TLS (a session's start asks for the site's CA in this way)
        ends here with no line in the log."""
        context = self.authority.context(host)          # the CA's public certificate is in place before the answer
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        # The TLS socket takes the connection over, and `conn` itself is then no socket any more: so this process
        # keeps the TLS socket too, to end the connection at a hand-over while it waits here (gives_way).
        client = context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        self.wrapped(conn, client)
        try:
            client.do_handshake()
            head, rest = swap_head(client, SWAP_HEAD)
            if head is None:
                return swap_say(client, "431 Request Header Fields Too Large",
                                SWAP_BAD_HEAD.format(why="its head is too long, or it ended early"))
            where = swap_origin(host, port)
            request = swap_request(head, host, port)
            if isinstance(request, str):
                log(f"swap: uid {uid} to {where}: not passed ({request})")
                return swap_say(client, "400 Bad Request", SWAP_BAD_HEAD.format(why=request))
            method, target, headers = request
            name, form, elsewhere = swap_found(target, headers)
            if elsewhere:
                log(f"swap: uid {uid} to {where}: not passed (a placeholder where no key goes)")
                return swap_say(client, "400 Bad Request", SWAP_PLACE)
            if name and method in SWAP_NO_KEY_METHODS:
                log(f"swap: uid {uid} to {where}: not passed (a {method.decode()} request with a placeholder)")
                return swap_say(client, "400 Bad Request", SWAP_BAD_HEAD.format(
                    why="a server sends a " + method.decode() + " request back, so no key goes into one"))
            kept = [(n, v) for n, v in headers if n.lower() not in SWAP_NOT_PASSED] + [(b"Connection", b"close")]
            scrub_pairs = []
            if name:
                with self.lock:         # a few questions of one user at one time: the others keep their places
                    room = self.asking.get(uid, 0) < SWAP_ASKS
                    if room:
                        self.asking[uid] = self.asking.get(uid, 0) + 1
                if not room:
                    return swap_say(client, "503 Service Unavailable", SWAP_BUSY)
                try:
                    said = self.ask({"op": "swap", "uid": uid, "host": host, "port": port, "name": name, "form": form})
                finally:
                    with self.lock:
                        self.asking[uid] -= 1
                        if not self.asking[uid]:
                            del self.asking[uid]
                value = said.get("value") if said and said.get("ok") is True else None
                if not (isinstance(value, str) and value and not re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value)):
                    code = said.get("code") if said else None
                    log(f"swap: uid {uid} to {where}: no key "
                        f"({code if code in ('refused', 'hub') else 'no answer of the vault'})")
                    if code == "refused":
                        return swap_say(client, "403 Forbidden", SWAP_REFUSED)
                    return swap_say(client, "503 Service Unavailable", SWAP_NO_HUB if code == "hub" else SWAP_NO_VAULT)
                before_put = list(kept)
                kept = swap_put(kept, name, value, form)
                scrub_pairs = swap_scrub_pairs(name, value, form, before_put, kept)
                if scrub_pairs:
                    coding = swap_accept_encoding([v for n, v in kept if n.lower() == b"accept-encoding"])
                    if coding is None:
                        log(f"swap: uid {uid} to {where}: not passed (it takes no answer that the proxy can check)")
                        return swap_say(client, "406 Not Acceptable", SWAP_BAD_HEAD.format(
                            why="it takes no answer that the vault can check for the key (one with no coding, gzip "
                                "or deflate)"))
                    kept = [(n, v) for n, v in kept if n.lower() != b"accept-encoding"] + [
                        (b"Accept-Encoding", coding.encode("ascii"))]
                del value, said, before_put
            out = method + b" " + target + b" HTTP/1.1\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in kept) + b"\r\n"
            del kept
            if not self.passes(conn):   # closed at a hand-over while it waited: nothing goes to the site
                return
            raw = self.reach(host, port, uid)
            if raw is None:
                return swap_say(client, "502 Bad Gateway", SWAP_BAD_SITE)
            with raw:
                try:
                    site = self.site.wrap_socket(raw, server_hostname=host)
                except (OSError, ValueError):
                    return swap_say(client, "502 Bad Gateway", SWAP_BAD_SITE)
                with site:
                    site.sendall(out)
                    del out
                    if name:
                        log(f"swap: uid {uid} to {where}: the key of one placeholder in a {method.decode()} request")
                    client.settimeout(None)
                    site.settimeout(None)
                    swap_scrub_both(client, site, method, scrub_pairs, rest)
        finally:
            try:
                client.close()
            except (OSError, ValueError):
                pass


def swap_notify(text):
    """Tell systemd about this service (sd_notify). True when the words went out. The unit has NotifyAccess=all, so
    that the process that takes over can say that it is the main process now."""
    path = os.environ.get("NOTIFY_SOCKET")
    if not path:
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(text.encode(), "\0" + path[1:] if path.startswith("@") else path)
    except OSError:
        return False
    return True


def swap_program():
    """The SHA-256 of this program's file as it is now, or None."""
    try:
        with open(os.path.realpath(__file__), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def swap_candidate(config, program, sock):
    """Start the installed program as the proxy that takes over from this process (SwapProxy.candidate): a child with
    the listener and one pipe. It makes each check of a normal start, tells systemd that it is the main process, and
    writes one line into the pipe. The child (a Popen) when that line came. None when the installed file is not the
    program that the broker runs (an update is in the middle): no try now. Else the reason as text, and then the
    child has ended on each path, and systemd hears again that this process is the main one.

    Under a unit without NotifyAccess (the unit of the first version) there is no hand-over: systemd would start
    the service a second time when this process ends.

    The two processes run two versions of this program, so these are a contract that a later version keeps: the
    arguments `swap --config <file> --take <listener>,<pipe>`; the word SWAP_SERVES on the pipe, and only after
    systemd has MAINPID; exit code 0 for a process that gave way and ended with its connections, and another code
    for a fault; and SIGTERM as the end of the process before (SwapProxy.candidate). A version that changes one of
    them cannot take over from an older process: that one then goes on and writes a line at each try."""
    if swap_program() != program:
        return None
    if not os.environ.get("NOTIFY_SOCKET"):
        return SWAP_NO_UNIT
    mine = theirs = child = None
    try:
        mine, theirs = os.pipe()
        child = subprocess.Popen([sys.executable, os.path.realpath(__file__), "swap", "--config", config,
                                  "--take", f"{sock.fileno()},{theirs}"],
                                 pass_fds=(sock.fileno(), theirs), stdin=subprocess.DEVNULL)
        os.close(theirs)
        theirs = None
        look = select.poll()            # not select.select: this process can have more than 1024 open files
        look.register(mine, select.POLLIN)
        ready = look.poll(SWAP_CANDIDATE * 1000)
        if ready and os.read(mine, 16) == SWAP_SERVES:
            return child
        if ready:                       # the pipe closed, or another word came: the child ends by itself in a moment
            try:
                reason = f"exit {child.wait(timeout=5)}"
            except subprocess.TimeoutExpired:
                reason = "it did not say that it serves"
        else:
            reason = f"no word in {SWAP_CANDIDATE} seconds"
    except Exception as e:              # never a detail
        reason = f"the try failed ({type(e).__name__})"
    finally:
        for end in (mine, theirs):
            if end is not None:
                try:
                    os.close(end)
                except OSError:
                    pass
    if child is not None and child.poll() is None:      # no child that could serve beside this process
        child.kill()
        child.wait()
        reason += ", and it was ended"
    if child is not None:
        swap_notify(f"MAINPID={os.getpid()}")           # the child can have said that it is the main process
    return reason


def swap_main(config, take=None):
    """`vault.py swap`: the swap proxy of this machine, as its own user. It reads the broker's configuration, which is
    root's and holds no secret, for its part "swap". take: (the listener, a pipe), two file numbers that the process
    that serves now gave this one: after each check of a normal start, this process takes over (swap_candidate)."""
    unchangeable(os.path.realpath(__file__), "The vault broker program")       # never a checkout that an agent can change
    program, parent = swap_program(), os.getppid()
    if take and not os.environ.get("NOTIFY_SOCKET"):
        raise SystemExit("The swap proxy cannot take over under this unit: systemd gave it no NOTIFY_SOCKET.")
    conf = load_config(config)
    if conf.get("central") is True or SWAP_KEY not in conf:
        raise SystemExit(f"{config} has no part swap: this machine does not swap keys.")
    try:
        swap = swap_part(conf)
    except Refused as e:
        raise SystemExit(f"The swap proxy does not start: {e}.") from None
    if os.getuid() != swap["uid"]:
        raise SystemExit(f"The swap proxy runs as {swap['user']}, and as no other user.")
    try:                    # a machine that lets each user listen on the proxy's port: an agent could take its place
        with open(SWAP_LOW_PORTS, encoding="ascii") as f:
            low = int(f.read().strip())
    except (OSError, ValueError):
        low = None
    if low is not None and low <= swap["port"]:
        raise SystemExit(f"The swap proxy does not start: on this machine each user can listen on port "
                         f"{swap['port']} (net.ipv4.ip_unprivileged_port_start is {low}), so an agent could take "
                         f"the proxy's place.")
    state, public = os.environ.get("STATE_DIRECTORY") or SWAP_STATE, os.environ.get("RUNTIME_DIRECTORY") or SWAP_RUN
    info = os.stat(state)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit("The swap proxy's state folder must belong to its user and have mode 700.")
    sock = None

    def stop(text):
        """A start that ends here: this process's copy of the listener goes too (the process that serves keeps
        its own)."""
        if sock is not None:
            sock.close()
        return SystemExit(text)
    if take:                    # the listener of the process that serves now: the proxy's own, and no other socket
        try:
            sock = socket.socket(fileno=take[0])
            mine = sock.type == socket.SOCK_STREAM and sock.getsockname() == ("127.0.0.1", swap["port"])
        except OSError:
            mine = False
        try:                    # and it listens (Linux says so; a system that cannot say is no server of the fleet)
            mine = mine and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
        except OSError:
            pass
        if not mine:
            raise stop("The swap proxy cannot take over: it did not get the proxy's listener.")
    proxy = SwapProxy(swap, SwapAuthority(state, public, swap["openssl"]), sock=sock, program=program,
                      spawn=lambda new, listener: swap_candidate(config, new, listener),
                      parent=parent if take else None)
    lookup = egress_lookup_check(("127.0.0.1", EGRESS_PORTS["relay"]) if os.path.exists(EGRESS_RULES) else None)
    if lookup["tcp"] is False:
        log("swap proxy: the kernel's lookup of a socket does not work on this machine: the proxy reads the user of "
            "each connection from /proc/net/tcp, which is slow when the machine has many sockets")
    if not proxy.reads_users():
        raise stop("The swap proxy does not start: it cannot read the user of a connection on this machine, so it "
                   "would know no caller.")
    if take:
        if not swap_notify(f"MAINPID={os.getpid()}\nREADY=1"):
            raise stop("The swap proxy cannot take over: systemd did not take its word.")
        try:                    # the process that served takes no new connection from this line on
            os.write(take[1], SWAP_SERVES)
            os.close(take[1])
        except OSError:
            if os.getppid() == parent:      # it lives and does not listen for the word: it gave this try up
                raise stop("The swap proxy does not take over: the process that serves did not take its word.") \
                    from None
            # else it has ended: this process serves alone
        log(f"swap proxy for the agents of this machine on 127.0.0.1:{proxy.port}, in the place of the process that "
            f"served before")
    else:
        swap_notify("READY=1")
        log(f"swap proxy for the agents of this machine on 127.0.0.1:{proxy.port}")
    proxy.serve()
    return 0


# The swap proxy's service (`unit --swap`): its own user, the right to its one low port and no other, and no part of
# the store. A restart of the broker does not touch it: when the broker runs a new program, the proxy lets that
# program take over as a new process, with no cut of the open connections (SwapProxy.candidate), and NotifyAccess=all
# lets that process tell systemd that it is the main process now. The type stays simple: a program of the first
# version tells systemd nothing, and with Type=notify its proxy would never count as started. No ProtectProc, no
# ProcSubset and no RestrictAddressFamilies: it reads /proc/net/tcp, and it connects to any address.
SWAP_UNIT = """[Unit]
Description=Fleet vault key swap proxy (puts an API key into a request to the key's own site; it cannot read the store)
After=network-online.target fleet-vault.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User={user}
Group={user}
ExecStart=/usr/bin/python3 {script} swap --config {config}
NotifyAccess=all
StateDirectory=fleet-vault-swap
StateDirectoryMode=0700
RuntimeDirectory=fleet-vault-swap
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
LimitNOFILE=65536
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"""


# ---------------------------------------------------------------- the outgoing gate (egress)
#
# Step 1 of `agent-outgoing-connections-proposal.md` (the owner's "Yes, all nine" of 17 November 2026). On a Linux
# server where root ran `configure --egress on`, the kernel sends each TCP connection and each DNS question of an
# agent user to this program, the gate, which runs as a user of its own (EGRESS_USER): root's nftables table matches
# each packet by the UID of the socket that made it (meta skuid), so it holds for each process of an agent user, also
# one that reads no proxy variable, a cron job, or a program that the service user starts as that user. The gate
# reads the original destination and the agent's UID from the kernel, reads the host's name from the first bytes (a
# TLS ClientHello or an HTTP request head) or from what its own resolver gave this agent, connects for it, and counts.
#
# In this step the gate refuses no host: it records ("records only"). The kernel refuses UDP other than DNS and ICMP
# (the owner's decision 5), and root's closures keep an agent from asking systemd-resolved, tailscaled or snapd to
# connect for it. Every root-owned part of the whole design comes now (the table, its sets and its version, the
# units, the launcher and its safe copy, the closures), so that the later steps are releases only.
#
# The table stays while the gate does not run (the proposal's section 5.4): an agent's DNS and TCP then fail at once,
# and the hub still answers. Nothing falls back to a direct connection, because a gate that an agent could make fail
# would otherwise open everything, also for a connection that the agent keeps open after the gate is back. The
# restart, the hand-over, the take-back and the launcher keep the gate up; the hub's server watch tells the manager of
# a gate that does not answer (hub.py, egress_troubles). Root's file EGRESS_LOADED says which table the kernel has
# now, for the gate's state.
#
# The gate's standing rule: it reads the first bytes of a connection (one TLS ClientHello or one HTTP request head)
# and no byte after them, and it never ends TLS. The swap proxy (`vault.py swap`) keeps its own rule, and they stay
# two programs with two users: on a machine with the gate, the swap proxy's outgoing connection goes to the gate's
# relay port with the agent's UID (swap_reach), and the kernel lets the swap proxy's user reach nothing else.
#
# Its parts, all root's: the configuration (EGRESS_CONF), the table's text (EGRESS_RULES, which names its version in
# its first line, and whose existence tells the swap proxy to use the gate), the safe copy of this program and the
# launcher (EGRESS_LIB), the gate's unit, the unit that loads the table with its sets (`egress-rules`, at boot and at
# each change of /etc/group, /etc/subuid or the browsers' ports: a path unit for each), the drop-in that loads the
# table again after nftables.service flushes the kernel's rules, and the drop-ins that put the closures back at each
# start of systemd-resolved, tailscaled and snapd's socket. `configure --egress on` writes them all, in the order of
# the proposal's section 8.

EGRESS_KEY = 1                              # the format of EGRESS_CONF
EGRESS_TABLE = 1                            # the version of the table's text that this program writes and reads: a
# new version when the gate must serve a table in a new way. The direct lines of the Tailscale range (19 November
# 2026) changed no port and no set of the gate, so they kept version 1: the root step finds the new text by its
# file's hash, and a version 2 would also have made it restart a swap proxy that started before its program changed
# (swap_again), which cuts that proxy's tunnels. The callers' marks (EGRESS_CALLER_CHAIN) kept it too: a gate of before
# reads none, and this one takes none from a table that writes none.
EGRESS_POLICY = 1                           # the version of the policy that this program takes
EGRESS_LIB = "/usr/local/lib/founderizer-egress"
EGRESS_SAFE = EGRESS_LIB + "/vault.py"      # this program as it was at the last root step: what the launcher runs
EGRESS_BEFORE = EGRESS_LIB + "/before.py"     # the safe copy of before: it served, and the step replaced it
EGRESS_LAUNCH = EGRESS_LIB + "/launch"      # when the installed program does not start the gate
EGRESS_DIR = "/etc/founderizer-egress"
EGRESS_CONF = EGRESS_DIR + "/egress.json"   # root's, mode 644, no secret
EGRESS_RULES = EGRESS_DIR + "/rules.nft"
EGRESS_LOADED = "/run/founderizer-egress-table"     # root's, mode 644: the version of the table in the kernel now
EGRESS_LOCK = "/run/founderizer-egress-rules.lock"  # one rules step at a time: boot, the path units, nftables
EGRESS_BROWSER = "/etc/fleet-browser/ports"     # the agents' browser parts (build plan 04, whose contract is devops's
# scripts/fleet-browser/README.md): `<user> <DevTools port> <screen port>` on each line, and `<user> step <port>` for
# an agent's browser step. Only root and the vault can connect to the raw ports. The ordinary agent
# reaches its own step proxy directly and reaches its browser through the Vault socket.
EGRESS_PORT_RANGES = ((5910, 5999), (9300, 9399), (9500, 9599))   # ports.BROWSER_PORT_RANGES (a test holds them
# equal: the safe copy runs alone): the agents' browsers' screen, DevTools and step ports, which the rows and the step
# lines of the browsers' ports file take (egress_browser_ports, egress_step_ports)
EGRESS_SCREEN, EGRESS_DEVTOOLS = (range(first, last + 1) for first, last in EGRESS_PORT_RANGES[:2])
EGRESS_STEP = re.compile(r"95[0-9]{2}")         # lifecycle.STEP_PORT: the contract's step ports, 9500 to 9599, of
# `<user> step <port>`: the proxy of an agent's browser step (B5), which runs as that agent's user on the loopback
# address
EGRESS_BROWSER_AGENT = re.compile(r"fleet-[a-z][a-z0-9-]{1,25}")    # lifecycle.BROWSER_AGENT: a user of the contract
EGRESS_KEPT = (8765, 9418, 8767)                # ports.ports_of with no ports.json: the hub's, git's and connect's
EGRESS_KEPT_CONF = "/etc/founderizer-ports/ports.json"     # ports.CONF: root's, with the hub's own port (hub_port)
EGRESS_KEPT_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")   # ports.NAME: a user of ports.json
EGRESS_OWNER = 0                                # the owner of root's files that the step reads (a test's own user)
EGRESS_FEATURES = "/run/founderizer-egress-features"    # root's, mode 644: the words of the table that the kernel has
# Each packet from a port that an agent reaches direct on the loopback interface (the set guarded: the exact ports of
# the sets step, browser and screen, never a port that ports.py keeps here) whose socket is not that port's agent's is
# dropped, for every user (egress_table): another user's listener there would get that agent's direct connection. The
# words `step_guard` in EGRESS_FEATURES say that the loaded table has both rules, so a writer of step lines knows it
# server by server, with no new version of the table
EGRESS_STEP_GUARD = ('oifname "lo" tcp sport @guarded meta skuid . tcp sport != @step meta skuid . tcp sport != '
                     '@browser meta skuid . tcp sport != @screen drop')
# ... and each SYN-ACK from such a port whose socket the kernel cannot name (a SYN cookie's, which a listener with a
# backlog of 0 sends at once) unless it is that port's agent's: no listener of another user opens a connection there,
# so it gets none of an agent's bytes (chain port_synack)
EGRESS_STEP_SYNACK = 'oifname "lo" tcp sport @guarded tcp flags & (syn | ack) == syn | ack jump port_synack'
EGRESS_GUARD_WORD = "step_guard"
EGRESS_RESERVED = "/proc/sys/net/ipv4/ip_local_reserved_ports"  # the step ports are never a connection's own port
# The kernel itself tells the gate who called. The table writes the number of the agent user, as the packet's mark, on
# each packet that an agent user's socket sends on a TCP connection to the gate (chain agent_mark), and with
# EGRESS_CALLER_ACCEPT on, the kernel copies that mark to the socket that accepts the connection, for IPv4 and IPv6
# (egress_caller_mark). The chain writes in each case, so no mark that a program set itself comes through: 0 for a user
# that is not in the map marks, which holds each agent user up to EGRESS_CALLER_MOST, because the bits above are other
# programs' (Tailscale's are 0xff0000). A map, because nft 1.0.2 and 1.0.6 (Ubuntu 22.04, Debian 12) do not take `meta
# mark set meta skuid`. The word `caller_mark` in EGRESS_FEATURES says that the loaded table does so: the gate takes no
# mark without it
EGRESS_CALLER_MOST = 0xffff
EGRESS_CALLER_CHAIN = ("meta mark set 0", "meta mark set meta skuid map @marks")
EGRESS_CALLER_WORD = "caller_mark"
EGRESS_CALLER_ACCEPT = "/proc/sys/net/ipv4/tcp_fwmark_accept"     # the machine's, so for each service's sockets too
EGRESS_CALLER_SET = "/run/founderizer-egress-mark"  # root's: the rules' step put EGRESS_CALLER_ACCEPT on, which was off
EGRESS_CALLER_WHY = "/run/founderizer-egress-caller"    # root's one line: `on`, or `off: ` and why (egress_caller_clash)
EGRESS_CALLER_EARLY = 300                       # seconds after a start, in which other programs still load their rules
EGRESS_LIST_MOST, EGRESS_LIST_SECONDS = 4 << 20, 10     # one list: its bytes, and the time that it may take
# Tailscale's marks under its mask 0xff0000, which has no bit of an agent's mark: whole, as `ip rule`,
# iptables-legacy-save and the versions of nft print them, and only before a word that ends the expression
EGRESS_MARKS_TAILSCALE = re.compile(
    r"(?:fwmark 0x[48]0000/0xff0000|-j MARK --set-xmark 0x[48]0000/0xff0000"
    r"|-m (?:conn)?mark (?:! )?--mark 0x(?:0|[48]0000)/0xff0000"
    r"|-j CONNMARK --(?:save|restore)-mark --nfmask 0xff0000 --ctmask 0xff0000"
    r"|(?:(?:ct|meta) )?mark (?:and|&) 0x0*ff0000 (?:!= 0x0+|== 0x0*[48]0000)"
    r"|(?:ct|meta) mark set (?:(?:ct|meta) )?mark (?:and|&) 0x0*ff0000"
    r"|meta mark set (?:meta )?mark (?:and|&) 0xff0[048]ffff (?:x?or|\|) 0x0*[48]0000)"
    r"(?= (?:-[jm]|accept|comment|counter|ct|lookup|masquerade|meta|unreachable|xt)\b|$)")
# A mark, a program that may write one (queue), or a target that nft cannot read, but for those that write none
EGRESS_MARKS_OTHER = re.compile(
    r'mark|queue|xt target (?!"?(?:DNAT|LOG|MASQUERADE|REDIRECT|REJECT|SNAT|TCPMSS)\b)', re.I)
EGRESS_SUBUID = "/etc/subuid"                   # the sub-uids of each user, which newuidmap maps into a namespace
EGRESS_SUBGID = "/etc/subgid"
EGRESS_SUBID_LOCK = "/etc/.fleet-subid.lock"     # hubsetup.py's repair of an agent user's sub-ids takes it too
EGRESS_SUBID_RETIRED = "/etc/.fleet-subid-retired"  # root's: the sub-uids that left or joined an agent at a move,
                                                    # which the table keeps until the next boot
EGRESS_PROC = "/proc"                           # the processes that subid_scan reads, and the boot id (a test's own)
EGRESS_LINGER = "/var/lib/systemd/linger"       # systemd's record of each user whose user manager runs from boot
EGRESS_USER = "founderizer-egress"          # not a fleet-* name: the service user can make and change those
EGRESS_SERVICE = "fleet-egress"
EGRESS_RULES_SERVICE = "fleet-egress-rules"
EGRESS_SUBUID_PATH = "fleet-egress-subuid"       # the path unit of /etc/subuid
EGRESS_BROWSER_PATH = "fleet-egress-browser"     # the path unit of the browsers' ports
EGRESS_KEPT_PATH = "fleet-egress-ports"          # the path unit of ports.py's ports.json (the step's kept ports)
EGRESS_UNITS = "/etc/systemd/system"
EGRESS_RUN = "/run/founderizer-egress"      # the gate's RuntimeDirectory: its control socket
EGRESS_CONTROL = EGRESS_RUN + "/control.sock"
EGRESS_RUNNING = EGRESS_RUN + "/running"    # the SHA-256 of the program that the gate's process runs now
EGRESS_CRASHES = EGRESS_RUN + "/crashes"    # `<SHA-256 of its program> <seconds since boot>` for each end of the
EGRESS_CRASHES_MOST = 3                     # gate's process that nobody asked for (a crash, a kill), in the last
EGRESS_CRASHES_HOUR = 3600                  # EGRESS_CRASHES_HOUR: at this many, neither the launcher nor a hand-over
                                            # runs that program while they are that recent, so for up to an hour
                                            # after its third end; and a safe copy that does not take the stored policy
                                            # does not serve in its place (egress_policy_taken), so no fallback drops a
                                            # later step's refusals (a review of 17 November 2026)
EGRESS_STATE = "/var/lib/founderizer-egress"    # the gate's StateDirectory: its last policy
EGRESS_SERVICE_USER = "fleet"               # the machine's Founderizer service: join.sh WORKER, hub.sh HUB_USER
EGRESS_GROUP = "fleet-agents"               # hubsetup.AGENT_GROUP: every agent user of this machine, and nobody else
EGRESS_PORTS = {"out": 877, "local": 878, "relay": 879, "dns": 880}     # below 1024: see EGRESS_LOW_PORT
EGRESS_LOW_PORT = 880                       # each user can listen on a port below ip_unprivileged_port_start only
EGRESS_GIT_PORT = 9418                      # the hub's git daemon, direct in the table like the hub's own port
EGRESS_NFT = "/usr/sbin/nft"
EGRESS_CONTAINER_GROUPS = ("docker", "lxd", "incus", "libvirt")     # each one makes a daemon run a container for
# its members, whose traffic is forwarded and is no socket of theirs (the proposal's A6): no agent user is in one
EGRESS_PER_USER = 512                       # connections of one agent user that the gate relays at one time
EGRESS_DNS_PER_USER = 64                    # DNS questions of one agent user that wait for an answer at one time
EGRESS_NAMES = 1000                         # different names of one agent user in one batch of counts; past it a
                                            # new name counts under its last two labels (egress_fold)
EGRESS_ROWS = 4000                          # rows of one agent user in one batch; past it a new row counts on port 0
EGRESS_ADDRESSES = 4096                     # addresses that the resolver keeps a name for, for one agent user
EGRESS_ANSWERS = 1024                       # answers (a name and a family) that the resolver keeps for one agent user,
                                            # for the dial's fallback (EgressNames.answer)
EGRESS_ANSWER_ADDRESSES = 16                # addresses of one such answer that it keeps
EGRESS_TTL_MOST = 7200                      # seconds that an answer holds at most for the fallback, as
                                            # systemd-resolved caps a TTL
EGRESS_PAIR = 10                            # seconds between the A and the AAAA answer that the fallback takes
                                            # together: a pairing rule, no wait (EgressNames.answer)
EGRESS_STALL = 5                            # seconds of no answer after which the name's addresses of the same family
                                            # join (a first address that answers in time is never raced by them)
EGRESS_FALLBACK = 0.25                      # seconds before the gate also tries the name's other addresses (RFC 8305):
# the kernel gives the client the gate's handshake at once, so the client's own fallback from a broken IPv6 path to
# IPv4 cannot run, and the gate runs it (measured on 17 November 2026: without it an agent's request hung where root's
# went on over IPv4 in 0.25 s)
EGRESS_PATIENCE = 15                        # seconds for a connection to a host, a CONNECT head, one DNS answer
EGRESS_FIRST = 16384 + 64                   # bytes of a connection's first record that the gate reads for its name
EGRESS_HEAD = 8192                          # bytes of the relay port's CONNECT head
EGRESS_CANDIDATE = 60                       # seconds in which the gate of a new program says that it serves
EGRESS_SERVES = b"serves\n"
EGRESS_LINE = 4 * 1024 * 1024               # bytes of one line on the control socket (a merge of counts)
EGRESS_ASK = 65536                          # bytes of one request of the service user
EGRESS_CONTROLS = 16                        # requests on the control socket at one time
EGRESS_THREADS = 8192                       # threads of the gate's connections and questions at one time; past it a
                                            # new connection gets a reset, so that the gate never fails to start one
EGRESS_PLACES = 4                           # local connections that the gate places by the kernel's table at one time
EGRESS_STREAM = 120                         # seconds of one connection of DNS over TCP
EGRESS_NEW_RATE = "200/second burst 2000 packets"     # new TCP connections of one agent user, in the kernel
EGRESS_DNS_RATE = "200/second burst 2000 packets"     # DNS questions over UDP of one agent user, in the kernel
EGRESS_MODPROBE = "/etc/modprobe.d/founderizer-egress.conf"
EGRESS_FAMILIES = ("rxrpc", "smc", "rds", "tipc")       # socket families whose transport is a kernel socket, which
# an unprivileged user can open where the module loads (AF_RXRPC did on Ubuntu 24.04 on 17 November 2026): the kernel
# then sends the agent's bytes from a socket of no user, which the table cannot read as the agent's (the second
# review round). The step keeps their modules from loading and unloads one that no socket holds; the gate's state
# names each one that is loaded.
EGRESS_FOLDED = 1000                        # different folded names of one agent user in one batch; past them, and
                                            # past EGRESS_ROWS rows, a new host counts as EGRESS_MORE
EGRESS_UID_HEADER = "X-Founderizer-Agent-Uid"
EGRESS_MORE = "(more hosts)"                # the one row of a batch past the limits, for each verdict and kind
EGRESS_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}"
                         r"[a-z0-9_])?)*\.?")
EGRESS_CLOSED = {                           # the local services that connect or resolve for any local user (A1, A2)
    "resolved": {"default": "/run/systemd/resolve", "sockets": ("/run/systemd/resolve/io.systemd.Resolve",
                                                                 "/run/systemd/resolve/io.systemd.Resolve.Monitor")},
    "tailscaled": {"folder": "/run/tailscale", "sockets": ("/run/tailscale/tailscaled.sock",)},
    "snapd": {"sockets": ("/run/snapd.socket", "/run/snapd-snap.socket")},
}
EGRESS_DROPINS = {                          # unit -> (section, key): where each closure goes back at a start
    "systemd-resolved.service": ("Service", "ExecStartPre", "resolved"),
    "tailscaled.service": ("Service", "ExecStartPre", "tailscaled"),
    "snapd.socket": ("Socket", "ExecStartPost", "snapd"),
    "docker.socket": ("Socket", "ExecStartPost", "daemons"),
    "incus.socket": ("Socket", "ExecStartPost", "daemons"),
    "libvirtd.socket": ("Socket", "ExecStartPost", "daemons"),
    "snap.lxd.daemon.unix.socket": ("Socket", "ExecStartPost", "daemons"),
}
EGRESS_DBUS = "/etc/dbus-1/system.d/founderizer-egress.conf"
EGRESS_DAEMONS = ("/run/docker.sock", "/var/snap/lxd/common/lxd/unix.socket", "/var/lib/lxd/unix.socket",
                  "/var/lib/incus/unix.socket", "/run/libvirt/libvirt-sock")    # each container group's own socket:
# a process of an agent user that still has the group (its user manager, a tmux) loses it only at its next login, so
# a named user's entry with no right on the socket ends its use at once (a named user's entry decides before a
# group's)
# Tailscale's interface, its IPv4 range, and its own address on this machine (tailscaled's resolver and web
# interface), for the one direct line of the Tailscale range (egress_table)
EGRESS_TAILSCALE = {"interface": "tailscale0", "range": "100.64.0.0/10", "own": "100.100.100.100"}
EGRESS_CLASSES = (                          # for the records: the kinds of address that are never the open internet
    ("metadata", ("169.254.169.254/32", "fd00:ec2::254/128")),
    ("link-local", ("169.254.0.0/16", "fe80::/10")),
    ("fleet", ("100.64.0.0/10", "fd7a:115c:a1e0::/48")),
    ("private", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("reserved", ("0.0.0.0/8", "240.0.0.0/4", "224.0.0.0/4", "ff00::/8", "::/128")),
)


def egress_config(path=EGRESS_CONF, read=None):
    """The gate's root-owned configuration, checked: a dict with the users and the hub's direct address and ports.
    Raises Refused with the reason."""
    if read is None:
        unchangeable(path, "The gate's configuration")
        with open(path, encoding="utf-8") as f:
            text = f.read()
    else:
        text = read(path)
    try:
        conf = json.loads(text)
    except ValueError:
        raise Refused("the gate's configuration is no JSON") from None
    if not isinstance(conf, dict) or conf.get("egress") != EGRESS_KEY:
        raise Refused(f"the gate's configuration is not of format {EGRESS_KEY}")
    for key in ("user", "service_user", "swap_user", "group"):
        if not isinstance(conf.get(key), str) or not GROUP_NAME.fullmatch(conf[key]):
            raise Refused(f"the gate's configuration has no valid {key}")
    hub = conf.get("hub")
    try:
        hub_ip = str(ipaddress.ip_address(hub)) if hub is not None else None
    except ValueError:
        raise Refused("the hub in the gate's configuration is not an address") from None
    ports = conf.get("hub_ports") or []
    if not isinstance(ports, list) or not all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536
                                              for p in ports):
        raise Refused("the hub's ports in the gate's configuration are not ports")
    return dict(conf, hub=hub_ip, hub_ports=ports)


def egress_table(conf=None):
    """The kernel rules, as root's text with no elements (EGRESS_RULES). Its first line names its version. One table
    for IPv4 and IPv6; its chains are fixed and only its sets change (egress_elements). What they do:

    Each chain jumps to the rules of a user only when the packet's socket names that user (meta skuid matches the
    set). A packet that no socket of a user makes (the kernel's own: IPv6 neighbour discovery, an ICMP error, an NFS
    or CIFS mount) cannot be read as a user's, so it never meets those rules; a rule "skuid != @agents" would not
    match it either, and would send it on to the last refusal (a review of 17 November 2026: that cut IPv6 for the
    whole probe server, as its neighbour entries ran out).

    - agent_nat: a packet of an agent user that goes to the hub's address and port, to the swap proxy on 127.0.0.1,
      to its own browser's DevTools port on the loopback address (the set browser, of each agent user and its port:
      the browsers' own table lets that port reach only its own agent's user, so the connection must keep that user's
      UID, and another agent's connection to it goes through the gate, which records it), or to its own browser
      step's proxy on 127.0.0.1 (the set step: the proxy refuses the gate's user, and listens on 127.0.0.1 only, so
      an agent's connection to ::1 there goes through the gate) goes on as it is; each DNS
      question (UDP or TCP to port 53, to any name server) goes to the gate's resolver; a TCP connection to another
      Tailscale machine goes on as it is (below); each TCP connection to an address of this machine goes to the
      gate's local port, and every other one to its port. The chain's priority is one before dstnat, so that a NAT
      rule of another table (Docker's published ports) does not take an agent's connection first.
    - agent_out: a flow that is open goes on (the first install cuts nothing, and an agent's listener answers).
      Every other first packet of an agent user is refused, but those that the kernel sent to the gate and those that
      go direct: so UDP other than DNS, ICMP and each other protocol are refused, with words that the program sees.
      Its first two rules decide nothing: a packet of a TCP connection that the kernel sent to the gate goes through
      agent_mark, which writes the agent user's number on it, over any mark that it had (EGRESS_CALLER_CHAIN), and the
      limit of new connections and each verdict below hold as without them. They stand above the open flows, because
      the kernel can take the mark from a later packet than the first (a SYN cookie's, from the ACK), and because a new
      connection can pass as an open flow (from a source port whose older connection the kernel still tracks).
    - sub_out: a packet of a sub-uid of an agent user (the set subagents, from /etc/subuid) is refused. A process of
      the agent that newuidmap gave such a UID in a user namespace of its own, in this machine's network, would
      otherwise meet none of the agent's rules (a review of 17 November 2026).
    - relay_out: the swap proxy's user reaches the gate's relay port, and nothing else, also no name server.
    - filter_out drops each IGMP packet first, of any user or of none. When an agent's program joins a multicast
      group (Chrome's mDNS responder does, for a page with WebRTC), the kernel itself sends the IGMP report on the
      server's network, from no socket, so no rule of the agent's UID meets it (the Door's live proof of the Linux
      browser's step B5, November 2026). IPv4 finds its neighbours by ARP, which is no IP; a service that receives
      IPv4 multicast through a switch or a router that reads IGMP would lose it, and none of six servers with the gate
      had one (29 November 2026). MLD, IPv6's report of the same kind, stays: the kernel announces the groups of IPv6
      neighbour discovery with it, and one MLDv2 report holds those groups together with an agent's.
    - filter_out then drops each packet from a port that an agent reaches direct on the loopback interface (the set
      guarded: the exact ports of the sets step, browser and screen, never one that ports.py keeps here) whose socket
      is not that port's agent's, for every user (Door's reading, 29 November 2026). An agent's connection to such a
      port goes direct, so without it a listener of another user there (another agent, any program of the server,
      while that agent's own listener does not run) would get the connection with no record, and could relay it out as
      its own. No other port meets the rule: another local service keeps its local clients. A packet whose socket
      the kernel cannot name (no socket, a socket of the kernel's own, a socket that its program closed) does not
      match it, so a reset of the kernel for a port where nothing listens still ends a connection at once. A SYN-ACK
      is the one such packet that would open a connection: a listener with no room in its queue (a backlog of 0)
      answers with a SYN cookie, whose SYN-ACK has no socket (read from the kernel's code, not measured), and the
      agent's first bytes would then reach that listener. So each SYN-ACK from a guarded port goes on only as that
      port's agent's (port_synack, by the sets step, browser and screen): another user's listener opens no connection
      there and gets no byte. The step's own proxy, an agent's Chrome on its DevTools port and its screen's server
      lose a SYN cookie's SYN-ACK too, only while the listener's queue is full; the client then sends its SYN again.

    Two limits for each agent user, in the kernel, so that one agent's flood of new connections or DNS questions
    never reaches the gate as more than its share: past them a new TCP connection gets a reset and a question is
    dropped (EGRESS_NEW_RATE, EGRESS_DNS_RATE).

    A TCP connection to another Tailscale machine goes direct (EGRESS_TAILSCALE), because the gate cannot answer for
    it. Tailscale's own rule (its chain ts-input, at the input hook) drops each packet from its IPv4 range that does
    not come in on tailscale0, but this machine's own address on the loopback interface; and the kernel gives an
    agent each packet of the gate from the address that the agent asked for, on the loopback interface. So an
    agent's connection to another Tailscale machine did not open: each answer of the gate was dropped, and the
    program waited until its own time limit (19 November 2026: from the first table on, no agent reached the door,
    and the counter of that rule rose with each try). The line takes only an address of that range whose route
    leaves through tailscale0: not this machine's own address (its route is the loopback interface, and the gate's
    local port keeps it), not an address of that range on another network (a cloud's own services), and not
    tailscaled's own IPv4 address, whose services are tailscaled's as its socket is (the closures): a connection
    there still goes to the gate, and waits until the program's own time limit, as the door's did. The gate does not
    record a direct connection. A DNS question to a name server in that range still goes to the gate's resolver, whose
    answer that rule drops: so a machine whose resolv.conf names one (tailscaled's 100.100.100.100, or a cloud's)
    loses its agents' DNS, an open hole that the proposal's section 16.9 names; a server that asks 127.0.0.53 does
    not. Tailscale 1.104 has no such rule for IPv6, so the gate records an agent's connections to Tailscale's IPv6
    range as to any other host."""
    p = EGRESS_PORTS
    ts = EGRESS_TAILSCALE
    tailscale = f'ip daddr {ts["range"]} ip daddr != {ts["own"]} oifname "{ts["interface"]}"'
    return f"""# founderizer-egress table {EGRESS_TABLE}
# The outgoing gate's kernel rules (vault.py, "the outgoing gate"). Root's: `vault.py configure --egress on` writes
# this file, and the unit {EGRESS_RULES_SERVICE} loads it with the elements of its sets. Do not edit it.
table inet founderizer_egress
delete table inet founderizer_egress
table inet founderizer_egress {{
  comment "founderizer-egress {EGRESS_TABLE}"
  set agents {{ type uid; }}
  map marks {{ type uid : mark; }}
  set relays {{ type uid; }}
  set subagents {{ type uid; flags interval; }}
  set direct4 {{ type ipv4_addr . inet_service; }}
  set direct6 {{ type ipv6_addr . inet_service; }}
  set browser {{ type uid . inet_service; }}
  set step {{ type uid . inet_service; }}
  set screen {{ type uid . inet_service; }}
  set guarded {{ type inet_service; }}
  set new_rate {{ type uid; flags dynamic; timeout 1m; size 65536; }}
  set dns_rate {{ type uid; flags dynamic; timeout 1m; size 65536; }}
  chain nat_out {{
    type nat hook output priority -101; policy accept;
    meta skuid @agents jump agent_nat
  }}
  chain agent_nat {{
    ip daddr . tcp dport @direct4 return
    ip6 daddr . tcp dport @direct6 return
    ip daddr 127.0.0.1 tcp dport {SWAP_PORT} return
    ip daddr 127.0.0.1 meta skuid . tcp dport @browser return
    ip6 daddr ::1 meta skuid . tcp dport @browser return
    ip daddr 127.0.0.1 meta skuid . tcp dport @screen return
    ip6 daddr ::1 meta skuid . tcp dport @screen return
    ip daddr 127.0.0.1 meta skuid . tcp dport @step return
    meta l4proto {{ udp, tcp }} th dport 53 redirect to :{p["dns"]}
    {tailscale} meta l4proto tcp return
    fib daddr type local meta l4proto tcp redirect to :{p["local"]}
    meta l4proto tcp redirect to :{p["out"]}
  }}
  chain filter_out {{
    type filter hook output priority 0; policy accept;
    # IGMP of any user or of none: the kernel itself sends the report of a multicast group that a socket joins, with
    # no socket owner, so no skuid rule of the agents matches it
    meta nfproto ipv4 meta l4proto igmp drop
    # a port that an agent reaches direct answers only as that agent: another user's listener would get its connection
    {EGRESS_STEP_GUARD}
    {EGRESS_STEP_SYNACK}
    meta skuid @agents jump agent_out
    meta skuid @subagents jump sub_out
    meta skuid @relays jump relay_out
  }}
  chain port_synack {{
    meta skuid . tcp sport @step return
    meta skuid . tcp sport @browser return
    meta skuid . tcp sport @screen return
    drop
  }}
  chain agent_mark {{
    {EGRESS_CALLER_CHAIN[0]}
    {EGRESS_CALLER_CHAIN[1]}
  }}
  chain agent_out {{
    ct status dnat ip daddr 127.0.0.1 tcp dport {{ {p["out"]}, {p["local"]}, {p["dns"]} }} jump agent_mark
    ct status dnat ip6 daddr ::1 tcp dport {{ {p["out"]}, {p["local"]}, {p["dns"]} }} jump agent_mark
    ct status dnat ip daddr 127.0.0.1 udp dport {p["dns"]} update @dns_rate {{ meta skuid limit rate over {EGRESS_DNS_RATE} }} drop
    ct status dnat ip6 daddr ::1 udp dport {p["dns"]} update @dns_rate {{ meta skuid limit rate over {EGRESS_DNS_RATE} }} drop
    ct state established accept
    ct state new meta l4proto tcp update @new_rate {{ meta skuid limit rate over {EGRESS_NEW_RATE} }} reject with tcp reset
    ip daddr . tcp dport @direct4 accept
    ip6 daddr . tcp dport @direct6 accept
    ip daddr 127.0.0.1 tcp dport {SWAP_PORT} accept
    ip daddr 127.0.0.1 meta skuid . tcp dport @browser accept
    ip6 daddr ::1 meta skuid . tcp dport @browser accept
    ip daddr 127.0.0.1 meta skuid . tcp dport @screen accept
    ip6 daddr ::1 meta skuid . tcp dport @screen accept
    ip daddr 127.0.0.1 meta skuid . tcp dport @step accept
    {tailscale} meta l4proto tcp accept
    ct status dnat ip daddr 127.0.0.1 meta l4proto {{ tcp, udp }} th dport {{ {p["out"]}, {p["local"]}, {p["dns"]} }} accept
    ct status dnat ip6 daddr ::1 meta l4proto {{ tcp, udp }} th dport {{ {p["out"]}, {p["local"]}, {p["dns"]} }} accept
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }}
  chain sub_out {{
    ct state established accept
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }}
  chain relay_out {{
    ct state established accept
    ip daddr 127.0.0.1 tcp dport {p["relay"]} accept
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }}
}}
"""


def egress_rules_version(text):
    """The version that a rules file names in its first line, or None."""
    found = re.match(r"# founderizer-egress table ([0-9]{1,6})\n", text or "")
    return int(found.group(1)) if found else None


def egress_agents(group=EGRESS_GROUP, never=()):
    """The UIDs of this machine's agent users: each member of the group, and each user whose own group it is. Never
    root, and never a user that `never` names (the gate's, the service user's, the swap proxy's)."""
    names = set()
    for group_name in {group, "fleet-browsers"}:
        try:
            g = grp.getgrnam(group_name)
        except KeyError:
            continue
        names.update(g.gr_mem)
        names.update(p.pw_name for p in pwd.getpwall() if p.pw_gid == g.gr_gid)
    out = set()
    for name in names - set(never):
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            continue
        if uid != 0:
            out.add(uid)
    return sorted(out)


def egress_uid_of(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def egress_root_file(path, most):
    """The bytes of a root's file that the rules' step reads, at most `most`: only a regular file of root's that no
    other user can change, opened with no link followed and no wait (a FIFO cannot hold the step), as signin_port reads
    the same ports file. None for a file that is not there; False for one that is there and is not such a file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        return False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != EGRESS_OWNER or info.st_mode & 0o022:
            return False
        data = b""
        while len(data) < most:
            part = os.read(fd, most - len(data))
            if not part:
                break
            data += part
        return data
    except OSError:
        return False
    finally:
        os.close(fd)


def egress_browser_uid(agent):
    if not re.fullmatch(r"fleet-[a-z][a-z0-9-]{1,25}", agent) or agent == "fleet-vault":
        return None
    name = browser_account(agent[6:])
    try:
        g = grp.getgrnam("fleet-browsers")
        browser = pwd.getpwnam(name)
        return browser.pw_uid if browser.pw_gid == g.gr_gid or name in g.gr_mem else None
    except KeyError:
        return None


def egress_browser_ports(agents, path=None, kept=None, free=None):
    """Each agent user's own loopback ports of the agents' browsers (EGRESS_BROWSER), as nft text `<uid> . <port>`, for
    the sets browser, screen and step: its DevTools port and its screen port, from each whole line `<user> <DevTools
    port> <screen port>` with a DevTools port of 9300 to 9399 and a screen port of 5910 to 5999; and the port of its
    browser step's proxy (egress_step_ports). Only from a file of root's that no other user can change
    (egress_root_file): any other gives no port. A line of another form, or one that is no UTF-8, is left out, so a
    line that a later contract adds costs no agent its browser. A row whose DevTools or screen port is one that
    ports.py keeps here (`free`) gives no pair, as a step line on such a port is void: each port that an agent
    reaches direct is guarded (egress_table). Rows that name one user or one port twice give no pair at all, as
    lifecycle.browser_ports refuses such a file: two pairs of one port would pass another agent's listener there.
    kept: the ports that ports.py keeps here as egress_kept_reading reads them (a set; False for a ports.json that it
    refused, which gives no step port; None to read them here); free: its second answer (None to read it here)."""
    data = egress_root_file(path or EGRESS_BROWSER, 1 << 20)
    if not data:
        return {"browser": [], "screen": [], "step": []}
    if kept is None or free is None:
        strict, loose = egress_kept_reading()
        kept = (False if strict is None else strict) if kept is None else kept
        free = loose if free is None else free
    found_rows = []
    for raw in data[:65536].split(b"\n")[:-1]:     # only lines with their new line: never half of one in writing
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        found = re.fullmatch(r"(\S+) ([0-9]{4}) ([0-9]{4})", line)
        if found and int(found.group(2)) in EGRESS_DEVTOOLS and int(found.group(3)) in EGRESS_SCREEN:
            found_rows.append((found.group(1), int(found.group(2)), int(found.group(3))))
    named = [part for row in found_rows for part in row]
    rows, screens, steps = set(), set(), set()
    if len(named) == len(set(named)):               # no user and no port twice
        for user, devtools, screen in found_rows:
            uid = egress_browser_uid(user)
            if egress_uid_of(user) in agents and uid in agents and devtools not in free and screen not in free:
                rows.add((uid, devtools))
                screens.add((uid, screen))
    if kept and data.isascii():                     # the step's proxy reads the file as ASCII, or reads no port
        for user, port in egress_step_ports(data.decode("ascii"), kept).items():
            uid = egress_uid_of(user)
            if uid in agents:
                steps.add((uid, port))
    return {name: [f"{uid} . {port}" for uid, port in sorted(found)] for name, found in (("browser", rows),
                                                                                        ("screen", screens),
                                                                                        ("step", steps))}


def egress_step_ports(text, kept=()):
    """{user: step port} of the step lines `<user> step <port>` of the browsers' ports file, by the rule of the step's
    proxy (lifecycle.browser_step_ports), so that the port that the gate passes direct is the port where the proxy
    listens: two readers that took different lines would pass an agent direct to another agent's proxy, or leave a
    step with no network. A file that is not of the contract gives none: one whose end is no new line, a line that is
    no step line and no row `<user> <DevTools port> <screen port>` of an agent's name (never the broker's) with a
    DevTools port of 9300 to 9399 and a screen port of 5910 to 5999, a user or a port of two rows, more than 99 rows.
    A step line is voided alone, and the rows and each other step line stay, when it has more or fewer than three
    words, its user is the broker or no agent's name, its port is outside 9500 to 9599, a port of a row, or a port
    that ports.py keeps on this machine (kept), and when, in the file's order, a kept step line had its user or its
    port already: a voided line marks neither its user nor its port."""
    if not isinstance(text, str) or (text and not text.endswith("\n")):
        return {}
    lines = [line.split(" ") for line in text[:-1].split("\n")] if text else []
    seen, count = set(), 0
    for parts in lines:
        if len(parts) >= 2 and parts[1] == "step":
            continue
        if len(parts) != 3 or not all(re.fullmatch(r"[1-9][0-9]{3}", p) for p in parts[1:]):
            return {}
        user, devtools, screen = parts[0], int(parts[1]), int(parts[2])
        count += 1
        if count > 99 or not EGRESS_BROWSER_AGENT.fullmatch(user) or user == VAULT_USER or \
                devtools not in EGRESS_DEVTOOLS or screen not in EGRESS_SCREEN or {user, devtools, screen} & seen:
            return {}
        seen |= {user, devtools, screen}
    taken = set(kept) | {p for p in seen if type(p) is int}
    out, ports = {}, set()
    for parts in lines:
        if len(parts) != 3 or parts[1] != "step" or not EGRESS_BROWSER_AGENT.fullmatch(parts[0]) or \
                parts[0] == VAULT_USER or not EGRESS_STEP.fullmatch(parts[2]) or int(parts[2]) in taken:
            continue
        if parts[0] not in out and int(parts[2]) not in ports:
            out[parts[0]] = int(parts[2])
            ports.add(int(parts[2]))
    return out


def egress_kept_ports(path=None):
    """The ports that ports.py keeps on this machine, as the step's proxy reads them (egress_kept_reading's first)."""
    return egress_kept_reading(path)[0]


def egress_kept_reading(path=None):
    """Root's ports.json of ports.py (EGRESS_KEPT_CONF), read once, as two answers.

    First, the ports that ports.py keeps on this machine as the step's proxy reads them (lifecycle.kept_ports, from
    ports.config and ports.ports_of): ports.py's defaults (EGRESS_KEPT) with no ports.json, and with one that passes
    ports.config's checks, its hub's own port in the place of 8765, beside 9418 and 8767. None for a file that is there
    and that ports.config refuses (a link, no regular file, not root's, a mode that another user can write, not of
    format 1, a user name of the three missing, a hub_port that ports.hub_port_of refuses), and for one that the step's
    proxy, which runs as the agent's own user, cannot read (no read for others, or its folder closed to them): the proxy
    then keeps ports.py's defaults, and a hub's port that only the gate read could let one side take a step line that
    the other one voids, so the gate passes no step port at all.

    Second, the ports that the guarded set leaves out, so that a hub on one of them goes on answering its local
    clients: the first, and where it is None, ports.py's defaults with the hub_port of that file when it is a file of
    root's. More ports left out never leaves out a port that an agent reaches direct: egress_step_ports voids a step
    line on a kept port, and takes none at all where ports.json is refused."""
    path = path or EGRESS_KEPT_CONF
    data = egress_root_file(path, 4096)
    if data is None:
        return set(EGRESS_KEPT), set(EGRESS_KEPT)
    loose, conf = set(EGRESS_KEPT), None
    if data is not False:
        try:
            conf = json.loads(data.decode("utf-8"))
        except ValueError:
            conf = None
        port = conf.get("hub_port") if isinstance(conf, dict) else None
        if type(port) is int and 0 < port < 65536:
            loose.add(port)
    try:
        readable = os.stat(path).st_mode & 0o004 and os.stat(os.path.dirname(path) or ".").st_mode & 0o001
    except OSError:
        readable = False
    if data is False or not readable or not isinstance(conf, dict) or conf.get("ports") != 1 or \
            not all(isinstance(conf.get(key), str) and EGRESS_KEPT_NAME.fullmatch(conf[key]) for key in
                    ("hub", "git", "gate")):
        return None, loose
    port = conf.get("hub_port", EGRESS_KEPT[0])
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 < port < 65536 or port in EGRESS_KEPT[1:]:
        return None, loose
    return {port, *EGRESS_KEPT[1:]}, {port, *EGRESS_KEPT[1:]}


def egress_reserve(path=None):
    """The step ports, 9500 to 9599, into the kernel's reserved ports (EGRESS_RESERVED), beside each range that is there
    already, at each run of the rules' step: the kernel then gives no connection one of them as its own port, so the
    drop of a step port's packet of another user (EGRESS_STEP_GUARD) never meets a program's own connection, also on a
    machine whose range of own ports was made wider. A program still binds a reserved port by its number, as the
    step's proxy does. The kernel replaces the whole list at each write, and a file of sysctl.d writes it whole too,
    so the step writes the list that is there with the step ports added, only when they are not all in it, and never
    takes a range out. ("there" or "added", None) or ("refused", the words)."""
    path = path or EGRESS_RESERVED
    try:
        with open(path, encoding="ascii") as f:
            now = f.read(65536).strip()
        ranges = []
        for part in filter(None, now.split(",")):
            first, _, last = part.partition("-")
            ranges.append((int(first), int(last or first)))
    except (OSError, ValueError) as e:
        return "refused", f"the kernel's reserved ports are not readable ({e.__class__.__name__})"
    if all(any(first <= port <= last for first, last in ranges) for port in range(9500, 9600)):
        return "there", None
    merged = []
    for first, last in sorted(ranges + [(9500, 9599)]):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    try:
        with open(path, "w", encoding="ascii") as f:
            f.write(",".join(f"{a}-{b}" if a != b else str(a) for a, b in merged) + "\n")
    except OSError as e:
        return "refused", f"the step ports 9500-9599 could not be reserved ({e.__class__.__name__})"
    return "added", None


def egress_caller_accept():
    """EGRESS_CALLER_ACCEPT on, at each run of the rules' step, once the kernel has a table that writes the marks:
    before that table, an accepted socket would get the mark that a program set itself. The setting is the whole
    machine's (a container has its own), and another service's socket gets a mark by it only where a rule or a program
    of this machine writes one on a packet for that service: Tailscale's own connections to a listener here have its
    mark. So root's file EGRESS_CALLER_SET says that the step put it on, and egress_caller_back puts it off again; a
    machine that had it on keeps it. None, or the words of a machine that does not let the step: the gate then finds no
    mark, and looks for each caller among the kernel's sockets."""
    try:
        with open(EGRESS_CALLER_ACCEPT, encoding="ascii") as f:
            off = f.read(16).strip() == "0"
        if off:
            egress_write_root(EGRESS_CALLER_SET, "", 0o644)
            with open(EGRESS_CALLER_ACCEPT, "w", encoding="ascii") as f:
                f.write("1\n")
    except (OSError, ValueError) as e:
        return (f"the kernel does not tell the gate who made a connection ({EGRESS_CALLER_ACCEPT}: "
                f"{e.__class__.__name__}), so the gate looks for the caller among the sockets")
    return None


def egress_caller_back():
    """The shell that puts EGRESS_CALLER_ACCEPT off again when the rules' step put it on. A boot does both itself."""
    return f"if [ -f {EGRESS_CALLER_SET} ]; then echo 0 >{EGRESS_CALLER_ACCEPT}; rm -f {EGRESS_CALLER_SET}; fi"


def egress_caller_clash(run):
    """Why this machine gets no callers' marks, in one short line of plain characters, or None: its routing rules, and
    the rules of nftables and iptables, have no mark but Tailscale's. A list that cannot be read whole, in its time and
    its size, is a no. Reading changes nothing: nft lists today's iptables too, and the old iptables loads a module only
    for a table that it is asked for by name. No list shows programs in the kernel (BPF, tc), IPVS or IPsec's marks."""
    try:
        with open(f"{EGRESS_PROC}/uptime", encoding="ascii") as f:
            if float(f.read(64).split()[0]) < EGRESS_CALLER_EARLY:
                return "just started, so other programs may still load their rules"
        lists = {"routing rules": "ip rule show", "nftables": f"{EGRESS_NFT} list ruleset"}
        if os.path.isdir(f"{EGRESS_PROC}/sys/net/ipv6"):
            lists["routing rules of IPv6"] = "ip -6 rule show"
        for name in ("ip", "ip6"):
            with contextlib.suppress(FileNotFoundError), \
                    open(f"{EGRESS_PROC}/net/{name}_tables_names", encoding="ascii") as f:
                if f.read(1):
                    lists[f"old {name}tables"] = f"{name}tables-legacy-save"
    except (OSError, ValueError, IndexError) as e:
        return f"the kernel's files cannot be read ({e.__class__.__name__})"
    for what, command in lists.items():
        # the word Error for a program that fails, or that its time or its size ends; nft says it by itself too, and
        # nft 1.0.6 names a target that it cannot read only there (`XT target MARK not found`)
        code, out, err = run(f"{{ {{ timeout -k 1 {EGRESS_LIST_SECONDS} {command} 2>&1 >&3 || echo Error; }} | "
                             f"grep -E 'Error|XT ' | sort -u >&2; }} 3>&1 | "
                             f"tr -cd '\\t\\n -~' | head -c {EGRESS_LIST_MOST}")
        if code or "Error" in err or EGRESS_MARKS_OTHER.search(err) or len(out) >= EGRESS_LIST_MOST:
            return f"{what} cannot be read"
        table = chain = ""
        for line in out.split("\n"):
            words = line.split()
            if words[:1] == ["table"] or line[:1] == "*":
                table, chain = " ".join(words[1:3]) or line[1:], ""
            elif words[:1] in (["chain"], ["-A"]):
                chain = "".join(words[1:2])
            if table == "inet founderizer_egress" or words[:1] == ["chain"] or line[:1] == ":":
                continue                        # the gate's own table; a chain's name is no mark
            text = " ".join(words[2:] if words[:1] == ["-A"] else words)
            if "\\" not in text and text.count('"') % 2 == 0:       # quoted text is no rule, but for a target's name
                text = re.sub(r'(xt \w+ )?"[^"]*"', lambda m: m[0] if m[1] else '""', text)
            text = EGRESS_MARKS_TAILSCALE.sub("", text)
            if EGRESS_MARKS_OTHER.search(text):
                number = re.search(r"0x[0-9a-f]{1,8}\b", text)
                names = [re.sub(r"[^\w.-]", "", n, flags=re.A)[:32] for n in (*table.split(), chain) if n]
                return " ".join([what, *names, *([f"mark {number[0]}"] if number else [])])
    return None


def subid_repaired(lines, agents, ids, numbers=None, add=True, held=(), made=()):
    """The lines of /etc/subuid or /etc/subgid (`lines`) with a range of its own for each agent user (`agents`, user
    names): [100000 + k*65536, +65536), with no ID of this machine (`ids`) and no other line's range in it. An agent's
    line keeps its range when it is such a range already (65536 IDs that start at 100000 + k*65536), and else gets the
    first free one. A new range also holds no ID of another user's range in `held` ([(user, first, last)]: root's
    record, subid_held) nor of another agent's line that leaves the file: a user namespace of that agent can still map
    those IDs, and the two agents would share them. A kept range is not checked against them, so the record moves no
    agent a second time; but the line of a user that useradd made in this run (`made`, user names) is useradd's pick,
    the lowest free gap, which can be a range of the record: it is kept only when a new range could have it. Each agent
    has one line, by its user name: a line by number (`numbers`, {UID as text: user name}) is that user's too.
    add=False: an agent with no line gets none. An agent for which no range is free keeps its lines as they are. The
    lines of other users stay. hubsetup.py runs this function's own source on a machine (_SUBID_REPAIR_PY), so it uses
    only `re`."""
    agents, numbers = set(agents), numbers or {}
    taken, mine, order = [], [], []
    for line in lines:
        found = re.fullmatch(r"([^:\s]+):([0-9]{1,10}):([0-9]{1,10})", line.strip())
        raw = found.group(1) if found else None
        key = str(int(raw)) if raw and re.fullmatch(r"[0-9]+", raw) else raw
        user = numbers.get(raw, numbers.get(key, raw)) if found else None
        if user in agents:
            mine.append((user, int(found.group(2)), int(found.group(3))))
        elif found and int(found.group(3)) > 0:
            taken.append((int(found.group(2)), int(found.group(2)) + int(found.group(3)) - 1))
        order.append((user if user in agents else None, line))

    def free(first, last):
        return not any(first <= x <= last for x in ids) and not any(first <= b and a <= last for a, b in taken)

    def clear(user, first, blocked):
        return not any(o != user and first <= b and a <= first + 65535 for o, a, b in blocked)

    def leaving():
        return list(held) + [(u, f, f + c - 1) for u, f, c in mine if c > 0 and (chosen.get(u), c) != (f, 65536)]
    chosen = {}
    for fresh in (False, True):     # the lines of the agents that were there first, then useradd's of this run
        for user, first, count in mine:
            if user not in chosen and (user in made) == fresh and count == 65536 and first >= 100000 \
                    and (first - 100000) % 65536 == 0 and first + 65535 <= 0xFFFFFFFE \
                    and free(first, first + 65535) and (not fresh or clear(user, first, leaving())):
                chosen[user] = first
                taken.append((first, first + 65535))
    lined = {u for u, _, _ in mine}
    blocked = leaving()
    for user in sorted(u for u in agents - set(chosen) if add or u in lined):
        first = 100000
        while first + 65535 <= 0xFFFFFFFE:
            if free(first, first + 65535) and clear(user, first, blocked):
                chosen[user] = first
                taken.append((first, first + 65535))
                break
            first += 65536
    out, done = [], set()
    for user, line in order:
        if user not in chosen:
            out.append(line)
        elif user not in done:
            done.add(user)
            out.append(f"{user}:{chosen[user]}:65536")
    return out + [f"{user}:{chosen[user]}:65536" for user in sorted(set(chosen) - done)]


def subid_ranges(lines, user, numbers=None):
    """[(first, last)] of the lines of `user` in the lines of a sub-id file, a line by number (`numbers`, {UID as
    text: user name}) being its user's. Uses only `re` (_SUBID_REPAIR_PY)."""
    numbers, out = numbers or {}, []
    for line in lines:
        found = re.fullmatch(r"([^:\s]+):([0-9]{1,10}):([0-9]{1,10})", line.strip())
        raw = found.group(1) if found else None
        key = str(int(raw)) if raw and re.fullmatch(r"[0-9]+", raw) else raw
        if found and numbers.get(raw, numbers.get(key, raw)) == user and int(found.group(3)) > 0:
            out.append((int(found.group(2)), int(found.group(2)) + int(found.group(3)) - 1))
    return out


def subid_boot(proc="/proc"):
    """The id of this boot (the kernel's random boot_id under `proc`), or None when it cannot be read. Uses only `os`
    and `re` (_SUBID_REPAIR_PY)."""
    try:
        with open(os.path.join(proc, "sys", "kernel", "random", "boot_id"), encoding="ascii") as f:
            boot = f.read(64).strip()
    except (OSError, ValueError):
        return None
    return boot if re.fullmatch(r"[0-9a-f-]{36}", boot) else None


def subid_held(lines, boot):
    """(the lines that stay, [(user, first, last)] of their sub-uids) of root's record of the sub-uids that left or
    joined an agent at a move (EGRESS_SUBID_RETIRED, lines `<user>:<first>:<count>:<boot id>`). A line of another boot
    than `boot` leaves: a reboot ended each process and each user namespace of the boot that wrote it. A line with no
    boot id, or each line when this boot's id is not known, stays. Uses only `re` (_SUBID_REPAIR_PY)."""
    kept, spans = [], []
    for line in lines:
        found = re.fullmatch(r"([^:\s]+):([0-9]{1,10}):([0-9]{1,10})(?::([0-9a-f-]{36}))?", line.strip())
        if not found or int(found.group(3)) < 1 or (boot and found.group(4) and found.group(4) != boot):
            continue
        first = int(found.group(2))
        kept.append(line)
        spans.append((found.group(1), first, min(first + int(found.group(3)) - 1, 0xFFFFFFFE)))
    return kept, spans


def subid_lines(path):
    """All the lines of /etc/subuid, /etc/subgid or root's record of retired sub-uid ranges (EGRESS_SUBID_RETIRED), or
    None when the file is not there. Any other fault to read it raises (OSError): a repair, a record or a table made
    from a part of the file would lose the lines after that part. Uses only `os` (_SUBID_REPAIR_PY)."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        parts = []
        while True:
            part = os.read(fd, 1 << 20)
            if not part:
                break
            parts.append(part)
    finally:
        os.close(fd)
    return b"".join(parts).decode("utf-8", "surrogateescape").splitlines()


def subid_write(path, lines):
    """The file at `path` with these lines, put in place whole: a new file beside it, synced before it takes the
    file's name, and the folder synced after, so that a crash leaves the old file or the new one and never a part.
    Uses only `os` (_SUBID_REPAIR_PY)."""
    temp = path + ".fleet-new"
    data = "".join(line + "\n" for line in lines).encode("utf-8", "surrogateescape")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        done = 0
        while done < len(data):
            done += os.write(fd, data[done:])
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)
    try:
        folder = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    except OSError:
        pass


def subid_shadow_lock(path, tries=40):
    """shadow-utils' own lock of /etc/subuid or /etc/subgid, taken as useradd, usermod and newusers take it: a file
    that holds this process's id, linked to the name `<path>.lock`, which a second link cannot take. So no such program
    writes the file between this read and this write, and none loses a line that it wrote. A lock whose process ended
    is taken over. The lock's name, or None when another process still holds it after `tries` quarter-seconds: then
    nothing is written. Uses only `os` and `time` (_SUBID_REPAIR_PY)."""
    lock, mine = path + ".lock", f"{path}.{os.getpid()}"
    for _ in range(tries):
        fd = os.open(mine, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, str(os.getpid()).encode())
        finally:
            os.close(fd)
        try:
            os.link(mine, lock)
            return lock
        except FileExistsError:
            pass
        finally:
            os.unlink(mine)
        try:
            with open(lock, "rb") as f:
                holder = int(f.read(32).strip())
            if holder < 1:
                raise ValueError(holder)
            os.kill(holder, 0)
        except ProcessLookupError:
            try:
                os.unlink(lock)         # its process ended and left it: the next try takes it
            except FileNotFoundError:
                pass
            continue
        except (OSError, ValueError):
            pass                        # a live holder, or one that cannot be read: wait for it
        time.sleep(0.25)
    return None


def subid_ns_owner(path):
    """The UID (in this process's namespace) that owns the user namespace at `path` (a process's ns/user), by the
    kernel's NS_GET_OWNER_UID (Linux 4.11), or None when it cannot say. Uses only `fcntl`, `os` and `sys`
    (_SUBID_REPAIR_PY)."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        got = bytearray(4)
        fcntl.ioctl(fd, 0xB704, got, True)
        return int.from_bytes(got, sys.byteorder)
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


def subid_scan(spans, users, proc="/proc", owner=None):
    """[(pid, in another user namespace, the UID that owns that namespace or None)] of each process that holds a UID of
    `spans` ([(first, last)]): one whose real, effective, saved or file UID is such a UID and no user's of this machine
    (`users`), or one in another user namespace than this process's whose uid_map maps such a UID (any but 0). A
    `uid_map` cannot change once written, so a namespace that an agent made keeps the UIDs that its old range gave it.
    None when /proc cannot be read whole (a process that is not root cannot read another user's namespace): then each
    range counts as held. owner(path of a process's ns/user): its owner's UID (subid_ns_owner). Uses only `os`
    (_SUBID_REPAIR_PY)."""
    owner = owner or subid_ns_owner
    if proc == "/proc" and os.geteuid() != 0:
        return None

    def inside(first, last):
        return any(first <= b and a <= last for a, b in spans)
    try:
        here = os.readlink(os.path.join(proc, "self", "ns", "user"))
        pids = sorted((p for p in os.listdir(proc) if p.isdigit()), key=int)
    except OSError:
        return None
    found = []
    for pid in pids:
        base = os.path.join(proc, pid)
        try:
            with open(os.path.join(base, "status"), encoding="ascii", errors="replace") as f:
                ids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
            held = any(int(u) not in users and inside(int(u), int(u)) for u in ids)
            foreign = os.readlink(os.path.join(base, "ns", "user")) != here
            if foreign:
                with open(os.path.join(base, "uid_map"), encoding="ascii", errors="replace") as f:
                    for line in f:
                        part = line.split()
                        if len(part) == 3 and int(part[2]) > 0 and \
                                inside(max(1, int(part[1])), int(part[1]) + int(part[2]) - 1):
                            held = True
        except (OSError, ValueError):
            continue                    # a process that ended while it was read
        if held:
            found.append((int(pid), foreign, owner(os.path.join(base, "ns", "user")) if foreign else None))
    return found


def subid_run(argv):
    """(exit code, output) of one root command of the sub-id repair, which ends within 60 seconds; (None, "") when it
    did not run or end. Uses only `subprocess` (_SUBID_REPAIR_PY)."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    return done.returncode, done.stdout.decode("utf-8", "replace")


def subid_table_add(spans, run, nft="/usr/sbin/nft", gate="fleet-egress.service"):
    """hubsetup.py's load of the egress table before /etc/subuid changes (subid_move's `load`), as root and under the
    rules step's own lock (EGRESS_LOCK), so no step loads the table in between: each span of `spans` ([(first,
    last)]: an agent's old and new sub-uids) goes into the set @subagents, as the parts that no element there holds
    yet (an interval set takes no element that overlaps one of its own), UID 0 never. True when the set then holds
    each span, or when there is no table and the gate does not run (`gate`): no table to load. False else: then no
    file changes. run(argv): (exit code, output), subid_run. Uses only `json` (_SUBID_REPAIR_PY)."""
    def number(value):
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        return int(value) if isinstance(value, str) and value.isdigit() else None

    def elements():
        code, out = run([nft, "-j", "list", "set", "inet", "founderizer_egress", "subagents"])
        if code != 0:
            return None
        try:
            items = json.loads(out).get("nftables", [])
        except (ValueError, AttributeError):
            return []
        have = []
        for item in items if isinstance(items, list) else ():
            for elem in ((item.get("set") or {}).get("elem") or []) if isinstance(item, dict) else ():
                if isinstance(elem, dict) and isinstance(elem.get("elem"), dict):
                    elem = elem["elem"].get("val")      # an element with a comment or a timeout
                pair = elem.get("range") if isinstance(elem, dict) else [elem, elem]
                if isinstance(pair, list) and len(pair) == 2 and None not in (number(pair[0]), number(pair[1])):
                    have.append((number(pair[0]), number(pair[1])))
        return have

    def left(want, have):
        for a, b in have:
            want = [part for x, y in want for part in ((x, min(y, a - 1)), (max(x, b + 1), y)) if part[0] <= part[1]]
        return want
    merged = []
    for first, last in sorted((max(1, a), b) for a, b in spans):
        if first > last:
            continue
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    have = elements()
    if have is None:
        code = run(["systemctl", "is-active", "--quiet", gate])[0]
        return code is not None and code != 0
    missing = left(merged, have)
    if missing:
        run([nft, "add", "element", "inet", "founderizer_egress", "subagents",
             "{ " + ", ".join(f"{a}-{b}" if b > a else str(a) for a, b in missing) + " }"])
        have = elements()
    return have is not None and not left(merged, have)


def subid_end(users, spans, ids, proc="/proc", run=None, kill=None, owner=None, linger="/var/lib/systemd/linger"):
    """End the processes of the agent users that lost sub-uids at a move (`users`, {name: UID}), once the table holds
    their old and new ranges (`spans`, [(first, last)]) and /etc/subuid has the new ones: a user namespace that such a
    user made keeps the map that it has, so its processes would keep UIDs that the user no longer owns (the table keeps
    them in @subagents until the next boot: egress_subids_retired). `loginctl terminate-user` and `pkill -KILL -u` end
    the user's own processes, and SIGKILL each process in a user namespace that maps a UID of those ranges and that
    the user, or a UID of the ranges, owns, or whose owner the kernel cannot name (subid_scan). Then the user manager of
    each such user that lingers (`linger`, systemd's record) starts again (`loginctl enable-linger`, `systemctl
    --no-block start user@<UID>.service`: at boot the rules unit runs before systemd-user-sessions.service, which
    user@.service waits for, so a start that waited would wait out subid_run's 60 seconds), so the agent's own services
    run again at once: a new namespace of it can map only its new range, which the table holds. Root on a real
    machine only: elsewhere `run` (argv: (exit code, output), subid_run) and `kill` are a test's. (the pids that got
    SIGKILL, the users whose manager started again). Uses only `os`, `signal` and `subprocess` (_SUBID_REPAIR_PY)."""
    if run is None:
        if proc != "/proc" or os.geteuid() != 0:
            return [], []
        run = subid_run
    kill = kill or os.kill
    for name in sorted(users):
        for argv in (["loginctl", "terminate-user", name], ["pkill", "-KILL", "-u", name]):
            run(argv)
    made = set(users.values())
    ended = []
    for pid, foreign, by in subid_scan(spans, ids, proc=proc, owner=owner) or ():
        if foreign and (by is None or by in made or any(a <= by <= b for a, b in spans)):
            try:
                kill(pid, signal.SIGKILL)
                ended.append(pid)
            except OSError:
                pass
    again = []
    for name in sorted(users):
        if os.path.exists(os.path.join(linger, name)):
            run(["loginctl", "enable-linger", name])
            run(["systemctl", "--no-block", "start", f"user@{users[name]}.service"])
            again.append(name)
    return ended, again


def subid_move(files, pick, numbers, record, add=True, boot=None, load=None, made=()):
    """The repair of /etc/subuid and /etc/subgid (`files`, [(path, the IDs of this machine)], /etc/subuid first) under
    shadow-utils' lock of each one (subid_shadow_lock): each file read whole, subid_repaired with the agents that
    `pick(lines)` names in it (a new sub-uid range, and the kept line of a user that useradd made in this run,
    `made`, never one that root's record `record` holds for another agent), and each file put in place whole
    (subid_write). Before a file changes, the sub-uids that leave an agent and those that it gets go into the record
    with this boot's id (`boot`), written and synced, and load(spans) loads the egress table with them (each one in
    @subagents): so no `newuidmap` of a new range runs before the table holds it, and an old range stays there until
    the next boot. A load that says no writes no file, and raises OSError. Gives (the files that changed, {agent:
    [(first, last)]} of the sub-uids that left it, {agent: [(first, last)]} of those that it got, the agents whose
    sub-ids moved in either file), or None when a lock is another process's: then nothing is written. A file that
    cannot be read raises (OSError), and nothing is written. Uses only `os`, `re` and `time` (_SUBID_REPAIR_PY)."""
    locks = []
    try:
        for path, _ids in files:
            if path and os.path.exists(path):
                lock = subid_shadow_lock(path)
                if lock is None:
                    return None
                locks.append(lock)
        kept, held = subid_held(subid_lines(record) or [], boot)
        plans, retired, added, moved = [], {}, {}, set()
        for index, (path, ids) in enumerate(files):
            lines = subid_lines(path) if path else None
            if lines is None:
                continue
            agents = pick(lines)
            new = subid_repaired(lines, agents, ids, numbers, add=add, held=held if index == 0 else (),
                                 made=made)
            if new == lines:
                continue
            plans.append((path, new))
            for user in agents:
                before, after = subid_ranges(lines, user, numbers), subid_ranges(new, user, numbers)
                if before != after:
                    moved.add(user)
                    if index == 0:
                        for found, spans in ((retired, [s for s in before if s not in after]),
                                             (added, [s for s in after if s not in before])):
                            if spans:
                                found[user] = spans
        if retired or added:
            more = [f"{user}:{a}:{b - a + 1}" + (f":{boot}" if boot else "")
                    for found in (retired, added) for user in sorted(found) for a, b in found[user]]
            subid_write(record, kept + [line for line in more if line not in kept])
            spans = sorted(span for found in (retired, added) for listed in found.values() for span in listed)
            if load is not None and not load(spans):
                raise OSError("the egress table did not take the moved sub-uids, so /etc/subuid stays as it is")
        for path, new in plans:
            subid_write(path, new)
        return [path for path, _ in plans], retired, added, moved
    finally:
        for lock in locks:
            try:
                os.unlink(lock)
            except FileNotFoundError:
                pass


def subid_files_repaired(user, group, subuid="/etc/subuid", subgid="/etc/subgid", passwd="/etc/passwd",
                         groups="/etc/group", lock="/etc/.fleet-subid.lock", check=False,
                         record="/etc/.fleet-subid-retired", proc="/proc",
                         table_lock="/run/founderizer-egress-rules.lock", linger="/var/lib/systemd/linger",
                         run=None, kill=None, owner=None, load=None, made=False):
    """hubsetup.py's step for one agent user (`user`, of the agents' group `group`): subid_repaired on /etc/subuid and
    /etc/subgid, for that user, each `fleet-*` member of the group and each `fleet-*` user that has a line there (by
    name or by number), through subid_move, under the egress rules step's lock (`table_lock`), the fleet's and
    shadow-utils' own: the files read whole, and before they change, the sub-uids that leave or join an agent in
    root's record (`record`) and in the egress table's @subagents (subid_table_add, or `load`). Then the processes of
    each agent that lost sub-uids end, and its user manager starts again (subid_end). An agent that gets its first
    range, or whose sub-gids alone move, keeps its processes. made: useradd made `user` in this run, so its lines are
    useradd's pick, which moves as a new range would (subid_repaired); it has no process yet, so none ends, and the
    span that leaves it stays in the record until the next boot as any other. The files that changed, or with check,
    that would change (nothing is written then). Raises OSError when a file cannot be read, a lock is another
    process's or the table does not take the ranges. Its own source runs on a machine as root
    (hubsetup._SUBID_REPAIR_PY), so it uses only `fcntl`, `json`, `os`, `re`, `signal`, `subprocess`, `sys` and
    `time`."""
    def rows(path):
        try:
            with open(path, encoding="utf-8", errors="surrogateescape") as f:
                return [line.split(":") for line in f.read().splitlines()]
        except OSError:
            return []
    people, kinds = rows(passwd), rows(groups)
    members = {m for p in kinds if len(p) >= 4 and p[0] == group for m in p[3].split(",") if m.startswith("fleet-")}
    numbers = {p[2]: p[0] for p in people if len(p) > 3 and p[2].isdigit() and
               (p[0] == user or p[0] in members or p[0].startswith("fleet-"))}
    uids = {0} | {int(p[2]) for p in people if len(p) > 3 and p[2].isdigit()}
    gids = {0} | {int(p[2]) for p in kinds if len(p) > 2 and p[2].isdigit()} | \
        {int(p[3]) for p in people if len(p) > 3 and p[3].isdigit()}

    def pick(lines):
        owners = set()
        for line in lines:
            raw = line.split(":")[0]
            key = str(int(raw)) if re.fullmatch(r"[0-9]+", raw) else raw
            owners.add(numbers.get(raw, numbers.get(key, raw)))
        return {user} | members | {o for o in owners if o.startswith("fleet-")}
    files = [(path, ids) for path, ids in ((subuid, uids), (subgid, gids))
             if path and os.path.exists(path) and (check or os.access(path, os.W_OK))]
    if check:
        would = []
        for path, ids in files:
            lines = subid_lines(path) or []
            if subid_repaired(lines, pick(lines), ids, numbers) != lines:
                would.append(path)
        return would
    if run is None and proc == "/proc" and os.geteuid() == 0:
        run = subid_run
    if load is None and run is not None:
        def load(spans):
            return subid_table_add(spans, run)
    held = []
    try:
        for path in (table_lock, lock):     # the order of the rules step's own: its lock, then the fleet's
            if path:
                held.append(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
                fcntl.flock(held[-1], fcntl.LOCK_EX)
        done = subid_move(files, pick, numbers, record, boot=subid_boot(proc), load=load, made={user} if made else ())
        if done is None:
            raise OSError("another program holds the lock of /etc/subuid or /etc/subgid")
    finally:
        for fd in held:
            os.close(fd)
    changed, retired, added, _moved = done
    ended = {name: uid for uid, name in ((int(k), v) for k, v in numbers.items())
             if name in retired and not (made and name == user)}
    if ended:
        subid_end(ended, [span for name in ended for span in retired[name] + added.get(name, [])], uids, proc=proc,
                  run=run, kill=kill, owner=owner, linger=linger)
    return changed


def egress_subids_retired(record=None, prune=False, proc=None):
    """[(first, last)] of root's record of the sub-uids that left or joined an agent user at a move
    (EGRESS_SUBID_RETIRED, lines `<user>:<first>:<count>:<boot id>`, subid_held): a user namespace that the agent made
    keeps the map that it has, and a namespace that a file descriptor or a mount holds has no process that /proc shows,
    so the table keeps each range in @subagents (egress_elements) until the next boot, and no such namespace's packet
    goes out with no rule. A line of an earlier boot is left out; prune (root's step, under EGRESS_SUBID_LOCK): it also
    leaves the file. A record that cannot be read raises (OSError): the table step then keeps the table that the
    kernel has."""
    record = record or EGRESS_SUBID_RETIRED
    lines = subid_lines(record) or []
    kept, held = subid_held(lines, subid_boot(proc or EGRESS_PROC))
    if prune and kept != lines:
        subid_write(record, kept)
        log(f"egress: the sub-uids {', '.join(l for l in lines if l not in kept)} are of an earlier boot: they leave "
            f"sub_out")
    return [(first, last) for _user, first, last in held]


def egress_subids_heal(agents, subuid=None, subgid=None, lock=None, record=None, proc=None, run=None, kill=None,
                       owner=None, load=None, linger=None):
    """Root's step before the table (egress_rules_once). First each line of root's record of moved sub-uids that an
    earlier boot wrote leaves it (egress_subids_retired). Then, when the sub-uids of an agent user hold a UID of this
    machine or another agent's sub-uids (_egress_subid_facts), each such agent that has a line gets a range of its own
    in /etc/subuid and /etc/subgid (subid_move: each file read whole, under the fleet's lock and shadow-utils' own), so
    the table holds its sub-uids and no host daemon's UID, and the agent goes back into @agents. Its old range and its
    new one go into the record, and load(spans) loads the table with both, before the files change (a load that says
    no changes no file); the table keeps both in @subagents until the next boot. Then the processes of each agent that
    lost sub-uids end, and those of each user namespace that it made, and its user manager starts again when it
    lingers (subid_end). A user of this machine that is no agent and whose UID is in a range that left stays in
    sub_out until the next boot, as the record keeps that range there, and the step's log line names it. The files
    that changed, or [] when this process cannot take the lock, read a file, load the table or write a file (no root):
    the table then holds the ranges as they are, whole, fail-closed."""
    record = record or EGRESS_SUBID_RETIRED
    proc = proc or EGRESS_PROC
    people = pwd.getpwall()
    uids = {0} | {p.pw_uid for p in people}
    gids = {0} | {g.gr_gid for g in grp.getgrall()} | {p.pw_gid for p in people}
    try:
        held = os.open(lock or EGRESS_SUBID_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return []
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        try:
            egress_subids_retired(record, prune=True, proc=proc)
            _intervals, issues, overlapped = _egress_subid_facts(agents, path=subuid)
        except OSError:
            return []
        if not issues:
            return []
        names = {}
        for uid in overlapped:
            with contextlib.suppress(KeyError):
                names[str(uid)] = pwd.getpwuid(uid).pw_name
        try:
            done = subid_move([(subuid or EGRESS_SUBUID, uids), (subgid or EGRESS_SUBGID, gids)],
                              lambda lines: set(names.values()), names, record, add=False, boot=subid_boot(proc),
                              load=load)
        except OSError as e:
            log(f"egress: the sub-uids of {', '.join(sorted(names.values()))} stay as they are until the next step "
                f"({e.__class__.__name__}: {e})")
            return []
    finally:
        os.close(held)
    if done is None:
        log("egress: another program holds the lock of /etc/subuid or /etc/subgid: the sub-uids stay as they are "
            "until the next step")
        return []
    changed, retired, added, moved = done
    ended = {name: int(uid) for uid, name in names.items() if name in retired}
    said = ""
    if ended:
        killed, again = subid_end(ended, [span for name in ended for span in retired[name] + added.get(name, [])],
                                  uids, proc=proc, run=run, kill=kill, owner=owner, linger=linger or EGRESS_LINGER)
        said = (f"; the processes of {', '.join(sorted(ended))} ended"
                + (f", with {len(killed)} in their user namespaces" if killed else "")
                + (f", and the user manager of {', '.join(again)} started again" if again else ""))
    stuck = sorted({(p.pw_uid, p.pw_name) for p in people if p.pw_uid not in agents and p.pw_uid > 0 and
                    any(a <= p.pw_uid <= b for spans in retired.values() for a, b in spans)})
    if stuck:   # the record keeps each old range in @subagents (sub_out) until the next boot, their UIDs with it
        said += (f"; {', '.join(f'{name} ({uid})' for uid, name in stuck)}, no agent but a user of this machine in a "
                 f"range that left, can open no new connection until the next boot: a user namespace that a file "
                 f"descriptor or a mount holds can still map that range")
    if moved:
        log(f"egress: the sub-uids of {', '.join(sorted(moved))} held a UID of this machine or overlapped another "
            f"sub-uid range: each one has a range of its own now ({', '.join(changed)}){said}")
    return changed


def _egress_subid_facts(agents, path=None, users=None, retired=()):
    """(intervals, issues, overlapped_agent_uids) of the agent users' /etc/subuid ranges, read whole, fail-closed:
    each agent's range goes whole into @subagents (sub_out), root's UID 0 alone left out, so a range that holds the
    UID of a host daemon holds that daemon too, and no `newuidmap` of the agent maps into a UID that the table lets
    out. An agent whose range overlaps a local /etc/passwd UID or another agent's range moves out of @agents and into
    @subagents too. Root's step repairs such ranges first (egress_subids_heal), so this holds only while it cannot.
    retired: [(first, last)] of root's record of moved ranges (egress_subids_retired), which go into @subagents too.
    A file that cannot be read raises (OSError): never an empty set in its place."""
    lines = subid_lines(path or EGRESS_SUBUID) or []
    agent_set = set(agents)
    owner_to_uid = {str(uid): uid for uid in agents}
    for uid in agents:
        try:
            owner_to_uid[pwd.getpwuid(uid).pw_name] = uid
        except KeyError:
            pass
    users = ({p.pw_uid for p in pwd.getpwall()} if users is None else set(users)) | {0}
    spans, seen_ranges, other_ranges, issues, overlapped_agents = [], [], [], [], set()
    for first, last in retired:
        if max(1, first) <= last:
            spans.append([max(1, first), last])
    parsed = []
    for line in lines:
        found = re.fullmatch(r"([^:\s]+):([0-9]{1,10}):([0-9]{1,10})", line.strip())
        if not found:
            continue
        raw_owner = found.group(1)
        first, count = int(found.group(2)), int(found.group(3))
        if count < 1:
            continue
        raw_first, last = min(first, 0xFFFFFFFE), min(first + count - 1, 0xFFFFFFFE)
        owner_uid = owner_to_uid.get(raw_owner)
        if owner_uid is None and re.fullmatch(r"[0-9]+", raw_owner):
            uid_num = int(raw_owner)
            if uid_num in agent_set:
                owner_uid = uid_num
        if owner_uid is None:
            other_ranges.append((raw_owner, raw_first, last))
        else:
            parsed.append((owner_uid, raw_owner, raw_first, last))
    for owner_uid, raw_owner, raw_first, last in parsed:
        inside = sorted(u for u in users if raw_first <= u <= last)
        if inside:
            joined = ", ".join(map(str, inside))
            issues.append(f"EgressSubuidOverlap: the sub-uids {raw_first}-{last} of {raw_owner} hold the UID of a user "
                          f"of this machine ({joined}), holding {raw_owner} ({owner_uid}) in sub_out fail-closed")
            overlapped_agents.add(owner_uid)
            for u in inside:
                if u in agent_set:
                    overlapped_agents.add(u)
        for prev_uid, prev_owner, prev_first, prev_last in seen_ranges:
            if prev_uid != owner_uid and raw_first <= prev_last and prev_first <= last:
                issues.append(f"EgressSubuidOverlap: the sub-uids {raw_first}-{last} of {raw_owner} overlap "
                              f"{prev_first}-{prev_last} of {prev_owner}, holding {raw_owner} ({owner_uid}) and "
                              f"{prev_owner} ({prev_uid}) in sub_out fail-closed")
                overlapped_agents.add(owner_uid)
                overlapped_agents.add(prev_uid)
        for other_owner, o_first, o_last in other_ranges:
            if raw_first <= o_last and o_first <= last:
                issues.append(f"EgressSubuidOverlap: the sub-uids {raw_first}-{last} of {raw_owner} overlap "
                              f"{o_first}-{o_last} of {other_owner}, holding {raw_owner} ({owner_uid}) in sub_out "
                              f"fail-closed")
                overlapped_agents.add(owner_uid)
        seen_ranges.append((owner_uid, raw_owner, raw_first, last))
        if max(1, raw_first) <= last:
            spans.append([max(1, raw_first), last])
    for held_uid in sorted(overlapped_agents):
        if held_uid >= 1:
            spans.append([held_uid, held_uid])
    merged = []
    for first, last in sorted(spans):
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    intervals = [f"{first}-{last}" if last > first else str(first) for first, last in merged]
    return intervals, issues, overlapped_agents


def egress_subids(agents, path=None, users=None, held=None, strict=False, retired=()):
    """The sub-uid ranges of the agent users in /etc/subuid (a line `<user or UID>:<first>:<count>`), as nft
    intervals: each range whole (_egress_subid_facts), and the moved ranges that root's record holds until the next
    boot (`retired`). An agent UID whose range overlaps a host UID or another agent's range is placed into `subagents`
    (`sub_out` fail-closed) and recorded in `held`, and raises EgressSubuidOverlap when `strict` is True. A file that
    cannot be read is a fault in `held` too, with no intervals."""
    try:
        intervals, issues, _overlapped = _egress_subid_facts(agents, path=path, users=users, retired=retired)
    except OSError as e:
        intervals, issues = [], [f"EgressSubuidUnread: {path or EGRESS_SUBUID} could not be read "
                                 f"({e.__class__.__name__}), so the table keeps the sub-uids that it has"]
    if held is not None:
        held.extend(issues)
    if strict and issues:
        raise EgressSubuidOverlap("; ".join(issues))
    return intervals


def egress_elements(conf, agents=None):
    """{set: [elements as nft text]} of the table's sets, from the machine as it is now."""
    never = (conf["user"], conf["service_user"], conf["swap_user"])
    agents = egress_agents(conf["group"], never) if agents is None else agents
    swap = egress_uid_of(conf["swap_user"])
    # each range whole, and each moved range that a namespace may still map (egress_subids_retired): a file that
    # cannot be read raises, and the table step keeps the table that the kernel has
    subagents, _issues, overlapped_agents = _egress_subid_facts(agents, retired=egress_subids_retired())
    active_agents = [u for u in agents if u not in overlapped_agents]
    out = {"agents": [str(u) for u in active_agents], "relays": [str(swap)] if swap is not None else [],
           "marks": [f"{u} : {u}" for u in active_agents if u <= EGRESS_CALLER_MOST],
           "subagents": subagents, "direct4": [], "direct6": []}
    kept, free = egress_kept_reading()          # root's ports.json, read once for both
    browser = egress_browser_ports(active_agents, kept=False if kept is None else kept, free=free)
    # each port of a pair, and only those: no other local service meets the guard, and no pair is on a kept port
    out.update(browser, guarded=sorted({pair.split(" . ")[1] for pairs in browser.values() for pair in pairs}, key=int))
    if conf.get("hub"):
        kind = "direct6" if ":" in conf["hub"] else "direct4"
        out[kind] = [f"{conf['hub']} . {port}" for port in conf["hub_ports"]]
    return out


def egress_load_text(rules, elements):
    """One nft transaction: the whole table, then the elements of its sets. nft applies a file in one atomic step, so
    no packet sees half of it (the proposal's F52)."""
    text = rules
    for name, items in elements.items():
        if items:
            text += f"add element inet founderizer_egress {name} {{ {', '.join(items)} }}\n"
    return text


def egress_loaded(run):
    """The version of the table that the kernel has now, or None: its comment, a line of its own in nft's text. Not from
    nft's JSON, which names no table's comment in nft 1.0.2 and 1.0.6 (Ubuntu 22.04 and Debian 12). A text that nft
    gave with an error is no version: it can be a part of the table."""
    code, out, _ = run(f"{EGRESS_NFT} list table inet founderizer_egress 2>/dev/null")
    found = re.search(r'^\tcomment "founderizer-egress ([0-9]{1,6})"$', out or "", re.M) if code == 0 else None
    return int(found.group(1)) if found else None


def egress_look():
    """The shell that looks whether the gate's table is gone; its exit code is for egress_left. 0 only when nft gave its
    list of the tables and the list does not name this one, 9 when it does, else the code of the nft that failed.
    egress_loaded cannot say this: its None is also an nft that gave no answer, and a table with another comment. Only
    nft and the shell itself, so no other missing program counts as gone; no single quote, for egress_unload."""
    return (f't=$({EGRESS_NFT} list tables 2>/dev/null) && case "\n$t\n" in '
            f'*"\ntable inet founderizer_egress"[[:space:]]*) (exit 9);; esac')


def egress_left(code, what="the table"):
    """Why the table does not count as gone, from the exit code of egress_look, or "" when it is gone. While it can be
    in the kernel, root's files, the setting and the gate stay: the table sends each agent to the gate."""
    return "" if code == 0 else f"{what} did not go" if code == 9 else \
        f"it is not known whether {what} went (no list of the tables came from nft)"


# POSIX ACLs as the kernel keeps them (system.posix_acl_access and system.posix_acl_default): a version word, then
# entries of a tag, a permission and an ID, in order of tag and ID. No program of the acl package is needed.
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER = 1, 2, 4, 8, 16, 32
ACL_NO_ID = 0xFFFFFFFF


def acl_read(path, default=False):
    """[(tag, perm, id)] of a file's ACL, or None when it has none."""
    try:
        raw = os.getxattr(path, "system.posix_acl_default" if default else "system.posix_acl_access",
                          follow_symlinks=False)
    except OSError:
        return None
    if len(raw) < 4 or struct.unpack_from("<I", raw)[0] != 2 or (len(raw) - 4) % 8:
        return None
    return [struct.unpack_from("<HHI", raw, i) for i in range(4, len(raw), 8)]


def acl_bytes(entries):
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in sorted(entries))


def acl_with(entries, gid, perm, tag=ACL_GROUP):
    """The entries with the named group's (or with tag ACL_USER the named user's) entry set to `perm`, and a mask
    that keeps each other entry's effect: the union of the group class, as setfacl -m makes it."""
    out = [e for e in entries if not (e[0] == tag and e[2] == gid) and e[0] != ACL_MASK]
    out.append((tag, perm, gid))
    mask = 0
    for t, p, _ in out:
        if t in (ACL_GROUP_OBJ, ACL_GROUP, ACL_USER):
            mask |= p
    out.append((ACL_MASK, mask, ACL_NO_ID))
    return out


def acl_close(path, gid, perm, default=False, tag=ACL_GROUP):
    """One entry of the agents' group on a file or a folder, so that the kernel refuses them what `perm` leaves out:
    no write on a socket is no connection to it (unix(7)), no search on a folder is no path through it, and a named
    group's entry decides before the entry of others (acl(5)). True when it changed the file. A socket that others
    and the group cannot write needs none. The default ACL of a folder gives each new file of it the entry: each other
    entry is rwx there, so that the mode of a new file decides as it did before (an entry narrower than rwx would take
    a right from every user: proved on 17 November 2026, when a default of r-x shut each user out of resolved's new
    socket)."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return False
    if default:
        if not stat.S_ISDIR(info.st_mode):
            return False
        have = acl_read(path, default=True)
        want = acl_with(have or [(ACL_USER_OBJ, 7, ACL_NO_ID), (ACL_GROUP_OBJ, 7, ACL_NO_ID), (ACL_OTHER, 7, ACL_NO_ID)],
                        gid, perm)
        if have is not None and sorted(have) == sorted(want):
            return False
        os.setxattr(path, "system.posix_acl_default", acl_bytes(want), follow_symlinks=False)
        return True
    if stat.S_ISSOCK(info.st_mode) and not info.st_mode & 0o022 and tag == ACL_GROUP:
        return False
    have = acl_read(path)
    base = have or [(ACL_USER_OBJ, (info.st_mode >> 6) & 7, ACL_NO_ID),
                    (ACL_GROUP_OBJ, (info.st_mode >> 3) & 7, ACL_NO_ID), (ACL_OTHER, info.st_mode & 7, ACL_NO_ID)]
    want = acl_with(base, gid, perm, tag)
    if have is not None and sorted(have) == sorted(want):
        return False
    os.setxattr(path, "system.posix_acl_access", acl_bytes(want), follow_symlinks=False)
    return True


def acl_open(path, gid, default=False, tag=ACL_GROUP):
    """The agents' group's entry out again (configure --egress off). True when it changed the file. With no named
    entry left, the ACL goes, and the group bits of the mode are the group's own again."""
    have = acl_read(path, default=default)
    if have is None or not any(t == tag and i == gid for t, _, i in have):
        return False
    name = "system.posix_acl_default" if default else "system.posix_acl_access"
    rest = [e for e in have if not (e[0] == tag and e[2] == gid) and e[0] != ACL_MASK]
    if any(t in (ACL_USER, ACL_GROUP) for t, _, _ in rest):
        mask = 0
        for t, p, _ in rest:
            if t in (ACL_GROUP_OBJ, ACL_GROUP, ACL_USER):
                mask |= p
        os.setxattr(path, name, acl_bytes(rest + [(ACL_MASK, mask, ACL_NO_ID)]), follow_symlinks=False)
        return True
    os.removexattr(path, name, follow_symlinks=False)
    group = next((p for t, p, _ in rest if t == ACL_GROUP_OBJ), None)
    if not default and group is not None:
        os.chmod(path, (stat.S_IMODE(os.lstat(path).st_mode) & ~0o070) | (group << 3))
    return True


def egress_close(conf, which=None):
    """The closures of A1 and A2 for each service (or one): (what changed, what could not be closed), as texts. Root
    runs this at the root step, at each run of the rules' unit, and in each drop-in at a start of the service, before
    it opens its socket. A file system that keeps no ACL (a tmpfs of a kernel with no POSIX ACLs) cannot hold a
    closure: that is said, and nothing else of the gate stops for it."""
    try:
        gid = grp.getgrnam(conf["group"]).gr_gid
    except KeyError:
        return [], []
    groups = {gid}
    with contextlib.suppress(KeyError):
        groups.add(grp.getgrnam("fleet-browsers").gr_gid)
    done, failed = [], []
    for name, parts in EGRESS_CLOSED.items():
        if which and name != which:
            continue
        steps = ([(parts["default"], 4, True, "each new socket of")] if parts.get("default") else []) + \
            ([(parts["folder"], 0, False, "")] if parts.get("folder") else []) + \
            [(sock, 4, False, "") for sock in parts["sockets"]]
        for path, perm, default, words in steps:
            try:
                changed = [acl_close(path, group, perm, default=default) for group in groups]
                if any(changed):
                    done.append(f"{name}: {words + ' ' if words else ''}{path} refuses the agents")
            except OSError as e:
                failed.append(f"{name}: {path} ({e.strerror or type(e).__name__})")
    if failed:
        log(f"egress: no closure on {', '.join(failed)}: an agent there can still ask that service")
    return done, failed


def egress_open(conf):
    """The closures out again (configure --egress off)."""
    try:
        gid = grp.getgrnam(conf["group"]).gr_gid
    except KeyError:
        return
    groups = {gid}
    with contextlib.suppress(KeyError):
        groups.add(grp.getgrnam("fleet-browsers").gr_gid)
    for parts in EGRESS_CLOSED.values():
        for path, default in ([(parts["default"], True)] if parts.get("default") else []) + \
                [(p, False) for p in ([parts["folder"]] if parts.get("folder") else []) + list(parts["sockets"])]:
            try:
                for group in groups:
                    acl_open(path, group, default=default)
            except OSError:
                continue
    never = (conf["user"], conf["service_user"], conf["swap_user"])
    for sock in EGRESS_DAEMONS:
        for uid in egress_agents(conf["group"], never):
            try:
                acl_open(sock, uid, tag=ACL_USER)
            except OSError:
                continue


def egress_dbus(conf, agents):
    """The D-Bus policy of the closure of systemd-resolved: no agent user asks it for a name over D-Bus. The group's
    policy takes a supplementary group (proved with dbus-daemon 1.14 on 17 November 2026); one policy for each agent
    user too, for a bus that reads only a user's own group."""
    users = []
    for uid in agents:
        try:
            users.append(pwd.getpwuid(uid).pw_name)
        except KeyError:
            continue
    deny = '<deny send_destination="org.freedesktop.resolve1"/>'
    lines = [f'  <policy group="{conf["group"]}">{deny}</policy>'] + \
        [f'  <policy user="{u}">{deny}</policy>' for u in sorted(users) if GROUP_NAME.fullmatch(u)]
    return ('<?xml version="1.0"?>\n<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"\n'
            ' "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
            "<!-- Founderizer's outgoing gate: no agent user asks systemd-resolved for a name over D-Bus. Root's:\n"
            "     vault.py egress-rules writes it. -->\n<busconfig>\n" + "\n".join(lines) + "\n</busconfig>\n")


def egress_inputs():
    """One hash of the files that the table's sets come from."""
    digest = hashlib.sha256()
    for path in ("/etc/passwd", "/etc/group", EGRESS_SUBUID, EGRESS_BROWSER, EGRESS_KEPT_CONF):
        try:
            with open(path, "rb") as f:
                digest.update(f.read(1 << 22))
        except OSError:
            digest.update(b"-")
        digest.update(b"\0")
    return digest.hexdigest()


def egress_table_step(conf, run, agents):
    """The table, inside EGRESS_LOCK: the whole table with its sets, in one nft transaction, whenever root's rules file
    is there, also while the gate does not run (the proposal's section 5.4); no table with no rules file (before the
    root step's gate serves, and after `--egress off`). The whole table each time: no refresh of a set depends on how
    a version of nft takes a flush and an add of an interval in one transaction. Root's file EGRESS_LOADED names the
    version that the kernel has: written after a load, removed with the table; and EGRESS_FEATURES the words of what
    the loaded text holds (egress_features), written after each load, empty for a text with none of them, and removed
    with the table and before a load whose words differ from the file's (or whose file cannot be read), so that a
    reader knows the rule by the text that the kernel has, not by the program's version, tells a no (a file without the
    word) from a gate that cannot say yet (no file), and never reads an old yes after a load or a write that failed.
    Between the load and that word, the kernel's setting that the callers' marks need (egress_caller_accept). On a
    clash (egress_caller_clash, at each run): the word goes, the table comes with no number, the setting goes back."""
    try:
        with open(EGRESS_RULES, encoding="utf-8") as f:
            rules = f.read()
    except FileNotFoundError:
        rules = None
    if rules is None:
        run(f"{EGRESS_NFT} delete table inet founderizer_egress >/dev/null 2>&1 || true")
        left = egress_left(run(egress_look())[0])
        if left:
            return {"ok": False, "reason": left}
        for path in (EGRESS_LOADED, EGRESS_FEATURES, EGRESS_CALLER_WHY):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        run(egress_caller_back())
        return {"ok": True, "table": "none"}
    try:
        elements = egress_elements(conf, agents)
    except OSError as e:
        # /etc/subuid, or root's record of retired sub-uids, could not be read whole: the kernel keeps the table that it
        # has, and never gets one whose @subagents misses a range
        return {"ok": False, "reason": f"the sub-uids could not be read ({e.__class__.__name__}): the table stays as "
                                       f"it is"}
    # A file of words that the text to load does not hold goes before the load: a load or a write that fails after it
    # then leaves no file (the gate cannot say), never the yes of a table that the kernel may no longer have. The same
    # words keep the file, so a reload every 5 minutes leaves no gap.
    words, clash = egress_features(rules), "the rules file is of before the marks"
    if EGRESS_CALLER_WORD not in words:
        elements.pop("marks")               # a rules file of before the marks has no such map: nft would refuse it all
    else:
        clash = egress_caller_clash(run)
        if clash:
            words.remove(EGRESS_CALLER_WORD)
            elements["marks"] = []
    try:
        with open(EGRESS_FEATURES, encoding="utf-8") as f:
            stale = f.read(4096).split() != words
    except FileNotFoundError:
        stale = False
    except (OSError, ValueError):
        stale = True
    if stale:
        try:
            os.unlink(EGRESS_FEATURES)
        except OSError:
            pass
    code, out, err = run(f"{EGRESS_NFT} -f - <<'FOUNDERIZER_EGRESS'\n"
                         f"{egress_load_text(rules, elements)}FOUNDERIZER_EGRESS\n")
    if code != 0:
        if not egress_left(run(egress_look())[0]):      # nft applies a file whole or not at all: still no table
            for path in (EGRESS_LOADED, EGRESS_FEATURES):
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
        return {"ok": False, "reason": f"the table did not load: {(err or out).strip()[-300:]}"}
    no_marks = None if clash else egress_caller_accept()        # before the word is in the file
    if clash:
        run(egress_caller_back())
    caller = f"off: {clash or 'the kernel does not take the setting'}" if clash or no_marks else "on"
    try:
        egress_write_root(EGRESS_LOADED, f"{egress_rules_version(rules)}\n", 0o644)
        # always written at a load, without the word for a table with no guard (an explicit no); removed with the table,
        # and before a load whose words differ (above): a file that is not there says that the gate cannot say
        # (server.py gate_features)
        egress_write_root(EGRESS_FEATURES, "".join(f"{word}\n" for word in words), 0o644)
        if egress_write_root(EGRESS_CALLER_WHY, f"{caller}\n", 0o644):          # one line for each change
            log(f"egress: the callers' marks are {caller}")
    except OSError:
        pass                        # the table is there; only the gate's state misses it until the next step
    return dict({"ok": True, "table": "loaded", "caller_mark": caller},
                **({"unclosed": [no_marks]} if no_marks else {}))


def egress_features(rules):
    """The words of what a table's text holds, for EGRESS_FEATURES. `step_guard` when it drops another user's packet
    from a guarded port (EGRESS_STEP_GUARD and EGRESS_STEP_SYNACK, whole lines of the text), each once in filter_out,
    and both before the first rule there that ends a packet's way through the chain (a jump, a goto, an accept or a
    return): after the jump to agent_out, its `ct state established accept` would take a squatter's SYN-ACK first.
    `caller_mark` when agent_out sends the gate's TCP connections of both families through EGRESS_CALLER_CHAIN first."""
    lines, words = [line.strip() for line in (rules or "").split("\n")], []

    def body(chain):
        try:
            at = lines.index(f"chain {chain} {{")
            return lines[at + 1:lines.index("}", at)]
        except ValueError:
            return []
    out = body("filter_out")
    if out.count(EGRESS_STEP_GUARD) == 1 and out.count(EGRESS_STEP_SYNACK) == 1:
        ends = [i for i, line in enumerate(out) if line != EGRESS_STEP_SYNACK and
                re.search(r"(^|\s)(jump|goto|accept|return)(\s|$)", line.split("#")[0])]
        first = min(ends) if ends else len(out)
        if max(out.index(EGRESS_STEP_GUARD), out.index(EGRESS_STEP_SYNACK)) < first:
            words.append(EGRESS_GUARD_WORD)
    jumps = [(line.split(" tcp dport ")[0], line.endswith(" jump agent_mark")) for line in body("agent_out")[:2]]
    if body("agent_mark") == list(EGRESS_CALLER_CHAIN) and jumps == [("ct status dnat ip daddr 127.0.0.1", True),
                                                                     ("ct status dnat ip6 daddr ::1", True)]:
        words.append(EGRESS_CALLER_WORD)
    return words


def egress_rules(conf, run=None, write=None, agents=None, families=None, table_only=False):
    """The rules' step (root, from the safe copy): at boot and at each change of /etc/group, /etc/subuid or the
    browsers' ports (the rules' units), and after nftables.service loads or flushes the kernel's rules (its drop-in).
    The table (egress_table_step); then, unless table_only, the closures, the D-Bus policy and no agent user in a
    container group. One table step at a time (EGRESS_LOCK). A path unit's event while its step runs starts no second
    run (the start joins the one that runs), and useradd writes /etc/group and /etc/subuid one after the other: so the
    step runs again while what it read changed under it. Returns the answer of one JSON line. families: the families
    of EGRESS_FAMILIES that a socket is made of here (a test's own)."""
    run = run or root_shell
    write = write or egress_write_root
    families = families or egress_open_families
    never = (conf["user"], conf["service_user"], conf["swap_user"])
    for _ in range(5):
        before = egress_inputs()
        answer = egress_rules_once(conf, run, write, agents, families, table_only, never)
        if not answer["ok"] or egress_inputs() == before:
            break
    return answer


def egress_rules_once(conf, run, write, agents, families, table_only, never):
    """One run of the rules' step (egress_rules)."""
    lock = os.open(EGRESS_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        agents = egress_agents(conf["group"], never) if agents is None else agents
        # before the table reads the ranges; a move loads the table with the old and the new ones before a file
        # changes (the same lock holds both loads)
        egress_subids_heal(agents, load=lambda spans: egress_table_step(conf, run, agents)["ok"])
        table = egress_table_step(conf, run, agents)
    finally:
        os.close(lock)
    if not table["ok"] or table_only:
        return table
    removed = []
    for uid in agents:
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            continue
        for group in EGRESS_CONTAINER_GROUPS:
            try:
                members = grp.getgrnam(group).gr_mem
            except KeyError:
                continue
            if user in members and run(f"gpasswd -d {shlex.quote(user)} {group} >/dev/null")[0] == 0:
                removed.append(f"{user}:{group}")
    if removed:
        log(f"egress: agent users out of the container groups: {', '.join(removed)}")
    closed, unclosed = egress_close(conf)
    unclosed += table.pop("unclosed", [])
    for module in egress_open_families(tries=False):    # loaded before the step: out again, when no socket holds it
        if run(f"modprobe -r {module} >/dev/null 2>&1")[0] == 0:
            closed.append(f"the module {module} is out")
    # Then a socket of each family, here: root's unit has no list of families, and the gate's has one, so only this
    # step can find a family that is built into the kernel (the fourth review round). Only while the modprobe file
    # keeps each module from loading: without it a try would load the module that it looks for (the fifth round).
    if egress_modprobe_kept():
        for family in families():
            unclosed.append(f"the socket family {family} is open to the agents (built into this kernel, or its "
                            f"module is in use)")
    else:
        unclosed.append(f"{EGRESS_MODPROBE} is missing or changed, so the modules of the socket families of "
                        f"{', '.join(EGRESS_FAMILIES)} can load: run `vault.py configure --egress on` again")
    more_closed, more_unclosed = egress_daemons(conf, agents)
    closed += more_closed
    unclosed += more_unclosed
    egress_subids(agents, held=unclosed)
    try:
        dbus = write(EGRESS_DBUS, egress_dbus(conf, agents), 0o644)
    except OSError as e:
        dbus = False
        unclosed.append(f"dbus: {EGRESS_DBUS} ({e.strerror or type(e).__name__})")
    if dbus:
        # with no wait for its end: at a boot the bus can come after this step. dbus.service waits for sysinit.target,
        # that target for cloud-init where it runs (EGRESS_PATH_UNIT), that for the network, and that for this step
        run("systemctl --no-block reload dbus.service >/dev/null 2>&1 || true")
    reserved, words = egress_reserve()
    if words:
        unclosed.append(words)
    elif reserved == "added":
        closed.append("the step ports 9500-9599 are reserved: no connection gets one as its own port")
    return dict(table, agents=len(agents), groups_removed=removed, closed=closed, unclosed=unclosed, dbus=bool(dbus))


def egress_daemons(conf, agents=None):
    """A named user's entry with no right for each agent user on each container daemon's socket (EGRESS_DAEMONS): at
    each run of the rules' unit, and at each start of docker.socket (its drop-in)."""
    if agents is None:
        agents = egress_agents(conf["group"], (conf["user"], conf["service_user"], conf["swap_user"]))
    closed, unclosed = [], []
    for sock in EGRESS_DAEMONS:
        for uid in agents:
            try:
                if acl_close(sock, uid, 0, tag=ACL_USER):
                    closed.append(f"{sock} refuses the agent user {uid}")
            except OSError as e:
                unclosed.append(f"{sock} for {uid} ({e.strerror or type(e).__name__})")
    return closed, unclosed


EGRESS_FAMILY_SOCKETS = {"rxrpc": (33, socket.SOCK_DGRAM, socket.AF_INET), "smc": (43, socket.SOCK_STREAM, 0),
                         "rds": (21, socket.SOCK_SEQPACKET, 0), "tipc": (30, socket.SOCK_RDM, 0)}


def egress_modprobe_kept(path=None):
    """Whether the modprobe file keeps each module of EGRESS_FAMILIES from loading (an `install <module> /bin/false`
    line for each)."""
    try:
        with open(path or EGRESS_MODPROBE, encoding="utf-8") as f:
            lines = {line.strip() for line in f}
    except OSError:
        return False
    return all(f"install {module} /bin/false" in lines for module in EGRESS_FAMILIES)


def egress_open_families(path="/proc/modules", tries=True):
    """The families of EGRESS_FAMILIES that are open on this machine now: a loaded module, or (tries) a socket of it
    that this process can make, which also finds one that is built into the kernel and so in no list of modules. A
    try cannot load a module that the step keeps from loading."""
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            loaded = {line.split()[0] for line in f if line.strip()}
    except OSError:
        loaded = set()
    out = []
    for name in EGRESS_FAMILIES:
        opened = name in loaded
        if not opened and tries and sys.platform.startswith("linux"):
            try:
                socket.socket(*EGRESS_FAMILY_SOCKETS[name]).close()
                opened = True
            except OSError:
                pass
        if opened:
            out.append(name)
    return out


def egress_write_root(path, text, mode):
    """Write a root file only when its text changed: True when it did. Through a file beside it and a rename, so no
    reader sees half of it."""
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def egress_hex(ip, port, mapped=False):
    """An address and a port as /proc/net/tcp, tcp6, udp and udp6 write them: each 32-bit word of the address in
    this machine's byte order, then the port. mapped: an IPv4 address in its IPv6 form (::ffff:a.b.c.d), as a program
    with one socket for both IP versions (Java, .NET) has it in the IPv6 table."""
    raw = socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
    if mapped:
        raw = b"\0" * 10 + b"\xff\xff" + raw
    return "".join("%08X" % int.from_bytes(raw[i:i + 4], sys.byteorder) for i in range(0, len(raw), 4)) + \
        ":%04X" % port


EGRESS_WILD = {False: "00000000", True: "0" * 32}


def egress_rows(table):
    """(local, remote, state, uid) of each row of a table of the kernel's sockets."""
    try:
        with open(table, encoding="ascii") as f:
            next(f, None)
            for row in f:
                parts = row.split()
                if len(parts) > 7 and parts[7].isdigit():
                    yield parts[1], parts[2], parts[3], int(parts[7])
    except OSError:
        return


# The kernel's own lookup of one socket (NETLINK_SOCK_DIAG, inet_diag): no scan of /proc/net, which an agent could
# make as large as its open files allow with sockets that send nothing, and then each lookup of each agent would wait
# behind it (the third and fourth review rounds). The gate's unit allows AF_NETLINK; the swap proxy's has no list.
NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY = 4, 20
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_REQUEST, NLM_F_DUMP = 1, 0x300
EGRESS_LISTEN = 10              # the TCP state of a socket that listens (idiag_state)
EGRESS_PORT_ROWS = 4096         # the sockets of one UDP port that the gate reads to place one DNS question, at most

# Whether the kernel's lookup works in this process, for TCP and for UDP: egress_lookup_check sets it at each start.
# A kernel with no inet_diag handler for a protocol (a container with no module to load) answers "no such socket"
# for each one, as it does for a socket that is not there, so only a check with a socket of the process's own tells
# the two apart. False: the lookups of that protocol read /proc. True until a check says otherwise.
EGRESS_LOOKUP = {socket.IPPROTO_TCP: True, socket.IPPROTO_UDP: True}


def egress_lookup_check(tcp_to=None):
    """At a process's start: does the kernel's exact lookup find a TCP connection and a UDP socket of this process's
    own? Sets EGRESS_LOOKUP, and returns {"tcp": ..., "udp": ...}: True when the lookup finds them, False when it
    runs and does not, and None when there was nothing to look up (no connection to `tcp_to`, as while the gate starts
    at boot). None keeps that lookup on: a moment with no listener must not send a process to /proc for its whole
    life (the fifth review round). tcp_to: the listener that the connection goes to, for a user whose table lets it
    reach no listener of its own (the swap proxy's: the gate's relay port)."""
    me = os.getuid()
    EGRESS_LOOKUP[socket.IPPROTO_TCP] = EGRESS_LOOKUP[socket.IPPROTO_UDP] = True
    tcp = udp = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as own:
            if not tcp_to:
                own.bind(("127.0.0.1", 0))
                own.listen(1)
            with socket.create_connection(tcp_to or own.getsockname(), timeout=5) as client:
                tcp = egress_diag(socket.AF_INET, socket.IPPROTO_TCP, client.getsockname()[:2],
                                  client.getpeername()[:2]) == me
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as own:
            own.bind(("127.0.0.1", 0))
            udp = egress_diag(socket.AF_INET, socket.IPPROTO_UDP, own.getsockname()[:2], ("0.0.0.0", 0)) == me
    except OSError:
        pass
    EGRESS_LOOKUP[socket.IPPROTO_TCP], EGRESS_LOOKUP[socket.IPPROTO_UDP] = tcp is not False, udp is not False
    return {"tcp": tcp, "udp": udp}


def egress_diag_ip(family, raw):
    """One address of inet_diag (16 bytes, of which IPv4 uses the first 4) in one form for both IP versions: an IPv4
    address as ::ffff:a.b.c.d."""
    return bytes(10) + b"\xff\xff" + raw[:4] if family == socket.AF_INET else raw


def egress_diag(family, protocol, local, remote):
    """The UID of the one socket of this protocol whose local end is `local` and whose remote end is `remote` (an
    exact lookup of the kernel, inet_diag), None when the kernel has no such socket, or False when the lookup itself
    cannot run here (no netlink, or the start check found that it does not work). An IPv4 lookup also finds a socket
    of both IP versions (Java, .NET).
    TCP: the kernel can answer with another socket than the asked one, so its reply counts only when both of its ends
    are the asked ends and it does not listen; any other reply is None, and never False, which would send the caller
    to /proc."""
    if not EGRESS_LOOKUP.get(protocol, True):
        return False

    def packed(ip):
        return socket.inet_pton(family, ip).ljust(16, b"\0")
    try:
        if protocol == socket.IPPROTO_UDP:          # udp_diag looks the socket up with its two ends swapped
            sockid = struct.pack("!HH", remote[1], local[1]) + packed(remote[0]) + packed(local[0])
        else:
            sockid = struct.pack("!HH", local[1], remote[1]) + packed(local[0]) + packed(remote[0])
    except (OSError, ValueError):
        return False
    sockid += struct.pack("=III", 0, 0xFFFFFFFF, 0xFFFFFFFF)          # any interface, no cookie
    req = struct.pack("=BBBBI", family, protocol, 0, 0, 0xFFFFFFFF) + sockid
    msg = struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, 1, 0) + req     # one socket
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(2)
            nl.sendto(msg, (0, 0))
            data = nl.recv(65536)
    except (OSError, AttributeError):
        return False
    i = 0
    while i + 16 <= len(data):
        size, kind = struct.unpack_from("=IH", data, i)
        if kind == SOCK_DIAG_BY_FAMILY and size >= 16 + 72 and i + 16 + 72 <= len(data):
            if protocol == socket.IPPROTO_TCP:
                kin, state = data[i + 16], data[i + 17]                     # inet_diag_msg idiag_family, idiag_state
                ports = struct.unpack_from("!HH", data, i + 20)
                ends = (*ports, egress_diag_ip(kin, data[i + 24:i + 40]), egress_diag_ip(kin, data[i + 40:i + 56]))
                asked = (local[1], remote[1], egress_diag_ip(family, packed(local[0])),
                         egress_diag_ip(family, packed(remote[0])))
                if state == EGRESS_LISTEN or ends != asked:
                    return None
            return struct.unpack_from("=I", data, i + 16 + 64)[0]            # inet_diag_msg idiag_uid
        if kind in (NLMSG_ERROR, NLMSG_DONE) or size < 16:
            return None
        i += (size + 3) & ~3
    return None


def egress_udp_port(family, port, most=EGRESS_PORT_ROWS):
    """(packed local address, uid) of each UDP socket of this family whose local port is `port`: one dump of the
    kernel's own table, in which the kernel keeps that port alone (udp_dump compares it), with no text of /proc. None
    when the port has more than `most` sockets (a question from it is not placed), False when the dump cannot run."""
    if not EGRESS_LOOKUP.get(socket.IPPROTO_UDP, True):
        return False
    sockid = struct.pack("!HH", port, 0) + bytes(32) + struct.pack("=III", 0, 0xFFFFFFFF, 0xFFFFFFFF)
    req = struct.pack("=BBBBI", family, socket.IPPROTO_UDP, 0, 0, 0xFFFFFFFF) + sockid
    msg = struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0) + req
    rows = []
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(2)
            nl.sendto(msg, (0, 0))
            while True:
                data, i = nl.recv(65536), 0
                if not data:
                    return False
                while i + 16 <= len(data):
                    size, kind = struct.unpack_from("=IH", data, i)
                    if kind == NLMSG_DONE:
                        return rows
                    if kind == NLMSG_ERROR or size < 16:
                        return False
                    if kind == SOCK_DIAG_BY_FAMILY and size >= 16 + 72 and i + 16 + 72 <= len(data):
                        wide = 16 if data[i + 16] == socket.AF_INET6 else 4      # idiag_family, then id.idiag_src
                        rows.append((data[i + 24:i + 24 + wide], struct.unpack_from("=I", data, i + 16 + 64)[0]))
                        if len(rows) > most:
                            return None
                    i += (size + 3) & ~3
    except (OSError, AttributeError, struct.error):
        return False


def egress_tcp_uid(peer, dest):
    """The UID of the program's own socket of a connection that the kernel sent to the gate: the socket whose local
    end is the peer that the gate sees and whose remote end is the ORIGINAL destination (the NAT is hidden from the
    program's socket; proved on 13 November 2026, P2). The kernel's exact lookup; the table of /proc only where that
    lookup does not work (egress_lookup_check). None when no socket has both: no caller, no service."""
    six = ":" in peer[0]
    found = egress_diag(socket.AF_INET6 if six else socket.AF_INET, socket.IPPROTO_TCP, peer[:2], dest[:2])
    if found is not False:
        return found
    forms = [("/proc/net/tcp6" if six else "/proc/net/tcp", False)] + ([] if six else [("/proc/net/tcp6", True)])
    for table, mapped in forms:
        local, remote = egress_hex(peer[0], peer[1], mapped), egress_hex(dest[0], dest[1], mapped)
        for loc, rem, _, uid in egress_rows(table):
            if loc == local and rem == remote:
                return uid
    return None


# The states that a caller's own socket can have while the gate's side of its connection is ESTABLISHED (idiag_states
# bits): ESTABLISHED, and FIN_WAIT1 when its FIN still waits behind bytes that the gate has not read. In each other
# state one side has the other's FIN, or there is no connection yet, so such a row is another connection's: above all
# FIN_WAIT2 of a client that closed while its server holds its own side open, which stays up to a minute with uid 0 and
# made the gate reset each caller of that listener whose port the NAT changed (B-924). A socket that its program closed
# has uid 0, not its owner's (Linux 6.8), or still its owner's (Linux 7.0), which is then its right name.
EGRESS_CALLER_STATES = sum(1 << s for s in (1, 4))
EGRESS_ESTABLISHED = 1


def egress_tcp_state(sock):
    """The TCP state of `sock` (tcp_info's first byte), None when it cannot be read."""
    try:
        return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)[0]
    except (OSError, AttributeError, IndexError, TypeError):
        return None


def egress_tcp_to(family, remote, most=EGRESS_PORT_ROWS):
    """(packed local address, uid) of each TCP socket of this family whose remote end is `remote` (an address and a
    port), in EGRESS_CALLER_STATES: one dump of the kernel's table, which the kernel itself filters to the port
    (inet_diag bytecode, D_GE and D_LE), with no text of /proc. None when it has more than `most` sockets of that port
    (a connection from it is not placed), False when the dump cannot run."""
    if not EGRESS_LOOKUP.get(socket.IPPROTO_TCP, True):
        return False
    try:
        want = socket.inet_pton(family, remote[0]).ljust(16, b"\0")
    except (OSError, ValueError):
        return False
    port = remote[1]
    code = struct.pack("=BBH", 4, 8, 20) + struct.pack("=BBH", 0, 0, port) \
        + struct.pack("=BBH", 5, 8, 12) + struct.pack("=BBH", 0, 0, port)      # dport >= port, dport <= port
    req = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, EGRESS_CALLER_STATES) + bytes(36) \
        + struct.pack("=III", 0, 0xFFFFFFFF, 0xFFFFFFFF) + struct.pack("=HH", 4 + len(code), 1) + code
    msg = struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0) + req
    rows, seen = [], 0
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(2)
            nl.sendto(msg, (0, 0))
            while True:
                data, i = nl.recv(65536), 0
                if not data:
                    return False
                while i + 16 <= len(data):
                    size, kind = struct.unpack_from("=IH", data, i)
                    if kind == NLMSG_DONE:
                        return rows
                    if kind == NLMSG_ERROR or size < 16:
                        return False
                    if kind == SOCK_DIAG_BY_FAMILY and size >= 16 + 72 and i + 16 + 72 <= len(data):
                        seen += 1
                        if seen > most:
                            return None
                        wide = 16 if data[i + 16] == socket.AF_INET6 else 4      # idiag_family, then id.idiag_src
                        dport = struct.unpack_from("!H", data, i + 22)[0]
                        if dport == port and data[i + 40:i + 56] == want:     # id.idiag_dport, id.idiag_dst
                            rows.append((data[i + 24:i + 24 + wide], struct.unpack_from("=I", data, i + 16 + 64)[0]))
                    i += (size + 3) & ~3
    except (OSError, AttributeError, struct.error):
        return False


def egress_udp_fast(peer, servers):
    """The UID of the socket that sent a DNS question from `peer`, by the kernel's exact lookup: a socket that did not
    connect (any remote end), or one that connected to one of this machine's name servers, as glibc's resolver does.
    None when neither is so (a program that asked another name server: the slow way, egress_udp_uid), False with no
    netlink."""
    six = ":" in peer[0]
    family = socket.AF_INET6 if six else socket.AF_INET
    wild = "::" if six else "0.0.0.0"
    for remote in [(wild, 0)] + [(ip, 53) for ip in servers if (":" in ip) == six]:
        found = egress_diag(family, socket.IPPROTO_UDP, peer[:2], remote)
        if found is not None:
            return found
    return None


def egress_udp_uid(peer):
    """The UID of the socket that sent a DNS question from this address and port, when the exact lookups did not find
    it (egress_udp_fast: a socket that connected to a name server that is not this machine's): the kernel's own dump
    of the sockets of that port (egress_udp_port), or its table in /proc where the dump cannot run. A socket on the
    exact address decides before one of the same port on no address, and the question's own family before the IPv6
    form of an IPv4 address: a socket that another agent user binds on no address cannot make a question of a
    connected socket its own, or no one's. None when no socket, or two users at the first level that has one."""
    six = ":" in peer[0]
    try:
        raw = socket.inet_pton(socket.AF_INET6 if six else socket.AF_INET, peer[0])
    except (OSError, ValueError):
        return None
    if six:
        levels = [(socket.AF_INET6, raw), (socket.AF_INET6, bytes(16))]
    else:
        levels = [(socket.AF_INET, raw), (socket.AF_INET6, bytes(10) + b"\xff\xff" + raw),
                  (socket.AF_INET, bytes(4)), (socket.AF_INET6, bytes(16))]
    tables = {}
    for family, want in levels:
        if family not in tables:
            tables[family] = egress_udp_port(family, peer[1])
            if tables[family] is False:
                return egress_udp_proc(peer)
            if tables[family] is None:
                return None
        found = {uid for local, uid in tables[family] if local == want}
        if found:
            return found.pop() if len(found) == 1 else None
    return None


def egress_udp_proc(peer):
    """egress_udp_uid from the kernel's table of UDP sockets in /proc, with the same levels: where the kernel's own
    lookup does not work (egress_lookup_check)."""
    six = ":" in peer[0]
    if six:
        exact = egress_hex(peer[0], peer[1])
        levels = [("/proc/net/udp6", exact), ("/proc/net/udp6", EGRESS_WILD[True] + exact[-5:])]
    else:
        exact, mapped = egress_hex(peer[0], peer[1]), egress_hex(peer[0], peer[1], mapped=True)
        levels = [("/proc/net/udp", exact), ("/proc/net/udp6", mapped),
                  ("/proc/net/udp", EGRESS_WILD[False] + exact[-5:]), ("/proc/net/udp6", EGRESS_WILD[True] + exact[-5:])]
    for table, want in levels:
        found = {uid for loc, _, _, uid in egress_rows(table) if loc == want}
        if found:
            return found.pop() if len(found) == 1 else None
    return None


def egress_direct_uid(conn):
    """The UID of the other end of a connection that came to the gate directly (its relay port): the socket whose
    local end is the peer and whose remote end is the gate's own address, by the kernel's lookup (egress_tcp_uid)."""
    try:
        peer, own = conn.getpeername()[:2], conn.getsockname()[:2]
    except OSError:
        return None
    return egress_tcp_uid(peer, own)


def egress_original(conn, six):
    """(address, port) that the program connected to, before the kernel sent the connection to the gate."""
    if six:
        raw = conn.getsockopt(socket.IPPROTO_IPV6, 80, 28)      # IP6T_SO_ORIGINAL_DST
        return socket.inet_ntop(socket.AF_INET6, raw[8:24]), struct.unpack_from("!H", raw, 2)[0]
    raw = conn.getsockopt(socket.SOL_IP, 80, 16)                 # SO_ORIGINAL_DST
    return socket.inet_ntoa(raw[4:8]), struct.unpack_from("!H", raw, 2)[0]


def egress_caller_mark(conn):
    """The number that the table wrote on the packets of a connection that the gate accepted (EGRESS_CALLER_CHAIN), or
    0: a number past EGRESS_CALLER_MOST, EGRESS_CALLER_ACCEPT off, or a loaded table that writes no mark, with which
    this one would be the program's own (root's word, EGRESS_FEATURES)."""
    try:
        mark = conn.getsockopt(socket.SOL_SOCKET, 36)           # SO_MARK
        if not 0 < mark <= EGRESS_CALLER_MOST:
            return 0
        with open(EGRESS_FEATURES, encoding="utf-8") as f:
            return mark if EGRESS_CALLER_WORD in f.read(4096).split() else 0
    except (OSError, ValueError):
        return 0


def egress_host(value):
    """A host name as the records keep it (as the program wrote it, no dot at the end: a name can carry data in its
    labels, and the hub's check of a login's value is exact), or None for one that is not a name."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip(".")
    if not value or not EGRESS_NAME.fullmatch(value.lower()) or re.fullmatch(r"[0-9.]+", value):
        return None
    return value


def egress_sni(data):
    """("more", None) while the first TLS handshake message is not whole, else ("done", the server name or None).
    The message can lie in more than one record. A first byte that is no TLS handshake: ("done", None)."""
    if not data:
        return "more", None
    if data[0] != 0x16:
        return "done", None
    body, i = b"", 0
    while i + 5 <= len(data) and data[i] == 0x16 and len(body) < EGRESS_FIRST:
        size = struct.unpack_from("!H", data, i + 3)[0]
        if i + 5 + size > len(data):
            body += data[i + 5:]
            break
        body += data[i + 5:i + 5 + size]
        i += 5 + size
        if len(body) >= 4 and len(body) >= 4 + int.from_bytes(body[1:4], "big"):
            break
    if len(body) < 4:
        return ("more", None) if len(data) < EGRESS_FIRST else ("done", None)
    if body[0] != 0x01:
        return "done", None
    need = 4 + int.from_bytes(body[1:4], "big")
    if len(body) < need:
        return ("more", None) if len(data) < EGRESS_FIRST else ("done", None)
    hello = body[4:need]
    try:
        j = 2 + 32
        j += 1 + hello[j]                                       # session id
        j += 2 + struct.unpack_from("!H", hello, j)[0]          # cipher suites
        j += 1 + hello[j]                                       # compression methods
        end = j + 2 + struct.unpack_from("!H", hello, j)[0]
        j += 2
        while j + 4 <= end:
            kind, size = struct.unpack_from("!HH", hello, j)
            j += 4
            if kind == 0:                                       # server_name
                k, last = j + 2, j + size
                while k + 3 <= last:
                    form, length = hello[k], struct.unpack_from("!H", hello, k + 1)[0]
                    if form == 0:
                        return "done", egress_host(hello[k + 3:k + 3 + length].decode("ascii"))
                    k += 3 + length
                return "done", None
            j += size
    except (IndexError, struct.error, UnicodeError):
        pass
    return "done", None


EGRESS_METHOD = re.compile(rb"[A-Z]{1,16} (\S{1,8000}) HTTP/1\.[01]\r?\n")


def egress_http_host(data):
    """("more", None) while an HTTP/1 request head is not whole, else ("done", its host or None): the Host line, or
    the host of a request line in absolute form."""
    if not data:
        return "more", None
    line = EGRESS_METHOD.match(data)
    if not line:
        if re.match(rb"[A-Z]{1,16}( |$)", data[:17]) and b"\n" not in data and len(data) < EGRESS_FIRST:
            return "more", None
        return "done", None
    end = data.find(b"\r\n\r\n")
    if end < 0:
        end = data.find(b"\n\n")
    if end < 0:
        return ("more", None) if len(data) < EGRESS_FIRST else ("done", None)
    target = line.group(1).decode("latin-1")
    if "://" in target:
        try:
            return "done", egress_host(urllib.parse.urlsplit(target).hostname)
        except ValueError:
            return "done", None
    for raw in data[line.end():end].split(b"\n"):
        name, _, value = raw.decode("latin-1").partition(":")
        if name.strip().lower() == "host":
            value = value.strip()
            if value.startswith("["):
                return "done", None                             # an address, not a name
            return "done", egress_host(value.rsplit(":", 1)[0] if value.count(":") == 1 else value)
    return "done", None


def egress_first(data):
    """What the first bytes of a connection say: ("more", None, None), or ("done", name or None, how)."""
    state, name = egress_sni(data)
    if state == "more":
        return "more", None, None
    if data[:1] == b"\x16":
        return "done", name, "sni" if name else None
    state, name = egress_http_host(data)
    if state == "more":
        return "more", None, None
    return "done", name, "host" if name else None


def egress_dns_name(msg, i, depth=0):
    """(name, the index after it) of a DNS name at `i`, with its compression pointers."""
    labels, jumped, after = [], False, None
    for _ in range(128):
        size = msg[i]
        if size == 0:
            return ".".join(labels), (after if jumped else i + 1)
        if size & 0xC0 == 0xC0:
            if not jumped:
                after = i + 2
            jumped, i = True, ((size & 0x3F) << 8) | msg[i + 1]
            continue
        labels.append("".join(chr(b) if chr(b).isalnum() and b < 128 or b in b"-_" else "\\%03d" % b
                              for b in msg[i + 1:i + 1 + size]))      # DNS's own form: \DDD for each other byte
        i += 1 + size
    raise ValueError("a name with too many labels")


def egress_dns_question(msg):
    """(name, type) of a DNS question, or None."""
    try:
        if len(msg) < 12 or struct.unpack_from("!H", msg, 4)[0] < 1:
            return None
        name, i = egress_dns_name(msg, 12)
        return name.rstrip("."), struct.unpack_from("!H", msg, i)[0]
    except (IndexError, ValueError, struct.error):
        return None


def egress_dns_answers(msg):
    """The addresses of the A and AAAA records of a DNS answer, of every name in it (a CNAME chain ends at one)."""
    out = []
    try:
        count_q, count_a = struct.unpack_from("!HH", msg, 4)
        i = 12
        for _ in range(count_q):
            _, i = egress_dns_name(msg, i)
            i += 4
        for _ in range(count_a):
            _, i = egress_dns_name(msg, i)
            kind, _, _, size = struct.unpack_from("!HHIH", msg, i)
            i += 10
            if kind == 1 and size == 4:
                out.append(socket.inet_ntop(socket.AF_INET, msg[i:i + 4]))
            elif kind == 28 and size == 16:
                out.append(socket.inet_ntop(socket.AF_INET6, msg[i:i + 16]))
            i += size
    except (IndexError, ValueError, struct.error):
        pass
    return out


def egress_dns_ttl(msg):
    """The time in seconds for which a DNS answer holds: the smallest TTL of its answer records (its CNAMEs too), at
    most EGRESS_TTL_MOST; 0 for a TTL with its top bit set (RFC 2181, 8: such a value is 0), for an answer with no
    record, and for one that cannot be read."""
    ttls = []
    try:
        count_q, count_a = struct.unpack_from("!HH", msg, 4)
        i = 12
        for _ in range(count_q):
            _, i = egress_dns_name(msg, i)
            i += 4
        for _ in range(count_a):
            _, i = egress_dns_name(msg, i)
            _, _, ttl, size = struct.unpack_from("!HHIH", msg, i)
            ttls.append(0 if ttl & 0x80000000 else min(ttl, EGRESS_TTL_MOST))
            i += 10 + size
    except (IndexError, ValueError, struct.error):
        return 0
    return min(ttls) if ttls else 0


def egress_servfail(msg):
    """A DNS answer that says that the server failed, for a question that got no answer from this machine's name
    servers; None for bytes that are no question."""
    if egress_dns_question(msg) is None:
        return None
    _, i = egress_dns_name(msg, 12)
    flags = struct.unpack_from("!H", msg, 2)[0]
    return msg[:2] + struct.pack("!HHHHH", 0x8000 | (flags & 0x7900) | 0x0080 | 2, 1, 0, 0, 0) + msg[12:i + 4]


def egress_class(ip):
    """The kind of an address for the records: one of EGRESS_CLASSES, "local" for an address of this machine (the
    caller knows it), or "public"."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "public"
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_loopback:
        return "local"
    for kind, nets in EGRESS_CLASSES:
        if any(a in ipaddress.ip_network(n) for n in nets if ipaddress.ip_network(n).version == a.version):
            return kind
    return "public"


def egress_fold(name):
    """A name past the limit of names counts under its last two labels."""
    return ".".join(name.split(".")[-2:])


class EgressCounts:
    """What the gate counts, in memory: one row for each agent user, host (a name, or an address), port, verdict, how
    the name was read and the kind of address, with DNS questions, connections and bytes in each direction, and the
    first and the last time. The service user takes them (take), and they go to the hub with its readings. A count
    limit for each agent user, and never a clock: past EGRESS_NAMES names a new name counts under its last two labels,
    and past EGRESS_ROWS rows a new row counts on port 0."""

    FIELDS = ("dns", "conns", "up", "down")

    def __init__(self, clock=time.time):
        self.lock, self.clock, self.rows, self.names, self.per_user = threading.Lock(), clock, {}, {}, {}

    def key(self, uid, host, port, verdict, how, cls, via=""):
        """The row of one event. Each host is a name or an address: past EGRESS_NAMES of them a new one counts under
        its last two labels (an address under itself), past EGRESS_FOLDED of those and past EGRESS_ROWS rows as
        EGRESS_MORE on port 0. So one agent user's rows of a batch stay under EGRESS_ROWS and a few of EGRESS_MORE,
        whatever names or addresses it makes up."""
        names = self.names.setdefault(uid, {})
        if host not in names:
            if len(names) >= EGRESS_NAMES:
                folded = host if ":" in host or re.fullmatch(r"[0-9.]+", host) else egress_fold(host)
                host = folded if folded in names or len(names) < EGRESS_NAMES + EGRESS_FOLDED else EGRESS_MORE
            names.setdefault(host, True)
        key = (uid, host, port, verdict, how or "address", cls, via or "")
        if key not in self.rows and self.per_user.get(uid, 0) >= EGRESS_ROWS:
            key = (uid, EGRESS_MORE, 0, verdict, how or "address", cls, "")
        return key

    def add(self, uid, host, port, verdict, how, cls, via="", **counts):
        """Count one event; returns its row's key, to which a connection adds its bytes. via: the address that
        connected, when the dial's fallback took another one than the program's own (its row of its own)."""
        with self.lock:
            key = self.key(uid, host, port, verdict, how, cls, via)
            self.add_key(key, counts)
            return key

    def add_key(self, key, counts, first=None, last=None):
        t = self.clock()
        if key not in self.rows:
            self.per_user[key[0]] = self.per_user.get(key[0], 0) + 1
        row = self.rows.setdefault(key, {"dns": 0, "conns": 0, "up": 0, "down": 0, "first": first or t, "last": t})
        for field in self.FIELDS:
            row[field] += int(counts.get(field) or 0)
        row["first"] = min(row["first"], first or t)
        row["last"] = max(row["last"], last or t)

    def take(self):
        """Each row, and the counts start again from zero."""
        with self.lock:
            rows, self.rows, self.names, self.per_user = self.rows, {}, {}, {}
        out = []
        for (uid, host, port, verdict, how, cls, via), row in rows.items():
            try:
                user = pwd.getpwuid(uid).pw_name
            except KeyError:
                user = None
            out.append(dict(row, uid=uid, user=user, host=host, port=port, verdict=verdict, how=how, cls=cls,
                            **({"via": via} if via else {})))
        return out

    def merge(self, rows):
        """Rows of another process of the gate (the one before a hand-over), added to these."""
        with self.lock:
            for r in rows if isinstance(rows, list) else []:
                try:
                    key = self.key(int(r["uid"]), str(r["host"]), int(r["port"]), str(r["verdict"]), str(r["how"]),
                                   str(r["cls"]), str(r.get("via") or ""))
                    self.add_key(key, r, first=float(r["first"]), last=float(r["last"]))
                except (KeyError, TypeError, ValueError):
                    continue


class EgressNames:
    """For each agent user, which name its DNS answer gave for which address: the name of a connection whose first
    bytes carry none (SSH, a database, a server that speaks first). And each answer itself, for each name and family,
    with the time at which its TTL ends: the addresses that the dial's fallback may take for that agent (answer).
    A count limit for each user."""

    def __init__(self, clock=time.monotonic):
        self.lock, self.by_user, self.answers, self.clock = threading.Lock(), {}, {}, clock

    def learn(self, uid, name, addresses, ttl=0, client=None):
        """One answer that the gate's resolver gave this agent user for `name`, with its TTL, and the client's socket
        that asked (its address and port over UDP; None where the gate cannot see one for each question, as over
        TCP), for the pairing of an A and an AAAA answer (answer)."""
        with self.lock:
            seen = self.by_user.setdefault(uid, {})
            for address in addresses:
                seen.pop(address, None)
                seen[address] = name
            while len(seen) > EGRESS_ADDRESSES:
                seen.pop(next(iter(seen)))
            now = self.clock()
            kept, end = self.answers.setdefault(uid, {}), now + max(0, ttl)
            for six in (False, True):
                # an IPv4 address in its IPv6 form in an AAAA answer is in neither family's answer: it would take the
                # place of the A answer of the look-up
                family = [a for a in dict.fromkeys(addresses) if egress_six(a) == six and not egress_mapped(a)]
                if family:
                    kept.pop((name, six), None)
                    kept[(name, six)] = (family[:EGRESS_ANSWER_ADDRESSES], end, client, now)
            while len(kept) > EGRESS_ANSWERS:
                kept.pop(next(iter(kept)))

    def name(self, uid, address):
        with self.lock:
            return self.by_user.get(uid, {}).get(address)

    def answer(self, uid, name, first):
        """The addresses of this agent user's own answers for `name` whose TTL has not ended, with no new look-up: its
        answer of the family of `first` (which must hold `first`, the address that the program chose from it), and
        its answer of the other family, as a program's own look-up asks both, only when the gate got the two within
        EGRESS_PAIR seconds of each other (a pairing rule, no wait), and, where it knows the client socket of both,
        at the same client socket. None of another user's answers; nothing when `first` is in no such answer of this
        user. The TTL is read here, at the connection's start: a dial that began within it may start an address of
        it until the dial's own time limit (EGRESS_PATIENCE)."""
        with self.lock:
            kept, now = self.answers.get(uid, {}), self.clock()
            own = kept.get((name, egress_six(first)))
            if not own or own[1] <= now or first not in own[0]:
                return []
            other = kept.get((name, not egress_six(first)))
            paired = other and other[1] > now and abs(own[3] - other[3]) <= EGRESS_PAIR and \
                (own[2] is None or other[2] is None or own[2] == other[2])
            return own[0] + (other[0] if paired else [])


def egress_mapped(address):
    """True for an IPv4 address in its IPv6 form (::ffff:a.b.c.d)."""
    try:
        return ":" in address and ipaddress.IPv6Address(address.split("%")[0]).ipv4_mapped is not None
    except ValueError:
        return False


def egress_is_local(address):
    """True for an address of this machine: a loopback address, or one that a socket can bind to. (Where
    net.ipv4.ip_nonlocal_bind lets a socket bind to any address, every address is one, and a fallback of a connection
    to another host takes none.)"""
    if egress_class(address) == "local":
        return True
    try:
        version = ipaddress.ip_address(address.split("%")[0]).version
        with socket.socket(socket.AF_INET6 if version == 6 else socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((address, 0))
        return True
    except (OSError, ValueError):
        return False


def egress_six(address):
    """True for an IPv6 address, but not for an IPv4 address in its IPv6 form (::ffff:a.b.c.d), which reaches its
    host over IPv4: the dial's families (the fourth review round)."""
    if ":" not in address:
        return False
    try:
        return ipaddress.IPv6Address(address.split("%")[0]).ipv4_mapped is None
    except ValueError:
        return True


def egress_dial(port, first=None, name=None, resolve=None, connect=None, fallback=EGRESS_FALLBACK,
                patience=EGRESS_PATIENCE, stall=EGRESS_STALL):
    """A TCP connection for an agent, or None. To `first`, the address that the program chose, as it chose it; when
    that does not connect in `fallback` seconds and the gate knows the name, also to the name's other addresses, one
    each `fallback` seconds (RFC 8305): the program's own fallback cannot run, because the kernel gave it the gate's
    handshake at once. Those come from `resolve`: for an agent's own connection, only its own answer, checked, with no
    new look-up (Egress.fallback). With no first address (the relay port), to the name's addresses in that order, by a
    look-up of the CONNECT's host."""
    resolve = resolve or (lambda host: [a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)])
    connect = connect or (lambda address: socket.create_connection((address, port), timeout=patience))
    cond, made, failed, started, over, refused = threading.Condition(), [], [], [], [], []

    def one(address):
        try:
            sock = connect(address)
        except ConnectionRefusedError:
            with cond:
                failed.append(address)
                if address == first:
                    refused.append(address)
                cond.notify_all()
            return
        except (OSError, UnicodeError, ValueError):
            with cond:
                failed.append(address)
                cond.notify_all()
            return
        with cond:
            late = bool(over)               # the dial ended: no one takes this connection
            if not late:
                made.append(sock)
                cond.notify_all()
        if late:
            sock.close()

    def start(address):
        started.append(address)
        threading.Thread(target=one, args=(address,), daemon=True).start()

    deadline = time.monotonic() + patience
    more, found, same_taken = None, None, False
    if first:
        start(first)
    with cond:
        while not made and time.monotonic() < deadline:
            # A refusal is the host's own answer: the program would have had it too. The fallback is for a path that
            # does not answer, or that has no route, to the name's other addresses, as a program's own fallback
            # (RFC 8305) goes: the other family after `fallback` seconds with no answer; the same family only after
            # the first address failed or gave no answer for `stall` seconds, so that a pinned address that answers
            # in time races no other host of its family.
            if found is None and name and (not first or (not refused and (failed or
                                           time.monotonic() - (deadline - patience) >= fallback))):
                cond.release()
                try:
                    found = [a for a in dict.fromkeys(resolve(name)) if a != first][:8]
                except (OSError, UnicodeError):
                    found = []
                finally:
                    cond.acquire()
                more = [a for a in found if first and egress_six(a) != egress_six(first)][:4]
            stalled = time.monotonic() - (deadline - patience) >= stall
            if found is not None and not same_taken and (not first or ((failed or stalled) and not refused)):
                same_taken = True
                same = [a for a in found if not first or egress_six(a) == egress_six(first)]
                other = list(more or [])
                more = []                       # the other family first, then in turn
                while other or same:
                    more += other[:1] + same[:1]
                    other, same = other[1:], same[1:]
                more = [a for a in more if a not in started][:4]
            if more:
                start(more.pop(0))
                cond.wait(fallback)
                continue
            if len(failed) >= len(started) and (not name or refused or (found is not None and same_taken)):
                break
            cond.wait(min(fallback, max(0.0, deadline - time.monotonic())))
        winner = made[0] if made else None
        over.append(True)
    for sock in made[1:]:
        sock.close()
    if winner is not None:
        for opt in ((socket.IPPROTO_TCP, socket.TCP_NODELAY), (socket.SOL_SOCKET, socket.SO_KEEPALIVE)):
            try:
                winner.setsockopt(*opt, 1)
            except OSError:
                pass
        winner.settimeout(None)
    return winner


def egress_reset(sock):
    """Close a connection with a reset, so that the program hears at once that it failed."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def egress_resolvers(path="/etc/resolv.conf"):
    """The name servers of this machine, as glibc reads them; 127.0.0.1 when there is none."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        out.append(str(ipaddress.ip_address(parts[1].split("%")[0])))
                    except ValueError:
                        continue
    except OSError:
        pass
    return out[:3] or ["127.0.0.1"]


class EgressFlow:
    """One connection that the gate relays: its agent user, its row once its name is read, and its bytes. Each
    direction's own thread writes its own count; take() reads them and adds what is new."""

    def __init__(self, uid, socks):
        self.uid, self.socks, self.key, self.lock = uid, socks, None, threading.Lock()
        self.up = self.down = self.told_up = self.told_down = 0
        self.first, self.named, self.via = b"", threading.Event(), ""


class Egress:
    """The gate: its listeners, one thread for each connection's direction, its resolver, its control socket and its
    counts. In this step it refuses no host ("records only"); it refuses a caller that is no agent user, and an
    agent user past its limit of connections, and it never relays a connection to one of its own ports."""

    LISTENERS = (("out4", "out", False), ("out6", "out", True), ("local4", "local", False),
                 ("local6", "local", True), ("relay4", "relay", False), ("dns4", "dns", False),
                 ("dns6", "dns", True), ("dnst4", "dnst", False), ("dnst6", "dnst", True))

    def __init__(self, conf, socks=None, program=None, spawn=None, parent=None, state=EGRESS_STATE,
                 clock=time.time, dial=egress_dial, resolvers=egress_resolvers, ports=None):
        self.conf, self.state, self.clock, self.dial, self.resolvers = conf, state, clock, dial, resolvers
        self.ports = dict(EGRESS_PORTS, **(ports or {}))
        self.counts, self.names = EgressCounts(clock), EgressNames()
        self.lock, self.cond = threading.Lock(), threading.Condition()
        self.flows, self.open, self.asking = set(), {}, {}
        self.program, self.spawn, self.parent = program, spawn, parent
        self.ending, self.heir, self.trying, self.failed = False, None, False, None
        self.threads = threading.BoundedSemaphore(EGRESS_THREADS)     # each handler's thread holds one
        self.handlers = 0                       # handlers that run now: a hand-over waits for them too
        self.slow = queue.Queue(maxsize=256)    # DNS questions that the kernel's exact lookup did not place
        self.places = threading.BoundedSemaphore(EGRESS_PLACES)     # local_client's dumps; past it a reset
        self.callers, self.resets = {}, {}      # connections by the way that named the caller, resets by their reason
        self.controls = threading.BoundedSemaphore(EGRESS_CONTROLS)
        self.loops = []
        self.since, self.agents_at, self.agents = clock(), None, set()
        self.policy = self.load_policy()
        self.socks = socks if socks is not None else self.listen()
        self.installed_at = self.installed = None

    # ---- listeners
    def listen(self):
        socks = {}
        for name, kind, six in self.LISTENERS:
            port = self.ports[kind if kind != "dnst" else "dns"]
            family = socket.AF_INET6 if six else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM if kind == "dns" else socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if six:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(("::1" if six else "127.0.0.1", port))
                if kind != "dns":
                    sock.listen(1024)
            except OSError:
                sock.close()
                if six:
                    continue                # a machine with no IPv6 sends the gate no IPv6
                raise
            socks[name] = sock
        control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        path = self.conf.get("control") or EGRESS_CONTROL
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        control.bind(path)
        os.chmod(path, 0o666)               # SO_PEERCRED decides who it answers (control)
        control.listen(64)
        socks["control"] = control
        return socks

    def is_agent(self, uid):
        """An agent user of this machine now: a member of its group, read again when /etc/group changes."""
        try:
            at = os.stat("/etc/group").st_mtime_ns
        except OSError:
            at = None
        if at != self.agents_at:
            never = (self.conf["user"], self.conf["service_user"], self.conf["swap_user"])
            self.agents, self.agents_at = set(egress_agents(self.conf["group"], never)), at
        return uid in self.agents

    def caller(self, conn, peer, dest, local=False):
        """The agent user of a connection that the kernel sent to the gate, or None, which is a reset. First by the mark
        that the table wrote on the connection's packets (egress_caller_mark): the table read the very socket that sent
        them, so a source port that the NAT changed, an older connection with these ends and another agent's socket to
        the same destination take nothing from it. It counts only for an agent user of this machine and a connection
        that the kernel redirected: one that a program made to the gate's port itself passed no rule that writes the
        mark. Else among the kernel's sockets, as before the marks: the one certain user, or None."""
        uid, way = egress_caller_mark(conn), "mark"
        if not uid or dest == conn.getsockname()[:2] or not self.is_agent(uid):
            uid, way = egress_tcp_uid(peer, dest), "lookup"
            if uid is None and local:
                uid, way = self.local_client(conn, peer, dest), "table"
        if uid is None or not self.is_agent(uid):
            self.count(self.resets, "no caller" if uid is None else "no agent")
            return None
        self.count(self.callers, way)
        return uid

    def count(self, counts, word):
        """One more in `callers` or `resets`, which the state names since this process started (since)."""
        with self.lock:
            counts[word] = counts.get(word, 0) + 1

    def reset(self, conn, reason):
        """A reset to the program, counted by its reason."""
        self.count(self.resets, reason)
        egress_reset(conn)

    # ---- the policy (step 1: "records" only)
    def load_policy(self):
        try:
            with open(os.path.join(self.state, "policy.json"), encoding="utf-8") as f:
                return egress_policy(json.load(f))
        except (OSError, ValueError, Refused):
            return None

    def set_policy(self, value):
        policy = egress_policy(value)       # Refused: the last policy stays
        tmp = os.path.join(self.state, "policy.json.new")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(policy, f)
        os.replace(tmp, os.path.join(self.state, "policy.json"))
        self.policy = policy

    # ---- one connection
    def begin_flow(self, uid, socks):
        """A flow of this agent user, or None past its limit of connections."""
        with self.lock:
            if self.open.get(uid, 0) >= EGRESS_PER_USER:
                return None
            self.open[uid] = self.open.get(uid, 0) + 1
            flow = EgressFlow(uid, socks)
            self.flows.add(flow)
            return flow

    def end(self, flow):
        self.told(flow)
        with self.lock:
            self.flows.discard(flow)
            self.open[flow.uid] = self.open.get(flow.uid, 1) - 1
            if self.open[flow.uid] <= 0:
                self.open.pop(flow.uid, None)
        with self.cond:
            self.cond.notify_all()

    def told(self, flow):
        """A flow's new bytes into its row."""
        with flow.lock:
            if not flow.key:
                return
            now_up, now_down = flow.up, flow.down          # each read once: a pump adds while this runs
            up, down = now_up - flow.told_up, now_down - flow.told_down
            flow.told_up, flow.told_down = now_up, now_down
        if up or down:
            with self.counts.lock:
                self.counts.add_key(flow.key, {"up": up, "down": down})

    def name_flow(self, flow, host, port, how, cls, verdict="pass"):
        with flow.lock:
            if flow.key is not None:
                return
            flow.key = self.counts.add(flow.uid, host, port, verdict, how, cls, via=flow.via, conns=1)
        flow.named.set()

    def outbound(self, conn, six, local):
        """A TCP connection of an agent user, from the kernel's redirect: to another host (port out) or to an address
        of this machine (port local)."""
        try:
            peer = conn.getpeername()[:2]
            dst, dport = egress_original(conn, six)
        except OSError:
            return self.reset(conn, "gone")
        uid = self.caller(conn, peer, (dst, dport), local)
        if uid is None:
            return egress_reset(conn)       # only the kernel's redirect of an agent user's socket comes here
        if local and dport in self.ports.values():
            return self.reset(conn, "own port")       # never one of the gate's own ports: that would be a loop
        flow = self.begin_flow(uid, [conn])
        if flow is None:
            self.counts.add(uid, dst, dport, "busy", "address", "local" if local else egress_class(dst), conns=1)
            return self.reset(conn, "too many")
        try:
            known = self.names.name(uid, dst)
            cls = "local" if local else egress_class(dst)
            others = self.fallback(uid, known, dst, dport, cls) if known else []
            up = self.dial(dport, first=dst, name=known if others else None, resolve=lambda name: others)
            if up is None:
                self.name_flow(flow, known or dst, dport, "dns" if known else "address", cls)
                return self.reset(conn, "no answer")
            flow.socks.append(up)
            try:
                connected = up.getpeername()[0].split("%")[0]       # a link-local peer comes with its scope
            except (OSError, IndexError, TypeError, AttributeError):
                connected = dst
            if connected != dst.split("%")[0]:  # the fallback's address: its own kind, and named in the record
                flow.via, cls = connected, "local" if egress_is_local(connected) else egress_class(connected)
            self.relay(flow, conn, up, dport, cls, known or dst, "dns" if known else "address")
        finally:
            self.end(flow)

    def local_client(self, conn, peer, dest):
        """The agent user of a connection to an address of this machine that the exact lookup did not place. All such
        connections come to one port of the gate, so the kernel's NAT gives one another source port when its reply
        would clash with an older connection of that port, still in TIME_WAIT or CLOSE, to another port of this
        machine: then no socket has the peer that the gate sees (T-10592). The one agent user that holds a socket from
        the peer's address to the original destination in a caller's state (EGRESS_CALLER_STATES), as both IP versions;
        None when there is none, more than one, or the table cannot be read, which is the reset of before. The dial is
        the same for each user (as the gate, the same checks): the user only names the record and the limit of its flows.
        `conn` must be ESTABLISHED after the dumps (else it took the caller's FIN or reset): that is what lets the dumps
        leave out the states that need a FIN of one side. A client that closed can have no user any more (uid 0 on
        Linux 6.8; Linux 7.0 keeps its own), and then its row cannot name it: a uid 0 row in a caller's state
        (FIN_WAIT1) is None. Left open: a reset still on its way to `conn` (SO_LINGER 0). At most EGRESS_PLACES at one
        time; past it None."""
        if not self.places.acquire(blocking=False):
            return None
        try:
            six = ":" in peer[0]
            forms = [(socket.AF_INET6, peer[0], dest[0])] if six else \
                [(socket.AF_INET, peer[0], dest[0]), (socket.AF_INET6, "::ffff:" + peer[0], "::ffff:" + dest[0])]
            owners = set()
            for family, src, dst in forms:
                rows = egress_tcp_to(family, (dst, dest[1]))
                if not isinstance(rows, list):
                    return None
                want = socket.inet_pton(family, src)
                uids = {uid for address, uid in rows if address == want}
                if 0 in uids:
                    return None
                owners |= {uid for uid in uids if self.is_agent(uid)}
            if len(owners) != 1 or egress_tcp_state(conn) != EGRESS_ESTABLISHED:
                return None
            return owners.pop()
        finally:
            self.places.release()

    def fallback(self, uid, name, dst, dport, cls):
        """The addresses that the dial may take when `dst` does not connect (egress_dial's fallback, RFC 8305): only of
        this agent user's own answer for `name`, the one that `dst` came from, within its TTL and with no new look-up
        (EgressNames.answer: a name that answers otherwise now, a rebinding, gives the dial none of its new
        addresses); and only those that pass each check of `dst` itself: of the same kind as `dst` (its class, and an
        address of this machine only for an address of this machine), never one of the gate's own ports of this
        machine; at most 8 (Door's conditions, 29 November 2026)."""
        out = []
        for address in self.names.answer(uid, name, dst):
            if address == dst or address in out:
                continue
            local = egress_is_local(address)
            if ("local" if local else egress_class(address)) != cls or (local and dport in self.ports.values()):
                continue
            out.append(address)
        return out[:8]

    def relay(self, flow, client, site, port, cls, plain, plain_how, first=b"", host=None):
        """Both directions until both ended. The client's first bytes are read for a name as they pass, never held
        back, and no byte after them; then the kernel moves the rest (os.splice) with no copy in this process.
        plain, plain_how: the row's host when no first byte names one (the name that the resolver gave this agent for
        the address, or the address). host: the relay port's CONNECT host, which names the row."""
        for sock in (client, site):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        def name_seen(data, done):
            if flow.named.is_set():
                return
            state, name, found = egress_first(data)
            if state == "more" and not done:
                return
            if host:
                self.name_flow(flow, host, port, "relay", cls)
                if name and name != host:           # the inner name of a tunnel, as the swap proxy sent it
                    self.counts.add(flow.uid, name, port, "pass", "relay-sni", cls, conns=1)
            elif name:
                self.name_flow(flow, name, port, found, cls)
            else:
                self.name_flow(flow, plain, port, plain_how, cls)

        back = threading.Thread(target=self.pump, args=(site, client, flow, "down", lambda data: name_seen(b"", True)),
                                daemon=True)
        back.start()
        self.pump(client, site, flow, "up", lambda data: name_seen(data, False), first=first)
        name_seen(b"", True)
        back.join()
        for sock in (client, site):
            try:
                sock.close()
            except OSError:
                pass

    def pump(self, source, target, flow, direction, look, first=b""):
        """One direction until its end. `look` sees the first bytes (up) or hears that the server spoke first
        (down). Then the end goes to the other side."""
        seen = first
        try:
            if first:
                look(seen)
                target.sendall(first)
                setattr(flow, direction, getattr(flow, direction) + len(first))
            while not flow.named.is_set() and len(seen) < EGRESS_FIRST:
                data = source.recv(65536)
                if not data:
                    break
                seen += data
                look(seen)                  # before the bytes go on: the answer they bring cannot name it first
                target.sendall(data)
                setattr(flow, direction, getattr(flow, direction) + len(data))
            else:
                self.splice(source, target, flow, direction)
        except (OSError, ValueError):
            pass
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def splice(self, source, target, flow, direction):
        """The rest of one direction: os.splice through a pipe where the kernel has it (measured on 17 November
        2026: 3.8 to 4.5 GB/s for the relay alone, a quarter of the CPU of a copy), else recv and sendall."""
        if hasattr(os, "splice"):
            r, w = os.pipe()
            moved = 0
            try:
                while True:
                    try:
                        n = os.splice(source.fileno(), w, 65536, flags=os.SPLICE_F_MOVE)
                    except OSError as e:
                        if e.errno == errno.EINVAL and not moved:
                            break                       # no splice for this pair: the copy below
                        raise
                    if n == 0:
                        return
                    left = n
                    while left:
                        left -= os.splice(r, target.fileno(), left, flags=os.SPLICE_F_MOVE)
                    moved += n
                    setattr(flow, direction, getattr(flow, direction) + n)
            finally:
                os.close(r)
                os.close(w)
        while True:
            data = source.recv(65536)
            if not data:
                return
            target.sendall(data)
            setattr(flow, direction, getattr(flow, direction) + len(data))

    def relayed(self, conn):
        """The relay port: the swap proxy's connection for an agent user (the key swap with the gate), and nobody
        else's. One CONNECT head with the agent's UID; the gate looks the host up, connects, answers 200, and relays
        as for the agent itself."""
        try:
            self.relay_port(conn)
        except OSError:
            egress_reset(conn)

    RELAY_BLOCKED_IPS = frozenset({
        "169.254.169.254", "100.100.100.100", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
    })
    _NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
    _NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
    _V4_COMPAT = ipaddress.IPv6Network("::/96")

    def _relay_allowed(self, address, port):
        """Refuse link-local, unspecified, multicast, cloud metadata, Tailscale MagicDNS IP, local NAT64,
        and the gate's own listening ports on relay_port."""
        bare = address.split("%")[0]
        try:
            ip = ipaddress.ip_address(bare)
        except ValueError:
            return False
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return False
        candidates = [ip]
        if ip.version == 6:
            if ip in self._NAT64_LOCAL:
                return False
            if ip.ipv4_mapped:
                candidates.append(ip.ipv4_mapped)
            elif ip in self._NAT64_WELL_KNOWN:
                candidates.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
            elif ip in self._V4_COMPAT and not ip.is_loopback:
                candidates.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
            if ip.sixtofour:
                candidates.append(ip.sixtofour)
            if ip.teredo:
                candidates.extend(ip.teredo)
        for cand in candidates:
            if cand.is_link_local or cand.is_unspecified or cand.is_multicast:
                return False
            norm = str(cand)
            if norm in self.RELAY_BLOCKED_IPS:
                return False
            if (cand.is_loopback or egress_is_local(norm)) and port in self.ports.values():
                return False
        return True

    def relay_port(self, conn):
        uid = egress_direct_uid(conn)
        if uid is None or uid != egress_uid_of(self.conf["swap_user"]):
            return egress_reset(conn)
        conn.settimeout(EGRESS_PATIENCE)
        head, rest = swap_head(conn, EGRESS_HEAD)
        conn.settimeout(None)
        found = SWAP_CONNECT.match(head or b"")
        agent = None
        for line in (head or b"").split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == EGRESS_UID_HEADER.lower().encode() and value.strip().isdigit():
                agent = int(value.strip())
        port = int(found.group(3)) if found else 0
        host = (found.group(1) or found.group(2)).decode("ascii").lower() if found else None
        if not found or not 0 < port < 65536 or agent is None or not self.is_agent(agent):
            swap_say(conn, "400 Bad Request", "The gate's relay port takes CONNECT host:port with the agent user's "
                                              "UID, from the swap proxy only.")
            conn.close()
            return
        flow = self.begin_flow(agent, [conn])
        if flow is None:
            self.counts.add(agent, host, port, "busy", "relay", "public", conns=1)
            swap_say(conn, "503 Service Unavailable", "This agent user has too many connections.")
            conn.close()
            return
        try:
            literal = None
            try:
                literal = str(ipaddress.ip_address(host))
            except ValueError:
                pass
            if literal is not None and not self._relay_allowed(literal, port):
                self.name_flow(flow, host, port, "relay", egress_class(literal), verdict="block")
                swap_say(conn, "403 Forbidden", "This destination is not permitted through the relay port.")
                return conn.close()

            rejected, had_allowed = [], []

            def resolve_allowed(h):
                allowed = []
                for x in socket.getaddrinfo(h, port, type=socket.SOCK_STREAM):
                    addr = x[4][0]
                    if self._relay_allowed(addr, port):
                        allowed.append(addr)
                    else:
                        rejected.append(addr)
                had_allowed.extend(allowed)
                return allowed

            up = self.dial(port, first=literal, name=None if literal else host,
                           resolve=None if literal else resolve_allowed)
            if up is None and rejected and not had_allowed:
                self.name_flow(flow, host, port, "relay", egress_class(rejected[0]), verdict="block")
                swap_say(conn, "403 Forbidden", "This destination is not permitted through the relay port.")
                return conn.close()
            cls = egress_class(up.getpeername()[0]) if up is not None else "public"
            if up is None:
                self.name_flow(flow, host, port, "relay", cls)
                swap_say(conn, "502 Bad Gateway", "The gate could not reach this host.")
                return conn.close()
            flow.socks.append(up)
            try:
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            except OSError:
                up.close()
                return conn.close()
            self.relay(flow, conn, up, port, cls, host, "relay", first=rest, host=host)
        finally:
            self.end(flow)

    # ---- DNS
    def asked(self, data, peer, uid=None):
        """(uid, question) of a DNS question over UDP that the gate takes, counted in its user's limit; None for one
        that it drops. uid: from the kernel's exact lookup, or else the slow lookup here."""
        if uid is None:
            uid = egress_udp_uid(peer[:2])
        asked = egress_dns_question(data)
        if uid is None or asked is None or not self.is_agent(uid):
            return None
        with self.lock:
            if self.asking.get(uid, 0) >= EGRESS_DNS_PER_USER:
                return None
            self.asking[uid] = self.asking.get(uid, 0) + 1
        return uid, asked

    def question(self, sock, data, peer, uid, asked):
        """One DNS question over UDP that `asked` took, from its own thread."""
        try:
            answer = self.upstream(data)
            self.counts.add(uid, asked[0] or ".", 53, "pass", "dns", "", dns=1)
            if answer is not None:
                self.names.learn(uid, asked[0], egress_dns_answers(answer), egress_dns_ttl(answer),
                                 client=tuple(peer[:2]))
            reply = answer if answer is not None else egress_servfail(data)
            if reply:
                try:
                    sock.sendto(reply, peer)
                except OSError:
                    pass
        finally:
            self.done_asking(uid)

    def done_asking(self, uid):
        with self.lock:
            self.asking[uid] = self.asking.get(uid, 1) - 1
            if self.asking[uid] <= 0:
                self.asking.pop(uid, None)
        with self.cond:
            self.cond.notify_all()

    def held(self, target, *args):
        """A handler in a thread that holds one of EGRESS_THREADS, counted from before its thread starts (start_held),
        so that a process that gives way ends only after it (a connection that its loop took last is not cut before
        its flow begins)."""
        try:
            target(*args)
        finally:
            self.threads.release()
            with self.lock:
                self.handlers -= 1
            with self.cond:
                self.cond.notify_all()

    def upstream(self, data):
        """The answer of this machine's own name servers, asked as the gate's user, or None."""
        for server in self.resolvers():
            with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(4)
                try:
                    u.connect((server, 53))
                    u.send(data)
                    for _ in range(4):
                        answer = u.recv(65535)
                        if answer[:2] == data[:2]:
                            return answer
                except OSError:
                    continue
        return None

    def stream_dns(self, conn, six):
        """DNS over TCP (a long answer, or a program that asks so): each question as it comes, to the first name
        server over TCP."""
        try:
            peer = conn.getpeername()[:2]
            dst = egress_original(conn, six)
        except OSError:
            return self.reset(conn, "gone")
        uid = self.caller(conn, peer, dst)
        if uid is None:
            return egress_reset(conn)
        flow = self.begin_flow(uid, [conn])          # in the agent user's own limit, as each of its connections
        if flow is None:
            return self.reset(conn, "too many")
        flow.key = ()                           # no row of its own: each question counts as DNS
        up, deadline = None, time.monotonic() + EGRESS_STREAM
        try:
            conn.settimeout(EGRESS_PATIENCE)
            for _ in range(256):
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                conn.settimeout(min(EGRESS_PATIENCE, left))
                size = self.exactly(conn, 2, deadline)
                if size is None:
                    return
                data = self.exactly(conn, struct.unpack("!H", size)[0], deadline)
                if data is None:
                    return
                asked = egress_dns_question(data)
                if up is None:
                    server = self.resolvers()[0]
                    up = socket.create_connection((server, 53), timeout=EGRESS_PATIENCE)
                up.sendall(size + data)
                head = self.exactly(up, 2)
                answer = self.exactly(up, struct.unpack("!H", head)[0]) if head else None
                if answer is None:
                    return
                if asked:
                    self.counts.add(uid, asked[0] or ".", 53, "pass", "dns", "", dns=1)
                    self.names.learn(uid, asked[0], egress_dns_answers(answer), egress_dns_ttl(answer))
                conn.sendall(head + answer)
        except (OSError, struct.error):
            pass
        finally:
            for s in (conn, up):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            self.end(flow)

    @staticmethod
    def exactly(sock, size, deadline=None):
        """`size` bytes, or None; with a deadline, each read waits no longer than the time that is left."""
        data = b""
        while len(data) < size:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                sock.settimeout(min(EGRESS_PATIENCE, left))
            try:
                part = sock.recv(size - len(data))
            except socket.timeout:
                return None
            if not part:
                return None
            data += part
        return data

    # ---- the control socket: the service user's word, and the gate's own counts at a hand-over
    def control(self, conn):
        """One request on the control socket. The caller's UID first (SO_PEERCRED): a caller that is neither the
        service user nor the gate's own user is closed before one byte is read. Then one line, with a deadline for
        the whole of it, and at most EGRESS_CONTROLS requests at one time."""
        try:
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", cred)
        except OSError:
            conn.close()
            return
        own = uid == os.getuid()
        if not own and uid != egress_uid_of(self.conf["service_user"]):
            conn.close()
            return
        if not self.controls.acquire(blocking=False):
            conn.close()
            return
        try:
            line = egress_line(conn, EGRESS_LINE if own else EGRESS_ASK, 30)
            try:
                request = json.loads(line) if line else None
            except ValueError:
                request = None
            answer = self.control_answer(uid, request if isinstance(request, dict) else {})
            conn.sendall((json.dumps(answer) + "\n").encode())
        except OSError:
            pass
        finally:
            self.controls.release()
            conn.close()

    def control_answer(self, uid, request):
        op = request.get("op")
        if uid == os.getuid() and op == "merge":
            if self.ending:                 # a process that gives way takes no counts: the one that serves does
                return {"ok": False, "reason": "this gate gives way"}
            self.counts.merge(request.get("rows"))
            return {"ok": True}
        if uid != egress_uid_of(self.conf["service_user"]):
            return {"ok": False, "reason": "the gate answers this machine's Founderizer service only"}
        if op == "status":
            self.consider()
            return self.gate_state()
        if op == "counts":
            with self.lock:
                flows = list(self.flows)
            for flow in flows:
                self.told(flow)
            return {"ok": True, "rows": self.counts.take(), "since": self.since}
        if op == "policy":
            try:
                self.set_policy(request.get("policy"))
            except (Refused, OSError) as e:
                return {"ok": False, "reason": str(e)}
            return {"ok": True}
        return {"ok": False, "reason": "op is status, counts or policy"}

    @staticmethod
    def crashed(program):
        """How often the gate's process ended, with no stop that anybody asked for, while this program served, in the
        last EGRESS_CRASHES_HOUR (EGRESS_CRASHES, which the launcher writes from the unit's ExecStopPost)."""
        since = egress_uptime() - EGRESS_CRASHES_HOUR
        try:
            with open(EGRESS_CRASHES, encoding="ascii") as f:
                lines = f.read(1 << 20).splitlines()
        except (OSError, UnicodeDecodeError):
            return 0
        count = 0
        for line in lines:
            parts = line.split()
            try:
                count += len(parts) == 2 and parts[0] == program and float(parts[1]) > since
            except ValueError:
                pass
        return count

    def gate_state(self):
        """table: the version of the table that the kernel has now, by root's word (EGRESS_LOADED), or None.
        caller_mark: root's line on the callers' marks (EGRESS_CALLER_WHY), or None."""
        try:
            with open(EGRESS_LOADED, encoding="ascii") as f:
                text = f.read(16)
            table = int(text) if re.fullmatch(r"[0-9]{1,6}\n", text) else None
        except (OSError, UnicodeDecodeError):
            table = None
        try:
            with open(EGRESS_CALLER_WHY, encoding="ascii") as f:
                caller_mark = f.read(200).strip()
        except (OSError, UnicodeDecodeError):
            caller_mark = None
        overlaps = []
        if isinstance(self.conf, dict) and self.conf.get("group"):
            never = tuple(self.conf.get(k) for k in ("user", "service_user", "swap_user") if self.conf.get(k))
            egress_subids(egress_agents(self.conf["group"], never), held=overlaps)
        with self.lock:
            open_now, callers, resets = sum(self.open.values()), dict(self.callers), dict(self.resets)
        return {"ok": True, "program": self.program, "table": table, "knows_table": EGRESS_TABLE,
                "lookup": {"tcp": EGRESS_LOOKUP[socket.IPPROTO_TCP], "udp": EGRESS_LOOKUP[socket.IPPROTO_UDP]},
                "policy": self.policy, "mode": "records", "since": self.since,
                "open": open_now, "callers": callers, "resets": resets, "caller_mark": caller_mark,
                "handover": "trying" if self.trying else None,
                "failed": {"program": self.failed[0], "tries": self.failed[1]} if self.failed else None,
                "subuid_error": "EgressSubuidOverlap" if overlaps else None, "subuid_overlaps": overlaps}

    # ---- a new program: the hand-over with no cut (the swap proxy's, SwapProxy.consider and candidate)
    def consider(self):
        """At the service user's word: when the installed program is another than this process's own, it gets its
        try to take over. A program that failed gets its next try only after more words (4, then 16, 64, 256 and
        then each 1024)."""
        program = self.installed_program()
        if not (self.spawn and program and program != self.program):
            return
        with self.lock:
            if self.ending or self.trying:
                return
            if self.failed and self.failed[0] == program and self.failed[2] > 0:
                self.failed = (program, self.failed[1], self.failed[2] - 1)
                return
            if self.crashed(program) >= EGRESS_CRASHES_MOST:     # it ended that often after it took over
                return
            self.trying = True
        threading.Thread(target=self.candidate, args=(program,), daemon=True).start()

    def installed_program(self):
        """The SHA-256 of the installed vault program, read again only when the file changed."""
        try:
            info = os.stat(INSTALLED)
        except OSError:
            return None
        at = (info.st_mtime_ns, info.st_size, info.st_ino)
        if at != self.installed_at:
            try:
                with open(INSTALLED, "rb") as f:
                    self.installed = hashlib.sha256(f.read()).hexdigest()
            except OSError:
                return None
            self.installed_at = at
        return self.installed

    def candidate(self, program):
        try:
            taken = self.spawn(program, self.socks)
        except Exception as e:              # never a detail
            taken = f"the try failed ({type(e).__name__})"
        with self.lock:
            self.trying = False
            if taken is None:
                return
            if isinstance(taken, str):
                tries = self.failed[1] + 1 if self.failed and self.failed[0] == program else 1
                self.failed = (program, tries, min(4 ** tries, 1024))
            else:
                self.heir, self.ending = taken, True
        if isinstance(taken, str):
            log(f"egress: the gate of the new vault program did not start ({taken}): this gate goes on with the "
                f"program that it runs, and tries that program again later (try {tries})")
            return
        log("egress: the gate of a new vault program serves now")
        with self.cond:
            self.cond.notify_all()
        if self.parent and self.parent > 1 and os.getppid() == self.parent:
            try:
                os.kill(self.parent, signal.SIGTERM)
            except OSError:
                pass

    # ---- the loops
    def accept(self, name, kind, six):
        sock = self.socks[name]
        sock.settimeout(1)
        while not self.ending:
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.ending:
                    return
                time.sleep(0.05)
                continue
            conn.settimeout(None)
            target = {"out": lambda c: self.outbound(c, six, False), "local": lambda c: self.outbound(c, six, True),
                      "relay": self.relayed, "dnst": lambda c: self.stream_dns(c, six),
                      "control": self.control}[kind]
            if not self.start_held(target, conn):
                self.reset(conn, "no room")

    def datagrams(self, name):
        sock = self.socks[name]
        sock.settimeout(1)
        while not self.ending:
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.ending:
                    return
                continue
            uid = egress_udp_fast(peer[:2], self.resolvers())
            if uid is None or uid is False:         # a socket that the exact lookup does not find: the slow way
                try:
                    self.slow.put_nowait((sock, data, peer))
                except queue.Full:
                    pass                            # the program asks again; no other agent waits behind it
                continue
            self.take_question(sock, data, peer, uid)

    def take_question(self, sock, data, peer, uid=None):
        took = self.asked(data, peer, uid)
        if took is None:
            return
        if not self.start_held(self.question, sock, data, peer, *took):
            self.done_asking(took[0])

    def start_held(self, target, *args):
        """Start one handler's thread, holding one of EGRESS_THREADS and counted in `handlers` before it starts. False
        when there is no room or no thread."""
        if not self.threads.acquire(blocking=False):
            return False
        with self.lock:
            self.handlers += 1
        try:
            threading.Thread(target=self.held, args=(target,) + args, daemon=True).start()
        except RuntimeError:
            self.threads.release()
            with self.lock:
                self.handlers -= 1
            return False
        return True

    def slow_questions(self):
        """The one worker of the questions that the exact lookups did not place: a dump of the sockets of the
        question's port for each (egress_udp_uid), and it holds back no other question."""
        while not self.ending:
            try:
                sock, data, peer = self.slow.get(timeout=1)
            except queue.Empty:
                continue
            self.take_question(sock, data, peer)

    def serve_gate(self):
        """Serve until a new process serves; then end with the connections that this one holds, and give the new one
        the counts."""
        threads = []
        for name, kind, six in self.LISTENERS + (("control", "control", False),):
            if name in self.socks:
                loop = self.datagrams if kind == "dns" else self.accept
                args = (name,) if kind == "dns" else (name, kind, six)
                threads.append(threading.Thread(target=loop, args=args, daemon=True))
        threads.append(threading.Thread(target=self.slow_questions, daemon=True))
        for t in threads:
            t.start()
        self.loops = threads
        with self.cond:
            while not self.ending:
                self.cond.wait()
        for t in threads:                       # each loop sees `ending` within a second: no new connection after it
            t.join()
        with self.cond:
            while self.flows or self.asking or self.handlers:   # its connections, questions and handlers
                self.cond.wait()
        for flow in list(self.flows):
            self.told(flow)
        egress_merge(self.counts.take(), self.conf.get("control") or EGRESS_CONTROL)


def egress_line(conn, limit, seconds):
    """One line of at most `limit` bytes, within `seconds` for the whole of it (a caller that sends one byte at a
    time does not hold the gate's thread), or "" when it does not come."""
    deadline, data = time.monotonic() + seconds, b""
    while not data.endswith(b"\n") and len(data) < limit:
        left = deadline - time.monotonic()
        if left <= 0:
            return ""
        conn.settimeout(left)
        try:
            part = conn.recv(min(65536, limit - len(data)))
        except socket.timeout:
            return ""
        if not part:
            break
        data += part
    return data.decode("utf-8", "replace") if data.endswith(b"\n") else ""


def egress_merge(rows, path=EGRESS_CONTROL, tries=5):
    """The counts of a gate that gave way, to the gate that serves now (its own user: Egress.control_answer, merge). A gate
    that gives way answers no: then the next one in a moment."""
    if not rows:
        return True
    line = (json.dumps({"op": "merge", "rows": rows}) + "\n").encode()
    for _ in range(tries):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect(path)
                s.sendall(line)
                if json.loads(egress_line(s, 4096, 10) or "{}").get("ok") is True:
                    return True
        except (OSError, ValueError):
            pass
        time.sleep(1)
    log(f"egress: {len(rows)} rows of counts did not reach the gate that serves now")
    return False


def egress_policy(value):
    """The policy that the hub gives through the service user, checked. Step 1 knows version 1 with the mode
    "records" (pass each connection, and count it); a policy of another version or mode is refused, and the gate keeps
    the last one."""
    if not isinstance(value, dict) or value.get("version") != EGRESS_POLICY:
        raise Refused(f"this gate takes a policy of version {EGRESS_POLICY}")
    if value.get("mode") != "records":
        raise Refused("this gate takes the mode records only")
    return {"version": EGRESS_POLICY, "mode": "records"}


def egress_uptime():
    """Seconds since this machine's boot (/proc/uptime): the clock of EGRESS_CRASHES, which lasts one boot in /run, as
    the launcher reads it too. No step of the wall clock moves it."""
    try:
        with open("/proc/uptime", encoding="ascii") as f:
            return float(f.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return time.monotonic()


def egress_policy_taken(state=None):
    """Whether this program takes the policy that a gate stored here (no policy is taken too). A policy of a version
    or a mode that this program does not know was stored by a later program, so this one must not serve in its place:
    it would refuse less than that policy says. So the launcher's fallback to the safe copy of an earlier root step
    never drops a later step's refusals (a review of 17 November 2026); the table stays while no gate serves. Two
    rules follow for each later program: it takes every older policy, and it stores an older one that the hub gives
    (a release that goes back); else a server can be left with no program that starts."""
    try:
        with open(os.path.join(state or EGRESS_STATE, "policy.json"), encoding="utf-8") as f:
            value = json.load(f)
    except (OSError, ValueError):
        return True
    try:
        egress_policy(value)
    except Refused:
        return False
    return True


def egress_take_spec(socks, pipe):
    """The --take argument of a hand-over: name=fd for each listener, and the pipe."""
    return ",".join(f"{name}={sock.fileno()}" for name, sock in sorted(socks.items())) + f",pipe={pipe}"


def egress_candidate(config, program, socks):
    """Start the installed program as the gate that takes over from this process (Egress.candidate): a child with
    each listener and one pipe, as swap_candidate does for the swap proxy. The child (a Popen) when it says that it
    serves; None when the installed file changed again (an update is in the middle); else the reason as text.

    The contract that a later version keeps: the arguments `egress --config <file> --take name=fd,...,pipe=fd`, the
    word EGRESS_SERVES on the pipe only after systemd has MAINPID, the counts of a gate that gave way through its
    own user's op "merge", and SIGTERM as the end of the process before."""
    try:
        with open(INSTALLED, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != program:
                return None
    except OSError:
        return None
    if not os.environ.get("NOTIFY_SOCKET"):
        return SWAP_NO_UNIT
    mine = theirs = child = None
    try:
        mine, theirs = os.pipe()
        fds = tuple(s.fileno() for s in socks.values()) + (theirs,)
        child = subprocess.Popen([sys.executable, "-I", INSTALLED, "egress", "--config", config, "--take",
                                  egress_take_spec(socks, theirs)], pass_fds=fds, stdin=subprocess.DEVNULL)
        os.close(theirs)
        theirs = None
        look = select.poll()
        look.register(mine, select.POLLIN)
        ready = look.poll(EGRESS_CANDIDATE * 1000)
        if ready and os.read(mine, 16) == EGRESS_SERVES:
            return child
        if ready:
            try:
                reason = f"exit {child.wait(timeout=5)}"
            except subprocess.TimeoutExpired:
                reason = "it did not say that it serves"
        else:
            reason = f"no word in {EGRESS_CANDIDATE} seconds"
    except Exception as e:              # never a detail
        reason = f"the try failed ({type(e).__name__})"
    finally:
        for end in (mine, theirs):
            if end is not None:
                try:
                    os.close(end)
                except OSError:
                    pass
    if child is not None and child.poll() is None:
        child.kill()
        child.wait()
        reason += ", and it was ended"
    if child is not None:
        swap_notify(f"MAINPID={os.getpid()}")
    return reason


def egress_taken(spec, ports=None):
    """{name: socket} and the pipe from a --take argument, each checked: the gate's own listener at its own address
    and port, and no other socket. Raises SystemExit."""
    ports = dict(EGRESS_PORTS, **(ports or {}))
    want = {name: (socket.AF_INET6 if six else socket.AF_INET,
                   socket.SOCK_DGRAM if kind == "dns" else socket.SOCK_STREAM,
                   ("::1" if six else "127.0.0.1", ports[kind if kind != "dnst" else "dns"]))
            for name, kind, six in Egress.LISTENERS}
    socks, pipe = {}, None
    for part in spec.split(","):
        name, _, number = part.partition("=")
        if not number.isdigit():
            raise SystemExit("--take is for the gate's own hand-over.")
        if name == "pipe":
            pipe = int(number)
            continue
        try:
            sock = socket.socket(fileno=int(number))
        except OSError:
            raise SystemExit(f"The gate cannot take over: {name} is no socket.") from None
        if name == "control":
            ok = sock.family == socket.AF_UNIX and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
        elif name in want:
            family, kind, address = want[name]
            here = sock.getsockname()[:2]
            ok = sock.family == family and sock.type == kind and here == address and \
                (kind == socket.SOCK_DGRAM or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0)
        else:
            ok = False
        if not ok:
            raise SystemExit(f"The gate cannot take over: it did not get its own {name}.")
        socks[name] = sock
    if pipe is None or "control" not in socks or "out4" not in socks:
        raise SystemExit("The gate cannot take over: its listeners or its pipe are missing.")
    return socks, pipe


def egress_selftest():
    """The readers on fixed bytes: a program that cannot read a name must not serve (the launcher then starts the
    safe copy)."""
    name = b"example.test"
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(sni)) + sni
    hello = b"\x16\x03\x01" + struct.pack("!H", len(body) + 4) + b"\x01" + struct.pack("!I", len(body))[1:] + body
    question = bytes.fromhex("12340100000100000000000003777777076578616d706c6503636f6d0000010001")
    return egress_sni(hello) == ("done", "example.test") and \
        egress_sni(hello[:20]) == ("more", None) and \
        egress_http_host(b"GET / HTTP/1.1\r\nHost: example.test:8080\r\n\r\n") == ("done", "example.test") and \
        egress_dns_question(question) == ("www.example.com", 1)


def egress_main(config, take=None, check=False):
    """`vault.py egress`: the gate, as its own user, from the launcher (EGRESS_LAUNCH). With check: the start check
    alone (the launcher's), and nothing listens. take: the listeners and the pipe of a hand-over."""
    unchangeable(os.path.realpath(__file__), "The vault program")
    try:
        conf = egress_config(config)
    except Refused as e:
        raise SystemExit(f"The gate does not start: {e}.") from None
    if os.getuid() != egress_uid_of(conf["user"]):
        raise SystemExit(f"The gate runs as {conf['user']}, and as no other user.")
    try:
        with open(SWAP_LOW_PORTS, encoding="ascii") as f:
            low = int(f.read().strip())
    except (OSError, ValueError):
        low = None
    if low is not None and low <= EGRESS_LOW_PORT:
        raise SystemExit(f"The gate does not start: on this machine each user can listen on its ports "
                         f"(net.ipv4.ip_unprivileged_port_start is {low}).")
    try:
        with open(EGRESS_RULES, encoding="utf-8") as f:
            table = egress_rules_version(f.readline() + "\n")
    except OSError:
        table = None
    if table is not None and table > EGRESS_TABLE:      # none yet: the root step writes it after the gate serves
        raise SystemExit(f"The gate of this program knows the table up to version {EGRESS_TABLE}, and the table is "
                         f"{table}: the safe copy, which matches it, serves.")
    if not egress_policy_taken():
        raise SystemExit(f"The gate does not start: a later program stored a policy that this program does not take "
                         f"(it takes version {EGRESS_POLICY}), and it would refuse less than that policy says. The "
                         f"table stays, so each agent reaches the hub and nothing else until a program that takes the "
                         f"policy serves. To go back to this program on purpose, remove "
                         f"{os.path.join(EGRESS_STATE, 'policy.json')} as root: the gate then takes the hub's policy "
                         f"at the service's next reading.")
    if not os.access("/proc/net/tcp", os.R_OK) or not egress_selftest():
        raise SystemExit("The gate does not start: it cannot read the kernel's table of sockets, or its own readers "
                         "fail their check.")
    lookup = egress_lookup_check()
    for protocol, works in lookup.items():
        if works is False and not check:
            log(f"egress: the kernel's lookup of a {protocol} socket does not work on this machine: the gate reads "
                f"/proc for it, which is slow when the machine has many sockets")
    if check:
        return 0
    if take and not os.environ.get("NOTIFY_SOCKET"):
        raise SystemExit("The gate cannot take over under this unit: systemd gave it no NOTIFY_SOCKET.")
    socks, pipe, parent = None, None, os.getppid()
    if take:
        socks, pipe = egress_taken(take)
    gate = Egress(conf, socks=socks, program=swap_program(),
                  spawn=lambda new, listeners: egress_candidate(config, new, listeners),
                  parent=parent if take else None)

    def gave_way(signum, frame):
        """SIGTERM: a process that gave way gives the one that serves its counts first."""
        if gate.ending:
            with gate.lock:
                flows = list(gate.flows)
            for flow in flows:
                gate.told(flow)
            egress_merge(gate.counts.take())
        os._exit(0)
    signal.signal(signal.SIGTERM, gave_way)
    if take:
        if not swap_notify(f"MAINPID={os.getpid()}\nREADY=1"):
            raise SystemExit("The gate cannot take over: systemd did not take its word.")
        try:                        # an end of this process now counts against its own program (the launcher)
            egress_write_root(EGRESS_RUNNING, f"{gate.program}\n", 0o644)
        except OSError:
            pass
        try:
            os.write(pipe, EGRESS_SERVES)
            os.close(pipe)
        except OSError:
            if os.getppid() == parent:
                raise SystemExit("The gate does not take over: the process that serves did not take its word.") \
                    from None
        log("egress: the outgoing gate serves, in the place of the process that served before")
    else:
        swap_notify("READY=1")
        log(f"egress: the outgoing gate serves the agent users of this machine (records only), table {table}")
    gate.serve_gate()
    return 0


# The gate's own service: its own user, the right to its low ports and no other, and nothing of the store. A new
# vault program takes over as a new process with no cut (Egress.consider, at the service user's word), and
# NotifyAccess=all lets that process tell systemd that it is the main process now. Its launcher, not the program,
# is ExecStart: it starts the installed program when that program passes its own start check, else the safe copy;
# and ExecStopPost, as the gate's own user, counts an end of the gate that nobody asked for against its program.
EGRESS_UNIT = """[Unit]
Description=Founderizer's outgoing gate (each connection and DNS question of an agent user, recorded)
Before=systemd-user-sessions.service cron.service
StartLimitIntervalSec=0

[Service]
User={user}
Group={user}
ExecStart={launch}
ExecStopPost={launch} --stopped
NotifyAccess=all
RuntimeDirectory=founderizer-egress
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
StateDirectory=founderizer-egress
StateDirectoryMode=0700
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LimitCORE=0
LimitNOFILE=65536
TasksMax=16384
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"""

# The kernel rules at boot, before a user's services and cron, and again at each change of the machine's groups (a
# new agent user, the swap proxy's user), of the agents' sub-uids and of the browsers' ports (a path unit for each).
# Root runs the safe copy, which only a root step changes, as it does the table: the two always match.
EGRESS_RULES_UNIT = """[Unit]
Description=Founderizer's outgoing gate: the kernel rules, their sets and the closures
DefaultDependencies=no
StartLimitIntervalSec=0
Wants=network-pre.target
After=local-fs.target systemd-sysctl.service
Before=network-pre.target shutdown.target systemd-user-sessions.service cron.service
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {safe} egress-rules --config {conf}

[Install]
WantedBy=sysinit.target
"""

# One path unit for each file that the step reads. systemd watches the folder above a file that is not there (/etc
# for /etc/fleet-browser/ports, before the browsers' parts come), at each new file there sets every watch of the same
# path unit up again, and loses the events that its other watches had waiting: under systemd 255 a new agent user and
# a change of the group docker then started no step at all (17 November 2026).
# These units and the timer below keep of systemd's default dependencies only the two for a shutdown. They come before
# the rules' step, because they start it (systemd's own order), and the step comes before the network. By default they
# would come after sysinit.target, which waits for the network where cloud-init runs before it (Ubuntu 24.04): a circle,
# which systemd opens at each boot by leaving out a job of it, by chance the step itself, or its timer and these units.
# On Ubuntu 26.04 cloud-init can ask for the network itself, while it runs: systemd sees no circle there, leaves out
# nothing, and the start stands still with no network (30 December 2026).
EGRESS_PATH_UNIT = """[Unit]
Description=Founderizer's outgoing gate: the kernel rules again at each change of {watched}
DefaultDependencies=no
Before=shutdown.target
Conflicts=shutdown.target

[Path]
PathChanged={watched}
Unit={rules}.service

[Install]
WantedBy=paths.target
"""

EGRESS_LAUNCHER = """#!/bin/sh
# Founderizer's outgoing gate (vault.py, "the outgoing gate"). Root's: `vault.py configure --egress on` writes it.
# It starts the gate of the installed vault program, or, when that program does not start it, the gate of the safe
# copy that the last root step kept, which always matches the kernel rules, or of the safe copy of before. With
# --stopped (the unit's ExecStopPost) it counts an end of the gate that nobody asked for (a crash, a kill, a start
# that failed) against the program that ran ({running}); while a program has {most} such ends in the last {hour}
# seconds since boot, an earlier one serves, so a program that passes its check and stops later does not keep the gate
# down. When each of them ended that often, the first one that starts serves. The file keeps that hour.
conf={conf}
installed={installed}
if [ "$1" = "--stopped" ]; then
    if [ "$SERVICE_RESULT" != "success" ] && [ -f {running} ] && read -r hash < {running}; then
        now=$(cut -d. -f1 /proc/uptime)
        {{ if [ -f {crashes} ]; then awk -v since=$((now - {hour})) '$2 > since' {crashes}; fi
          echo "$hash $now"; }} > {crashes}.new && mv -f {crashes}.new {crashes} || true
    fi
    exit 0
fi
rm -f {running}
since=$(($(cut -d. -f1 /proc/uptime) - {hour}))
for most in {most} 1000000; do
    for program in "$installed" {safe} {before}; do
        [ -f "$program" ] || continue
        hash=$(sha256sum "$program" 2>/dev/null | cut -d' ' -f1)
        ended=$(awk -v h="$hash" -v since="$since" '$1 == h && $2 > since' {crashes} 2>/dev/null | wc -l)
        if [ "${{ended:-0}}" -ge "$most" ]; then
            echo "founderizer-egress: $program ended $ended times with no stop asked for, so an earlier one serves" >&2
            continue
        fi
        if /usr/bin/python3 -I "$program" egress --config "$conf" --check; then
            echo "$hash" > {running} || true
            exec /usr/bin/python3 -I "$program" egress --config "$conf"
        fi
        echo "founderizer-egress: $program does not start the gate" >&2
    done
done
exit 1
"""


# The rules' step again every 5 minutes: it loads the table again after a flush that no unit saw (`nft flush ruleset`
# or `nft -f /etc/nftables.conf` by hand), and tries again a load that failed, or a set whose change no path unit saw.
EGRESS_TIMER_UNIT = """[Unit]
Description=Founderizer's outgoing gate: the kernel rules again every 5 minutes
DefaultDependencies=no
Before=shutdown.target
Conflicts=shutdown.target

[Timer]
OnBootSec=5min
OnUnitInactiveSec=5min
Unit={rules}.service

[Install]
WantedBy=timers.target
"""

# nftables.service loads /etc/nftables.conf at its start and its reload, and the stock text of that file begins with
# `flush ruleset`; its stop runs `nft flush ruleset`. Each one takes the gate's table away with every other table, so
# root's rules step runs after each of them and loads the table again (a review of 17 November 2026). After
# systemd-sysctl, as the rules' own unit: at a boot the step then sees what a file of sysctl.d gives the machine
# (egress_caller_accept). Its own file name: the browsers' parts have a drop-in of their own for the same unit.
EGRESS_NFT_UNIT = "nftables.service"
EGRESS_NFT_DROPIN = """# Founderizer's outgoing gate: its kernel rules again after this unit loads or flushes the
# kernel's rules (vault.py, egress_rules). Root's: `vault.py configure --egress on` writes it.
[Unit]
After=systemd-sysctl.service

[Service]
ExecStartPost=-+/usr/bin/python3 -I {safe} egress-rules --config {conf} --table
ExecReload=-+/usr/bin/python3 -I {safe} egress-rules --config {conf} --table
ExecStopPost=-+/usr/bin/python3 -I {safe} egress-rules --config {conf} --table
"""


def egress_paths():
    """{path unit: the file that it watches}: the groups (a new agent user), the sub-uids, the browsers' ports and
    ports.py's ports.json, whose hub's port is a port that no step line may name (egress_kept_ports)."""
    return {EGRESS_RULES_SERVICE: "/etc/group", EGRESS_SUBUID_PATH: EGRESS_SUBUID, EGRESS_BROWSER_PATH: EGRESS_BROWSER,
            EGRESS_KEPT_PATH: EGRESS_KEPT_CONF}


def egress_watch_units():
    """The units that start the rules' step, for one systemctl command: a path unit for each file, and the timer."""
    return " ".join([f"{unit}.path" for unit in egress_paths()] + [f"{EGRESS_RULES_SERVICE}.timer"])


def egress_unload():
    """The shell that takes the table and the rules file away, under the rules' step's lock, so that no step that read
    the rules file before loads the table after its delete. The table first, and root's files only once it is gone:
    each agent then connects as before, and the swap proxy by itself. Its exit code is for egress_left: with any but 0
    no file went."""
    return (f"flock {EGRESS_LOCK} sh -c '{EGRESS_NFT} delete table inet founderizer_egress >/dev/null 2>&1; "
            f"{egress_look()} || exit; "
            f"rm -f {EGRESS_LOADED} {EGRESS_FEATURES} {EGRESS_CALLER_WHY}; {egress_caller_back()}; "
            f"rm -f {EGRESS_RULES}; :'\n")


def egress_dropin(section, key, which):
    return (f"# Founderizer's outgoing gate: the closure of this service for the agent users, at each start, before\n"
            f"# the service opens its socket (vault.py, egress_close). Root's: `vault.py configure --egress on`.\n"
            f"[{section}]\n{key}=-{'+' if section == 'Service' else ''}/usr/bin/python3 -I {EGRESS_SAFE} egress-close "
            f"--config {EGRESS_CONF} {which}\n")


def egress_files(conf_text):
    """{path: (text, mode)} of each root-owned file of the gate but the safe copy and the D-Bus policy."""
    files = {EGRESS_CONF: (conf_text, 0o644), EGRESS_RULES: (egress_table(None), 0o644),
             EGRESS_LAUNCH: (EGRESS_LAUNCHER.format(conf=EGRESS_CONF, installed=INSTALLED, safe=EGRESS_SAFE,
                                                    before=EGRESS_BEFORE,
                                                    running=EGRESS_RUNNING, crashes=EGRESS_CRASHES,
                                                    most=EGRESS_CRASHES_MOST, hour=EGRESS_CRASHES_HOUR), 0o755),
             f"{EGRESS_UNITS}/{EGRESS_SERVICE}.service":
                 (EGRESS_UNIT.format(user=EGRESS_USER, launch=EGRESS_LAUNCH), 0o644),
             f"{EGRESS_UNITS}/{EGRESS_RULES_SERVICE}.service":
                 (EGRESS_RULES_UNIT.format(safe=EGRESS_SAFE, conf=EGRESS_CONF), 0o644),
             **{f"{EGRESS_UNITS}/{unit}.path": (EGRESS_PATH_UNIT.format(watched=watched, rules=EGRESS_RULES_SERVICE),
                                                0o644) for unit, watched in egress_paths().items()},
             f"{EGRESS_UNITS}/{EGRESS_RULES_SERVICE}.timer": (EGRESS_TIMER_UNIT.format(rules=EGRESS_RULES_SERVICE),
                                                             0o644),
             f"{EGRESS_UNITS}/{EGRESS_NFT_UNIT}.d/founderizer-egress.conf":
                 (EGRESS_NFT_DROPIN.format(safe=EGRESS_SAFE, conf=EGRESS_CONF), 0o644)}
    for unit, (section, key, which) in EGRESS_DROPINS.items():
        files[f"{EGRESS_UNITS}/{unit}.d/founderizer-egress.conf"] = (egress_dropin(section, key, which), 0o644)
    files[EGRESS_MODPROBE] = ("# Founderizer's outgoing gate: the socket families whose transport is a kernel socket, "
                              "which the kernel rules\n# cannot read as an agent's (vault.py, EGRESS_FAMILIES). Root's: "
                              "`vault.py configure --egress on` writes it.\n" +
                              "".join(f"install {m} /bin/false\n" for m in EGRESS_FAMILIES), 0o644)
    return files


def egress_reading():
    """The shell that reads the gate's state for the root step. It changes nothing."""
    files = " ".join(shlex.quote(p) for p in sorted(egress_files("").keys()) + [EGRESS_SAFE, INSTALLED])
    return ("id -u %(u)s >/dev/null 2>&1 && echo euser=yes || echo euser=no\n"
            "echo elow=$(cat %(low)s 2>/dev/null)\n"
            "test -x %(nft)s && echo enft=yes || echo enft=no\n"
            "echo eactive=$(systemctl is-active %(gate)s 2>/dev/null || true)\n"
            "echo eenabled=$(systemctl is-enabled %(gate)s 2>/dev/null || true)\n"
            "echo erestarts=$(systemctl show -p NRestarts --value %(gate)s 2>/dev/null || echo unknown)\n"
            "echo epath=$(for u in %(watch)s; do systemctl is-active $u 2>/dev/null || true; done | sort -u | "
            "paste -sd, -)\n"
            "echo erules=$(systemctl is-enabled %(rules)s.service 2>/dev/null || true)\n"
            "echo efeatures=$(cat %(features)s 2>/dev/null | paste -sd, -)\n"
            "echo eswap=$(systemctl is-active %(swap)s 2>/dev/null || true)\n"
            "echo eswap_at=$(date -d \"$(systemctl show -p ExecMainStartTimestamp --value %(swap)s 2>/dev/null)\" +%%s "
            "2>/dev/null)\n"
            "echo eprogram_at=$(stat -c %%Y %(installed)s 2>/dev/null)\n"
            # the gate's user can put another file there: 64 characters, no wait, and nothing but a hash
            "echo erunning=$(timeout 5 head -c 64 %(running)s 2>/dev/null | tr -dc 0-9a-f)\n"
            "echo elisten=$(ss -Hltn 'sport = :%(out)d' 2>/dev/null | wc -l)\n"
            "echo eports=$(ss -Hltnu 2>/dev/null | awk '{print $5}' | grep -oE ':(877|878|879|880)$' | tr -d : | "
            "sort -u | tr '\\n' ' ')\n"
            "for f in %(files)s; do echo \"hash $(sha256sum \"$f\" 2>/dev/null | cut -d' ' -f1) $f\"; done\n") % {
                "u": EGRESS_USER, "low": SWAP_LOW_PORTS, "nft": EGRESS_NFT, "gate": EGRESS_SERVICE,
                "rules": EGRESS_RULES_SERVICE, "swap": SWAP_SERVICE, "installed": INSTALLED,
                "watch": egress_watch_units(), "features": EGRESS_FEATURES, "running": EGRESS_RUNNING,
                "out": EGRESS_PORTS["out"], "files": files}


def egress_conf_text(broker, service_user=EGRESS_SERVICE_USER):
    """The gate's configuration, from the broker's (its hub, the address that the join line gave)."""
    hub = urllib.parse.urlsplit(str(broker.get("hub") or ""))
    try:
        address = str(ipaddress.ip_address(hub.hostname or ""))
    except ValueError:
        raise ConfigureStop("The hub's address in this machine's vault configuration is no IP address, so the gate "
                            "cannot let its connections go direct. Nothing changed.") from None
    ports = sorted({hub.port or 80, EGRESS_GIT_PORT})
    return json.dumps({"egress": EGRESS_KEY, "user": EGRESS_USER, "service_user": service_user,
                       "swap_user": SWAP_USER, "group": str(broker.get("worker_group") or EGRESS_GROUP),
                       "hub": address, "hub_ports": ports}, indent=2) + "\n"


def configure_egress(egress, check, run, broker, settle, rules=None, close=None):
    """The gate's part of the root step (`configure --egress on|off|keep`): the parts of the proposal's section 8 in
    its order. Returns (changes, {the answer's egress fields}) or raises ConfigureStop. rules: the rules' step
    (egress_rules), which a test gives. "keep" never switches. It brings root's parts of a gate that is on to the
    installed program, once the gate itself runs that program: a release changes the kernel rules and their sets in
    this way, and the safe copy is never a program that did not serve yet. A fault there goes to the answer and the
    server's journal, and stops no run: the other steps of `configure` are the keys' own."""
    rules = rules or (lambda conf: egress_rules(conf, run))
    before = readings(run(egress_reading())[1])
    hashes = {}
    for line in run(egress_reading())[1].splitlines():
        if line.startswith("hash "):
            parts = line.split(" ", 2)
            if len(parts) == 3:
                hashes[parts[2]] = parts[1]
    loaded = egress_loaded(run)
    state = {"egress": before.get("eactive") == "active" and loaded is not None, "egress_table": loaded}
    if egress == "keep":
        new = hashes.get(INSTALLED)
        if not (state["egress"] and hashes.get(EGRESS_RULES) and new and before.get("erunning") == new):
            return [], state
        try:
            return configure_egress("on", check, run, broker, settle, rules, close)
        except Exception as e:          # also a full disk: the keys' step goes on
            fault = str(e) or type(e).__name__
            if not check:
                run(f"logger -t {EGRESS_SERVICE} {shlex.quote(fault[:800])}")
            return [], dict(state, egress_fault=fault)
    # Each agent user in a container group, which the step takes out: said first, so that a person who put an agent
    # into the group docker by hand learns it before the table loads (the proposal's section 8)
    members, agents = [], set(egress_agents(str(broker.get("worker_group") or EGRESS_GROUP),
                                            (EGRESS_USER, EGRESS_SERVICE_USER, SWAP_USER)))
    for group in EGRESS_CONTAINER_GROUPS:
        try:
            g = grp.getgrnam(group)
        except KeyError:
            continue
        members += [f"{u}:{group}" for u in g.gr_mem if egress_uid_of(u) in agents]
    if members:
        state["groups_to_leave"] = members
    if egress == "off":
        on_disk = any(hashes.get(p) for p in egress_files("").keys())
        if not on_disk and loaded is None and before.get("eactive") in ("", "inactive", "failed", "unknown"):
            return [], state
        if before.get("enft") != "yes":         # the kernel keeps a table whose program is gone
            raise ConfigureStop(f"This machine has no {EGRESS_NFT} (the package nftables) any more, so this step "
                                f"cannot see whether the gate's kernel rules are gone. Nothing of the gate changed. "
                                f"Install the package and run this step again.")
        if check:
            return ["the gate"], state
        try:
            conf = egress_config(EGRESS_CONF)
        except (Refused, OSError, SystemExit):
            conf = None
        # The order of the way back: the table first (each agent connects as before, and the swap proxy's own way
        # goes on through the gate that still runs), then the rules file (the swap proxy connects by itself), then the
        # gate, the units, the drop-ins and the closures.
        left = egress_left(run(egress_unload(), timeout=300)[0], "the gate's kernel rules")
        if left:                                # the gate still runs, and the agents still connect through it
            raise ConfigureStop(f"{left[0].upper()}{left[1:]}, so nothing else of the gate changed. Run this step "
                                f"again.")
        if egress_left(run(egress_look())[0]):  # the table came back, or nft gives no answer now: the gate stays
            raise ConfigureStop("The gate's rules file is gone, but a second look could not confirm that its kernel "
                                "rules are gone, so this step did not stop the gate. Run this step again.")
        script = (f"systemctl disable --now {egress_watch_units()} >/dev/null 2>&1 || true\n"
                  f"systemctl disable {EGRESS_RULES_SERVICE}.service >/dev/null 2>&1 || true\n"
                  f"systemctl disable --now {EGRESS_SERVICE} >/dev/null 2>&1 || true\nrm -rf {EGRESS_RUN}\n"
                  f"systemctl reset-failed {EGRESS_SERVICE} {EGRESS_RULES_SERVICE}.service >/dev/null 2>&1 || true\n"
                  + "".join(f"rm -f {shlex.quote(p)}\n" for p in egress_files("").keys() if p not in (EGRESS_CONF,))
                  + f"rm -f {EGRESS_DBUS}\nsystemctl daemon-reload\n"
                  "systemctl reload dbus.service >/dev/null 2>&1 || true\n")
        code, out, err = run(script, timeout=300)
        if conf is not None:
            (close or egress_open)(conf)
        if code != 0:
            raise ConfigureStop(f"The gate could not be taken away: {(err or out).strip()[-300:]}")
        return ["the gate"], {"egress": False, "egress_table": None}
    # on
    if before.get("enft") != "yes":
        raise ConfigureStop(f"This machine has no {EGRESS_NFT} (the package nftables), so the gate's kernel rules "
                            f"cannot load. Nothing of the gate changed.")
    low = before.get("elow", "")
    if low.isdigit() and int(low) <= EGRESS_LOW_PORT:
        raise ConfigureStop(f"On this machine each user can listen on the gate's ports "
                            f"(net.ipv4.ip_unprivileged_port_start is {low}), so an agent could take the gate's place. "
                            f"The gate is not switched on. Set net.ipv4.ip_unprivileged_port_start to 1024, its "
                            f"default, and run this step again.")
    if egress_uid_of(EGRESS_SERVICE_USER) is None:
        raise ConfigureStop(f"This machine has no user {EGRESS_SERVICE_USER}, the user of its Founderizer service, "
                            f"which gives the gate its policy. Nothing of the gate changed.")
    try:
        with open(INSTALLED, "rb") as f:
            program = f.read()
    except OSError:
        raise ConfigureStop(f"{INSTALLED} is not readable. Nothing of the gate changed.") from None
    files = egress_files(egress_conf_text(broker))
    want = {path: hashlib.sha256(text.encode()).hexdigest() for path, (text, _) in files.items()}
    want[EGRESS_SAFE] = hashlib.sha256(program).hexdigest()
    new_files = sorted(p for p, h in want.items() if hashes.get(p) != h)
    gate_again = before.get("eactive") != "active"
    if gate_again and before.get("eports"):
        raise ConfigureStop(f"Another program listens on the gate's port {before['eports'].split()[0]} of this "
                            f"machine, so the gate cannot start. Nothing of the gate changed.")
    table_new = loaded != EGRESS_TABLE
    installed_before = bool(hashes.get(EGRESS_RULES))      # root's rules file: a gate that this machine had already
    path_again = before.get("epath") != "active" or before.get("erules") != "enabled"
    # only at a first install: with a rules file there, the proxy uses the relay port already (swap_reach)
    swap_again = table_new and not installed_before and before.get("eswap") == "active" and \
        (before.get("eswap_at") or "0").isdigit() and (before.get("eprogram_at") or "0").isdigit() and \
        int(before.get("eswap_at") or 0) < int(before.get("eprogram_at") or 0)
    changes = [name for name, needed in (("the gate's user", before.get("euser") != "yes"),
                                         ("the gate's files", bool(new_files)), ("the gate", gate_again),
                                         ("the kernel rules", table_new or EGRESS_RULES in new_files),
                                         ("the rules' unit", path_again),
                                         ("the swap proxy", swap_again)) if needed]
    if check or not changes:
        return changes, dict(state, egress_state="would make" if changes else "there")
    if before.get("euser") != "yes":
        code, out, err = run(f"id -u {EGRESS_USER} >/dev/null 2>&1 || useradd --system --user-group --home-dir "
                             f"{EGRESS_STATE} --no-create-home --shell /usr/sbin/nologin {EGRESS_USER}\n")
        if code != 0:
            raise ConfigureStop(f"The user {EGRESS_USER} of the gate could not be made: {(err or out).strip()[-300:]}")
    if EGRESS_RULES in new_files:       # a text that this machine's nft refuses never takes the good one's place
        code, out, err = run(f"{EGRESS_NFT} -c -f - <<'FOUNDERIZER_EGRESS'\n{files[EGRESS_RULES][0]}"
                             f"FOUNDERIZER_EGRESS\n")
        if code != 0:
            raise ConfigureStop(f"This machine's {EGRESS_NFT} does not take the gate's kernel rules: "
                                f"{(err or out).strip()[-300:]}. No file of the gate changed.")
    folder = tempfile.mkdtemp(prefix="fleet-egress-configure-")

    def put(paths):
        """The program first and the rules last: a run of the rules' unit meanwhile never loads a new text with an old
        program, which leaves a set that only the new one knows empty."""
        script = f"set -e\ninstall -d -o root -g root -m 755 {EGRESS_DIR} {EGRESS_LIB}\n"
        for i, path in enumerate(sorted(paths, key=lambda p: (p == EGRESS_RULES, p != EGRESS_SAFE, p))):
            local = os.path.join(folder, str(i))
            if path == EGRESS_SAFE:
                with open(local, "wb") as f:
                    f.write(program)
                mode = 0o644
                script += f"if [ -f {path} ]; then cp -p {path} {EGRESS_BEFORE}.new; mv -f {EGRESS_BEFORE}.new " \
                          f"{EGRESS_BEFORE}; fi\n"
            else:
                text, mode = files[path]
                with open(local, "w", encoding="utf-8") as f:
                    f.write(text)
            script += (f"install -d -o root -g root -m 755 {shlex.quote(os.path.dirname(path))}\n"
                       f"install -o root -g root -m {mode:o} {shlex.quote(local)} {shlex.quote(path + '.new')}\n"
                       f"mv -f {shlex.quote(path + '.new')} {shlex.quote(path)}\n")
        code, out, err = run(script + "systemctl daemon-reload\n", timeout=300)
        if code != 0:
            raise ConfigureStop(f"The gate's files could not be put in place: {(err or out).strip()[-300:]}")

    try:
        # 1. Every file but the rules file, whose existence tells the swap proxy to use the gate: it comes only after
        # the gate serves. A gate that runs keeps running: a new unit or launcher counts from its next start, and a
        # new program comes by the hand-over, which cuts nothing.
        put([p for p in new_files if p != EGRESS_RULES or installed_before])
        if gate_again:
            run(f"systemctl enable {EGRESS_SERVICE} >/dev/null 2>&1\nsystemctl reset-failed {EGRESS_SERVICE} "
                f">/dev/null 2>&1 || true\nsystemctl restart {EGRESS_SERVICE}\nsleep {settle}\n", timeout=300)
        now = readings(run(egress_reading())[1])
        if now.get("eactive") != "active" or now.get("elisten") in ("", "0"):
            if installed_before or loaded is not None:
                # A gate that this machine had already: its table stays, as while any gate does not run (the
                # proposal's section 5.4), with the new rules file, and the hub's server watch tells the manager
                raise ConfigureStop(f"The gate of this machine is {now.get('eactive') or 'not running'} {settle} "
                                    f"seconds after its start. Its kernel rules stay, so each agent reaches the hub "
                                    f"and nothing else until the gate serves. Read `journalctl -u {EGRESS_SERVICE} "
                                    f"-n 30` on this machine: the gate says why on its first line.")
            # A first install whose gate does not start: the table, the rules file and the rules' units go, so that
            # each agent and the swap proxy connect as before, with no record.
            run(egress_unload()
                + f"systemctl disable --now {egress_watch_units()} >/dev/null 2>&1 || true\n"
                f"systemctl disable {EGRESS_RULES_SERVICE}.service >/dev/null 2>&1 || true\n", timeout=300)
            raise ConfigureStop(f"The gate of this machine is {now.get('eactive') or 'not running'} {settle} seconds "
                                f"after its start, so the kernel rules are not loaded and each agent connects as "
                                f"before. Read `journalctl -u {EGRESS_SERVICE} -n 30` on this machine: the gate says "
                                f"why on its first line.")
        # 2. The rules file, now that the gate serves; then the swap proxy of an older program starts again, so that
        # it uses the gate's relay port before the table keeps its user to that port.
        if EGRESS_RULES in new_files and not installed_before:
            put([EGRESS_RULES])
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if swap_again:
        run(f"systemctl restart {SWAP_SERVICE}\nsleep {settle}\n", timeout=300)
    # 3. The table, its sets, the closures, the D-Bus policy and the container groups; then its unit and the path
    # unit, for each boot and each change of the groups.
    try:
        done = rules(egress_config(EGRESS_CONF))
    except (Refused, OSError, SystemExit) as e:
        done = {"ok": False, "reason": str(e)}
    if not done.get("ok"):
        raise ConfigureStop(f"The gate runs, and its kernel rules did not load: {done.get('reason')}. Each agent "
                            f"connects as before" + (", with no record." if loaded is None else "."))
    run(f"systemctl enable {EGRESS_RULES_SERVICE}.service >/dev/null 2>&1\n"
        f"systemctl enable --now {egress_watch_units()} >/dev/null 2>&1\n", timeout=300)
    after = readings(run(egress_reading())[1])
    loaded = egress_loaded(run)
    if loaded != EGRESS_TABLE or after.get("epath") != "active":
        raise ConfigureStop(f"The gate's kernel rules are {'not loaded' if loaded is None else f'of version {loaded}'}"
                            f", or their path unit does not run ({after.get('epath') or 'not there'}). Read "
                            f"`journalctl -u {EGRESS_RULES_SERVICE} -n 30` on this machine.")
    return changes, {"egress": True, "egress_table": loaded, "egress_state": "made",
                     "groups_removed": done.get("groups_removed") or [], "closed": done.get("closed") or [],
                     "unclosed": done.get("unclosed") or []}


def egress_root_main(args, euid=None):
    """`vault.py egress-rules` and `vault.py egress-close`: as root, from a root-owned copy, with root's own
    configuration of the gate. One JSON line."""
    if (os.geteuid() if euid is None else euid) != 0:
        raise SystemExit(f"Run {args.cmd} as root.")
    unchangeable(os.path.realpath(__file__), "The vault program")
    try:
        conf = egress_config(args.config)
    except Refused as e:
        print(json.dumps({"ok": False, "reason": str(e)}))
        return 1
    if args.cmd == "egress-close" and args.which == "daemons":
        closed, unclosed = egress_daemons(conf)
        print(json.dumps({"ok": True, "closed": closed, "unclosed": unclosed}))
        return 0
    if args.cmd == "egress-close":
        closed, unclosed = egress_close(conf, args.which)
        print(json.dumps({"ok": True, "closed": closed, "unclosed": unclosed}))
        return 0
    answer = egress_rules(conf, table_only=args.table)
    print(json.dumps(answer))
    return 0 if answer.get("ok") else 1


# ---------------------------------------------------------------- the fleet's own store: its operations

def owned_by(path, info, mode):
    """A file of the store that belongs to the vault user and that no one else can read."""
    os.chmod(path, mode)
    if os.geteuid() == 0:
        os.chown(path, info.pw_uid, info.pw_gid)


def store_init(config, user=None, keygen="age-keygen"):
    """The fleet's own store, in one operation (as root): the store key and an empty store in the broker's state
    folder, owned by the vault user and readable by no one else. **Safe to run again**: a key or a store that is
    there is kept, because a new key would leave every saved value unreadable. It reads no value and writes no
    configuration: the configuration already names both files. Returns what it made.

    For a central vault it also makes the vault's own key (age_key), to which the owner seals a new value, and keeps
    that one too when it is there. With no user named, the user is the one that the service runs as: fleet-vault, or
    founderizer-vault (CENTRAL_USER) for a central vault."""
    conf = load_config(config)          # it names the store: load_config refuses one that does not
    user = user or (CENTRAL_USER if conf.get("central") is True else "fleet-vault")
    try:
        info = pwd.getpwnam(user)
    except KeyError:
        raise SystemExit(f"There is no user {user}. Make the vault user first.") from None
    if info.pw_uid == 0 or admitted(conf, info.pw_uid):
        raise SystemExit("The store belongs to the vault user, never to root and never to a user that may ask the "
                         "broker.")
    folder, key, store = state_folder(conf), conf["store_key"], conf["store"]
    if os.path.dirname(os.path.abspath(key)) != folder:
        raise SystemExit(f"store_key must be in the broker's state folder ({folder}).")
    central = conf.get("central") is True
    if central and any(os.path.dirname(os.path.abspath(conf[k])) != folder for k in ("age_key", "state")):
        raise SystemExit(f"age_key and state must be in the central vault's state folder ({folder}).")
    made = []
    if not os.path.isdir(folder):
        os.makedirs(folder, mode=0o700)
        made.append("folder")
    os.chmod(folder, 0o700)
    if os.geteuid() == 0:
        os.chown(folder, info.pw_uid, info.pw_gid)
    if not os.path.exists(key):
        r = run([keygen, "-o", key], None)
        if r is None or r.returncode != 0 or not os.path.exists(key):
            raise SystemExit("The store key could not be made. Is age-keygen installed?")
        made.append("key")
    owned_by(key, info, 0o600)
    with open(key, encoding="utf-8") as f:              # as root, before the store is written for the vault user
        m = re.search(r"^# public key: (age1[0-9a-z]{58})$", f.read(), re.M)
    if not m:
        raise SystemExit(f"The store key file has no public key line: {key}")
    own = None
    if central:
        if not os.path.exists(conf["age_key"]):
            r = run([keygen, "-o", conf["age_key"]], None)
            if r is None or r.returncode != 0 or not os.path.exists(conf["age_key"]):
                raise SystemExit("The central vault's key could not be made. Is age-keygen installed?")
            made.append("age_key")
        owned_by(conf["age_key"], info, 0o600)
        with open(conf["age_key"], encoding="utf-8") as f:
            own = re.search(r"^# public key: (age1[0-9a-z]{58})$", f.read(), re.M)
        if not own:
            raise SystemExit(f"The central vault's key file has no public key line: {conf['age_key']}")
    if not os.path.exists(store):
        r = run([conf["age"], "-a", "-r", m.group(1)], json.dumps({"v": STORE, "items": {}}, sort_keys=True))
        if r is None or r.returncode != 0 or ARMOR not in r.stdout:
            raise SystemExit("The empty store could not be locked. Is age installed?")
        fd = os.open(store, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(r.stdout)
            f.flush()
            os.fsync(f.fileno())
        made.append("store")
    owned_by(store, info, 0o600)
    return dict({"store": store, "store_key": key, "user": user, "made": made, "public_key": m.group(1)},
                **({"age_key": conf["age_key"], "recipient": own.group(1)} if central else {}))


def store_list(config):
    """The names in the fleet's own store: its items' references, titles and when they were saved. Never a value.
    Run it as the vault user."""
    conf = load_config(config)
    try:
        items = LocalStore(conf).opened()
    except Refused as e:
        raise SystemExit(str(e)) from None
    return [{"login": f"bws://{i}", "title": x["key"],
             "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(x["made_at"]))}
            for i, x in sorted(items.items(), key=lambda kv: kv[1]["made_at"])]


UNIT = """[Unit]
Description=Fleet vault broker for {agent} (keeps the store's key and the handover key away from agents)
After=network-online.target
Wants=network-online.target

[Service]
User={user}
Group={group}
ExecStart=/usr/bin/python3 {script} serve --config {config}
RuntimeDirectory=fleet-vault
ReadWritePaths=-/run/fleet-browser
RuntimeDirectoryMode=0750
StateDirectory=fleet-vault
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""

# The central vault's service (`unit --central`): its own user, the hub user's group for the socket, and no network
# at all. The program is the root-owned copy that `hubsetup.py central-vault` installs, wherever this one runs from.
CENTRAL_UNIT = """[Unit]
Description=Fleet central vault (seals a secret only to a key that the owner signed)

[Service]
User={user}
Group={group}
ExecStart=/usr/bin/python3 /usr/local/lib/fleet-vault-central/vault.py serve --config {config}
RuntimeDirectory=fleet-vault-central
RuntimeDirectoryMode=0750
StateDirectory=fleet-vault-central
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


# ---------------------------------------------------------------- this machine's own root step (configure)
#
# Part B of the changed key swap (the manager's choice C43, 15 November 2026): the one command that changes this
# machine's vault configuration after its install. It adds the owner's keys and never takes one away, so that the step
# of one Mac of the owner does not take the handovers of another; only its remove form (`--remove-owner-key`, F8 piece
# E1) takes a key out, for a Mac that the owner removed, and never the last one; it sets the fleet's ID where the vault
# has none; and it switches the key swap on or off. It runs only as root and only as the installed program
# (configure_main), as store-init does, so the code that root runs here is root's own: the program that the install put
# in place, or the one that fleet-vault-program took from a signed release above its floor
# (hubsetup.vault_program_script). Nothing of a checkout runs, and the hub names nothing. The owner's Mac runs it over
# SSH; join.sh and hub.sh run it at an install (`hubsetup.py key-swap`); `hubsetup.py vault --swap` calls it. No rule of
# the machine's sudoers file reaches it: the service user's two root commands are other programs, and its third right is
# to run commands as an agent user, which this command refuses (hubsetup.sudoers_text; test_key_swap.Configure holds
# both).
#
# Its last line on standard output is one JSON object, which the owner's app reads: {"ok": true, "state", "swaps",
# "swaps_from", "owner_keys", "fleet", "changed"}, or {"ok": false, "reason"} with exit 1.

INSTALLED = "/usr/local/lib/fleet-vault/vault.py"   # hubsetup.VAULT_LIB + "/vault.py": the one copy that configures
VAULT_CONF_PATH = "/etc/fleet-vault/vault.json"     # hubsetup.VAULT_CONF
VAULT_USER = "fleet-vault"                          # hubsetup.VAULT_USER: the broker's own user
SWAP_SERVICE = "fleet-vault-swap"                   # hubsetup.SWAP_SERVICE
SWAP_UNIT_PATH = "/etc/systemd/system/fleet-vault-swap.service"     # hubsetup.SWAP_UNIT
SWAP_PORT = 876                                     # hubsetup.SWAP_PORT: below 1024, where no user without the right
                                                    # can listen
SWAP_OPENSSL = "/usr/bin/openssl"
CONFIGURE_LOCK = "/run/fleet-vault-configure.lock"  # root's: two steps never change one vault at the same time
CONFIGURE_SETTLE = 3                                # hubsetup.VAULT_SETTLE: seconds before a service is read
ROOT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"   # hubsetup.ROOT_PATH
# What `swaps` is read from. Root cannot ask the broker itself: its socket admits the agents' users only (admitted).
# The broker makes its socket for the proxy only after it loaded the part "swap" (Broker.open_swaps), in its runtime
# folder, which systemd removes at each stop of the broker (RuntimeDirectory, with no Preserve): so a socket of the
# vault user there is the word of the broker that runs now, and not of a file that a step wrote.
SWAPS_FROM = "the socket for the proxy of the broker that runs now, and the proxy's service"


class ConfigureStop(Exception):
    """Why configure changed nothing more: one sentence, which the owner's app shows on the server's row. `undone`:
    this step put the configuration of before back (a broker that did not stay up on the new one, or a switch to on
    that ended badly), and its JSON line says so (`"undone": true`). Each such try restarts the broker two times and
    ends in the same way while the machine runs the same program, so the owner's app makes no try of its own again
    on that server until the program changes, the owner presses Try again or the owner's wish changes (app patch 2)."""

    def __init__(self, reason, undone=False):
        super().__init__(reason)
        self.undone = undone


def root_shell(script, timeout=120):
    """(code, out, err) of a shell script, run with root's own PATH and nothing of the caller's environment."""
    try:
        r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=timeout,
                           env={"PATH": ROOT_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError, UnicodeError) as e:
        return 1, "", f"the command did not run ({type(e).__name__})"
    return r.returncode, r.stdout, r.stderr


def configure_reading(conf):
    """The shell that reads what runs, so that a second run changes nothing and the answer says what is so: the proxy's
    user, the kernel's first port that each user can listen on, the hash of the proxy's unit, the broker's and the
    proxy's services, and the owner of the broker's socket for the proxy (SWAPS_FROM). It changes nothing."""
    sock = os.path.join(os.path.dirname(str(conf.get("socket") or "/run/fleet-vault/vault.sock")), SWAP_SOCKET)
    return ("id -u %(u)s >/dev/null 2>&1 && echo user=yes || echo user=no\n"
            "echo low=$(cat %(low)s 2>/dev/null)\n"
            "echo unit=$(sha256sum %(unit)s 2>/dev/null | cut -d' ' -f1)\n"
            "echo broker=$(systemctl is-active fleet-vault 2>/dev/null || true)\n"
            "echo broker_restarts=$(systemctl show -p NRestarts --value fleet-vault 2>/dev/null || echo unknown)\n"
            "echo active=$(systemctl is-active %(service)s 2>/dev/null || true)\n"
            "echo restarts=$(systemctl show -p NRestarts --value %(service)s 2>/dev/null || echo unknown)\n"
            "echo enabled=$(systemctl is-enabled %(service)s 2>/dev/null || true)\n"
            "echo socket=$(test -S %(sock)s && stat -c %%U %(sock)s 2>/dev/null)\n") % {
                "u": SWAP_USER, "low": SWAP_LOW_PORTS, "unit": SWAP_UNIT_PATH, "service": SWAP_SERVICE,
                "sock": shlex.quote(sock)}


def readings(text):
    """{name: value} of the lines name=value of a reading."""
    return dict(line.split("=", 1) for line in (text or "").splitlines() if "=" in line)


def configure_swaps(reading):
    """True when the broker that runs now swaps keys (SWAPS_FROM) and the proxy runs."""
    return reading.get("broker") == "active" and reading.get("socket") == VAULT_USER and \
        reading.get("active") == "active"


def configure_lock(path=CONFIGURE_LOCK):
    """The lock of this machine's root step: a file of root's, held until the process closes it or ends. A second step
    that finds it held stops and changes nothing."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ConfigureStop("Another step changes this machine's vault now, so this one changed nothing. Try again in "
                            "a minute.") from None
    return fd


def configure_answer(state, conf, reading, changes):
    return {"ok": True, "state": state, "swaps": configure_swaps(reading), "swaps_from": SWAPS_FROM,
            "owner_keys": len(conf.get("owner_keys") or []), "fleet": bool(conf.get("fleet")), "changed": changes}


def configure(config=VAULT_CONF_PATH, owner_keys=(), fleet=None, swap="keep", check=False, run=None, read=None,
              settle=CONFIGURE_SETTLE, lock=CONFIGURE_LOCK, egress="keep", egress_rules_step=None, remove_owner_keys=(),
              source=None, lists=()):
    """This machine's own root step (the section above). `owner_keys` are added to the vault's list, `fleet` is set
    where the vault has none, and `swap` is "on", "off" or "keep". With `check` it reads and changes nothing.
    `remove_owner_keys` (the remove form) are taken out of the vault's list, in a run that adds none, and never the
    last key: the broker then starts again, because a running broker reads its keys only at its start. A key that is
    not in the list changes no key, and the broker still starts again, so the same remove again finishes a run that
    a lost connection cut after its write. A key that is no point of the curve can be taken out too. The broker's
    state stays as it is (VAULT.md, "The owner's keys of the central vault").

    The order of the install's swap step stays: it reads first; it refuses before anything changes (a vault of another
    fleet, a key that is not in the owner's form, a machine where each user can listen on the proxy's port); it makes
    the proxy's user; it writes the configuration and restarts the broker once, only when the configuration changes or
    the broker runs without its socket for the proxy, and a broker that does not stay up gets the old configuration
    back; then it installs, starts or stops the proxy, and starts it again only when its unit changed or it does not
    run. A second run with the same arguments changes nothing and restarts nothing. Returns the answer of the section
    above, or raises ConfigureStop.

    `lists`: the folders whose lists of release keys are renewed first (renew_key_lists). A list that stays old stops
    nothing else: the answer's `lists` then says "old", and `lists_why` why. Its `state` stays the keys' own."""
    run = run or root_shell
    read = read or (lambda path: open(path, encoding="utf-8").read())
    if swap not in ("on", "off", "keep") or egress not in ("on", "off", "keep"):
        raise ConfigureStop("swap and egress are on, off or keep. Nothing changed.")
    held = configure_lock(lock) if lock and not check else None
    try:
        renewed = [one for one in (renew_key_lists(folder, write=not check) for folder in lists) if one[0]]
        answer = configure_locked(config, list(owner_keys), fleet, swap, check, run, read, settle,
                                  list(remove_owner_keys))
        # The outgoing gate (configure_egress): read where the machine has it, switched only on its own word. With
        # "keep" its files follow the program, and the answer's state stays the keys' own.
        if egress != "keep" or os.path.exists(EGRESS_CONF):
            changes, part = configure_egress(egress, check, run, json.loads(read(config)), settle,
                                             rules=egress_rules_step)
            state = part.pop("egress_state", None)
            answer.update(part, changed=answer["changed"] + changes)
            if changes and egress != "keep":
                answer["state"] = "would make" if check else "made"
            elif state and answer["state"] == "there" and egress != "keep":
                answer["state"] = state
        # The vault program's source (configure_source): changed only on its own word, and after the rest.
        if source is not None:
            changes, part = configure_source(source, json.loads(read(config)), check, read, run)
            answer.update(part, changed=answer["changed"] + changes)
            if changes:
                answer["state"] = "would make" if check else "made"
        if renewed:
            why = " ".join(filter(None, (one[2] for one in renewed)))
            answer.update({"lists": "old" if "old" in (one[0] for one in renewed) else "new",
                           "changed": sum((one[1] for one in renewed), []) + answer["changed"]},
                          **({"lists_why": why} if why else {}))
        return answer
    finally:
        if held is not None:
            os.close(held)


def configure_locked(config, owner_keys, fleet, swap, check, run, read, settle, removed=()):
    try:
        current = json.loads(read(config))
        current = current if isinstance(current, dict) else None
    except (OSError, ValueError):
        current = None
    if current is None or not current.get("worker_group") or current.get("central") is True:
        raise ConfigureStop("This machine has no vault broker of its own to configure: run `hubsetup.py vault` first.")
    for text in owner_keys:             # a key that is taken out needs no check: one that is no point of the curve
        try:                            # keeps the broker from its start, and its removal is the repair
            owner_key(text)
        except ValueError:
            raise ConfigureStop("Each owner key is the base64 of an uncompressed P-256 public key (65 bytes), as the "
                                "app shows it. Nothing changed.") from None
    if owner_keys and removed:
        raise ConfigureStop("One run adds owner keys or removes them, not both. Nothing changed.")
    if fleet is not None and not FLEET_ID.fullmatch(str(fleet)):
        raise ConfigureStop("fleet is the fleet's ID: 16 lowercase hex characters. Nothing changed.")
    if fleet and current.get("fleet") and current["fleet"] != fleet:
        raise ConfigureStop(f"This vault is of another fleet ({current['fleet']}), so nothing changed.")
    conf, had = dict(current), list(current.get("owner_keys") or [])
    added = [k for k in dict.fromkeys(owner_keys) if k not in had]
    kept = [k for k in had if k not in removed]
    if added and not (current.get("fleet") or fleet):
        raise ConfigureStop("The owner's keys go with the fleet's ID: give --fleet. Nothing changed.")
    if len(had) + len(added) > OWNER_KEYS:
        raise ConfigureStop(f"A vault takes at most {OWNER_KEYS} owner keys, and this one would have "
                            f"{len(had) + len(added)}. Nothing changed.")
    if had and not kept:
        raise ConfigureStop("A vault keeps at least one owner key, and this run would take away each one that it has. "
                            "Nothing changed.")
    if added:
        conf["owner_keys"] = had + added
    if kept != had:                     # the remove form: the broker starts again below, as for each new configuration
        conf["owner_keys"] = kept
    if fleet and not current.get("fleet"):
        if not conf.get("owner_keys"):
            raise ConfigureStop("The fleet's ID goes with the owner's keys: give --add-owner-key. Nothing changed.")
        conf["fleet"] = fleet
    if swap == "on":
        conf[SWAP_KEY] = {"user": SWAP_USER, "vault": VAULT_USER, "port": SWAP_PORT, "openssl": SWAP_OPENSSL}
    elif swap == "off":
        conf.pop(SWAP_KEY, None)
    swaps = SWAP_KEY in conf
    before = readings(run(configure_reading(current))[1])
    low = before.get("low", "")
    if swap == "on" and low.isdigit() and int(low) <= SWAP_PORT:
        raise ConfigureStop(f"On this machine each user can listen on port {SWAP_PORT} "
                            f"(net.ipv4.ip_unprivileged_port_start is {low}), so an agent could take the place of the "
                            f"vault's proxy. The key swap is not switched on. Set net.ipv4.ip_unprivileged_port_start "
                            f"to 1024, its default, and run this step again.")
    unit = SWAP_UNIT.format(user=SWAP_USER, config=config, script=INSTALLED)
    user_new = swaps and before.get("user") != "yes"
    conf_new = conf != current
    # A broker that started while the part could not be read (no proxy's user yet) serves without its socket for the
    # proxy, and gives no key that has a site until it starts again; a broker that does not run starts.
    # A remove form starts the broker again also when the key is gone from the file already: a run that a lost
    # connection cut after its write and before the restart leaves the running broker on the keys of before.
    broker_again = conf_new or bool(removed) or \
        (swaps and (before.get("broker") != "active" or before.get("socket") != VAULT_USER))
    unit_new = swaps and before.get("unit") != hashlib.sha256(unit.encode()).hexdigest()
    proxy_again = swaps and (unit_new or before.get("active") != "active")
    proxy_enable = swaps and (unit_new or before.get("enabled") != "enabled")
    proxy_off = not swaps and swap == "off" and (before.get("active") not in ("", "inactive", "failed", "unknown")
                                                 or before.get("enabled") == "enabled")
    changes = [name for name, needed in (("the proxy's user", user_new), ("the configuration", conf_new),
                                         ("the broker", broker_again and not conf_new),
                                         ("the proxy", proxy_again or proxy_enable or proxy_off)) if needed]
    if check or not changes:
        return configure_answer("would make" if changes else "there", conf, before, changes)
    if user_new:
        code, out, err = run("id -u %(u)s >/dev/null 2>&1 || useradd --system --user-group --home-dir %(state)s "
                             "--shell /usr/sbin/nologin %(u)s\n" % {"u": SWAP_USER, "state": SWAP_STATE})
        if code != 0:
            raise ConfigureStop(f"The user {SWAP_USER} of the vault's proxy could not be made: "
                                f"{(err or out).strip()[-300:]}")
    folder = tempfile.mkdtemp(prefix="fleet-vault-configure-")
    try:
        new, old, service = (os.path.join(folder, name) for name in ("vault.json", "vault.json.before", "unit"))
        for path, text in ((new, json.dumps(conf, indent=2) + "\n"), (old, json.dumps(current, indent=2) + "\n"),
                           (service, unit)):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        restart = ("systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\n"
                   "systemctl restart fleet-vault\nsleep %d\n" % settle)
        if broker_again:
            code, out, err = run(("install -o root -g root -m 644 %s %s\n" % (shlex.quote(new), shlex.quote(config))
                                  if conf_new else "") + restart, timeout=300)
            now = readings(run(configure_reading(conf))[1])
            if code != 0 or now.get("broker") != "active" or now.get("broker_restarts") not in ("0", "unknown"):
                if conf_new:
                    run("install -o root -g root -m 644 %s %s\n" % (shlex.quote(old), shlex.quote(config)) + restart,
                        timeout=300)
                raise ConfigureStop("The vault broker of this machine did not stay up with the new configuration, so "
                                    "the configuration is as it was. Read `journalctl -u fleet-vault -n 30` on this "
                                    "machine." if conf_new else
                                    "The vault broker of this machine did not stay up after its start. Read "
                                    "`journalctl -u fleet-vault -n 30` on this machine.", undone=conf_new)
        if proxy_again or proxy_enable:
            script = ("install -o root -g root -m 644 %s %s\nsystemctl daemon-reload\n"
                      % (shlex.quote(service), SWAP_UNIT_PATH)) if unit_new else ""
            script += "systemctl enable %s >/dev/null 2>&1\n" % SWAP_SERVICE
            if proxy_again:
                script += ("systemctl reset-failed %s >/dev/null 2>&1 || true\nsystemctl restart %s\nsleep %d\n"
                           % (SWAP_SERVICE, SWAP_SERVICE, settle))
            code, out, err = run(script, timeout=300)
            if code != 0:
                raise ConfigureStop(f"The service of the vault's proxy could not be started: "
                                    f"{(err or out).strip()[-300:]}")
        if proxy_off:
            run("systemctl disable --now %s >/dev/null 2>&1 || true\nsystemctl reset-failed %s >/dev/null 2>&1 || "
                "true\n" % (SWAP_SERVICE, SWAP_SERVICE), timeout=300)
        after = readings(run(configure_reading(conf))[1])
        fault = None
        if swaps and (after.get("active") != "active" or proxy_again and after.get("restarts") not in ("0", "unknown")):
            fault = (f"The vault's proxy of this machine is {after.get('active') or 'not running'} {settle} seconds "
                     f"after its start. Read `journalctl -u {SWAP_SERVICE} -n 30` on this machine: a proxy that does "
                     f"not start says why on its first line.")
        elif swaps and not configure_swaps(after):
            fault = ("The vault broker of this machine runs without its socket for the proxy. Read `journalctl -u "
                     "fleet-vault -n 30` on this machine: the broker says why on its line \"no key swap\".")
        if fault and SWAP_KEY not in current:
            # This step put the part in, and the switch did not end well: nothing that worked before may stop (the
            # brief's rules 1 and 4), so the old configuration goes back, the broker starts on it again, and the proxy
            # stops. Each key then reaches a session as a value, as before this step.
            run("install -o root -g root -m 644 %s %s\n" % (shlex.quote(old), shlex.quote(config)) + restart +
                "systemctl disable --now %s >/dev/null 2>&1 || true\nsystemctl reset-failed %s >/dev/null 2>&1 || "
                "true\n" % (SWAP_SERVICE, SWAP_SERVICE), timeout=300)
            back = readings(run(configure_reading(current))[1])
            raise ConfigureStop(fault + " So this step put the configuration back as it was and stopped the proxy: "
                                "the key swap is not switched on, and each key reaches a session as a value, as "
                                "before." + ("" if back.get("broker") == "active" else
                                             " The vault broker did not come up again on it: read `journalctl -u "
                                             "fleet-vault -n 30` on this machine."), undone=True)
        if fault:
            raise ConfigureStop(fault + " The configuration keeps the part, which it had before this step, so a key "
                                        "that has a site is not given to a session until this is repaired.")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if swap == "off" and after.get("active") == "active":
        raise ConfigureStop(f"The vault's proxy of this machine still runs. Read `journalctl -u {SWAP_SERVICE} -n 30` "
                            f"on this machine.")
    return configure_answer("made", conf, after, changes)


def configure_main(args, euid=None, program=None):
    """`vault.py configure`: as root and only as the installed program (INSTALLED, which no user can change), and its
    one JSON line. A program that a checkout holds is the user's, and root runs none of it."""
    try:
        if (os.geteuid() if euid is None else euid) != 0:
            raise ConfigureStop("Run configure as root: it changes this machine's vault configuration and its services.")
        if args.config != VAULT_CONF_PATH:      # a root step never needs another file: the unit and install name it
            raise ConfigureStop(f"configure takes only this machine's own configuration, {VAULT_CONF_PATH}.")
        here = os.path.realpath(program or __file__)
        if here != INSTALLED:
            raise ConfigureStop(f"configure runs only as the installed program ({INSTALLED}), never from a checkout. "
                                f"This one is {here}.")
        try:
            unchangeable(here, "The vault broker program")
        except SystemExit as e:
            raise ConfigureStop(str(e)) from None
        answer = configure(args.config, args.add_owner_key, args.fleet, args.swap, args.check,
                           egress=getattr(args, "egress", "keep"),
                           remove_owner_keys=getattr(args, "remove_owner_key", None) or [],
                           source=getattr(args, "source", None), lists=(KEY_FOLDER,))
    except ConfigureStop as e:
        print(json.dumps(dict({"ok": False, "reason": str(e)}, **({"undone": True} if e.undone else {}))))
        return 1
    print(json.dumps(answer))
    return 0


# ---------------------------------------------------------------- the vault program's source (configure --source)
#
# /usr/local/sbin/fleet-vault-program (hubsetup.VAULT_UPDATE) is the second root command of a Linux machine: it
# fetches the fleet's configuration ref into root's own bare repository and installs the vault.py of its signed release
# as the broker's program (hubsetup.vault_program_script holds why). Its text is made here, once, for the install
# (hubsetup.agent_helper) and for this machine's root step (`configure --source`), because only this file is root's own
# program on a joined server. Its sources:
# - "git": the hub's git:// address, as each install before the keyed configuration ref wrote it;
# - "keyed": the fleet's code on the hub's own port (vault.json's "hub", /code/<the served repository>), fetched with
#   this server's key, which the step copies to PROGRAM_KEY, a file of root's alone: the key is in no argument and in
#   no file but that one, and the headers are fixed words (X-Fleet-Caller: server, X-Fleet-Reader: vault);
# - "local": on the hub's own machine, the repository that the hub serves, by its real path, read through
#   git-upload-pack as the hub's own user, so that root runs nothing of that user's repository.
# The hub's step (c), which serves git:// no more, waits for each machine's keyed or local form (the configuration ref
# design of 28 November 2026, Door's decision): a release cannot write a root file, so the owner's Mac runs this step
# in its own root runs, and hub.sh and join.sh run it at an install and at a repair. The check of the signed release,
# its floor and the put-back of a broker that does not come up are the same in each form: the source changes the
# transport, not the proof.

PROGRAM_PATH = "/usr/local/sbin/fleet-vault-program"        # hubsetup.VAULT_UPDATE
PROGRAM_SOURCE = "/usr/local/lib/fleet-vault/source.git"     # hubsetup.VAULT_SOURCE: root's own bare repository
PROGRAM_FLOOR = "/usr/local/lib/fleet-vault/release-floor"   # hubsetup.VAULT_FLOOR
PROGRAM_SUDOERS = "/etc/sudoers.d/fleet-agents"              # hubsetup.SUDOERS: it names the server service's user
PROGRAM_BRANCH = "config"                                    # lifecycle.CONFIG_BRANCH
PROGRAM_KEY = "/etc/fleet-vault/server.key"                  # root's copy of this server's key (mode 600)
PROGRAM_ALARM = "/etc/fleet-access-drift/trust-anchors.tsv"  # the owner's own file alarm, where a server has one
PROGRAM_LOCK = "/run/fleet-vault-program"                    # hubsetup.VAULT_LOCK: a folder that only root opens
PROGRAM_FETCH_LIMIT = 240   # seconds of one fetch: a run ends before its starters' 300 s (configure, the service)
SERVED_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,199}\.git")     # hub.served_repository: one folder's name
HUB_KEY_FORM = re.compile(r"[A-Za-z0-9_-]{12,128}")         # lifecycle.HUB_KEY: a server key's form
SOURCES = ("keyed", "local")
PROGRAM_SOURCE_MARK = "# Its source (vault.py configure --source "   # a program of those sources: an install keeps it
# The check itself, run by root as python3 -I -S with the root-owned copy first on its path: the revision of a
# release.json that a pinned key of either file signed, and nothing for one that is held or that no such key signed.
PROGRAM_CHECK = ("import json, sys\n"
                 "sys.path.insert(0, sys.argv[1])\n"
                 "import releases\n"
                 "try:\n"
                 "    with open(sys.argv[2], encoding='utf-8') as f:\n"
                 "        m = releases.check(json.load(f), releases.read_keys(sys.argv[1])\n"
                 "                           + releases.read_keys(sys.argv[1], 'early-key.pub'))\n"
                 "except (ValueError, releases.Untrusted) as e:\n"
                 "    sys.exit('fleet-vault-program: the release on the configuration ref is refused: ' + str(e))\n"
                 "if m['hold']:\n"
                 "    sys.exit('fleet-vault-program: release ' + m['version'] + ' is held')\n"
                 "print(m['revision'])\n")
# The settings of root's git in the keyed and the local form: lifecycle.HARDENED_CONFIG, with the one transport of
# the form (test_key_swap.ProgramSource holds the two lists equal).
PROGRAM_SETTINGS = (("core.hooksPath", "/dev/null"), ("core.fsmonitor", "false"), ("core.askPass", ""),
                    ("fetch.recurseSubmodules", "false"), ("submodule.recurse", "false"), ("maintenance.auto", "false"),
                    ("gc.auto", "0"), ("gc.autoDetach", "false"), ("http.lowSpeedLimit", "1"),
                    ("http.lowSpeedTime", "600"),
                    ("protocol.allow", "never"), ("protocol.ext.allow", "never"), ("protocol.fd.allow", "never"),
                    ("protocol.ssh.allow", "never"), ("protocol.git.allow", "never"))
PROGRAM_TRANSPORTS = {"keyed": (("protocol.file.allow", "never"), ("protocol.http.allow", "always"),
                                ("protocol.https.allow", "always")),
                      "local": (("protocol.file.allow", "always"), ("protocol.http.allow", "never"),
                                ("protocol.https.allow", "never"))}
PROGRAM_ENV = "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1 \\\n" \
              "GIT_TRACE=0 GIT_TRACE_CURL=0 GIT_TRACE_PACKET=0 GIT_CURL_VERBOSE=0 GIT_TRACE_REDACT=1 \\\n" \
              "GIT_TRACE2=0 GIT_TRACE2_EVENT=0 GIT_TRACE2_PERF=0 LC_ALL=C "

PROGRAM_TOP = (
    "#!/bin/sh\n"
    "# Founderizer: bring this machine's vault broker onto the vault.py of the fleet's configuration ref,\n"
    "# and nothing else. hubsetup.py writes this file.\n"
    "#\n"
    "# It is one of the two root commands that this machine's service user may run (%(sudoers)s), and it\n"
    "# takes no argument. A release updates every checkout here and never the broker, which runs the\n"
    "# root-owned copy of vault.py at %(lib)s outside all of them, so without this a release that changed\n"
    "# that file left the broker behind and the owner pasted one root command per machine after every one.\n"
    "#\n"
    "# What the service user gains is exactly this: it can ask root to replace the broker's program with\n"
    "# the vault.py on the configuration ref and restart the broker. It names no file, no source, no\n"
    "# destination and no service, and it passes no bytes: they are fetched here, as root, from the\n"
    "# address this machine already takes all of its code from, into a bare repository only root can\n"
    "# write. Nothing is checked out and nothing fetched is ever run, so no hook of it runs as root. The\n"
    "# broker's user, its store, its store key and its handover key are not read here, and the handover\n"
    "# key is never remade. A broker that does not come up gets back the program that was serving.\n"
    "set -eu\n"
    # Root's own PATH and not the caller's, so that none of the commands below can be chosen by whoever
    # ran this. sudo already resets it on a stock Debian or Ubuntu; this does not depend on that.
    "PATH=%(path)s\n"
    "export PATH\n"
    'test "$(id -u)" = 0 || { echo "fleet-vault-program: this command needs root" >&2; exit 1; }\n'
    'test "$#" = 0 || { echo "fleet-vault-program: this command takes no argument" >&2; exit 2; }\n'
    "# One run at a time. Its starters are the server service, the step that sets its source and the owner by hand,\n"
    "# and a run that stops or overlaps another between the install and the check of the broker leaves a new\n"
    "# vault.py that no run checked (the Vault area's read of 28 November 2026). The lock is in a folder that only\n"
    "# root opens, so no other user can hold it; no command that this program starts gets its descriptor (9>&-).\n"
    "mkdir -m 700 %(lock)s 2>/dev/null || true\n"
    "chmod 700 %(lock)s\n"
    "exec 9>%(lock)s/lock\n"
    'flock -n 9 || { echo "fleet-vault-program: another run of this program is at work, so this one changed'
    ' nothing" >&2; exit 8; }\n'
    "# A machine with no broker is not behind: there is nothing here to bring up to date.\n"
    'test -s %(conf)s && test -s %(program)s || { echo "fleet-vault-program: this machine has no vault'
    ' broker"; exit 0; }\n'
)
PROGRAM_GIT_FORM = (
    "repo=%(repo)s\n"
    'test -n "$repo" || { echo "fleet-vault-program: this machine has no address for the fleet\'s'
    ' configuration ref. Run the join line again." >&2; exit 3; }\n'
)
PROGRAM_MID = (
    "umask 077\n"
    'new=$(mktemp); old=$(mktemp); manifest=$(mktemp)\n'
    "trap 'rm -f \"$new\" \"$old\" \"$manifest\"' EXIT\n"
    "test -d %(source)s || git init -q --bare %(source)s\n"
    "# Under this program's own lock, a lock file of git in root's repository is one that a stopped run left.\n"
    "find %(source)s -name '*.lock' -type f -exec rm -f {} + 2>/dev/null || :\n"
)
PROGRAM_GIT_FETCH = (
    # Into a ref of its own and not FETCH_HEAD: what a fetch leaves unreachable is what the next
    # housekeeping run throws away, and then every catch-up downloads the whole repository again.
    'timeout %(limit)d git -C %(source)s fetch -q --no-tags "$repo" %(refspec)s 9>&-\n'
)
PROGRAM_REST = (
    # DevOps plan 0.3: the release that the ref carries, checked with this machine's own root-owned copy of
    # the check and of the release keys, after the floor of the releases this broker took, and vault.py from
    # that signed revision and from nowhere else.
    "git -C %(source)s cat-file blob %(local)s:release.json > \"$manifest\" 2>/dev/null || {"
    ' echo "fleet-vault-program: the configuration ref carries no signed release, so the broker keeps its'
    ' program" >&2; exit 4; }\n'
    'revision=$(python3 -I -S -c %(check)s %(lib)s "$manifest") || exit 6\n'
    "floor=$(cat %(floor)s 2>/dev/null || true)\n"
    "# An install writes the first floor of a new fleet, with a mark beside it (hubsetup.first_floor). No key signed\n"
    "# that commit, and a release does not have to descend from it: it must only not be older.\n"
    "older() {\n"
    '    if [ "$floor" = "$(cat %(floor)s.first 2>/dev/null || true)" ]; then\n'
    '        [ "$floor" != "$revision" ] &&'
    ' git -C %(source)s merge-base --is-ancestor "$revision" "$floor" 2>/dev/null\n'
    "    else\n"
    '        ! git -C %(source)s merge-base --is-ancestor "$floor" "$revision" 2>/dev/null\n'
    "    fi\n"
    "}\n"
    "took() {\n"
    "    printf '%%s\\n' \"$revision\" > %(floor)s\n"
    "    rm -f %(floor)s.first\n"
    "}\n"
    'if [ -n "$floor" ] && older\n'
    "then\n"
    '    echo "fleet-vault-program: release $revision does not come after the release this broker took'
    ' ($floor)" >&2\n'
    "    exit 7\n"
    "fi\n"
    'git -C %(source)s cat-file blob "$revision:vault.py" > "$new" 2>/dev/null || :\n'
    'test -s "$new" || { echo "fleet-vault-program: the signed release carries no vault.py" >&2; exit 4; }\n'
    'want=$(sha256sum "$new" | cut -d\' \' -f1)\n'
    "have=$(sha256sum %(program)s | cut -d' ' -f1)\n"
    # The floor moves only to a release whose vault.py the broker runs: a broker that does not come up on
    # the new one gets the old one back, and keeps its floor.
    # The same vault.py moves the floor only while the broker is up on it, as below: a run that stopped after its
    # install left a new vault.py that may not serve (the Vault area's read of 28 November 2026).
    "# As the installer reads it: a broker that crashes on its own program is active for an instant and then gone, so\n"
    "# the restarts since the reset are what say whether it stayed up. An older systemd that does not answer the\n"
    "# property says nothing either way.\n"
    "up() {\n"
    "    active=$(systemctl is-active fleet-vault 2>/dev/null || true)\n"
    "    crashes=$(systemctl show -p NRestarts --value fleet-vault 2>/dev/null || true)\n"
    '    [ "$active" = active ] && { [ -z "$crashes" ] || [ "$crashes" = 0 ] || [ "$crashes" = unknown ]; }\n'
    "}\n"
    'if [ "$want" = "$have" ]; then\n'
    "    # restarts weeks ago count until a reset: an active broker gets one reset and a second look\n"
    '    if ! up && [ "$active" = active ]; then\n'
    "        systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\n"
    "        sleep %(settle)d\n"
    "    fi\n"
    "    if up; then\n"
    "        took\n"
    '        echo "fleet-vault-program: the broker already runs this vault.py ($want)"\n'
    "        exit 0\n"
    "    fi\n"
    '    echo "fleet-vault-program: the broker has this vault.py ($want) but is not up on it, so its floor stays.'
    ' Read: journalctl -u fleet-vault -n 30" >&2\n'
    "    exit 9\n"
    "fi\n"
    "cp -p %(program)s \"$old\"\n"
    'install -o root -g root -m 644 "$new" %(program)s\n'
    "systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\n"
    "systemctl restart fleet-vault || true\n"
    "sleep %(settle)d\n"
    "if up; then\n"
    "    took\n"
    '    echo "fleet-vault-program: the broker runs the vault.py of the configuration ref ($want)"\n'
    "    exit 0\n"
    "fi\n"
    'install -o root -g root -m 644 "$old" %(program)s\n'
    "systemctl reset-failed fleet-vault >/dev/null 2>&1 || true\n"
    "systemctl restart fleet-vault || true\n"
    'echo "fleet-vault-program: the broker did not come up on the new vault.py, so this machine keeps the'
    ' one that was serving. Read: journalctl -u fleet-vault -n 30" >&2\n'
    "exit 5\n"
)
# What the keyed and the local form drop of the caller's environment, and the settings that each git of them
# reads (git init, cat-file and merge-base too). sudo resets the environment already; this does not depend on it.
PROGRAM_UNSET = (
    "    GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_ASKPASS SSH_ASKPASS GIT_EXEC_PATH GIT_DIR GIT_WORK_TREE \\\n"
    "    GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_ALLOW_PROTOCOL GIT_INDEX_FILE GIT_TEMPLATE_DIR \\\n"
    "    GIT_COMMON_DIR HOME XDG_CONFIG_HOME TMPDIR\n"
    "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null\n"
    "export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL\n")
PROGRAM_KEYED_FORM = (
    "# Its source (vault.py configure --source keyed): the fleet's code on the hub's own port, fetched with this\n"
    "# server's key from a file of root's alone. The key is in no argument and in no other file.\n"
    "unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY \\\n"
    + PROGRAM_UNSET +
    "url=%(url)s\n"
    "key=$(cat %(key)s 2>/dev/null) || key=\n"
    'case "$key" in\n'
    "    ''|*[!A-Za-z0-9_-]*) key= ;;\n"
    "esac\n"
    'if [ "${#key}" -lt 12 ] || [ "${#key}" -gt 128 ]; then\n'
    '    echo "fleet-vault-program: this machine has no copy of its server key in %(key_words)s, so it fetches'
    ' nothing. Run the join line again." >&2\n'
    "    exit 3\n"
    "fi\n")
PROGRAM_LOCAL_FORM = (
    "# Its source (vault.py configure --source local): the repository that this hub serves, on this machine, read\n"
    "# through git-upload-pack as the hub's own user, so that root runs nothing of that user's repository.\n"
    "unset \\\n"
    + PROGRAM_UNSET +
    "repo=%(repo)s\n"
    'test -d "$repo" || { echo "fleet-vault-program: the repository that this hub serves is not at $repo. Run'
    ' hub.sh again." >&2; exit 3; }\n')


def local_source(repo, user):
    """The local source of the hub's own machine (`program_text`): the served repository by its real path, and the
    hub's user. One function for `configure --source local` and for the hub's check of the installed program, which
    takes only the exact bytes of program_text(local_source(...)) (Hub core's compare): two copies of this would make
    every Linux hub with a broker wait for ever at the keyed configuration ref's last step."""
    return {"kind": "local", "repo": os.path.realpath(repo), "user": user}


def program_settings(kind):
    """The GIT_CONFIG_* words of root's git in the keyed or the local form, for a shell line: PROGRAM_SETTINGS, the
    form's transport, and in the keyed form the key's headers and settings for exactly the address in $url, which the
    shell puts in (the key from $key, never in an argument)."""
    pairs = list(PROGRAM_SETTINGS) + list(PROGRAM_TRANSPORTS[kind])
    if kind == "keyed":
        pairs += [("http.$url.extraHeader", "Authorization: Bearer $key"),
                  ("http.$url.extraHeader", "X-Fleet-Caller: server"),
                  ("http.$url.extraHeader", "X-Fleet-Reader: vault"),
                  ("http.$url.followRedirects", "false"), ("http.$url.proxy", ""), ("http.$url.curloptResolve", ""),
                  ("credential.$url.helper", "")]
    words = [f"GIT_CONFIG_COUNT={len(pairs)}"]
    for at, (key, value) in enumerate(pairs):
        words.append(f'GIT_CONFIG_KEY_{at}="{key}" GIT_CONFIG_VALUE_{at}="{value}"')
    return " \\\n".join(words)


def program_text(source, sudoers=PROGRAM_SUDOERS, lib=os.path.dirname(INSTALLED), conf=VAULT_CONF_PATH,
                 git_source=PROGRAM_SOURCE, path=ROOT_PATH, branch=PROGRAM_BRANCH, settle=CONFIGURE_SETTLE,
                 check=PROGRAM_CHECK, floor=PROGRAM_FLOOR, key=PROGRAM_KEY, lock=PROGRAM_LOCK):
    """The text of /usr/local/sbin/fleet-vault-program for one source (the section above): {"kind": "git", "repo":
    address}, {"kind": "keyed", "url": the hub's code}, or {"kind": "local", "repo": real path, "user": the hub's
    user}. Only "\\n" ends a line. The other words are the places of this machine (hubsetup's, which its tests move)."""
    # The refspec names the branch in full, as lifecycle.CONFIG_REFSPEC does: by git's short-name rules a tag or a
    # refs/<branch> of the same name in the source would take the branch's place. It takes only the branch while the
    # branch exists (with none, which only a writer of the branch or a fault causes, git takes a look-alike).
    places = {"sudoers": sudoers, "lib": lib, "conf": conf, "program": lib + "/vault.py", "source": git_source,
              "path": path, "refspec": shlex.quote(f"+refs/heads/{branch}:refs/heads/{branch}"),
              "local": shlex.quote(f"refs/heads/{branch}"), "settle": settle, "check": shlex.quote(check),
              "floor": floor, "lock": lock, "limit": PROGRAM_FETCH_LIMIT}
    kind = source.get("kind")
    if kind == "git":
        form, fetch = PROGRAM_GIT_FORM, PROGRAM_GIT_FETCH
        places["repo"] = shlex.quote(source.get("repo") or "")
    elif kind == "keyed":
        form = PROGRAM_KEYED_FORM
        fetch = (PROGRAM_ENV + program_settings("keyed") + " \\\n"
                 '    timeout %(limit)d git -C %(source)s fetch -q --no-tags "$url" %(refspec)s 9>&-\n')
        places.update(url=shlex.quote(source["url"]), key=shlex.quote(key), key_words=key)
    elif kind == "local":
        form = PROGRAM_LOCAL_FORM
        fetch = (PROGRAM_ENV + program_settings("local") + " \\\n"
                 '    timeout %(limit)d git -C %(source)s fetch -q --no-tags --upload-pack %(pack)s "file://$repo" '
                 '%(refspec)s 9>&-\n')
        places.update(repo=shlex.quote(source["repo"]),
                      pack=shlex.quote(f"setsid -w runuser -u {source['user']} -- git-upload-pack"))
    else:
        raise ValueError(f"no source of the vault program is called {kind!r}")
    return (PROGRAM_TOP + form + PROGRAM_MID + fetch + PROGRAM_REST) % places


def service_home(user):
    """(home, uid, gid) of one user of this machine (pwd), or None."""
    try:
        info = pwd.getpwnam(user)
    except KeyError:
        return None
    return info.pw_dir, info.pw_uid, info.pw_gid


def program_service_user(read):
    """The user of this machine's server service, as the install's sudoers file names it (the one user that may run
    PROGRAM_PATH as root), or None. That file is root's, so the name comes from the install and from no hub."""
    try:
        text = read(PROGRAM_SUDOERS)
    except OSError:
        return None
    users = {line.split()[0] for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith("#") and f"NOPASSWD: {PROGRAM_PATH}" in line}
    user = next(iter(users)) if len(users) == 1 else None
    return user if user and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) else None


def program_served(text):
    """The name of the repository that the hub serves, as the installed program names its source (repo= or url=, a
    git:// or http address or a path), or None."""
    for line in text.splitlines():
        if line.startswith(("repo=", "url=")):
            try:
                words = shlex.split(line.split("=", 1)[1])
            except ValueError:
                return None
            if len(words) != 1:
                return None
            value = words[0].rstrip("/")
            name = os.path.basename(urllib.parse.urlsplit(value).path if "://" in value else value)
            return name if SERVED_NAME.fullmatch(name) else None
    return None


def program_hub(conf):
    """http://<host>:<port> of the hub, as this machine's vault configuration names it (its install wrote it), or
    None."""
    text = str(conf.get("hub") or "")
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "http" or not parts.hostname or not port or parts.path not in ("", "/") or "@" in parts.netloc \
            or parts.query or parts.fragment:
        return None
    return f"http://{parts.netloc}"


def server_key_text(user):
    """This server's key, read now from the server service's own file (~/.fleet/server.key of `user`), which must be
    a plain file of that user's: so a link or a file of another user that the service user put there gives nothing,
    whatever it points at. ConfigureStop when there is none of the fleet's form. The words never hold the file's
    text."""
    home = service_home(user)
    if home is None:
        raise ConfigureStop(f"This machine has no user {user}, which its install named, so the vault program gets no "
                            f"key. Run the join line again. The vault program and its key did not change.")
    path = os.path.join(home[0], ".fleet", "server.key")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise ConfigureStop(f"This server's key {path} could not be read ({e.strerror}), so the vault program gets no "
                            f"key. Run the join line again. The vault program and its key did not change.") from None
    try:
        info = os.fstat(fd)
        data = os.read(fd, 257) if stat.S_ISREG(info.st_mode) and info.st_uid == home[1] else b""
    finally:
        os.close(fd)
    key = data.decode("ascii", "replace").strip()
    if not HUB_KEY_FORM.fullmatch(key):
        raise ConfigureStop(f"{path} is no server key of the fleet's form in a file of {user}'s, so the vault program "
                            f"gets no key. Run the join line again. The vault program and its key did not change.")
    return key


def write_root_file(path, data, mode, uid, gid):
    """`data` into `path` in one step: a new file in the same folder with this mode and owner, written to the disk,
    then put in the old one's place. A reader sees the old file or the new one, never a part."""
    folder = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=folder)
    try:
        try:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise
    with contextlib.suppress(OSError):
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder_fd)
        finally:
            os.close(folder_fd)


def alarm_pin(text, write):
    """The line of PROGRAM_PATH in the server's list of watched root files holds the hash of `text`, the program that
    this step leaves there (alarm_pins). A change by root of what the text is made from does not ring: the
    repository's name in the source line, the hub's address in vault.json and this program itself."""
    return alarm_pins({PROGRAM_PATH: text}, write)


def alarm_pins(texts, write, root=""):
    """The line of each path of `texts` in the server's list of watched root files (PROGRAM_ALARM: path, owner, group,
    mode and SHA-256, with tabs between them) holds the hash of its text: (changed, why not). A server's own alarm reads
    that list, and without this it rings at each release that changes such a file. The hash is that of the text that
    this code holds, never of what the disk holds, so another change of the file still rings. No other byte of the list
    changes, but a list that another program installs between this read and this write (some milliseconds) is lost. A
    server with no such list or line has nothing to change, and a list that a user who is not root can change is left
    alone: its folder and it are root's, and neither is a link. `root` is for the tests."""
    alarm, changed = root + PROGRAM_ALARM, False
    pins = {path.encode(): hashlib.sha256(text.encode()).hexdigest().encode() for path, text in texts.items()}
    try:
        for path, form in ((os.path.dirname(alarm), stat.S_ISDIR), (alarm, stat.S_ISREG)):
            held = os.lstat(path)
            if not form(held.st_mode) or held.st_uid != os.geteuid() or held.st_mode & 0o022:
                return False, f"{path} is a link or not root's alone, so the alarm's hash there did not change."
        with open(alarm, "rb") as f:
            lines = f.read().split(b"\n")
        for at, line in enumerate(lines):
            fields = line.split(b"\t")
            if len(fields) == 5 and fields[0] in pins and fields[4] != pins[fields[0]]:
                lines[at], changed = b"\t".join(fields[:4] + [pins[fields[0]]]), True
        if changed and write:
            write_root_file(alarm, b"\n".join(lines), stat.S_IMODE(held.st_mode), held.st_uid, held.st_gid)
    except FileNotFoundError:
        return False, None
    except OSError as e:
        return False, f"{alarm} could not be changed ({e.strerror}), so the alarm's hash there is the old one."
    return changed, None


# ---------------------------------------------------------------- one change of the release keys (root)
#
# Root's own programs of a Linux server check each release with a copy of the two lists of release keys that only an
# installer writes, and no release may change one. So the one version that changes the keys brings this step, which
# root runs (hubsetup.maintain_machine, `vault.py configure`, and the door's follow): it knows one change, from the five
# lines of before to the two files below, which stand here as fixed text and are never read from a release. A server with
# the door's parts changes the lists of those parts by its own ops-root, which holds the same step. After it there is
# nothing left to do. A list with any other line stays as it is. The next change of the keys is a change of its
# own: this step goes away with the first version that a new key signed.
KEY_LISTS = {
    "release-key.pub": """\
# The Founderizer release public keys (PRODUCT.md 4.3): the keys that sign a release for every fleet.
#
# One base64 line for each 32-byte Ed25519 public key, and lines that start with # are for the reader. A fleet can
# check a release with them and can never make one: no private half is on a hub or on a server of ours.
#
# **This file holds a set, and every key in it is trusted.** That is what makes a key replaceable: the release that
# brings the next keys is signed with a key that they replace, and every release after it with one of the new ones. A
# fleet that skipped the release in between takes that one first (lifecycle.key_step).
# At most four lines; a line that is not a 32-byte key makes the whole file carry nothing, because a key file that
# is half read is a mistake and a fleet that cannot say which keys it trusts takes no release.
#
# The lines, in order: the release key, and its spare. No key that signed a release before this file came is here or
# in early-key.pub, and a list that is changed is written whole, never added to.
z8/OmoFzVBn2tt+ZDqrrtGK4RCn2B5/BonD0/sQlfxk=
eyea5wvcsQOTWf1l7yD82Y+ocoauTDPAOad+Lrmjcxo=
""",
    "early-key.pub": """\
# The Founderizer early release public keys (PRODUCT.md 4.3, "Two tracks"): none.
#
# A key of this file signed each release as it came out, for the fleets that take each release first. The keys of
# release-key.pub now sign the releases of both tracks, and the signed text of a release says which one it is for, so
# this file names no key and stays empty of them. The file itself stays: the programs that read it are older than this
# change, and some of them ask only whether it is there.
""",
}
# Every line that a list of a fleet held before: the approve key, the spare one, the two early ones, the website's first.
KEY_LINES_BEFORE = frozenset((
    "8Gc80zgZcWqA7nX3+lChW09v2cOSi0lfjf4OzFiY2Ao=", "pQ2RwJ1nL5KXI7dv6Pt71GHMqk61hMA0NQmPUwlSFiY=",
    "VxNkV9MNGrcPp62dGE9/mQjXsfgq7WAfWfnNzWSGZe4=", "deMR1BcDJwZbVrw7y9NB2d7cTd5Vdsf7f9MBFW7WUT4=",
    "Rx2H3IQWLleJlIx+4x2ckg0JN4d+CGjfF0Zkeon6vmg="))
KEY_FOLDER = "/usr/local/lib/fleet-vault"           # hubsetup.VAULT_LIB, the lists of the vault program


def key_lists_due(folder):
    """{name: its lstat, or None where it is not there} of the lists of `folder` that do not hold KEY_LISTS yet.
    ConfigureStop where this step may change none of them: a link, a file or folder that is not root's alone, or a line
    that is not one of KEY_LINES_BEFORE. An early list that is missing or empty is due too."""
    due = {}
    for path in (folder, *(os.path.join(folder, name) for name in KEY_LISTS)):
        try:
            held = os.lstat(path)
        except FileNotFoundError:
            due[os.path.basename(path)] = None
            continue
        if not (stat.S_ISDIR if path == folder else stat.S_ISREG)(held.st_mode) or held.st_uid != os.geteuid() or \
                held.st_mode & 0o022:
            raise ConfigureStop(f"{path} is a link or not root's alone, so no list of release keys changed there.")
        if path == folder:
            continue
        with open(path, "rb") as f:
            data = f.read(64 * 1024)
        if data == KEY_LISTS[os.path.basename(path)].encode():
            continue
        lines = [line.strip() for line in data.decode("utf-8", "replace").splitlines()]
        if any(line and not line.startswith("#") and line not in KEY_LINES_BEFORE for line in lines):
            raise ConfigureStop(f"{path} holds a line that no release of before had, so neither list changed there: "
                                f"look at that line by hand.")
        due[os.path.basename(path)] = held
    return due


def renew_key_lists(folder, write=True, root=""):
    """Root's two lists of release keys in `folder` become KEY_LISTS, each replaced as a whole, and the server's own file
    alarm learns their hashes (alarm_pins): (state, [what changed], why not). The state is "new", "old", or None where
    the folder has no such list. Neither file changes where a line is unknown (key_lists_due); a run that broke off
    between the two files, or before the alarm, is finished by the next one. It writes under the lock of the vault
    program, which reads these lists, and takes that lock only when there is something to write. Without `write` it only
    reads. What it says is no proof of a change: that is a read from outside this server. `root` is for the tests."""
    place, rows, held = root + folder, {f"{folder}/{name}": text for name, text in KEY_LISTS.items()}, None
    if not os.path.lexists(os.path.join(place, "release-key.pub")):
        return None, [], None
    try:
        due, (pinned, why) = key_lists_due(place), alarm_pins(rows, False, root)
        if write and (due or pinned):
            os.makedirs(root + PROGRAM_LOCK, mode=0o700, exist_ok=True)
            held = configure_lock(root + PROGRAM_LOCK + "/lock")
            due = key_lists_due(place)      # again, now that no other run can write
            for name in due:                # release-key.pub first: between the two, no key is trusted that was not
                was = due[name] or os.lstat(place)
                write_root_file(os.path.join(place, name), KEY_LISTS[name].encode(), 0o644, was.st_uid, was.st_gid)
            pinned, why = alarm_pins(rows, True, root)
    except ConfigureStop as e:
        return "old", [], str(e)
    except OSError as e:
        return "old", [], f"The release keys in {folder} could not all be changed ({e.strerror}): the next run goes on."
    finally:
        if held is not None:
            os.close(held)
    return "new" if write or not due else "old", ([f"the release keys in {folder}"] if due else []) + (
        [f"the alarm's hashes of the release keys in {folder}"] if pinned else []), why


def configure_source(kind, conf, check, read, run=None):
    """The vault program's source (the section above): ([what changed], {"source": kind}). Only from this machine's own
    files: the installed program, which names the served repository; vault.json, which names the hub; the sudoers file,
    which names the server service's user; and that user's server key or the hub user's home. The server's own file
    alarm learns the program's hash (alarm_pin). A second run with the same machine changes nothing. ConfigureStop,
    with nothing changed, when one of them is missing or not of its form."""
    if kind not in SOURCES:
        raise ConfigureStop("source is keyed (a joined server) or local (the hub's own machine). The vault program "
                            "and its key did not change.")
    try:
        held = os.lstat(PROGRAM_PATH)
        current = read(PROGRAM_PATH)
    except (OSError, UnicodeError):
        held = current = None
    if held is None or not stat.S_ISREG(held.st_mode):
        raise ConfigureStop(f"This machine has no vault program at {PROGRAM_PATH}. Run the join line again. Nothing "
                            f"changed.")
    served, user = program_served(current), program_service_user(read)
    if not served or not user:
        missing = "served repository" if not served else "server user"
        raise ConfigureStop(f"The install of this machine names no {missing} for its vault program. Run the join line "
                            f"again. The vault program and its key did not change.")
    changes, key = [], None
    if kind == "keyed":
        hub = program_hub(conf)
        if not hub:
            raise ConfigureStop("This machine's vault configuration names no hub address of the form "
                                "http://<host>:<port>. Run the join line again. The vault program and its key did "
                                "not change.")
        key = server_key_text(user).encode() + b"\n"
        source = {"kind": "keyed", "url": f"{hub}/code/{served}"}
        try:
            kept = os.lstat(PROGRAM_KEY)
            with open(PROGRAM_KEY, "rb") as f:
                same = stat.S_ISREG(kept.st_mode) and (kept.st_mode & 0o777, kept.st_uid) == (0o600, held.st_uid) \
                    and f.read(257) == key
        except OSError:
            same = False
        if not same:
            changes.append("the vault program's key")
    else:
        home = service_home(user)
        source = local_source(os.path.join(home[0], served), user) if home else None
        if not source or not os.path.isdir(source["repo"]) or not os.path.isfile(os.path.join(source["repo"], "HEAD")):
            raise ConfigureStop(f"The repository that this hub serves ({served}) is not in the home of {user}. Run "
                                f"hub.sh again. The vault program and its key did not change.")
        if "%" in source["repo"]:
            # git decodes %xx in a file:// address, so it would fetch another path than the one checked (Vault's e)
            raise ConfigureStop(f"The path of the repository that this hub serves holds a %: {source['repo'][:200]!r}. "
                                f"Give it a path with no %. The vault program and its key did not change.")
        if os.path.basename(source["repo"]) != served:
            # a link to a folder of another name: the next run reads the served name back from repo= (Vault's N1)
            raise ConfigureStop(f"The repository that this hub serves ({served}) is a link to a folder of another "
                                f"name, {os.path.basename(source['repo'])[:80]!r}: give that folder the served name. "
                                f"The vault program and its key did not change.")
    text = program_text(source, key=PROGRAM_KEY)
    if text != current:
        changes.append("the vault program's source")
    runs = bool(changes) and not check
    if runs and key is not None and "the vault program's key" in changes:
        write_root_file(PROGRAM_KEY, key, 0o600, held.st_uid, held.st_gid)
    if runs and "the vault program's source" in changes:
        write_root_file(PROGRAM_PATH, text.encode(), stat.S_IMODE(held.st_mode), held.st_uid, held.st_gid)
    if runs and kind == "local":                    # the hub's own machine fetches with no key: no copy of one stays
        with contextlib.suppress(FileNotFoundError):
            os.remove(PROGRAM_KEY)
    pinned, why = alarm_pin(text, write=not check)  # also with a program that is there already: a pin can be old
    changes += ["the alarm's hash of the vault program"] if pinned else []
    part = dict({"source": kind}, **({"alarm": why} if why else {}))
    if not runs:
        return changes, part
    # Once now, so that the hub sees this machine's read from its new source at once (the keyed configuration ref's
    # last step waits for each machine's), and not only after the next release that changes vault.py (the
    # coordinator's validator, VS-S2); the server service runs it again at VAULT_READ_EVERY (server.py).
    code, _, _ = (run or root_shell)(shlex.quote(PROGRAM_PATH), timeout=300)
    return changes, dict(part, fetched=code == 0)


# ---------------------------------------------------------------- root's way into the central vault (owner)
#
# The one way to the list's first list key (first_list_key, F17 1.2 rule 9), on E1b's form (F8-vault-read.md R3.4): no
# socket is in the path and no process of the hub's user, so a hub that is broken into can neither give it nor hold it
# back. Root starts it as the central vault's own user, because the vault refuses a file that root wrote:
#     runuser -u founderizer-vault -- /usr/bin/python3 -I /usr/local/lib/fleet-vault-central/vault.py owner \
#         --statement <text> --signature <base64>
# The process that serves reads the list at its next request and needs no restart.
# Not built here, for P1b: the step of root's own clone that starts it (hubsetup.py), the list that `founderizer-reclaim`
# writes by this way (F17 4.2, "Root's half", with the "Keep" marks of 1.5 (c)), and the lock that its write needs.
CENTRAL_PROGRAM = "/usr/local/lib/fleet-vault-central/vault.py"     # hubsetup.CENTRAL_LIB + "/vault.py"
CENTRAL_CONF_PATH = "/etc/fleet-vault-central/vault.json"           # hubsetup.CENTRAL_CONF


def owner_main(args, euid=None, program=None):
    """`vault.py owner`: one statement (client-first) into the list of the owner's devices, and one JSON line as the
    answer. Only as the installed program, which no user can change; only with the central vault's one configuration;
    and only as the user that the vault's files belong to: never as root, and never as the hub's user."""
    euid = os.geteuid() if euid is None else euid
    try:
        if euid == 0:
            raise Refused(f"run owner as the central vault's own user (runuser -u {CENTRAL_USER}), never as root: the "
                          "vault refuses a file that root wrote")
        here = os.path.realpath(program or __file__)
        if here != CENTRAL_PROGRAM:
            raise Refused(f"owner runs only as the installed program ({CENTRAL_PROGRAM}), never from a checkout")
        if args.config != CENTRAL_CONF_PATH:
            raise Refused(f"owner takes only the central vault's own configuration, {CENTRAL_CONF_PATH}")
        unchangeable(here, "The central vault's program")
        conf = load_config(args.config)
        if conf.get("central") is not True:
            raise Refused("this configuration is not a central vault's")
        if os.stat(os.path.dirname(os.path.abspath(conf["state"]))).st_uid != euid:
            raise Refused(f"run owner as the user that the vault's files belong to (runuser -u {CENTRAL_USER})")
        answer = first_list_key(conf, {"statement": args.statement, "signature": args.signature})
    except (Refused, SystemExit, OSError, ValueError) as e:
        print(json.dumps({"ok": False, "error": str(e) if isinstance(e, (Refused, SystemExit)) else
                          f"the central vault's files could not be read ({type(e).__name__})"}))
        return 1
    print(json.dumps(answer))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="Serve the worker's helper on the configured socket")
    p.add_argument("--config", required=True)
    p = sub.add_parser("unit", help="Print the systemd unit for this broker")
    p.add_argument("--config", required=True)
    p.add_argument("--user", help="the vault user; default: fleet-vault, and always " + CENTRAL_USER + " for --central")
    p.add_argument("--group", help="the worker's group, or with --central the hub user's group: it may open the "
                                   "socket. Not for --swap")
    p.add_argument("--central", action="store_true", help="the unit of the central vault on the hub's server")
    p.add_argument("--swap", action="store_true", help="the unit of this machine's key swap proxy; --user is its own "
                                                       "user, default: " + SWAP_USER)
    p = sub.add_parser("swap", help="Run this machine's key swap proxy, as its own user: it puts an API key into a "
                                    "request to the key's own site, and it cannot read the store")
    p.add_argument("--config", required=True, help="the broker's configuration, which has the part swap")
    p.add_argument("--take", help=argparse.SUPPRESS)       # LISTENER,PIPE: from the process that serves now (a hand-over)
    p = sub.add_parser("store-init", help="The fleet's own store, as root: make the store key and an empty store "
                                          "that only the vault user can read. Safe to run again")
    p.add_argument("--config", required=True)
    p.add_argument("--user", help="the vault user: it owns the key and the store; default: fleet-vault, and "
                                  + CENTRAL_USER + " for a central vault")
    p.add_argument("--keygen", default="age-keygen", help="the age-keygen program; default: the one on the PATH")
    p = sub.add_parser("store-list", help="The references and titles in the fleet's own store, as the vault user. "
                                          "Never a value")
    p.add_argument("--config", required=True)
    p = sub.add_parser("configure", help="This machine's own root step, as root and only as the installed program: "
                                         "add the owner's keys or remove one, set the fleet's ID, and switch the "
                                         "key swap on or off. Its last line is one JSON object")
    p.add_argument("--config", default=VAULT_CONF_PATH)
    p.add_argument("--add-owner-key", action="append", default=[], metavar="KEY",
                   help="one public key of the owner (base64 of 65 bytes): added to the vault's keys, never in their "
                        "place")
    p.add_argument("--remove-owner-key", action="append", default=[], metavar="KEY",
                   help="one public key of the owner (base64 of 65 bytes) that is taken out of the vault's keys, in a "
                        "run that adds none; the last key is never taken out")
    p.add_argument("--fleet", help="the fleet's ID, 16 lowercase hex characters: set where the vault has none")
    p.add_argument("--swap", choices=("on", "off", "keep"), default="keep",
                   help="the key swap: on, off, or as it is (the default)")
    p.add_argument("--egress", choices=("on", "off", "keep"), default="keep",
                   help="the outgoing gate (its kernel rules, its units and the closures): on, off, or keep, where "
                        "a gate that is on follows the installed program")
    p.add_argument("--source", choices=SOURCES,
                   help="the vault program's source: keyed (the hub's code with this server's key) on a joined server, "
                        "local (the repository that the hub serves) on the hub's own machine")
    p.add_argument("--check", action="store_true", help="read, and change nothing")
    p = sub.add_parser("egress", help="Run this machine's outgoing gate, as its own user, from its launcher: each "
                                      "connection and DNS question of an agent user, recorded")
    p.add_argument("--config", default=EGRESS_CONF)
    p.add_argument("--check", action="store_true", help="the start check alone: nothing listens")
    p.add_argument("--take", help=argparse.SUPPRESS)       # name=fd,...,pipe=fd: a hand-over
    p = sub.add_parser("egress-rules", help="As root: load the gate's kernel rules with their sets (none without "
                                            "root's rules file), close the local services that resolve or connect "
                                            "for any user, and take each agent user out of the container groups")
    p.add_argument("--config", default=EGRESS_CONF)
    p.add_argument("--table", action="store_true", help="the kernel rules alone (the drop-in of nftables.service)")
    p = sub.add_parser("egress-close", help="As root: close one local service for the agent users (a drop-in runs "
                                            "it at the service's start)")
    p.add_argument("--config", default=EGRESS_CONF)
    p.add_argument("which", choices=sorted(EGRESS_CLOSED) + ["daemons"])
    p = sub.add_parser("owner", help="Root's way into the central vault, as the vault's own user (runuser) and only as "
                                     "the installed program: the first list key of the owner's devices, one time")
    p.add_argument("--config", default=CENTRAL_CONF_PATH)
    p.add_argument("--statement", required=True, help="the client-first statement, as the device signed it")
    p.add_argument("--signature", required=True, help="the base64 of its DER signature by the device's sign key")
    args = parser.parse_args(argv)
    if args.cmd == "owner":
        return owner_main(args)
    if args.cmd == "configure":
        return configure_main(args)
    if args.cmd == "egress":
        return egress_main(args.config, take=args.take, check=args.check)
    if args.cmd in ("egress-rules", "egress-close"):
        return egress_root_main(args)
    if args.cmd in ("store-init", "store-list"):
        unchangeable(os.path.realpath(__file__), "The vault broker program")     # the installed copy, not a checkout
        if args.cmd == "store-init":
            if os.geteuid() != 0:
                raise SystemExit("Run store-init as root: the key and the store belong to the vault user.")
            print(json.dumps(dict(store_init(args.config, args.user, args.keygen), ok=True)))
        else:
            print(json.dumps(store_list(args.config), indent=2))
        return 0
    if args.cmd == "swap":
        take = re.fullmatch(r"([0-9]{1,6}),([0-9]{1,6})", args.take or "")
        if args.take and not take:
            raise SystemExit("--take is for the swap proxy's own hand-over.")
        return swap_main(args.config, take=(int(take.group(1)), int(take.group(2))) if take else None)
    if args.cmd == "unit" and args.swap:        # the same program file as the broker's, and its own user
        if args.central or args.group:
            raise SystemExit("unit --swap takes --config and --user, and no other option.")
        user = args.user or SWAP_USER
        if not GROUP_NAME.fullmatch(user) or user.startswith("fleet-"):
            raise SystemExit("The swap proxy's user is a user of its own, with no fleet- name.")
        print(SWAP_UNIT.format(user=user, config=args.config, script=os.path.abspath(__file__)), end="")
        return 0
    if args.cmd == "unit":
        if not args.group:
            raise SystemExit("unit needs --group: the worker's group, or with --central the hub user's group.")
        with open(args.config, encoding="utf-8") as f:
            said = json.load(f)
        if args.central != (said.get("central") is True):      # the unit and the configuration are of one kind
            raise SystemExit("unit --central is for a central vault's configuration, and only for one.")
        if args.central:
            if args.user not in (None, CENTRAL_USER):
                raise SystemExit(f"The central vault runs as {CENTRAL_USER}.")
            print(CENTRAL_UNIT.format(user=CENTRAL_USER, group=args.group, config=args.config), end="")
            return 0
        agent = said.get("agent") or "the agents of this machine"
        print(UNIT.format(agent=agent, user=args.user or "fleet-vault", group=args.group, config=args.config,
                          script=os.path.abspath(__file__)), end="")
        return 0
    unchangeable(os.path.realpath(__file__), "The vault broker program")     # never the worker's checkout
    conf = load_config(args.config)
    broker = Broker(conf).open()
    log(f"central vault on {conf['socket']}" if conf.get("central") is True else
        f"vault broker for {conf.get('agent') or 'the agents of this machine'} on {conf['socket']}")
    broker.serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
