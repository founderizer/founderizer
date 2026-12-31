# hub/doors.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the door and server
# access; health and backups; one copy of this fleet, and the way back.

import contextlib, fcntl, functools, google, hashlib, ipaddress, itertools, json, lifecycle, os
import refusal_words, releases, secrets, shutil, sqlite3, threading, time, urllib.error, urllib.parse, urllib.request
import base64, collections, concurrent.futures, math, re, uuid, zlib

try:
    import lzma
except ImportError:         # a Python that was built without it: records_form
    lzma = None


# ---------------------------------------------------------------- the door and server access (DevOps plan C4)
#
# A server is one more thing that an agent can use, as a repository is: server:<name>, at Read or Fix, and only the
# owner's app gives it, by business: each server with a business's Tailscale tag goes to that business's DevOps agent
# (the owner's "Yes, by business", 2 November 2026). Read is the host's fixed reads through the door; Fix adds ops-root,
# whose mode file limits a Fleet machine (the hub's server among them) to the rule calls, so agents patch and reboot
# those and cannot open other agents. Fix on the agent's own server is its free root, with no door, so it is no grant.
# The hub only records a grant (team.json agents.<name>.servers): the app puts the host's parts on the host over the
# owner's own SSH and writes the door's access file as root, so the hub can neither name an agent to the door nor add
# a grant there.
#
# A fleet with a door (team.json "door": {address, port}) asks it for its agents' GitHub tokens with the first of the
# hub's two door secrets, and a fleet with no door keeps its own App key. The second secret reads the door's record,
# which the hub keeps each minute for the manager (see_history what="door"). The door is one more holder of the central
# vault: the secrets of team.json "door".secrets are sealed to the door's pinned key, and the door fetches each copy
# from its own address (GET /door/sealed), which nobody else is answered on.
DOOR_SECRETS_FILE = os.path.expanduser("~/.fleet/door.json")   # {"token", "record"}, written as root (plan step X2)


def door_secrets_there():
    """False only when the hub's file of the door's two secrets is not there at all. os.path.exists says False for
    each error of its stat too (a folder that the service cannot read for a moment), and the app would then link a
    linked hub again and stop the secrets that the door holds (a Fable read of 22 November 2026)."""
    try:
        os.lstat(CFG.get("door_secrets") or DOOR_SECRETS_FILE)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True
DOOR_PORT = 8766
# A key that the owner saves for the door from a key card is one credential of the door's rules (DevOps plan 13, item
# 3): <provider>:<account>. AWS has no key (the door's own bot), and a GitHub App key comes through the app's GitHub
# App rows, so neither is asked for with a card. The door calls no model, so it needs no model key (the owner,
# 11 November 2026: "no, I dont want any api key! it needs to be the agent itself"). app:<app>:<NAME> is a key for one
# setting of one app on a host (new-projects plan N4), which the door's env-new puts in that app's settings file.
DOOR_PROVIDERS = ("backblaze", "cloudflare", "hetzner", "azure", "tailscale")
DOOR_APP_KEY = r"app:[a-z][a-z0-9-]{0,23}:[A-Z][A-Z0-9_]{0,63}"
DOOR_CREDENTIAL = re.compile(r"(?:" + "|".join(DOOR_PROVIDERS) + r"):[a-z0-9][a-z0-9-]{0,39}|" + DOOR_APP_KEY)
DOOR_WAIT = 30                  # seconds one call to the door may take
DOOR_READ_EVERY = 60            # seconds between two reads of the door's record
DOOR_PAGE = 500
DOOR_COPY_WAIT = DEPOSIT_WAIT   # seconds a sealed copy waits for the door before it goes; the next pass seals it again
DOOR = {"read_at": 0.0, "error": None, "misses": 0}      # what the record timer last saw, in this process only
# A door that does not answer (the design of 28 November 2026, "told again", row 1; door_down_told): the record of
# told_mark is in kv, so that a restart of the hub keeps its count and makes no new first tell. door_sweep's reading is
# its own read of the door, one each DOOR_READ_EVERY, and door_modes_untaken counts the same reads: the first line
# again comes after about an hour of them, and the gap stops growing at about 7 days (TOLD_START and TOLD_MOST count a
# Mac's readings, one each 300 s). The first tell waits for DOOR_DOWN_MISSES failed reads in a row (two minutes), so a
# release restart of fleet-door.service does not page the owner.
DOOR_DOWN_KEY = "door_down_told"
DOOR_DOWN_MISSES = 2
DOOR_TOLD_START = 3600 // DOOR_READ_EVERY           # 60 reads
DOOR_TOLD_MOST = 7 * 86400 // DOOR_READ_EVERY       # 10,080 reads
# What the line asks the manager to name in its card or task, which then holds the count: "the door" alone is in every
# card about the door. card_names matches a name as written, so the words at the start of a title count too.
DOOR_DOWN = "the door does not answer"
DOOR_DOWN_NAMES = (DOOR_DOWN, DOOR_DOWN.capitalize())
DOOR_DOWN_LINE = ("[hub] The door does not answer: no host read and no write happens, and no new GitHub token is "
                  "made. The door runs as a Linux service on its server (not on a Mac or in the Founderizer app). "
                  f"Raise Needs-you for the owner, and name \"{DOOR_DOWN}\" in it, so that the hub sees it.")
DOOR_APPROVAL_DAYS = 7          # the days a signed yes is served to the door (door.APPROVAL_DAYS refuses older ones)


SERVER_ROLES = ("worker", "lead", "manager")     # the manager holds a business's servers while it has no DevOps agent


def server_holds(name, a):
    """team.json agents.<name>.servers: up to 32 hosts, each at read, patch or fix, for a worker, a lead or the
    manager, and never its own machine at read or fix. The manager holds a business's servers until the business has
    a DevOps agent (the owner's answer of 11 November 2026, "The manager"). patch is for a machine of the fleet, and
    the agent's own machine can be one: the agent that holds the fleet's own servers holds its own too
    (SERVER_LEVELS). The owner's route gives patch for no other host (grant_server); this check does not ask which
    hosts are machines, because a machine can leave the fleet or get another name while a holding still names it
    (patch_dropped). ValueError with the reason."""
    held = a.get("servers", {})
    if not isinstance(held, dict) or len(held) > 32 or not all(
            isinstance(h, str) and SERVER_HOST.fullmatch(h) and v in SERVER_LEVELS for h, v in held.items()):
        raise ValueError(f"agent {name}: servers must map up to 32 hosts to read, patch or fix")
    if held and a.get("role") not in SERVER_ROLES:
        raise ValueError(f"agent {name}: a server through the door is for a worker, a lead or the manager")
    if held.get(a.get("machine"), "patch") != "patch":
        raise ValueError(f"agent {name} has free root on its own server, {a['machine']}: no door grant there")


def validate_door(team):
    """team.json "door": {address, port, secrets, credentials}: the door's address on the private network, its port,
    the secrets of the catalog that the door holds (the central vault seals them to the door's pinned key), and the
    name in the door's rules of each one that a key card asked for, with the agents that use it (plan 13, item 3)."""
    import ipaddress
    door = team.get("door")
    if door is None:
        return
    if not isinstance(door, dict) or \
            set(door) - {"address", "port", "secrets", "credentials", "github_apps", "rollout", "holds", "gitops",
                         "fleet"}:
        raise ValueError("door must be {address, port, secrets, credentials, github_apps, rollout, holds, gitops, "
                         "fleet}")
    if "fleet" in door and (not isinstance(door["fleet"], str) or
                            (team.get("agents") or {}).get(door["fleet"], {}).get("role") not in SERVER_ROLES):
        raise ValueError("door.fleet names the agent that holds the fleet's own servers, a worker, a lead or the "
                         "manager: the manager's door_fleet sets it")
    if not isinstance(door.get("rollout", False), bool):
        raise ValueError("door.rollout is true or false: the manager's door_rollout sets it")
    holds = door.get("holds", {})
    if not isinstance(holds, dict) or not all(isinstance(k, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", k) and
                                              v in DOOR_HOLDS + tuple(DOOR_HOLD_NAMES) for k, v in holds.items()):
        raise ValueError(f"door.holds maps a server's name to {' or '.join(DOOR_HOLDS)}: the manager's door_hold sets it")
    import door_targets
    gitops = door.get("gitops", {})
    if not isinstance(gitops, dict) or not all(
            isinstance(k, str) and door_targets.REPO.fullmatch(k) and isinstance(v, dict) and
            set(v) == {"sync", "agents"} and isinstance(v["sync"], str) and
            door_targets.WORKFLOW_FILE.fullmatch(v["sync"]) and isinstance(v["agents"], list) and v["agents"] and
            len(set(v["agents"])) == len(v["agents"]) and all(u in (team.get("agents") or {}) for u in v["agents"])
            for k, v in gitops.items()):
        raise ValueError("door.gitops maps a GitOps repository to its caller workflow (sync) and the agents that get "
                         "it: the manager's door_gitops sets it")
    apps = door.get("github_apps", {})
    if not isinstance(apps, dict) or not all(
            isinstance(k, str) and GITHUB_LOGIN.fullmatch(k) and k == k.lower() and isinstance(v, str) and
            re.fullmatch(r"[1-9][0-9]{0,11}", v) for k, v in apps.items()):
        raise ValueError("door.github_apps maps a GitHub account, in lower case, to the ID of the App made in it")
    try:
        ipaddress.ip_address(door.get("address"))
    except (ValueError, TypeError):
        raise ValueError("door.address is the door's address on the private network") from None
    # The door runs on a server of its own, or on the hub's server, where no agent with a shell runs beside it and the
    # central vault already holds every key (the owner's yes of 11 November 2026 to the layouts of 1, 2 and 3 servers):
    # never on a machine of the agents, whose shells would sit beside its keys.
    addresses = team.get("addresses") or {}
    if door["address"] in addresses.values() and \
            door["address"] != addresses.get((team.get("hub") or {}).get("machine")):
        raise ValueError("the door runs on a server of its own or on the hub's server, and on no other machine of the "
                         "fleet")
    # A hub's server that takes agents (hub_shared) has shells beside it, and each agent there calls from the hub's
    # own address. The hub knows the door's own calls by the door's address alone (door_sealed, door_approvals,
    # door_release, door_fetched), so in such a fleet the door has a server of its own.
    if hub_shared(team) and door["address"] == addresses.get((team.get("hub") or {}).get("machine")):
        raise ValueError("the door runs on a server of its own in a fleet whose hub's server takes agents: an agent "
                         "on the hub's server calls from the hub's address, by which the hub knows the door")
    port = door.get("port", DOOR_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("door.port is a port number")
    held = door.get("secrets", [])
    if not isinstance(held, list) or len(set(held)) != len(held) or not all(
            ref in (team.get("logins") or {}) for ref in held):
        raise ValueError("door.secrets names secrets of the catalog, each once")
    credentials = door.get("credentials", {})
    if not isinstance(credentials, dict):
        raise ValueError("door.credentials maps a name of the door's rules to the secret the door uses for it")
    for name, c in credentials.items():
        if not isinstance(name, str) or not DOOR_CREDENTIAL.fullmatch(name):
            raise ValueError(f"door.credentials: {name!r} is not <provider>:<account> of "
                             f"{', '.join(DOOR_PROVIDERS)}, or app:<app>:<NAME>")
        users = c.get("agents", []) if isinstance(c, dict) else None
        if not isinstance(c, dict) or set(c) - {"secret", "agents"} or c.get("secret") not in held or \
                not isinstance(users, list) or len(set(users)) != len(users) or \
                not all(u in (team.get("agents") or {}) for u in users):
            raise ValueError(f"door.credentials[{name}] names a secret that the door holds and the agents that use it")


def fix_holders(team, server):
    """The agents that hold Fix on this server through the door. A holding at patch is none: fixed root forms on a
    machine of the fleet, with no way to an agent's files there (SERVER_LEVELS)."""
    return [n for n, a in (team.get("agents") or {}).items() if (a.get("servers") or {}).get(server) == "fix"]


def patch_dropped(team, gone):
    """Each holding at patch on a server of `gone` leaves this team.json, in place: [(agent, server)]. A machine that
    leaves the fleet, or gets another name, is no machine of the fleet under that name, and the owner's app records
    the holding again under the name that it reads."""
    dropped = []
    for name, a in (team.get("agents") or {}).items():
        held = a.get("servers") if isinstance(a, dict) else None
        if not isinstance(held, dict):
            continue
        for server in [h for h, v in held.items() if v == "patch" and h in gone]:
            del held[server]
            dropped.append((name, server))
        if not held:
            del a["servers"]
    return dropped


def fleet_machines(team):
    """{server: address} of the fleet's own Linux servers: each server that runs agents and the hub's server, which
    the door takes as rule-only hosts (the owner, 17 November 2026). A Mac is none: the host's root helper is for
    Linux. A server whose system the fleet has not read yet is none either, until its first reading."""
    hub_machine = (team.get("hub") or {}).get("machine")
    kinds = {name: server_kind_of(team, name) for name in server_names(team)}
    # the hub's own server has no server service of its own while it takes no agents, so its kind can be unknown: a
    # hub is on Linux unless its reading says a Mac
    return {name: team["addresses"][name] for name, kind in kinds.items()
            if kind == "linux" or (name == hub_machine and kind != "mac")}


def fleet_server(name):
    """True for one of the fleet's own Linux servers in a fleet that has a door: only there does an agent hold it."""
    door = TEAM.get("door")
    return bool(isinstance(door, dict) and door.get("address")) and name in fleet_machines(TEAM)


# What the manager reads when it asks to give an agent one of the fleet's own servers (grant_check), and when a
# blocked agent names one that nobody holds (access_route).
FLEET_SERVER_NOTE = (
    "{server} is one of the fleet's own servers, which the owner's app gives to one agent, all together, at patch: the "
    "agent that you name with door_fleet, and with nobody named the one DevOps agent of the fleet, or, where the fleet "
    "has none, you when you run alone on a server that is not the hub's. Give the work on {server} to that agent, "
    "which does it through the door with the fixed root forms, and raise no Needs-you item that asks the owner for a "
    "root command.")


def fleet_holder_refusal(team, agent):
    """Why this agent cannot be the holder of the fleet's own servers (door_fleet, fleet_view), or None. The door knows
    a caller by its server's address, so the holder runs alone on a Linux server, as an agent that holds a business's
    servers, and not on the hub's server: the door takes no caller at the hub's own address (door.validate_access),
    and the owner's app gives such an agent nothing."""
    a = (team.get("agents") or {}).get(agent) or {}
    if a.get("role") not in SERVER_ROLES:
        return f"{shown_role(agent)} is the {a.get('role')}: a server through the door is for a worker, a lead or you."
    if a.get("placed") is False or a.get("machine") not in fleet_machines(team):
        return (f"{shown_role(agent)} runs on no Linux server of the fleet: the door knows a caller by its server's "
                f"address.")
    if a["machine"] == (team.get("hub") or {}).get("machine"):
        return (f"{shown_role(agent)} runs on the hub's server, and the door takes no caller at the hub's own "
                f"address: the agent that holds the fleet's own servers runs alone on a server of its own.")
    mates = [n for n in server_agents(a["machine"], team) if n != agent]
    if mates:
        return (f"{shown_role(agent)} shares {a['machine']} with {', '.join(shown_role(n) for n in mates)}: the door "
                f"knows a caller by its server's address, so the agent that holds servers through the door runs alone "
                f"on its server.")
    return None


def door_callers_at(team, server):
    """The agents that run on this server and hold servers through the door. The door knows a caller by its address,
    and refuses an address that two agents share, so a server of such an agent takes no second agent."""
    return [n for n, a in (team.get("agents") or {}).items() if a.get("machine") == server and a.get("servers")]


def hub_address_refusal(agent, moves=False):
    """The refusal for an agent that holds servers through the door on the hub's own server, of a hub whose server
    takes agents (hub_shared): the door counts the hub's address as the hub's own (door.validate_access), so it takes
    no caller there, and the owner's Mac gives such an agent nothing (DoorAccess). As fleet_holder_refusal says for the
    fleet's own servers. Its code is shares_server, grant_server's: the agent would share its address, with the hub."""
    where = "holds servers through the door" if moves else "runs on the hub's server"
    return refusal_why(f"{shown_role(agent)} {where}, and the door takes no caller at the hub's own address: an agent "
                       f"that holds servers through the door runs alone on a server of its own.", ["shares_server"])


def server_mode(team, server):
    """rule-only on a machine of the fleet (the hub's server among them), fix elsewhere: code decides it, so it needs
    no control. A CI host that two businesses share is rule-only too, which the app's access file says."""
    return "rule-only" if server in (team.get("addresses") or {}) else "fix"


def grant_server(body):
    """POST /ui/servers/grant: the owner gives one agent Read or Fix on one server, or Patch on a machine of the fleet
    (SERVER_LEVELS), or takes it back (level null). One commit of team.json, a record and a line of the log, as every
    grant; the app then puts the host's parts in place and writes the door's access file."""
    agent, server, level = body["agent"], body["server"], body["level"]
    a = agents().get(agent)
    if a is None:
        raise Refusal(404, code="no_such_agent")
    if a.get("role") not in SERVER_ROLES:
        raise Refusal(409, f"{shown_role(agent)} is the {a.get('role')}: a server through the door is for a worker, a "
                           f"lead or the manager.")
    if level == "patch" and server not in fleet_machines(TEAM):
        raise Refusal(409, f"{server} is no Linux server of the fleet: patch is the level of a server that runs "
                           f"agents and of the hub's server.")
    if a.get("machine") == server and level not in (None, "patch"):
        raise Refusal(409, f"{server} is {shown_role(agent)}'s own server, where it has free root with no door.")
    here = server_agents(server)
    if level == "fix" and here:         # owner API 1.336: root there would reach the keys of the agents that run there
        raise Refusal(409, f"{roles_phrase(here)} {'runs' if len(here) == 1 else 'run'} on {server}: Fix, which is "
                           f"root there, goes only to a server where no agent runs.")
    # The reverse of door_callers_at: the door knows a caller by its server's address alone, so an agent beside the
    # holder on one server would be the holder to the door. The app's own check of the box says the same.
    mates = sorted(n for n in machine_agents(agent) if n != agent)
    if level and mates:         # why: a code for the app, as the refusal of add_server_agent has one
        raise refusal_why(f"{shown_role(agent)} shares {a['machine']} with "
                          f"{', '.join(shown_role(n) for n in mates)}: the door knows a caller by its server's "
                          f"address, so an agent that holds servers through the door runs alone on its server.",
                          ["shares_server"], agents=mates)
    if level and a.get("machine") == (TEAM.get("hub") or {}).get("machine") and hub_shared(TEAM):
        raise hub_address_refusal(agent)        # alone there too (F1 of the owner's feedback, 22 November 2026)
    rid = f"server:{server}"
    phrase = resource_phrase("server", server)
    result = grant_resource("owner", rid, agent, level, phrase)
    if result["changed"] or resource_recorded(rid, agent) != level:
        with transaction():
            resource_record(rid, agent, level, "owner", result["revision"])
    return {"agent": agent, "server": server, "level": level, "mode": server_mode(TEAM, server),
            **{k: result[k] for k in ("revision", "sha256", "changed")}}


def door_conf():
    """{address, port, token, record} of this fleet's door, or None when it has none: team.json gives the address,
    and the hub's own file the two secrets."""
    door = team_read().get("door")
    if not isinstance(door, dict) or not door.get("address"):
        return None
    try:
        with open(CFG.get("door_secrets") or DOOR_SECRETS_FILE, encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        return None
    if not (isinstance(held, dict) and isinstance(held.get("token"), str) and isinstance(held.get("record"), str)):
        return None
    return {"address": door["address"], "port": door.get("port", DOOR_PORT), "token": held["token"],
            "record": held["record"]}


def save_door_github_app(body):
    """POST /ui/door/github-app (owner feature door_setup, DevOps plan 13, item 4): the ID of a GitHub App that the
    owner's app made with GitHub's manifest flow, for the account that owns it, once the door holds its key. The key
    itself never reaches the hub."""
    owner, app_id = body["owner"].lower(), body["app_id"]

    def change(team):
        door = team.get("door")
        if not isinstance(door, dict) or not door.get("address"):
            raise Refusal(409, "this fleet has no door")
        apps = door.setdefault("github_apps", {})
        if apps.get(owner) == app_id:
            return False
        apps[owner] = app_id
        return True
    return save_integration(None, change, f"the door holds the GitHub App {app_id}, made in {owner}")


def door_app_id():
    """The ID of the App whose key the hub gave the door when it linked (save_door_secrets), or None."""
    try:
        with open(CFG.get("door_secrets") or DOOR_SECRETS_FILE, encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        return None
    app_id = held.get("app_id") if isinstance(held, dict) else None
    return app_id if isinstance(app_id, str) and re.fullmatch(r"[1-9][0-9]{0,11}", app_id) else None


def door_commit_target(name, repo, level):
    """door_commit_holds' rule for one hold of one agent: True at write or deploy, or when the newest record of this
    repository, in any case (LIKE folds ASCII case, as door_commit_holds lowers every row), is not of `level`. read_row
    only, so resource_kept may call it inside a transaction and under LOCK."""
    if level in ("write", "deploy"):
        return True
    rid = "repo:" + str(repo).lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    row = read_row("SELECT level FROM resource_grants WHERE agent=? AND resource LIKE ? ESCAPE '\\' "
                   "ORDER BY id DESC LIMIT 1", (name, rid))
    return (row["level"] if row else None) != level


def door_commit_records():
    """Each agent's newest record of each repository, from one read of resource_grants: {agent: {"repo:<owner/name in
    lower case>": level}}, a take-back's level None. door_view reads it once for all its agents (the table has no
    index on agent). Called with LOCK held."""
    newest = {}
    for row in read_rows("SELECT agent, resource, level FROM resource_grants WHERE resource LIKE 'repo:%' ORDER BY id"):
        newest.setdefault(row["agent"], {})[str(row["resource"]).lower()] = row["level"]
    return newest


def door_commit_holds(name, repos, newest=None):
    """The repositories of this agent's holds that the door may make commit targets of when the agent is an Operator
    (DoorAccess.operatorGitHub; the Door area's read of 26 November 2026): each hold at write or deploy, and each hold
    whose newest record of the hub's (resource_grants) is not of the level that it holds now, which is the owner's own
    from their page (the page writes no record) or from before the records. A read that the manager gave (the pool
    default gives a repository at read only) and a read of the owner's Give are no commit target, since the door
    commits with its own token: else a read would become a write the day the agent gets a server, or while its
    business has no ready host. newest: this agent's map of door_commit_records, else one read for this agent.

    Who sets a level decides, so whoever makes the owner's page write records for repositories (save_repo and
    save_agent_repos, the K1 item) changes this rule in the same change: else each read that the owner sets on the page
    matches its own record and stops being a commit target, against the supervisor's decision that the owner's own read
    stays one. Known limits (UI-API 1.364): a record that a stop of the hub left out (a Give gets it at the same press
    again while its card is open; need_look_sweep closes the card about NEED_GIVE_WAIT after it reads the level), a
    database older than its team.json, and a revert or an undo of team.json to an older state, whose holds the records
    do not follow: each such hold whose newest record is of another level reads as the owner's own. Called with LOCK
    held."""
    if newest is None:
        # each repository's newest record of this agent: a take-back (level NULL) or an older level that the hold no
        # longer has is no record of the hold that stands now
        newest = {}
        for row in read_rows("SELECT resource, level FROM resource_grants WHERE agent=? AND resource LIKE 'repo:%' "
                             "ORDER BY id", (name,)):
            newest[str(row["resource"]).lower()] = row["level"]
    return sorted(repo for repo, level in repos.items()
                  if level in ("write", "deploy") or newest.get(f"repo:{str(repo).lower()}") != level)


def door_view():
    """GET /ui/door (owner feature door_setup, DevOps plan 13, items 1 and 3): what the app needs to keep the door with
    no step of the owner's. The door's entry, each credential of its rules with the agents that use it, and each
    agent's machine address and OS user, as its own helper reports it. The app names a door agent as the hub does only
    when its operator box itself shows that one OS user at that address, so the box still decides who operates and the
    hub only gives the name. Called with LOCK held."""
    door, addresses, holders = TEAM.get("door") or {}, TEAM.get("addresses") or {}, set(door_holders())
    users = door_users()
    app = None
    with contextlib.suppress(GitHubError):
        app = github_app()
    with CENTRAL_LOCK:      # LOCK, then CENTRAL_LOCK, as vault_view takes them
        status = CENTRAL["status"]
    records = door_commit_records()
    return {"door": {"address": door["address"], "port": door.get("port", DOOR_PORT)} if door.get("address") else None,
            # Only for an agent that holds servers now (door_holders): one that lost its last server keeps its name
            # in team.json, so that it has its keys again when the app gives it a server again, but not at the door.
            "credentials": {name: {"secret": c["secret"], "agents": [u for u in c.get("agents") or [] if u in holders]}
                            for name, c in sorted((door.get("credentials") or {}).items())},
            "agents": {name: {"address": addresses[a["machine"]], "user": users.get(name), "id": door_agent_id(name),
                              "repos": dict(sorted((a.get("repos") or {}).items())),
                              "targets": door_commit_holds(name, a.get("repos") or {}, records.get(name, {}))}
                       for name, a in sorted(agents().items()) if a.get("machine") in addresses},
            # plan 13, item 4: the hub's own App key, which the app moves to the door, and whether the hub is linked
            "github_app": {"app_id": app[0], "path": os.path.abspath(app[1])} if app else None,
            "linked": door_conf() is not None,
            # whether the hub's file of the door's two secrets is there at all: the app links a hub that holds no App
            # key of its own again only when it is not (a hub put back from a backup), never a linked hub whose file
            # it could not read for a moment, whose secrets a new link would stop (owner API 1.298)
            "door_secrets": door_secrets_there(),
            # plan 13, item 4: the Apps that the app made with GitHub's manifest flow, whose keys the door holds
            "github_apps": dict(sorted((door.get("github_apps") or {}).items())),
            # plan 13, items 3 and 4: the key that the central vault holds pinned under the name door, to which alone
            # the hub seals the door's keys, or null; the app pins the door's own when it is another or none
            "vault_pin": central_pins(status).get(DOOR_PIN) if status is not None else None,
            "vault_read": status is not None,
            "central_sign_public": status.get("door_sign_public")
            if isinstance(status, dict) and isinstance(status.get("door_sign_public"), str) else None,
            # new-projects plan N8 (b): the manager's door_rollout, after which the app puts the door's parts on the
            # servers after the first one
            "rollout": door.get("rollout") is True,
            # N8 (b): the servers that a plan step holds, from the manager's door_hold: parts (none, and no grant) or
            # judged, the stored name of rule-only (the door's file holds them as rule-only, so only rule calls run
            # there; DOOR_HOLD_STORED)
            "holds": dict(sorted((door.get("holds") or {}).items())),
            # DevOps plan X3: the GitOps repositories, from the manager's door_gitops: {sync, agents}, which the app
            # writes as each agent's target {kind: gitops, sync}
            "gitops": {repo: {"sync": g["sync"], "agents": [u for u in g["agents"] if u in holders]}
                       for repo, g in sorted((door.get("gitops") or {}).items())
                       if any(u in holders for u in g["agents"])},
            # owner API 1.210, the fleet's own servers through the door (the owner, 17 November 2026): each Linux
            # server of the fleet with its address, the agent that the manager named for them (door_fleet) or null,
            # and the manager, which holds them in a fleet with no DevOps agent. The app takes a server only when its
            # own Tailscale and the server itself say the same, and an agent only when its server says that it runs
            # alone there: the hub proposes, and names no host and no caller to the door.
            "fleet": fleet_view(TEAM),
            # the door's stage B, piece H-S: the owner's signed records of the keys in a cluster's store, which the
            # app writes into each agent's GitOps target of the door's file
            "store_keys": store_key_records(door.get("gitops") or {}, holders)}


def door_agent_id(agent):
    """The agent's id in the door's file (DOOR_AGENT), made at its first read. Called with LOCK held."""
    held = kv_get(DOOR_AGENT + agent)
    if held is None:
        first = kv_get(DOOR_AGENTS)
        if first is None:
            first = secrets.token_hex(8)
            kv_set(DOOR_AGENTS, first)
        held = f"{first}-{secrets.token_hex(8)}"
        kv_set(DOOR_AGENT + agent, held)
    return held


def door_users():
    """{agent: OS user} as each agent's own helper reports it (machine_status), for GET /ui/door and owner_work."""
    return {r["agent"]: ((json.loads(r["data"]) or {}).get("access") or {}).get("user")
            for r in q("SELECT agent, data FROM machine_status")}


def fleet_view(team):
    """The `fleet` key of GET /ui/door: {servers: {name: address}, holder, manager}. manager: the fleet's manager when
    it can hold them, alone on a Linux server that is not the hub's (fleet_holder_refusal), else null."""
    named = (team.get("door") or {}).get("fleet")
    manager = next((n for n, a in (team.get("agents") or {}).items() if a.get("role") == "manager"), None)
    return {"servers": dict(sorted(fleet_machines(team).items())),
            "holder": named if named in (team.get("agents") or {}) else None,
            "manager": manager if manager and fleet_holder_refusal(team, manager) is None else None}


DOOR_PENDING = {}   # {request_id: (token, record)} of one POST /ui/door/secrets: in memory only, never in a record


def door_pending(body):
    """The two secrets of this request, which only its SHA-256 values name in the hub's records (ui_controls, which a
    backup copy carries); None when the hub started again in between."""
    token, record = DOOR_PENDING.get(body["request_id"], (None, None))
    if token is None or hashlib.sha256(token.encode()).hexdigest() != body["token_sha256"] or \
            hashlib.sha256(record.encode()).hexdigest() != body["record_sha256"]:
        return None
    return token, record


def door_mint_check(body):
    """Before the hub uses the door for every GitHub token (DevOps plan 13, item 4), outside LOCK: one read token
    through the door, with the two secrets that the app made there, for one granted repository of each owner. The
    product's own repositories are left out, as the door never mints for them. {"owners", "errors"}."""
    import door_targets
    pending = door_pending(body)
    if pending is None:
        return {"owners": [], "errors": ["the hub started again while it took this command: send it again"]}
    google_vault_ask()
    door = TEAM.get("door") or {}
    conf = {"address": door.get("address"), "port": door.get("port", DOOR_PORT), "token": pending[0],
            "record": pending[1]}
    # an owner that the hub's own App is not installed on gets no token today either, so it does not hold the move
    reach = github_reach()
    own = None
    with contextlib.suppress(GitHubError):
        own = github_app()
    if reach is None and own is None:   # a hub that holds no App key and is not linked yet, as one put back from a
        with contextlib.suppress(GitHubError):      # backup: the door's own reading, with the secrets of this link
            reach = door_reach_read(conf)
    installed = set(reach["pages"]) if reach else None
    first = {}
    for name, a in sorted(agents().items()):
        for repo in sorted(a.get("repos") or {}):
            owner = repo.split("/")[0].lower()
            if not door_targets.vendor(repo) and (installed is None or owner in installed):
                first.setdefault(owner, (name, repo))
    errors = []
    for owner, (name, repo) in sorted(first.items()):
        status, answer = door_call(conf, "POST", "/github/token", conf["token"], {"agent": name, "repos": {repo: "read"}})
        if status != 200 or not isinstance(answer, dict) or not answer.get("tokens"):
            said = (answer.get("error") or "; ".join(str(e.get("error")) for e in answer.get("errors") or [])
                    if isinstance(answer, dict) else str(answer))
            errors.append(f"{owner} ({name}, {repo}): {said or status}")
    return {"owners": sorted(first), "errors": errors}


def save_door_secrets(body, check):
    """POST /ui/door/secrets (owner feature door_setup, DevOps plan 13, item 4): the hub keeps the door's two secrets
    only when the door minted for every owner (door_mint_check), and from then on it asks the door for every GitHub
    token. Its own App key then goes, with no rotation: the door holds the same key, and the hub holds none."""
    pending = door_pending(body)
    DOOR_PENDING.pop(body["request_id"], None)
    if not TEAM.get("door"):
        raise Refusal(409, "this fleet has no door")
    if check["errors"] or pending is None:
        raise Refusal(409, "the door does not mint for every owner yet: " + "; ".join(check["errors"] or ["send again"]))
    path = CFG.get("door_secrets") or DOOR_SECRETS_FILE
    held = None
    with contextlib.suppress(GitHubError):
        held = github_app()
    # the App's ID stays for the App rows and the key's renewal: the hub's own; else, for a hub with no key of its own,
    # only the App of the key's renewal, the one record that the hub held that App's key. The door's file cannot tell
    # a moved App from one that the owner saved on the App rows, so no other ID is kept (the review of 22 November 2026)
    renewed = (door_renewal() or {}).get("app_id")
    renewed = renewed if isinstance(renewed, str) and re.fullmatch(r"[1-9][0-9]{0,11}", renewed) else None
    app_id = held[0] if held else renewed
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:     # the door has the key
        json.dump(dict({"token": pending[0], "record": pending[1]}, **({"app_id": app_id} if app_id else {})), f)
    os.replace(path + ".new", path)
    # only the key that the hub read is the one that the door holds now. A file that the hub could not read (another
    # mode or owner, as a restore can leave it) is no key of the door's: it goes aside, whole, as <file>.unread, so that
    # the hub's readings of what its Apps reach ask the door and not that file (the review of 22 November 2026)
    removed = github_app_remove()["replaced"] if held else False
    key_path = CFG.get("github_app") or GITHUB_APP
    if not held and os.path.lexists(key_path):
        os.replace(key_path, key_path + ".unread")
        log("owner", "kept a GitHub App file that the hub could not read as github-app.pem.unread")
    log("owner", f"the door mints every GitHub token (owners: {', '.join(check['owners']) or 'none'})"
                 + ("; the hub no longer holds the GitHub App key" if removed else ""))
    return {"linked": True, "owners": check["owners"], "app_removed": removed}


REPO_APP_PENDING = {}   # {request_id: (code, time)} of POST /ui/door/repo-app: in memory only, never in a record
REPO_APPS_KV = "repo_apps"  # kv: the repositories that the door made an App of their own for through this hub


def door_repo_app_send(body):
    """Outside LOCK, for POST /ui/door/repo-app: GitHub's one-time code of this request to the door
    (POST /github/app-code), which converts it there. (status, answer). The code leaves the hub's memory here,
    whatever the door answers: GitHub takes it once."""
    code = (REPO_APP_PENDING.pop(body["request_id"], None) or (None,))[0]
    if code is None or hashlib.sha256(code.encode()).hexdigest() != body["code_sha256"]:
        return None, {"error": "the hub started again while it took this command, so it holds no code: the owner "
                               "makes the App again on GitHub's page"}
    conf = door_conf()
    if conf is None:
        return None, {"error": "this hub is not linked to its door"}
    return door_call(conf, "POST", "/github/app-code", conf["token"], {"code": code, "repo": body["repo"]})


def save_door_repo_app(body, sent):
    """POST /ui/door/repo-app (owner feature door_setup; the order of `main` on GitHub, M2, row 6): the door's answer
    to the code (door_repo_app_send), with no secret: the App's id, slug, owner, permissions, the page that installs it,
    and the SHA-256 of its key's public half. A refusal of the door's is the command's refusal, with its words."""
    status, answer = sent
    if status != 200 or not isinstance(answer, dict) or isinstance(answer.get("app_id"), bool) or \
            not isinstance(answer.get("app_id"), int):
        said = answer.get("error") if isinstance(answer, dict) else None
        raise Refusal(502 if status is None or status >= 500 else 409, str(said or f"the door answered {status}"))
    log("owner", f"the door holds the GitHub App {answer['app_id']} of {body['repo']}")
    # the hub's own record of such a repository, which keeps it the owner's to give (resource_kept) also while the
    # door's reading of its reach fails or a hub starts again (the door's `own` is the other source)
    rid = answer.get("repo_id") if github_repo_id(answer.get("repo_id")) else github_repo_id_of(body["repo"])
    repo_apps_keep([body["repo"]], [rid] if github_repo_id(rid) else ())
    return {k: answer.get(k) for k in ("repo", "app_id", "slug", "owner", "permissions", "install", "key_sha256")}


DOOR_REACH_WAIT = 400           # door.REACH_BUDGET (300 s) + 100 s for the running GitHub call and token delete
DOOR_REACH_APPS_MOST = 10
DOOR_REACH_KNOWN_MOST = 20


def door_repo_reach_send(body):
    """Outside LOCK, for POST /ui/door/repo-reach (M5, order of `main` on GitHub): asks the door
    (POST /github/repo-reach) whether one repository id is in any installation of the door's GitHub Apps."""
    conf = door_conf()
    if conf is None:
        return None, {"error": "this hub is not linked to its door"}
    return door_call(conf, "POST", "/github/repo-reach", conf["token"],
                     {"repo_id": body["repo_id"], "known": body["known"]}, timeout=DOOR_REACH_WAIT)


def door_repo_reach_answer(body, sent):
    """POST /ui/door/repo-reach: the door's answer to POST /github/repo-reach, stripped to the fixed contract fields
    (ids, counts and fixed words only: no token, repository name or account name)."""
    status, answer = sent
    if status != 200 or not isinstance(answer, dict) or answer.get("in") not in ("yes", "no", "unknown") or \
            answer.get("repo_id") != body["repo_id"] or not isinstance(answer.get("apps"), list) or \
            not isinstance(answer.get("known"), dict) or not isinstance(answer.get("installations"), list):
        said = answer.get("error") if isinstance(answer, dict) else None
        if status == 503:
            raise Refusal(503, str(said or "a read by repository id runs already: ask again when it ends"))
        raise Refusal(502 if status is None or status >= 500 else 409, str(said or f"the door answered {status}"))
    rows = []
    for row in answer["installations"]:
        if not isinstance(row, dict):
            continue
        clean = {k: row[k] for k in ("app_id", "installation", "selection", "total_count", "read", "direct", "in",
                                     "known", "why") if k in row}
        rows.append(clean)
    return {"repo_id": answer["repo_id"], "in": answer["in"], "apps": answer["apps"],
            "known": answer["known"], "installations": rows}


def save_door_entry(body):
    """POST /ui/door (owner feature door_setup, DevOps plan 13, item 1): the app writes the door's entry when it finds
    the door by its tag, and again when the door's address changes. The secrets and credentials of the entry stay."""
    address, port = body["address"], body["port"]

    def change(team):
        door = team.setdefault("door", {})
        if (door.get("address"), door.get("port", DOOR_PORT)) == (address, port):
            return False
        door.update(address=address, port=port)
        return True
    return save_integration(None, change, f"the door is at {address}:{port}")


# removed (version 1.122): the owner's Remove server took the door's parts off a server for apps, which leaves the list
# unchecked (version 1.241): the door's check of the server made no step in three rounds in a row (no stop: the app
# tries again each round, and the servers after it wait)
DOOR_HOST_STATES = ("installed", "passed", "failed", "removed", "unchecked")
DOOR_HOLDS = ("parts", "rule-only")    # N8 (b): what the manager's door_hold keeps from one server
# rule-only had the name judged until 11 November 2026. team.json and the app's view keep that name, because an app
# from before that day reads only it; an app from that day on reads both (DoorAccess.HubDoor.ruleOnlyHolds)
DOOR_HOLD_NAMES = {"judged": "rule-only"}
DOOR_HOLD_STORED = {"rule-only": "judged"}


def door_waits_after():
    """The canary, while its door check passed and no other server has a word yet, and the manager has not called
    door_rollout; else None. The manager's resume names door_rollout for it until then (the coordinator's word: a tool
    that no prompt names when it is needed is never used). A rollout that the manager stopped after other servers is
    not named again."""
    if (TEAM.get("door") or {}).get("rollout") is True:
        return None
    rows = []
    for row in q("SELECT k, v FROM kv WHERE k LIKE 'door_host:%'"):
        with contextlib.suppress(ValueError, TypeError, AttributeError):
            word = json.loads(row["v"])
            if word.get("added") is not True:      # a server that the owner added for apps is no canary (1.122)
                rows.append((row["k"][len("door_host:"):], word))
    if len(rows) != 1:
        return None
    return rows[0][0] if rows[0][1].get("state") == "passed" else None


def door_host_report(body):
    """POST /ui/door/host (owner feature door_setup, new-projects plan N8 (b)): what the app's round did on one
    business server: the door's parts went on it (installed), the door's own check of its second sshd passed there
    (passed: test 1, as code), or one of the two failed (failed), with its words, or the check made no step in three
    rounds in a row (unchecked, version 1.241). The hub keeps the last word of each server and tells the manager of the
    first server that passed, which then waits for the Operator's normal work there (test 6) and door_rollout, of each
    failure, after which the app puts the parts on no other server until a new release of the app or the door, of each
    unchecked word, and of a pass after unchecked or failed. Called with LOCK held."""
    host, state, said = body["host"], body["state"], body["said"]
    # A server that the owner added for apps in the app (version 1.122) is no canary: his add is the go-ahead, the app
    # puts its parts on at once, and a failure stops that server only. door_rollout stays for the servers that the app
    # finds by their tags.
    added = body.get("added") is True
    key = f"door_host:{host}"
    if state == "removed":
        with transaction():
            gone = DB.execute("DELETE FROM kv WHERE k=?", (key,)).rowcount > 0
        if gone:
            log("owner", f"the door's parts are off {host}, which leaves the servers for apps")
        return {"host": host, "state": state, "changed": gone}
    old = json.loads(kv_get(key) or "null") or {}
    if (old.get("state"), old.get("said"), old.get("added") is True) == (state, said, added):
        return {"host": host, "state": state, "changed": False}
    rollout = (TEAM.get("door") or {}).get("rollout") is True
    told = None
    holders = [shown_role(n) for n in fix_holders(TEAM, host)]
    if added and state == "passed":
        told = (f"[hub] The owner added {host} for apps, and the door's own check of it passed. "
                + (f"{' and '.join(holders)} holds it through the door: `ops {host} help` lists its forms."
                   if holders else "No agent holds it yet."))
    elif added and state == "failed":
        told = f"[hub] The door's parts did not go on {host}, which the owner added for apps: {said}"
    elif state == "passed" and not rollout:
        told = (f"[hub] The door's parts are on {host}, the first server, and the door's own check of its second sshd "
                f"passed (test 1): no shell, no TTY, no scp, no forward and no form outside the list, and a read and a "
                f"rule form through sudo ops-root work. Give its Operator normal work there through the door with "
                f"rule calls (test 6): on a CI runner, updates, a service restart and one reboot when no build runs; "
                f"on an app host also a deploy, a restic run, an nginx edit and reload, and a restore. When that "
                f"work passed, call door_rollout with go true: the app then puts the parts on the other servers, "
                f"one each round, and checks each one the same way. Before that, give door_hold to each server that "
                f"a plan step keeps from the door: parts (it gets none, and no grant) or rule-only (it gets its "
                f"parts, and only rule calls run there through the door).")
    elif state == "failed":
        told = (f"[hub] The door's parts did not go on {host}, or the door's check of it failed: {said} The app puts "
                f"the parts on no other server until a new release of the app or the door.")
    elif state == "unchecked":
        # version 1.241: the app's words only, one of its fixed causes (a server once waited 21 hours in silence)
        told = (f"[hub] The door has not checked {host} yet: {said}. The app tries again each round, and the servers "
                f"after it in the order wait. When the door cannot connect to its port 2244, the network's rules (the "
                f"tailnet policy) must let the door reach that port. door_hold {host} with hold parts lets the other "
                f"servers go on.")
    elif state == "passed" and old.get("state") in ("unchecked", "failed"):
        # version 1.241: the end of what the line above or the failed one started, so that a step taken for it ends
        told = (f"[hub] The door's check of {host} passed, after it "
                f"{'had made no step' if old['state'] == 'unchecked' else 'failed'}: its parts are in place, and the "
                f"app goes on with the servers after it.")
    manager, t0 = manager_name(), now()
    task = filed_under(manager, "say", None)
    with transaction():     # the server's word and the manager's message, together or not at all
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (key, json.dumps({"state": state, "said": said, "at": round(t0),
                                     **({"added": True} if added else {})})))
        if told:
            event_rows([(manager, "say", task, told, None)], t0)
    log("owner", f"the door's parts on {host}: {state}" + (f": {said}" if said else ""))
    return {"host": host, "state": state, "changed": True}


def door_key_name(text):
    """A key card's door name as the door's rules write it: lower case, but for the setting's NAME of
    app:<app>:<NAME>, which the app reads in its own case."""
    text = str(text or "").strip()
    kind, _, rest = text.partition(":")
    if kind.lower() == "app" and rest.count(":") == 1:
        app, _, name = rest.partition(":")
        return f"app:{app.lower()}:{name}"
    return text.lower()


def door_env(door, whole=False):
    """The vault's name for a door key whose request gave no env (the coordinator, 7 November 2026: both first
    requests were refused for want of one): no agent reads it, so the hub names it after the key's door name, DOOR_
    and that name with a key ending. cloudflare:acme gives DOOR_CLOUDFLARE_ACME_KEY and app:shop:STRIPE_SECRET_KEY
    DOOR_APP_SHOP_STRIPE_SECRET_KEY. A name longer than a variable name may be is not
    one, and the request then needs its own env. A setting whose name starts with the app's own name does not repeat
    it: app:acme-crm:ACME_CRM_REPORT_READ_KEY gives DOOR_APP_ACME_CRM_REPORT_READ_KEY (the supervisor's finding of
    26 November 2026, seen on the owner's screen). Only a new request's name changes: a key keeps the env that its
    login holds, also through a renew.

    whole: the name as it was made before, with the app's name twice (door_request_env takes it where the short name
    is another key's or another card's)."""
    kind, _, rest = door.partition(":")
    app, _, setting = rest.partition(":")
    if not whole and kind.lower() == "app" and app and setting:
        own = re.sub(r"[^A-Z0-9]+", "_", app.upper()).strip("_")
        named = re.sub(r"[^A-Z0-9]+", "_", setting.upper()).strip("_")
        if own and named.startswith(own + "_"):
            door = f"app:{app}:{named[len(own) + 1:]}"
    name = "DOOR_" + re.sub(r"[^A-Z0-9]+", "_", door.upper()).strip("_")
    return name if name.endswith(KEY_SUFFIXES) else name + "_KEY"


def door_request_env(door):
    """The vault's name for a door key that a request names with no env: the name of an open card of the same door name,
    so a request again joins it; else door_env's short name, unless a key of the catalog that is not this door name's,
    or an open card of another door name, has it (app:crm:CRM_X_KEY and app:crm:X_KEY both give DOOR_APP_CRM_X_KEY):
    then the whole name, as before; and "" when that one is taken too, so the request gives its own env (the Door
    area's readers of 26 November 2026). A request finds its card and a held key by that name (secret_same), so two
    settings must never share one."""
    open_cards = [need_secret(row) or {} for row in read_rows("SELECT * FROM needs WHERE kind='secret' AND "
                                                              "answer IS NULL ORDER BY id")]
    for spec in open_cards:
        if spec.get("door") == door and spec.get("env"):
            return spec["env"]
    # the key that this door name holds already, which a caller that comes before the held check would meet: its own
    # name is no clash (t_request_secret returns before here when the door holds it)
    credentials = (TEAM.get("door") or {}).get("credentials") or {}
    mine = str((credentials.get(door) or {}).get("secret") or "").lower()

    def taken(name):
        return any(isinstance(entry, dict) and entry.get("env") == name and str(ref).lower() != mine
                   for ref, entry in (TEAM.get("logins") or {}).items()) or \
            any(spec.get("env") == name and spec.get("door") != door for spec in open_cards)
    return next((name for name in dict.fromkeys((door_env(door), door_env(door, whole=True))) if not taken(name)), "")


def door_holders(team=None):
    """The agents that hold a server through the door, in the order of team.json. The door's file names only these by
    their address and their business, so only these can use a key or a GitOps target of the door: an entry of any
    other agent with one of them is a file that the door refuses whole (door.validate_access, "needs its business")."""
    return [name for name, a in ((team or TEAM).get("agents") or {}).items() if a.get("servers")]


def save_door_credential(name, ref, asker, named=False):
    """A key that the owner saved from a key card for the door (DevOps plan 13, item 3): the door's rules name it
    `name`, for the agent that asked. The owner's Mac writes both into the door's access file at its next door round,
    and the door uses the key only from then: the answers that call this say so (door_round_due). A key that the
    manager asked for names no agent: the door uses it for the agent whose own card names it later. A key saved again
    under the same name replaces the old one.

    The door knows a caller by its address, and its file names only the agents that hold servers through it. So the
    key is for the asker when it holds a server, the manager too (API 1.122), and else for the one agent that holds
    the servers when the fleet has exactly one. With several holders the manager's request names the one
    (t_request_secret, give_to), and that name comes here as the asker; no agent takes a key by asking for it."""
    holders = door_holders()
    # named: the card or the manager named this agent. When it holds no server any more (it lost its last one, or it
    # left the fleet, between the ask and the owner's Save), the key stays with nobody, and never goes to another.
    users = [asker] if asker in holders else holders if len(holders) == 1 and not named else []

    def change(team):
        door = team.get("door")
        if not isinstance(door, dict) or ref not in (door.get("secrets") or []):
            raise Refusal(409, f"the door does not hold {ref} yet: its grant to the door comes first")
        credentials = door.setdefault("credentials", {})
        old = credentials.get(name) or {}
        mates = sorted(set(old.get("agents") or []) | set(users))
        new = dict({"secret": ref}, **({"agents": mates} if mates else {}))
        if old == new:
            return False
        credentials[name] = new
        return True
    return save_integration(None, change, f"the door uses {ref} as {name}")


def door_call(conf, method, path, secret, body=None, clock=None, timeout=None):
    """One call to the door with one of the hub's two secrets: (status, answer). Never under LOCK. clock: a dict that
    gets `skew`, the door's clock minus the hub's in seconds, from the Date of the door's answer (door_skew)."""
    if LOCK._is_owned():
        raise RuntimeError("the door is asked while LOCK is held: ask it before or after, never under it")
    host = conf["address"] if ":" not in conf["address"] else f"[{conf['address']}]"
    req = urllib.request.Request(f"http://{host}:{conf['port']}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                req, timeout=DOOR_WAIT if timeout is None else timeout) as r:
            if clock is not None:
                clock["skew"] = door_skew(r.headers.get("Date"))
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}
    except (urllib.error.URLError, OSError, ValueError):
        return None, {"error": "the door does not answer"}


def door_skew(date):
    """The door's clock minus the hub's, in seconds, from the Date header of the door's answer (the door's HTTP server
    writes it from its own clock, to the second), or None when there is no such date."""
    import email.utils
    try:
        return email.utils.parsedate_to_datetime(date).timestamp() - now()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def door_github_tokens(agent, repos):
    """The tokens of a task session from the door. The hub names each grant; the door makes a token only for a grant
    in its own access file, or for one inside the agent's business pool, at no more than the pool's level."""
    conf = door_conf()
    status, answer = door_call(conf, "POST", "/github/token", conf["token"], {"agent": agent, "repos": repos})
    if status != 200 or not isinstance(answer, dict):
        raise GitHubError("the door gave no GitHub token" + (f": {answer.get('error')}" if isinstance(answer, dict)
                                                            and answer.get("error") else ""))
    tokens = [t for t in answer.get("tokens") or [] if isinstance(t, dict) and isinstance(t.get("token"), str)
              and GITHUB_TOKEN.fullmatch(t["token"])]
    return tokens, [e for e in answer.get("errors") or [] if isinstance(e, dict)]


# A new grant reaches the door at the owner's Mac's next door round (DoorSync.swift: about every five minutes the round
# reads GET /ui/door and writes each agent's grants into the door's access file), and a task session's tokens are fixed
# at its start. So a session that starts between the grant and that round has no token for it. On 18 November 2026 the
# manager restarted a task 9 seconds after the owner's grant, read the door's refusal in the new session as a defect of
# Founderizer, and the task waited a day; the same happened that morning to two tasks made just after two grants. So
# the hub keeps the time of each grant that rose until the Mac's rounds gave it to the door: a restart of a task that
# asked for it waits for that (restart_continue), and a session that starts before it says why (door_round_errors).
# The event that ends the wait is the Mac's own word (owner API 1.234), and no clock: each view of GET /ui/door has its
# mark (door_mark, the same while the view gives the same), and the round reads with held=<mark> once the door's file
# holds what the view of that mark gives (the round wrote the file from it, or found it so). A grant is in the door's
# file when such a word names a view that the hub gave after the grant. A read with held and no such mark ends no wait:
# the GitHub App flow of GitHubManifestFlow.swift reads the route too, and a round can stop after its read (its SSH
# fails, or the app starts again). Until that word the hub saw only the start of each round, and took two reads after
# a grant for its end (the round that reads after the grant writes it, and the next round starts only after that one
# ended: DoorSync's `working`), so such a read ended a wait one round early, and the new session had no token. An app
# before the word reads with no held at all, and for it those two reads stay the event. Only the owner's computer reads
# that route (ui_allowed), so a second Mac runs no round. A Mac that is off or asleep, or whose app does not run, runs
# no round, and then the door cannot have the grant either: the words name when its last round started. A Mac whose
# rounds run and cannot write the door's file (its SSH to the door fails, or the door refuses the file) holds such a
# restart until one does, and the words then also say how old the door's file is (door_file_lags), so a reader sees it.
DOOR_GRANTS = "door_grants"     # kv: {agent: {owner/name: when its grant rose}}, until the door's file holds it
DOOR_ROUNDS = []                # when the owner's Mac's last three reads of GET /ui/door came, since the hub started
DOOR_OLD_READS = []             # the same, of an app before the Mac's word (no held): two after a grant are its event
DOOR_MARKS = {}                 # {mark: when the hub last gave a view of GET /ui/door with it}, the newest few
DOOR_MARKS_KEPT = 16            # a word names the view of its own round, so a few are enough
DOOR_HELD = {"at": None}        # the newest time that the hub gave a view that the door's file holds, by the Mac's word
DOOR_SPOKE = {"at": None}       # when the Mac last read GET /ui/door with held, so an app that says the word
DOOR_SWEPT = {"round": None}    # the newest reads that door_grants_sweep has acted on
DOOR_FILE_WORDS = "door's access file"      # in both refusals of the door for a grant that its file does not hold
DOOR_ROUND_WAIT = ("the door gets this new grant at the owner's Mac's next door round, usually within 10 minutes "
                   "while the Mac's app runs ({seen}).{defect} If this task needs it, ask your requester to restart "
                   "this task, with needs_access repo:{repo}: the restart waits for that round by itself, so that its "
                   "new session has the token")
DOOR_ROUND_NEXT = ("The door gets a new grant at the owner's Mac's next door round, usually within 10 minutes while "
                   "the Mac's app runs: a task session that starts before then has no token for it, and a restart_task "
                   "of a task that asked for it waits for that round by itself.")
# A task session that started right after a grant had no token for it (three tasks paid a question and a restart on 20
# November 2026), because the Mac's round came about every five minutes. Now GET /ui/state gives the time of the newest
# grant that the door may not hold yet (door_grant_waits), the Mac starts a round at once for each new such time
# (DoorAccess.roundDue), and a session's start waits for that round's word (door_round_wait), once a Mac that starts
# such rounds has read (early=1 in its read of GET /ui/door). The wait ends on that word; its one bound keeps the
# hub's answer inside the helper's own call (fleet.integration_env, 90 seconds) with the door's call after it, so a Mac
# that went off delays a start, and holds none. A grant whose wait ran out delays no later start (DOOR_WAITED): a
# count, so one group of starts pays it at most. DOOR_EARLY is in memory: after a restart of the hub, a start waits
# again only once the Mac's next round has read.
DOOR_HELPER_CALL = 90           # seconds of the helper's call of POST /helper/integrations (fleet.integration_env)
DOOR_START_WAIT = DOOR_HELPER_CALL - DOOR_WAIT - 20     # the wait, the door's call, and 20 s for the rest of the answer
DOOR_EARLY = {"at": None}       # when the Mac last read GET /ui/door with early=1: its rounds start at once on a grant
DOOR_WAITED = {"at": None}      # the newest grant time for which a start's wait ran out


def door_mark(view):
    """The mark of a view of GET /ui/door, which the Mac's word names (owner API 1.234). It is the same for the same
    view, so a hub that started again knows the word for the view that it gives now."""
    return hashlib.sha256(json.dumps(view, sort_keys=True).encode()).hexdigest()[:32]


def door_round_read(view, held):
    """GET /ui/door, under LOCK and after door_view: the owner's Mac reads the view that its door round writes into the
    door's file. held: the mark of the newest view whose plan the door's file holds, by the Mac's word (owner API
    1.234); "" when it names none, and None from an app before that word. Gives the mark of this view."""
    t0, mark = now(), door_mark(view)
    DOOR_MARKS.pop(mark, None)  # a view that the hub gives again takes this time: a grant that rose since is in it
    DOOR_MARKS[mark] = t0
    for old in list(DOOR_MARKS)[:-DOOR_MARKS_KEPT]:
        del DOOR_MARKS[old]
    DOOR_ROUNDS.append(t0)
    del DOOR_ROUNDS[:-3]
    if held is None:            # an app before the word: two such reads after a grant are its event (door_rounded)
        DOOR_OLD_READS.append(t0)
        del DOOR_OLD_READS[:-2]
        return mark
    DOOR_SPOKE["at"] = t0
    if held in DOOR_MARKS:      # the door's file holds what the hub gave then, and so each grant that rose before
        DOOR_HELD["at"] = max(DOOR_HELD["at"] or 0, DOOR_MARKS[held])
    return mark


def door_rounded(at):
    """True when a grant that rose at `at` is in the door's file: the Mac's word names a view that the hub gave after
    it, or, from an app before that word, two door rounds read the hub's view after it, so the first of them, which
    wrote it, has ended."""
    return (DOOR_HELD["at"] or 0) > at or sum(1 for t in tuple(DOOR_OLD_READS) if t > at) >= 2   # a copy: reads add


def door_round_seen():
    """When the owner's Mac last started a door round, in words: a reader of a wait sees from it that no round runs
    (the Mac is off or asleep, its app does not run, or its Tailscale shows no door), which no clock would say, and
    door_file_lags."""
    last = tuple(DOOR_ROUNDS)[-1:]
    return (f"its last door round started {span(now() - last[0])} ago{door_file_lags()}" if last else
            f"it has started no door round in the {span(now() - STARTED)} since the hub started")


def door_file_lags():
    """By the Mac's word (owner API 1.234), the words that say how old the door's file is, when the Mac read the hub's
    view three times since the newest view that the door's file holds, or since the hub started when no word named
    one; else "". A round that works reads twice (at its start, and at its end when it wrote a new view), and the view
    can change between them, so this shows only once two rounds went by with no word for a newer view: while the Mac's
    rounds run and cannot write the door's file (its SSH to the door fails, or the door refuses the file). Never for an
    app before the word, whose last read said none."""
    reads, held = tuple(DOOR_ROUNDS), DOOR_HELD["at"]
    if len(reads) < 3 or DOOR_SPOKE["at"] != reads[-1] or (held is not None and held >= reads[0]):
        return ""
    return (f", and the door's access file is as the hub had it {span(now() - held)} ago" if held is not None else
            f", and the door's access file has not taken the hub's view since the hub started "
            f"{span(now() - STARTED)} ago")


def door_grant_times():
    """The record DOOR_GRANTS: {agent: {owner/name: time}}, and {} for a value that is no such record. A read that
    commits nothing, so access_route may still run inside a transaction."""
    row = read_row("SELECT v FROM kv WHERE k=?", (DOOR_GRANTS,))
    try:
        kept = json.loads(row["v"] if row else "{}")
    except ValueError:
        return {}
    if not isinstance(kept, dict):
        return {}
    return {a: {r: t for r, t in repos.items() if isinstance(t, (int, float)) and not isinstance(t, bool)}
            for a, repos in kept.items() if isinstance(repos, dict)}


def door_grants_note(before, team):
    """apply_team: the time of each repository grant that rose (a new one, or a higher level), in a hub that gets its
    tokens from the door. before: {agent: {owner/name: level}} of the team that ran until now."""
    if door_conf() is None:
        return
    t0, rose = now(), {}
    for name, a in (team.get("agents") or {}).items():
        was = before.get(name) or {}
        for repo, level in (a.get("repos") or {}).items():
            if level in REPO_ACCESS and (was.get(repo) not in REPO_ACCESS or
                                         REPO_ACCESS.index(level) > REPO_ACCESS.index(was[repo])):
                rose.setdefault(name, {})[repo] = t0
    if rose:
        with LOCK:              # one read and one write: two team changes at once keep both of their grants
            kept = door_grant_times()
            for name, repos in rose.items():
                kept.setdefault(name, {}).update(repos)
            kv_set(DOOR_GRANTS, json.dumps(kept, sort_keys=True))


def door_lacks(agent, repos):
    """The repositories of `repos` that `agent` holds now and that the door may not hold yet: their grant rose, and no
    door round of the owner's Mac has given it to the door since. Empty in a hub that makes its own tokens. The door
    refuses the product's own repositories in every fleet (door_targets.vendor), so no round brings them."""
    if not repos or door_conf() is None:
        return []
    import door_targets
    held, rose = (agents().get(agent) or {}).get("repos") or {}, door_grant_times().get(agent) or {}
    return sorted({r for r in repos if r in held and r in rose and not door_rounded(rose[r]) and
                   not door_targets.vendor(r)})


def door_grant_waits():
    """GET /ui/state: the time of the newest repository grant that the door may not hold yet (door_lacks), or None.
    The owner's Mac starts a door round once for each new such time (DoorAccess.roundDue)."""
    times = [repos[repo] for agent, repos in door_grant_times().items() for repo in door_lacks(agent, sorted(repos))]
    return max(times) if times else None


OWNER_WORK = {"vault": None, "tried": None}     # owner_work's mark of the central vault, after each try to read it


def work_mark(facts):
    """A short mark of `facts`, a value of JSON: the same for the same facts, and it names none of them."""
    return hashlib.sha256(json.dumps(facts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def owner_work(team):
    """GET /ui/state's owner_work (R22): one mark for each set of facts that the owner's Mac acts on with its owner key,
    which never leaves the Mac. The Mac's app starts that work when a mark changes, at its start, on Connect and once
    an hour (OwnerSigningCoordinator), and never on its window's poll. servers: the fleet's servers with their
    addresses and kinds (the owner's recovery access key on a new server, and its vault pin). door, while the fleet has
    a door: what the Mac's door round reads in GET /ui/door and compares (DoorAccess.HubDoor.digest): the door's policy
    (door_policy_facts), each agent's machine and OS user, each card's secret reference, the door's GitHub Apps, its
    rollout and GitOps targets, the agent named for the fleet's own servers (the servers themselves are the servers
    mark's), and the door's pin in the central vault. The hub's own GitHub App key and the door's link change only by an
    owner's step on the Mac, which writes the door itself. The door mark comes once the hub has read its vault since it
    started (a status or an error), so that a start of the hub does not change it for a pin that it has not read yet.
    vault: the central vault's owed work as the timers read it last (owner_work_vault), once there is a reading. Called
    with LOCK held, with the team of the state's moment, which alone it reads (a helper that names TEAM would read the
    team of now: test_state_read OwnMoment)."""
    addresses, kinds = team.get("addresses") or {}, team.get("servers") or {}
    servers = [n for n in addresses if n != "owner"]        # server_names, of this team
    out = {"servers": work_mark([[n, addresses.get(n), (kinds.get(n) or {}).get("kind")] for n in servers])}
    door = team.get("door") or {}
    with CENTRAL_LOCK:      # LOCK, then CENTRAL_LOCK, as vault_view takes them
        status, read = CENTRAL["status"], CENTRAL["status"] is not None or CENTRAL["error"] is not None
    if door.get("address") and read:
        out["door"] = work_mark(dict(
            door_policy_facts(team), door=door["address"],
            machines={n: a.get("machine") for n, a in (team.get("agents") or {}).items()},
            secrets={n: c.get("secret") for n, c in (door.get("credentials") or {}).items()},
            github_apps=door.get("github_apps") or {}, rollout=door.get("rollout") is True,
            gitops=door.get("gitops") or {}, fleet=door.get("fleet"), users=door_users(),
            pin=central_pins(status).get(DOOR_PIN) if status is not None else None))
    if OWNER_WORK["vault"]:
        out["vault"] = OWNER_WORK["vault"]
    return out


def owner_vault_mark(view):
    """owner_work's vault mark of vault_view: what the Mac's vault plan acts on (VaultPlan: the vault's keys, its
    recovery key and its program, each machine's key and pin, and the pool statements that the owner's key owes), and
    no time, so that a read that finds the same work gives the same mark. Called with LOCK held."""
    central = view.get("central") if isinstance(view.get("central"), dict) else None
    pins = central.get("pins") if central and isinstance(central.get("pins"), dict) else {}
    return work_mark({
        "central": central and {k: central.get(k) for k in ("ok", "recipient", "store_recipient", "recovery",
                                                            "owner_keys", "source")},
        "pins": {m: p.get("recipient") if isinstance(p, dict) else p for m, p in pins.items()},
        "program": view.get("program"), "due": central_pool_due(central) if central else None,
        "machines": [[m["machine"], m["broker_recipient"], m["pinned"]] for m in view.get("machines") or []]})


def owner_work_vault():
    """central_timer: owner_work's vault mark again after each try to read the central vault's status."""
    with CENTRAL_LOCK:
        tried = CENTRAL["tried_at"]
    if tried == OWNER_WORK["tried"]:
        return
    with LOCK:
        OWNER_WORK.update(vault=owner_vault_mark(vault_view()), tried=tried)


OWNER_WORK_SEEN = {}    # owner_work_changes: owner_work's marks at the tick before


def owner_work_changes():
    """A step of the tick (feature ui_state_stream): owner_work's marks also move with what no row of the owner's state
    journals as them: the central vault's readings (owner_work_vault, the door's pin) and an agent's OS user
    (machine_status, which marks only its agent's row). A change of the team makes a new snapshot already
    (cursor_flush_external). A change of these journals the header owner_work (cursor_mark), so that the next delta of
    GET /ui/state and /ui/stream carries it and the owner's Mac starts that work then (OwnerSigningCoordinator), and not
    at its whole read, up to ten minutes later. The first reading of a start journals it too, with no count: a snapshot
    made before it can hold the marks of before the vault's first reading."""
    if not cursor_on():
        return
    work, last = owner_work(TEAM), OWNER_WORK_SEEN.get("last")
    if work != last:
        cursor_mark({("header", "owner_work")})
        if last is not None:
            changed(external=False)
    OWNER_WORK_SEEN["last"] = work


def door_round_pause():
    """One look's wait of door_round_wait: a second."""
    time.sleep(1)


def door_round_wait(agent, repos, wait=DOOR_START_WAIT, pause=None):
    """helper_integrations, outside LOCK: the start of a task session right after a grant of its agent waits until
    the owner's Mac's round has given the door that grant (door_lacks is empty), at most `wait` seconds, and only once a
    Mac that starts such a round at once has read (DOOR_EARLY), and not again for a grant whose wait ran out before
    (DOOR_WAITED). Then the start asks the door as before, and door_round_errors words a grant that the door still
    lacks. pause: one look's wait (door_round_pause). True when it waited."""
    pause = pause or door_round_pause
    lacking = door_lacks(agent, sorted(repos))
    if DOOR_EARLY["at"] is None or not lacking:
        return False
    rose = door_grant_times().get(agent) or {}
    newest = max(rose.get(r, 0) for r in lacking)
    if DOOR_WAITED["at"] is not None and newest <= DOOR_WAITED["at"]:
        return False                # a start waited for this grant already, and the round did not come then
    end = time.monotonic() + wait
    while time.monotonic() < end and door_lacks(agent, sorted(repos)):
        pause()
    if door_lacks(agent, sorted(repos)):
        DOOR_WAITED["at"] = max(DOOR_WAITED["at"] or 0, newest)
    return True


def asked_repos(tid, attempt):
    """The repositories that the questions of attempt `attempt` of task `tid` named in needs_access, answered or not:
    the restart that stops that attempt after their grant is for them. What an earlier attempt asked for holds no
    restart, which may be for something else (a browser that lost its connection)."""
    since = read_row("SELECT created FROM attempts WHERE task=? AND attempt=?", (tid, attempt))
    return [resource_parts(r["access"])[1] for r in read_rows(
        "SELECT DISTINCT access FROM questions WHERE task=? AND access LIKE 'repo:%' AND asked>=?",
        (tid, (since["created"] if since else None) or 0))]


def door_grants_sweep(_t0):
    """tick: a grant that the Mac's rounds gave the door leaves the record, once after each new round or word, so that
    a hub that starts again (and knows no round from before) holds no restart for it."""
    newest = (DOOR_OLD_READS[-1] if DOOR_OLD_READS else None, DOOR_HELD["at"])
    if newest == (None, None) or DOOR_SWEPT["round"] == newest:
        return
    DOOR_SWEPT["round"] = newest
    kept = door_grant_times()
    left = {a: {r: t for r, t in repos.items() if not door_rounded(t)} for a, repos in kept.items()}
    left = {a: repos for a, repos in left.items() if repos}
    if left != kept:
        kv_set(DOOR_GRANTS, json.dumps(left, sort_keys=True) if left else None)


def door_round_next(lacking):
    """The sentence for a grant's message to the manager when the door lacks it yet (door_lacks); else none."""
    return f" {DOOR_ROUND_NEXT}" if lacking else ""


def door_round_errors(agent, errors):
    """helper_integrations: the door's refusal of a grant that its file does not hold yet, in words that say why. The
    door's own words read like a broken grant, and the manager took them for a defect twice on 18 November 2026."""
    out = []
    for e in errors:
        repos = [r for r in e.get("repos") or [] if isinstance(r, str)]
        waits = door_lacks(agent, repos) if DOOR_FILE_WORDS in str(e.get("error")) else []
        rest = [r for r in repos if r not in waits]
        if rest or not waits:
            out.append(dict(e, repos=rest) if waits else e)
        if waits:
            out.append({"repos": waits, "error": DOOR_ROUND_WAIT.format(
                repo=waits[0], seen=door_round_seen(), defect="" if door_file_lags() else " This is no defect.")})
    return out


# Plan 13, item 4 (the coordinator's yes of 7 November 2026): the door makes every GitHub token with the App key that
# the hub held, and that key gets a successor, then goes. GitHub makes and deletes an App's keys only on its own page,
# so each step is one Needs-you item that the manager raises with github_key, and the hub closes each one by itself:
# "ask" waits for the door to make tokens with a new key, which the owner gives through the GitHub App rows (their
# form shows while that item is open: GET /ui/team github.renew), and "delete" waits for GitHub to refuse the old key.
# Nothing starts before the first task session's tokens through the door worked (kv door_first_token).
DOOR_RENEW_EVERY = 300          # seconds between two looks, each one call to the door and one to GitHub
DOOR_RENEW_FORM = 900           # seconds since the Mac app that shows the form last read GET /ui/door with renew=form
DOOR_RENEW = {"at": 0.0, "form": 0.0}
GITHUB_KEY_PRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}=")
GITHUB_APP_PAGE = re.compile(r"https://github\.com/(?:organizations/[A-Za-z0-9][A-Za-z0-9-]{0,38}/)?settings/apps/"
                             r"[a-z0-9][a-z0-9-]{0,99}")


def door_renewal():
    """The renewal of the App key that the hub held: {owner, app_id, old, fingerprint, page, step, at}, or None. Also
    `looks`, the looks in a row that showed that GitHub refuses the old key alone (door_looks); `back`, after a "done"
    that was not true; after the step "done", `retired` once the step that takes the old key out of the door and the
    list is over, and until then `kept`, the reason for which the key stays (door_key_retire)."""
    with contextlib.suppress(ValueError, TypeError):
        found = json.loads(kv_get("door_github_renew") or "null")
        return found if isinstance(found, dict) else None
    return None


def close_github_key_needs(owner, why):
    """The renewal's open Needs-you items of this owner, closed by the hub with its reason, and no notification."""
    t0 = now()
    with LOCK, transaction():
        for need in DB.execute("SELECT id, title FROM needs WHERE github_key=? AND answer IS NULL", (owner,)).fetchall():
            DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=? WHERE id=? AND answer IS NULL",
                       (f"Closed by the hub: {why}", t0, "hub", need["id"]))
            DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)",
                       (t0, "hub", f"closed N-{need['id']} {clip(need['title'] or '', 80)}: {why}"))


def door_renew_todo(state):
    """The what_to_do of the renewal's item for its step, in the words of each hub message that asks for that item."""
    if state["step"] == "ask":
        return (f"on {state['page']}, click \"Credentials\" in the left menu, open the tab \"Key pairs\" and click "
                f"\"New key\": GitHub downloads one .pem file. Then in Founderizer on the owner's Mac, on the Apps "
                f"page under GitHub, click \"Choose file\" beside \"Private key\", choose that file, and click "
                f"\"Replace\". The form shows there while the item is open, with the App's ID in it.")
    return (f"on {state['page']}, click \"Credentials\" in the left menu and open the tab \"Key pairs\". Keep each "
            f"other key there: click \"Delete\" only beside the key whose fingerprint is {state['fingerprint']}, "
            f"exactly as the page shows it, and click \"Delete\" again to confirm.")


def door_renew_again(state, t0, manager, refused=False):
    """The renewal's step still waits on the owner, and no item asks for it: the hub tells the manager to raise it
    again, and returns True when it did (the owner, 19 November 2026: "Yes, fix it"). An answer closes an item as every
    answer does, also the Mac app's "Done" before the new key is saved and its "Not now", and the manager can withdraw
    one. The form for the new key shows only while an item is open (GET /ui/team github.renew), and the hub's message
    for each step comes once, so before this such an item never came back, and the old key stayed. refused: in the
    step "ask", GitHub refuses the old key that the door still uses (the owner deleted it before the new key was
    saved), so no token through the door works.

    The hub tells the manager at the first look after an item of this step closed with the owner's answer or a
    withdraw, and a day after the step began when no item of it closed so; then 1, 2, 4 and 7 days after its last word
    and every 7 days (need_look_gap, as the looks at an open card), while no item is open. An item belongs to the step
    in which it was raised, so an answer that lands while the look that ends its step runs is no answer of the next
    step; an item that the hub closed was done, also one that the manager raised during that look. One mark in kv
    (door_github_again): which step and item the words were about, how many went, when the last one went, and
    whether one said that GitHub refuses the old key."""
    owner = state["owner"]
    if not manager or q1("SELECT 1 FROM needs WHERE github_key=? AND answer IS NULL", (owner,)):
        return False
    began = state["at"] - 1             # round() of the step's start, which can be half a second after it
    closed = q1("SELECT id, title, answer, answered, answered_by FROM needs WHERE github_key=? AND answer IS NOT NULL "
                "AND raised>=? AND COALESCE(answered_by, '')!='hub' ORDER BY answered DESC, id DESC LIMIT 1",
                (owner, began))
    about = f"{state['step']}:{closed['id'] if closed else 0}"
    mark = {}
    with contextlib.suppress(ValueError, TypeError):
        mark = json.loads(kv_get("door_github_again") or "null") or {}
    mark = mark if isinstance(mark, dict) and mark.get("about") == about else {}
    asks, last, told = mark.get("asks"), mark.get("at"), mark.get("refused") is True
    if not isinstance(asks, int) or isinstance(asks, bool) or asks < 0 or not isinstance(last, (int, float)):
        asks, last = 0, None
    news = refused and not told         # a refused old key starts the count again once: a 401 that comes and goes
    if news:                            # (a key that GitHub takes again) starts nothing more
        asks, last = 0, None
    if asks:
        due = last + need_look_gap(asks - 1)
    else:
        due = t0 if news else (closed["answered"] or 0) if closed else began + NEED_LOOK_FIRST
    if t0 < due:
        return False
    if state["step"] == "ask":
        status = ((f"GitHub refuses the old App key of {owner}, which the door still uses, so no GitHub token through "
                   f"the door works until the new key is saved" if refused else
                   f"the door still makes every GitHub token with the old App key of {owner}") +
                  ", and the form for the new key shows on the owner's Apps page only while such an item is open")
    else:
        status = f"GitHub still takes the old App key of {owner} ({state['fingerprint']})"
    guide = ""
    if closed is None:
        head = (f"No Needs-you item with github_key \"{owner}\" is open, {need_age(t0 - state['at'])} after the hub "
                f"asked you for it, and its step is not done: {status}.")
    else:
        age = t0 - (closed["answered"] or t0)
        when = f"{need_age(age)} ago" if age >= 3600 else "less than an hour ago"
        how = (f"with the owner's answer \"{clip(closed['answer'] or '', 200)}\"" if closed["answered_by"] is None else
               f"({clip(closed['answer'] or '', 200)})")
        head = f"N-{closed['id']} ({clip(closed['title'] or '', 80)}) closed {when} {how}, and its step is not done: " \
               f"{status}."
        if closed["answered_by"] is None:
            guide = (" When the owner's answer said that it was done, say in why that the hub does not see it yet; when "
                     "it asked something, answer that in why or details; when it asked to wait, raise it when the "
                     "wait is over.")
    # the first word after an answer or a withdraw, and the first that the old key is refused, come at once; the
    # others wait for the manager's next read, as need_look_sweep's looks do
    emit(manager, "say", f"[hub] {head} Raise it again with raise_needs_you, github_key \"{owner}\" and no options. Its "
                         f"what_to_do: {door_renew_todo(state)}{guide} The hub closes the item by itself when its "
                         f"step is done, so do not withdraw it. While no such item is open, the hub tells you again "
                         f"in {need_age(need_look_gap(asks))}.", extra=None if not asks and (closed or news) else LATER_SAY)
    kv_set("door_github_again", json.dumps({"about": about, "asks": asks + 1, "at": t0, "refused": refused or told},
                                           sort_keys=True))
    log("hub", f"asked the manager again for the item of the GitHub App key of {owner} (step {state['step']}"
               + (f", after N-{closed['id']})" if closed else ")"))
    return True


# The old App key leaves the door and the list by itself (20 November 2026, the second part of the lane "App key
# successor"). After the renewal the old key's entry stayed in the list of secrets and its copy in the door, and the
# owner could not remove it: the list's own remove refuses an entry that the door holds (validate_door), and no screen
# takes a key back from the door. So once GitHub refuses the old key, the hub takes it back from the door and removes
# its entry, in one commit of team.json and with nothing on a screen (door_key_retire). The door then removes its copy
# at its next fetch, while the hub has a reading of the central vault (door_sealed `keep`). The hub signs nothing: the
# owner's signed grant of that key to the door stays in the central vault, marked not held (central_standing), and
# with it the value there (central_removals) and in each backup. Nothing ends that grant today (VAULT.md, limit 25).
# GitHub refuses that value, so it opens nothing.
#
# The door reads each 401 of GitHub as "this key does not sign" (door.py github_key). A door whose clock is wrong or
# an App that is suspended gets a 401 for every key, and a door whose clock is about 60 seconds ahead makes each token
# at the edge of GitHub's time rule, so that GitHub refuses some of its requests and takes others. So a look counts
# only when GitHub refuses the old key, the key in use signs, and the door's clock is near the hub's (door_old_key_look).
# That check sees nothing on a door that runs on the hub's own server, or with two clocks that drift together: there,
# the take-back rests on its count alone.
# The hub closes the second item at the second such look in a row (DOOR_RENEW_LOOKS), which a later look that sees
# GitHub take the old key undoes; it takes the key out of the door and the list, which nothing undoes, only at the
# twelfth (DOOR_RETIRE_LOOKS). These are counts of looks, never a time.
GITHUB_APP_KEY_NAME = re.compile(r"GITHUB_APP_[A-Z0-9_]{1,45}_KEY")     # the Mac app's GitHubAppKey.variable
DOOR_RENEW_LOOKS = 2            # looks in a row that show that GitHub refuses the old key alone, before "done"
DOOR_RETIRE_LOOKS = 12          # looks in a row, those two included, before the hub takes the old key out
DOOR_CLOCK_MOST = 30            # seconds that the door's clock may be off the hub's for a look to count
DOOR_LOOK_WORDS = {             # why a look after "done" does not count, in a sentence for the manager
    "other key": "the key that the door holds under its reference does not have that fingerprint, so the hub cannot "
                 "see whether GitHub refuses the old key.",
    "in use": "the door does not show that it makes its tokens with another key that GitHub takes now.",
    "clock": f"the door's clock is more than {DOOR_CLOCK_MOST} seconds off the hub's, so the hub does not take "
             f"GitHub's refusal of the old key as true."}


def door_looks(state):
    """The looks in a row, up to now, that showed that GitHub refuses the old key alone (the renewal's `looks`)."""
    looks = state.get("looks")
    return looks if isinstance(looks, int) and not isinstance(looks, bool) and looks > 0 else 0


def door_renew_keep(state):
    """The renewal's state, written as a quiet change: it is on no screen, and a write of the count must not wake the
    owner's apps at each look."""
    with area("quiet"):
        kv_set("door_github_renew", json.dumps(state, sort_keys=True))


def door_key_in_use(state, key):
    """Whether this answer of the door (POST /github/key with no reference) shows that the door makes its tokens with
    another key than the old one, and that GitHub takes that key now: the door's file names no key of the App under
    the old reference, and the key that the answer is about, one that the file names, signs and has a fingerprint
    that is not the old key's."""
    used = key.get("used") if isinstance(key, dict) else None
    if not isinstance(used, list) or not used or not all(isinstance(ref, str) for ref in used):
        return False
    return str(state.get("old")).lower() not in {ref.lower() for ref in used} and key.get("ref") in used and \
        key.get("signs") is True and bool(GITHUB_KEY_PRINT.fullmatch(str(key.get("fingerprint")))) and \
        key["fingerprint"] != state.get("fingerprint")


def door_old_key_look(state, conf, app_id, first=None):
    """One look at the old key and at the key in use, for the end of the step "delete" and for the step after it.
    "refused": GitHub refuses the key under the old reference, which has the old key's fingerprint; the door's answer
    about the key in use shows that it signs (door_key_in_use); and the Date of that answer is within DOOR_CLOCK_MOST
    of the hub's clock. "taken": GitHub takes the old key. "other key": the key under the old reference does not have
    the old key's fingerprint. "in use": the answer about the key in use does not show that it signs. "clock": the
    door's clock is off. None: the door did not answer, or its App is not the one whose key this renewal is about.
    first: the door's answer about the old reference, when the caller has it from this look."""
    if str(state.get("app_id")) != str(app_id):
        return None

    def ask(ref=None, clock=None):
        status, key = door_call(conf, "POST", "/github/key", conf["token"],
                                {"app_id": app_id, **({"ref": ref} if ref else {})}, clock=clock)
        return key if status == 200 and isinstance(key, dict) else None
    old = first if first is not None else ask(state["old"])
    if old is None or not isinstance(old.get("signs"), bool):
        return None
    if old.get("fingerprint") != state.get("fingerprint"):
        return "other key"
    if old["signs"]:
        return "taken"
    clock = {}
    used = ask(clock=clock)
    if used is None or clock.get("skew") is None:
        return None
    if abs(clock["skew"]) > DOOR_CLOCK_MOST:
        return "clock"
    return "refused" if door_key_in_use(state, used) else "in use"


def door_key_kept(team, ref, rev):
    """Why the old App key's entry stays in this team.json, as (a short name of the reason, the reason in words for
    the manager), or None when the hub may take it out. The entry is an API key with a name of the GitHub App keys:
    the reference came from the door's answer, and the hub removes nothing else on its word. No agent holds it, by a
    grant or by its profile, as the list's own remove asks (save_login). The grantable pool does not name it. No rule
    of the door names it: save_door_grant drops such a credential with no word, and this step drops none."""
    entry = (team.get("logins") or {}).get(ref)
    if entry is not None and (entry.get("kind") != "api_key" or
                              not GITHUB_APP_KEY_NAME.fullmatch(str(entry.get("env")))):
        return "name", "the entry is not a GitHub App key by its kind and its name, and the hub removes no other entry"
    users = []
    for n in sorted(team.get("agents") or {}):
        try:                # a profile that git does not give now may list it: never a profile that lists no login
            listed = profile_logins(n, rev, strict=True)
        except KitUnread:   # door_key_retire's quiet reason of a read that failed: one log line, tried again later
            return "write", f"the hub cannot read the profile of {n} now"
        if ref in listed | set(secret_grants(n, team)):
            users.append(n)
    if users:
        return (f"held {', '.join(users)}",
                f"{', '.join(users)} still {'holds' if len(users) == 1 else 'hold'} it, by a grant or a profile")
    if ((team.get("resources") or {}).get(f"secret:{ref}") or {}).get("max"):
        return "pool", "the owner's standing lets the manager give it (the grantable pool names it)"
    door = team.get("door") if isinstance(team.get("door"), dict) else {}
    named = sorted(n for n, c in (door.get("credentials") or {}).items()
                   if isinstance(c, dict) and c.get("secret") == ref)
    if named:
        return f"rule {', '.join(named)}", f"the door's rules use it as {', '.join(named)}"
    return None


def door_key_out(ref):
    """The old App key leaves team.json: out of door.secrets and out of the catalog in one commit, so that no half
    stays. It runs in the turn of the hub's writes (kit_lock), on the team.json of the hub's fresh revision, so no
    other write comes between its read and its commit. Returns (reason, detail, name): ("out", the commit, the
    entry's name for the manager); ("absent", whether the list still has the entry, None) when the door of that
    team.json does not hold the key, so there is nothing to take back, which is also this step a second time after
    its commit landed; (a reason of door_key_kept, its words, None); ("invalid" or "write", the words, None) when
    team.json does not pass its check after the change, or the hub could not read or write its files now.

    A fault after the commit landed is the caller's to raise: the key is out then, and the next look finds it so. That
    look cannot tell which commit took it out, so the record of the take-back and the message of this look are lost."""
    with kit_lock():
        try:
            rev = kit_revision(fresh=True)
            team, _, _ = team_view(rev)
        except Refusal as e:
            return "write", f"the hub could not read its files now ({clip(str(e), 200)})", None
        catalog, door = dict(team.get("logins") or {}), team.get("door")
        if not isinstance(door, dict) or ref not in (door.get("secrets") or []):
            if ref in ((TEAM.get("door") or {}).get("secrets") or []):
                # the hub's own commit landed, and the team that it runs is from before it (its apply failed): the
                # checked team of its checkout, as a start of the hub runs it
                with contextlib.suppress(ValueError, TypeError):
                    apply_team(validate_team(team))
            return "absent", ref in catalog, None
        kept = door_key_kept(team, ref, rev)
        if kept:
            return kept[0], kept[1], None
        entry = catalog.pop(ref, None) or {}
        name = entry.get("env") or entry.get("title") or ref
        # a fleet that renewed before the list took no second key of one name (13 November 2026) can have both keys
        # under one name: the words say which one went
        said = name + (" (the old one: the other key of that name stays)" if entry.get("env") and
                       key_named(team, entry["env"], ref) else "")
        door["secrets"] = [r for r in door["secrets"] if r != ref]
        if not door["secrets"]:
            del door["secrets"]
        if catalog:
            team["logins"] = catalog
        else:
            team.pop("logins", None)
        try:
            validate_team(team)
        except ValueError as e:
            return "invalid", f"the hub's team file does not pass its check after the change ({clip(str(e), 200)})", \
                None
        data = (json.dumps(team, indent=2) + "\n").encode()
        try:
            commit = commit_kit_file("team.json", data, f"Hub took the GitHub App key {name} back from the door and "
                                                        f"out of the list: GitHub refuses it")
        except Exception as e:      # a write that failed now (a release on its way, a git that did not answer)
            return "write", f"the hub could not save the change of its files now ({clip(str(e), 200)})", None
        apply_team(team)
        with transaction():     # each copy of it that waited for the door goes too, as at the end of a grant
            DB.execute("DELETE FROM door_copies WHERE login=?", (ref,))
            resource_record(f"secret:{ref}", "door", None, "hub", commit)
        central_due()
        log("hub", f"took {name} ({ref}) back from the door and out of the catalog in {commit[:12]}: GitHub refuses "
                   f"that App key")
        return "out", commit, said


def door_key_retire(state, conf, app_id):
    """One look after the step "done": the old App key leaves the door and the list of secrets at the
    DOOR_RETIRE_LOOKS-th look in a row that shows that GitHub refuses it alone (door_old_key_look), the looks before
    "done" included. Returns (state, reason, words): the renewal's state as it is written now; a short name of what
    this look came to; and what the hub did, or why the key stays, in sentences for the manager (None when there is
    nothing to say). The state gets `retired` when the step is over: the commit that took the key out, "absent" when
    the door no longer holds it, or "left" for an entry that is not a GitHub App key, which the hub never removes.
    Else it gets `kept`, the reason, so that the caller says a reason only when it is not the last one said. A state
    with no `retired` gets this step again at the next look: after a commit that failed, after an entry that was
    held, and in a fleet whose renewal was "done" before the hub had this step. The count stops at
    DOOR_RETIRE_LOOKS, so a look that changes nothing writes nothing. The reason "taken" (GitHub takes the old key)
    writes nothing: the caller puts the renewal back into the step "delete"."""
    ref = str(state.get("old") or "").lower()
    stays = "That key's entry stays in the list of secrets, and its copy in the door"
    again = f"every {DOOR_RENEW_EVERY // 60} minutes"

    def write(new, reason=None, words=None, mark=None):
        new = dict(new, **({"retired": mark} if mark else {"kept": reason} if reason else {}))
        if new != state:
            door_renew_keep(new)
        return new, reason, words

    def absent(new, listed):
        return write(new, "absent", "The door no longer holds that key" + (
            ", and its entry is still in the list of secrets." if listed else
            ", and the list of secrets has no entry of it."), "absent")
    if ref not in ((TEAM.get("door") or {}).get("secrets") or []):
        return absent(state, ref in logins())
    look = door_old_key_look(state, conf, app_id)
    state_now = dict(state, looks=min(door_looks(state) + 1, DOOR_RETIRE_LOOKS) if look == "refused" else 0)
    if look == "taken":
        return state_now, look, None
    if look in DOOR_LOOK_WORDS:
        return write(state_now, look, f"{stays}: {DOOR_LOOK_WORDS[look]} The hub looks again {again}.")
    if look is None or state_now["looks"] < DOOR_RETIRE_LOOKS:
        return write(state_now)
    reason, detail, name = door_key_out(ref)
    if reason == "out":
        return write(state_now, reason, f"The hub took that key back from the door and removed its entry, {name}, "
                                        f"from the list of secrets.", detail)
    if reason == "absent":
        return absent(state_now, detail)
    if reason == "name":
        return write(state_now, reason, f"The hub leaves that key's entry in the list of secrets and its copy in the "
                                        f"door: {detail}. It looks no more.", "left")
    if reason in ("invalid", "write"):
        if state.get("kept") != reason:
            log("hub", f"did not take the old App key {ref} out of the door and the list: {detail}")
        return write(state_now, reason, f"{stays} for now: {detail}. The hub tries again {again}.")
    return write(state_now, reason, f"{stays} while {detail}: the hub takes both out by itself after that.")


def door_renew(t0=None):
    """One look at the renewal, outside LOCK: the door says which key it uses for the hub's old App, that key's
    fingerprint as GitHub's page shows it, and whether GitHub still takes it (POST /github/key on the door). After
    the step "done", the look is the one that takes the old key out of the door and the list (door_key_retire),
    until that step is over."""
    t0 = t0 or now()
    conf, app_id = door_conf(), door_app_id()
    state = door_renewal() or {}
    if conf is None or app_id is None or t0 - DOOR_RENEW["at"] < DOOR_RENEW_EVERY or \
            (state.get("step") == "done" and state.get("retired")):
        return None
    if not state and (not kv_get("door_first_token") or t0 - DOOR_RENEW["form"] > DOOR_RENEW_FORM):
        return None             # the first item waits for a token through the door and for an app that shows the form
    DOOR_RENEW["at"] = t0
    manager = manager_name()
    if state.get("step") == "done":     # after a commit that failed, an entry that was held, or a "done" from before
        said = state.get("kept")
        state, reason, words = door_key_retire(state, conf, app_id)
        if reason == "taken":
            # GitHub takes the old key, so the "done" was written on a refusal that was not about that key (before
            # 20 November 2026 one 401 of any cause wrote it): the step "delete" is not done, and its item comes back.
            # Unless the door still makes its tokens with that very key (a "new" key that was the old one, saved
            # again before the guard of the step "ask"): words to delete it would end every token, so the renewal
            # goes back to its first step, which asks for a new key. A door that does not say which key it uses
            # gets no way back at this look, and the count starts again, as after every look that does not count.
            status, used = door_call(conf, "POST", "/github/key", conf["token"], {"app_id": app_id})
            if status != 200 or not isinstance(used, dict):
                door_renew_keep(state)
                return None
            first = state["old"] in (used.get("used") or [state["old"]]) or \
                used.get("fingerprint") == state["fingerprint"]
            state = {k: v for k, v in dict(state, step="ask" if first else "delete", at=round(t0), looks=0,
                                           back=True).items() if k != "kept"}
            door_renew_keep(state)
            kv_set("door_github_again", None)
            emit(manager, "say", f"[hub] GitHub takes the App key that the hub held ({state['fingerprint']}), so the "
                                 f"owner has not deleted it: the refusal on which the hub closed the second item was "
                                 f"not about that key. "
                                 + ("The door also still makes its tokens with that key, so the renewal is back at its "
                                    "first item, which asks for a new key. Raise it "
                                    if first else "Raise the second Needs-you item ")
                                 + f"again now with raise_needs_you, github_key \"{state['owner']}\" and no options. "
                                   f"Its what_to_do: {door_renew_todo(state)} The hub closes the item by itself when "
                                 + ("the door makes tokens with a new key." if first else
                                    "GitHub has refused that key for about an hour."))
            log("hub", f"GitHub takes the App key that the hub held again ({state['fingerprint']}): the renewal is "
                       f"back in its step {state['step']}")
            return state
        if words and (state.get("retired") or reason != said):
            emit(manager, "say", f"[hub] This is about the old App key of {state['owner']} ({state['fingerprint']}), "
                                 f"after the hub closed its second item. {words}"
                                 + (" Nothing is needed for it." if reason == "out" else ""),
                 extra=QUIET_SAY)
        return state if state.get("retired") else None
    asked = {"app_id": app_id, **({"ref": state["old"]} if state.get("step") == "delete" else {})}
    status, key = door_call(conf, "POST", "/github/key", conf["token"], asked)
    if status != 200 or not isinstance(key, dict):
        if door_looks(state):   # in a row: a look with no answer starts the count again
            door_renew_keep(dict(state, looks=0))
        return None             # the next look asks again; door_sweep tells the manager of a door that does not answer
    if not state:
        if key.get("signs") is not True or not GITHUB_KEY_PRINT.fullmatch(str(key.get("fingerprint"))) or \
                not GITHUB_APP_PAGE.fullmatch(str(key.get("page"))) or not GITHUB_LOGIN.fullmatch(str(key.get("owner"))) \
                or not isinstance(key.get("ref"), str):
            return None
        state = {"owner": key["owner"], "app_id": app_id, "old": key["ref"], "fingerprint": key["fingerprint"],
                 "page": key["page"], "step": "ask", "at": round(t0)}
        kv_set("door_github_renew", json.dumps(state, sort_keys=True))
        emit(manager, "say", f"[hub] The first task session's GitHub tokens through the door worked. The door makes "
                             f"every token with the App key that the hub held (App {app_id} of {state['owner']}), so "
                             f"that key gets a successor and then goes (DevOps plan 13, item 4). Raise one Needs-you "
                             f"item now with raise_needs_you, github_key \"{state['owner']}\" and no options. Its "
                             f"what_to_do: {door_renew_todo(state)} The hub closes the item by itself when the door "
                             f"makes tokens with the new key, and then it tells you the second item, which deletes the "
                             f"old key.")
        log("hub", f"the App key that the hub held gets a successor: App {app_id} of {state['owner']}, "
                   f"{state['fingerprint']}")
        return state
    if state["step"] == "ask":
        # The door uses the old key while its file names the old reference, and also while the key of another
        # reference has the old key's fingerprint: the old key saved a second time is no successor. Without the
        # second part the next step told the owner to delete that fingerprint, which was the one key in use.
        old = state["old"] in (key.get("used") or [state["old"]]) or key.get("fingerprint") == state["fingerprint"]
        if key.get("signs") is not True or old:
            if isinstance(key.get("signs"), bool) and old:
                door_renew_again(state, t0, manager, refused=key.get("signs") is False)     # the door uses the old key
            return None
        close_github_key_needs(state["owner"], "the door makes every GitHub token with the new App key now")
        state = dict(state, step="delete", at=round(t0))
        kv_set("door_github_renew", json.dumps(state, sort_keys=True))
        emit(manager, "say", f"[hub] The door makes every GitHub token with the new App key of {state['owner']}, and "
                             f"the hub closed the first item. Raise the second Needs-you item now with "
                             f"raise_needs_you, github_key \"{state['owner']}\" and no options. Its what_to_do: "
                             f"{door_renew_todo(state)} The hub closes the item by itself when GitHub refuses that key"
                             + (" for about an hour." if state.get("back") else "."))
        log("hub", f"the door makes every GitHub token with the new App key of {state['owner']}")
        return state
    # The step "delete" ends when GitHub refuses the old key, and that key alone: the look of door_old_key_look, two
    # times in a row. Before 20 November 2026 one 401 for the key under the old reference ended it, also a 401 of a
    # door whose clock was wrong. The key leaves the door and the list later, at the DOOR_RETIRE_LOOKS-th such look.
    # A renewal that came back from a "done" that was not true (`back`) waits for that longer count here too: a key
    # that GitHub takes now and then must not close and open the owner's item again and again.
    refused = door_old_key_look(state, conf, app_id, first=key) == "refused"
    looks = min(door_looks(state) + 1, DOOR_RETIRE_LOOKS) if refused else 0
    if looks < (DOOR_RETIRE_LOOKS if state.get("back") else DOOR_RENEW_LOOKS):
        if looks != door_looks(state):
            door_renew_keep(dict(state, looks=looks))
        if key.get("signs") is True:            # GitHub still takes the key under the old reference
            door_renew_again(state, t0, manager)
        return None
    close_github_key_needs(state["owner"], "GitHub refuses the old App key now, so it is deleted")
    state = dict(state, step="done", at=round(t0), looks=looks)
    kv_set("door_github_renew", json.dumps(state, sort_keys=True))
    when = "at its next look" if looks >= DOOR_RETIRE_LOOKS else "in about an hour"
    emit(manager, "say", f"[hub] GitHub refuses the App key that the hub held ({state['fingerprint']}): the owner "
                         f"deleted it, and the hub closed the second item. Nothing is needed for it: unless something "
                         f"else holds that key, which the hub then says, it takes the key back from the door and out "
                         f"of the list of secrets by itself {when}, while GitHub goes on refusing it.")
    log("hub", f"GitHub refuses the App key that the hub held: {state['fingerprint']}")
    return state


DOOR_OPENINGS = "door_openings"     # kv: [{"repo", "caller", "error"}] of each repository that the door made and
                                    # whose readiness record is not open yet, the oldest first


def door_openings():
    try:
        kept = json.loads(kv_get(DOOR_OPENINGS) or "[]")
    except ValueError:
        return []
    return [k for k in kept if isinstance(k, dict) and k.get("repo")] if isinstance(kept, list) else []


def door_openings_put(kept):
    """Inside the caller's transaction: the openings that wait now."""
    kv_set_rows(DOOR_OPENINGS, json.dumps(kept) if kept else None)


def door_openings_agents(old, new=None):
    """Inside rename_rows' or remove_rows' transaction (readiness_history_agents): the caller of each waiting opening
    takes its new name; a removal leaves the opening with no caller."""
    in_transaction("door_openings_agents")
    kept = door_openings()
    if any(k.get("caller") == old for k in kept):
        door_openings_put([dict(k, caller=new or "") if k.get("caller") == old else k for k in kept])


def door_open_waiting(t0):
    """Route "create" of a project's readiness record (G-19 step 5) for each repository that waits (door_openings). The
    wait is written with the door's line, in one transaction, and ends only after the record is open, so a stop of the
    hub between the two loses none; the open is idempotent (readiness_open), so one more changes nothing. One that
    fails waits for the next sweep, holds up no other, and is logged once for each reason."""
    for k in door_openings():
        error = None
        try:
            readiness_door_made(k["repo"], k.get("caller") or "", t0)
        except Exception as e:
            error = f"{type(e).__name__}: {e}"[:300]
            if error != k.get("error"):
                print_fault()
        if error is None or error != k.get("error"):
            with LOCK, transaction():           # read again: a rename can have moved a caller meanwhile
                door_openings_put([dict(x, error=error) if x["repo"] == k["repo"] else x for x in door_openings()
                                   if error is not None or x["repo"] != k["repo"]])


def door_sweep(t0=None):
    """door_record_read, then the readiness records of the repositories that it made: also the ones of an earlier sweep,
    whether the door answers now or not."""
    t0 = t0 or now()
    if t0 - DOOR["read_at"] < DOOR_READ_EVERY:
        return None
    try:
        return door_record_read(t0)
    finally:
        door_open_waiting(t0)


def door_record_read(t0):
    """The door's record since the hub's last line, each minute. A door that does not answer is said to the manager,
    which raises Needs-you, and said again while nobody acts on it (door_down_told); the next answer says it is back.

    The hub numbers the lines as base + the door's own number, and asks again for the line that it read last. A door
    that was built again numbers its record from 1: its newest line ("last") is below the hub's last one, or its line
    of that number is another call (another time). Then its lines come after the hub's own, as base + n, read from
    its first one at the next read, so none of them is skipped, whatever its count had come to meanwhile."""
    conf = door_conf()
    if conf is None:
        if not (TEAM.get("door") or {}).get("address"):
            DOOR.update(read_at=t0, error=None, misses=0)
            with LOCK:      # a door that left: a new door that does not answer gets its loud first tell
                if kv_get(DOOR_DOWN_KEY) is not None:
                    kv_set(DOOR_DOWN_KEY, None)
        return None
    DOOR["read_at"] = t0
    base = int(kv_get("door_record_base") or 0)
    top = q1("SELECT MAX(n) n, MAX(ts) ts FROM door_record WHERE n=(SELECT MAX(n) FROM door_record)")
    last = max((top["n"] or 0) - base, 0)
    status, answer = door_call(conf, "GET", f"/record?after={max(last - 1, 0)}", conf["record"])
    if status != 200 or not isinstance(answer, dict):
        if DOOR["error"] is None:
            DOOR["error"] = t0
            DOOR["misses"] = 1
        else:
            DOOR["misses"] = DOOR.get("misses", 0) + 1
        door_down_told(True, t0, DOOR["misses"])
        return None
    DOOR["error"] = None
    DOOR["misses"] = 0
    door_down_told(False, t0)
    rows = [e for e in answer.get("entries") or [] if isinstance(e, dict) and isinstance(e.get("n"), int)]
    newest, again = answer.get("last"), next((e for e in rows if e["n"] == last), None) if last else None
    other = again is not None and type(again.get("ts")) in (int, float) and abs(again["ts"] - top["ts"]) > 0.001
    if last and (type(newest) is int and 0 <= newest < last or other):
        kv_set("door_record_base", top["n"])
        log("hub", f"the door's record is not the one that the hub read up to line {last}: a door that was built "
                   f"again. The hub reads it from its first line, after its own {top['n']}.")
        return 0
    opened = []         # the repositories that the door made, read now for the first time: door_openings
    # what the door says of a power-off-on with no call to answer: its last line of each target in this read
    last_word = {str(e.get("target")): e["n"] for e in rows[:DOOR_PAGE]
                 if e.get("action") == "power-off-on" and e.get("via") == "door"}
    with transaction():
        for e in rows[:DOOR_PAGE]:
            made = e.get("made") if isinstance(e.get("made"), str) and GITHUB_FULL_NAME.fullmatch(
                str(e.get("made")).lower()) else None
            call = e.get("sha256") if isinstance(e.get("sha256"), str) and e.get("kind") == "refused" and \
                re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) else None
            task = e.get("task") if isinstance(e.get("task"), str) and DOOR_TASK.fullmatch(e["task"]) else None
            if call:            # a line that the hub read before it kept hashes, and reads again (its last one)
                DB.execute("UPDATE door_record SET call=? WHERE n=? AND call IS NULL AND abs(ts-?)<0.001",
                           (call, base + e["n"], float(e.get("ts") or t0)))
            added = DB.execute("INSERT OR IGNORE INTO door_record(n,ts,caller,target,action,kind,outcome,why,made,call,"
                               "task) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (base + e["n"], float(e.get("ts") or t0), str(e.get("caller"))[:64],
                                str(e.get("target"))[:120], str(e.get("action"))[:40], str(e.get("kind"))[:16],
                                str(e.get("outcome"))[:16], str(e.get("why") or "")[:300], made, call, task)).rowcount
            late = t0 - float(e.get("ts") or t0)
            if added and e.get("action") == "power-off-on" and e.get("via") == "door" and \
                    (late < 86400 or last_word[str(e.get("target"))] == e["n"]):
                # a server that the door left off, and the end of that. Of the lines that the hub reads a day late,
                # or of a record that it reads anew, the last one with its age: the server can be off still
                event_rows([(manager_name(), "say", None, f"[hub] The door on a power-off-on of "
                             f"{str(e.get('caller'))[:64]}, {str(e.get('target'))[:120]}"
                             f"{f', {span(late)} ago' if late >= 86400 else ''}: "
                             f"{str(e.get('why') or '')[:300]}", None)], t0)
            if added and made and str(e.get("outcome"))[:16] == "done":     # door_made's own rule
                opened.append({"repo": made.lower(), "caller": str(e.get("caller"))[:64]})
        if opened:          # with their lines, all or none: door_open_waiting opens their records after this commit
            names = {k["repo"] for k in opened}
            door_openings_put([k for k in door_openings() if k["repo"] not in names] +
                              list({k["repo"]: k for k in opened}.values()))
    # the door's word of its modes after the lines of the same read: a refusal that came just before the door took
    # Full access is then in the record that door_mode_news reads (door_full_waiting). A full page can have more
    # lines after it (the door gives RECORD_PAGE, as many as DOOR_PAGE), so the word waits for a read with fewer
    if len(rows) < DOOR_PAGE:
        door_modes_said(answer, t0)
    return len(rows)


def door_down_told(down, t0, misses=DOOR_DOWN_MISSES):
    """door_sweep's word to the manager of a door that does not answer, at each read of it. door_sweep runs outside
    LOCK (door_timer), so this takes LOCK for the record's reads and writes. The first tell waits for DOOR_DOWN_MISSES
    failed reads in a row (so a release restart of fleet-door.service does not page the owner), then tells the manager,
    loud, with the record of told_mark in the same transaction: in kv, so a restart of the hub keeps the count and
    tells nothing new. While the door stays down and the manager has not acted on it, each further read counts, and
    the line comes again, quiet (told_again): an open card or task of the manager's that names DOOR_DOWN holds the
    count, and no card of the hub's own door kinds does. The first read that the door answers says that it is back
    (only if it had been told down) and ends the record."""
    with LOCK:
        record = told_record(DOOR_DOWN_KEY)
        if not down:
            if record is not None:
                with transaction():
                    kv_set_rows(DOOR_DOWN_KEY, None)
                    event_rows([(manager_name(), "say", None, "[hub] The door answers again.", None)], t0)
            return
        if record is None or record["fault"] != "down":
            if misses < DOOR_DOWN_MISSES:
                return
            with transaction():
                told_mark(DOOR_DOWN_KEY, "down", t0, t0, start=DOOR_TOLD_START)
                event_rows([(manager_name(), "say", None, DOOR_DOWN_LINE, None)], t0)
            return
        writes = {}
        due = told_again(DOOR_DOWN_KEY, "down", t0, lambda since: told_acted(DOOR_DOWN_NAMES, since, tasks=True), t0,
                         writes, start=DOOR_TOLD_START, most=DOOR_TOLD_MOST)
        told_say(writes, [told_line(due, f'"{DOOR_DOWN}"', DOOR_DOWN_LINE, t0, task=True)] if due else [], t0)


def door_told_before(key, fault, reading, prefix, t0, start):
    """A record of door_modes_untaken or door_name_told from before the lines said again holds a mark alone. At its
    first read it becomes a record of told_mark, written at once, whose count starts at the newest line to the manager
    that begins with `prefix` (substr, never LIKE, whose _ matches any character), else now. `reading` is the reading
    of now, so that read counts nothing; `start` is the sweep's own count to the first line again. One read of the
    manager's events for each such record, once."""
    row = read_row("SELECT created FROM events WHERE agent=? AND kind='say' AND substr(text, 1, length(?))=? "
                   "ORDER BY id DESC LIMIT 1", (manager_name(), prefix, prefix))
    with area("quiet"), transaction():
        told_mark(key, fault, reading, float(row["created"]) if row and row["created"] else t0, start=start)


DOOR_PIN = "door"               # the name under which the owner pins the door's vault key in the central vault


def door_seal_target(team, ref):
    """The Door target (`db:<name>`, `<provider>:<account>`, `app:<app>:<NAME>`) that binds `ref` in `team`: the one
    credential that names it, as the door takes a copy's target (door.py open_door_copy keeps out a copy whose target
    another name of the same secret does not share, and the central vault keeps the first target that it sees); None
    when no credential or several name it."""
    credentials = ((team or {}).get("door") or {}).get("credentials") or {}
    named = [n for n, c in sorted(credentials.items())
             if isinstance(c, dict) and str(c.get("secret") or "").lower() == ref.lower()]
    return named[0] if len(named) == 1 and DOOR_TARGET.fullmatch(str(named[0])) else None


def door_reconcile():
    """Each secret that the door holds, that the owner signed for the door (a grant to the machine "door", as for an
    agent's machine: central_signatures) and that the door has no copy of yet, sealed by the central vault to the key
    that the owner pinned for the door, waits for the door to fetch it. Only while the central vault is ok, never
    under LOCK.

    A key that the central vault made (or one that its status of now does not name as another value: central_unmade)
    goes to the door in no case. The door keeps the value of each copy in its file and writes it into an app's setting
    on a host. It refuses a copy with a `made` member (door.py item_secret), and this filter and the central vault's own
    refusal (vault.py seal) keep such a copy from being sealed for it at all (VAULT.md, limit 35). A copy of such a key is dropped, as the copy of a grant that ended. What goes out reads the
    strict list, and what is taken away the lenient one (central_named, central_granted): a status whose lists do not
    read takes no copy away, also none that the door fetched, so the door does not seal each key again after it."""
    if not central_ok():
        return []
    with CENTRAL_LOCK:
        pin = central_pins(CENTRAL["status"]).get(DOOR_PIN)
        granted, _pooled = central_signatures(CENTRAL["status"])
        unmade, named = central_unmade(CENTRAL["status"]), central_named(CENTRAL["status"])
        known = central_granted(CENTRAL["status"]) is not None
    signed = [ref for ref in ((TEAM.get("door") or {}).get("secrets")) or [] if (ref.lower(), DOOR_PIN) in granted]
    held = [ref for ref in signed if not_made(ref.lower(), unmade)]
    targets = {ref: door_seal_target(TEAM, ref) for ref in held}
    keep = None if not known else signed if named is None else [ref for ref in signed if ref.lower() not in named]
    with transaction():         # a copy that waited too long, and every copy of a grant that ended, go
        DB.execute("DELETE FROM door_copies WHERE fetched IS NULL AND created<?", (now() - DOOR_COPY_WAIT,))
        if keep is not None:
            DB.execute(f"DELETE FROM door_copies WHERE login NOT IN ({','.join('?' * len(keep))})", keep)
    made = []
    for ref in held if pin else []:
        if q1("SELECT 1 FROM door_copies WHERE login=?", (ref,)):
            continue
        t0 = now()              # before the seal: a copy that is sealed now holds the value of now, or a later one
        seal_req = {"login": ref, "machine": DOOR_PIN}
        if targets.get(ref):
            seal_req["target"] = targets[ref]
        try:
            text = central_sealed(central_call("seal", seal_req), ref, DOOR_PIN, pin)
        except Refusal as e:
            central_said(f"the central vault did not seal {ref} for the door: {e}")
            continue
        copy = door_deliver(ref, text, t0)
        if copy is not None:
            made.append(copy)
    return made


def door_timer():
    while True:
        time.sleep(CFG["tick"])
        for step in (door_sweep, door_reconcile, door_renew):
            try:
                step()
            except Exception:
                print_fault()


def history_door(a, days, start, before):
    """see_history what="door": the door's record over the window, as the manager reads it for the owner's weekly
    message: calls by kind and outcome, the agents' own calls that ran, and the refusals."""
    rows = q("SELECT * FROM door_record WHERE ts>=? ORDER BY n", (start,))
    if not rows:
        return [f"The door's record holds no call in the last {days} days." if door_conf() else
                "This fleet has no door."]
    counts = {}
    for r in rows:
        counts[(r["kind"], r["outcome"])] = counts.get((r["kind"], r["outcome"]), 0) + 1
    lines = [f"The door, last {days} days: " + ", ".join(f"{n} {k} {o}" for (k, o), n in sorted(counts.items()))]
    said = "{}'s own call, which it answers for: "       # the door's own words before the reason (door.py, call)
    for outcome in ("done", "failed"):     # each its own last 20: failed calls push out no call that ran
        lines += [f"{r['caller']}'s own call{' that failed' if outcome == 'failed' else ''}: "
                  f"{r['target']} {r['action']} ({r['why'].removeprefix(said.format(r['caller']))})"
                  for r in rows if r["kind"] == "own" and r["outcome"] == outcome][-20:]
    # an uncordon that failed leaves a node closed: its line names the node (door_targets.NODE_WORKFLOWS). A
    # power-off-on that failed can leave a server off: its line names the server. Each has its own last 20
    for actions in (("cordon", "uncordon"), ("power-off-on",)):
        lines += [f"{r['caller']}'s {r['action']} that failed: {r['target']} ({r['why']})" for r in rows
                  if r["kind"] == "rule" and r["action"] in actions and r["outcome"] == "failed"][-20:]
    lines += [f"refused: {r['caller']} {r['target']} {r['action']}: {r['why']}" for r in rows
              if r["kind"] == "refused"][-20:]
    # a work key that the door could not make for itself: the calls of that account stop until it can
    lines += [f"the door's own key of {r['target']} failed: {r['why']}" for r in rows
              if r["kind"] == "key" and r["outcome"] == "failed"][-5:]
    return lines


def save_door_grant(team, rev, current, ref, grant, by):
    """POST /ui/secrets/grant with agent "door": the door holds this secret (use) or no longer does (null). The central
    vault seals it to the door's pinned key, and the door fetches the copy; no agent's box ever gets the value."""
    door = team.get("door")
    if not isinstance(door, dict):
        raise Refusal(409, "this fleet has no door")
    entry = (team.get("logins") or {}).get(ref)
    if entry is None:
        raise Refusal(404, "no such secret")
    if grant not in ("use", None):
        raise Refusal(400, "the door uses a secret; nobody reads it there")
    held = list(door.get("secrets") or [])
    receipt = {"login": ref, "agent": "door", "grant": grant, "revision": rev, "sha256": current, "changed": False,
               "vault": None, "updates_requested": []}
    if (ref in held) == (grant == "use"):
        return receipt
    door["secrets"] = sorted(set(held) | {ref}) if grant else [r for r in held if r != ref]
    if not door["secrets"]:
        del door["secrets"]
    if grant is None:       # a key the door no longer holds is no credential of its rules either
        kept = {n: c for n, c in (door.get("credentials") or {}).items() if c.get("secret") != ref}
        if kept:
            door["credentials"] = kept
        else:
            door.pop("credentials", None)
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    done = f"gave {entry['title']} to the door" if grant else f"took {entry['title']} back from the door"
    commit = commit_kit_file("team.json", data, by.capitalize() + " " + done)
    apply_team(team)
    with transaction():
        if grant is None:
            DB.execute("DELETE FROM door_copies WHERE login=? AND fetched IS NULL", (ref,))
        resource_record(f"secret:{ref}", "door", grant, by, commit)
    central_due()
    log(by, f"{done} ({ref}) in {commit[:12]}")
    return dict(receipt, revision=commit, sha256=hashlib.sha256(data).hexdigest(), changed=True)


def door_sealed(src):
    """GET /door/sealed: the copies that wait for the door, answered only to the door's own address. `keep` names no
    key that the central vault's status names as made (door_reconcile), so the door drops one that it holds from
    before; while the status cannot say (central_named), it is None, as while the vault does not answer: the door then
    keeps all."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    with CENTRAL_LOCK:
        granted = central_granted(CENTRAL["status"])
        named = central_named(CENTRAL["status"])
    keep = None if granted is None or named is None else sorted(   # unknown: the door keeps all
        ref for ref in door.get("secrets") or [] if (ref.lower(), DOOR_PIN) in granted and ref.lower() not in named)
    return {"copies": [{"id": r["id"], "login": r["login"], "sealed": r["sealed"]}
                       for r in q("SELECT id, login, sealed FROM door_copies WHERE fetched IS NULL ORDER BY id")],
            "keep": keep}


def door_call_statement(need, statement):
    """Why the owner's signed yes does not fit this Needs-you item, or None. It is {v: 1, kind: "door-call", fleet,
    need, call, at} in its canonical form (vault.canonical), for this item and its door call, of this fleet, with
    whole numbers, and with a time that the door takes (door.approval: not more than DOOR_MODE_AHEAD ahead, nor older
    than DOOR_APPROVAL_DAYS): a yes that the door would refuse must not close the item (a review of 20 November 2026:
    a Mac whose clock is six minutes fast). The door checks the signature against the owner keys of its own access
    file, so the hub can hold a yes back and forge none."""
    call = need["door_call"] if "door_call" in need.keys() else None
    if not call:
        return "this Needs-you item names no door call"
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        said = None
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "need", "call", "at"} or \
            json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != statement:
        return "the statement is not a door-call statement in its canonical form"
    if said["v"] != 1 or said["kind"] != "door-call" or said["need"] != need["id"] or said["call"] != call:
        return "the statement is not the yes to this item's door call"
    if any(type(said[k]) is not int for k in ("v", "need", "at")):
        return "the statement is not a door-call statement in its canonical form"
    if said["fleet"] != fleet_id():
        return "the statement is not of this fleet"
    if said["at"] > now() + DOOR_MODE_AHEAD:
        return "the statement's time is in the future by the hub's clock: check this Mac's clock, and answer again"
    if said["at"] < now() - DOOR_APPROVAL_DAYS * 86400:
        return "the statement's time is older than the door takes: check this Mac's clock, and answer again"
    return None


DOOR_MODES = ("auto", "full")           # door.MODES: Auto, the default, and Full access
# door.MODE_WHY: why the door does not honour a kept Full access, or reset a server to Auto, in the hub's words
DOOR_MODE_WHY = {
    "host-not-fix": "the door's access file does not hold the server at fix",
    "never-list": "the server is on the door's never list",
    "holder-not-fix": "no agent of the server's business holds it at Fix",
    "no-holder": "no agent holds the server at Fix",
    "not-full": "the door keeps no Full access for the server",
    "host-key-changed": "the server's host key changed since the door took the statement",
    "statement-form": "the kept statement is not in the door's form",
    "no-owner-keys": "the door's access file holds no owner key",
    "owner-key-unknown": "no owner key of the door's access file signed the kept statement (the owner keys changed "
                         "under it)",
    "statement-mismatch": "the kept statement names another server, mode or time",
    "reset": "the door set the server back to Auto when it saw the server leave its access file or change its host "
             "key, and takes no statement from before then",
}
DOOR_MODE_AHEAD = 300                   # seconds that a statement's time may be ahead of the hub's clock, as the door's


def door_mode_form(statement):
    """A door-mode statement as a dict, or None: {v: 1, kind: "door-mode", fleet, host, mode, at} in its canonical
    form (vault.canonical), with a host's name, a mode of DOOR_MODES and a whole number of seconds. This is the form
    and nothing more: the hub holds no owner key, so it cannot check the owner's signature and does not try (the door
    does, against the owner keys of its own root-written access file, door.mode_statement)."""
    try:
        said = json.loads(statement)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "host", "mode", "at"} or \
            json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != statement:
        return None
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "door-mode" or \
            not isinstance(said["fleet"], str) or not isinstance(said["host"], str) or \
            not SERVER_HOST.fullmatch(said["host"]) or said["mode"] not in DOOR_MODES or type(said["at"]) is not int:
        return None
    return said


def door_mode_statement(need, statement):
    """Why the owner's signed mode does not fit this Needs-you item, or None (door-modes proposal, step 4): it is
    {v: 1, kind: "door-mode", fleet, host, mode, at} in its canonical form, mode "full" for the item's door_host, or
    "auto" for its door_auto (the card "Set <server> back to Auto?", the spec of 16 December 2026, part A), of
    this fleet, not from the future, and newer than the newest mode of that server that the hub carries, as the
    server's own row requires (door_mode_set): a statement that the door would not take must not take the place of
    one that it would. The door checks the signature against the owner keys of its own access file, so the hub can
    hold it back and forge none."""
    auto = need["door_auto"] if "door_auto" in need.keys() else None
    host = auto or (need["door_host"] if "door_host" in need.keys() else None)
    if not host:
        return "this Needs-you item names no server whose mode it sets"
    said = door_mode_form(statement)
    if said is None:
        return "the statement is not a door-mode statement in its canonical form"
    if said["host"] != host or said["mode"] != ("auto" if auto else "full"):
        return f"the statement is not {'Auto' if auto else 'Full access'} on this item's server"
    if said["fleet"] != fleet_id():
        return "the statement is not of this fleet"
    if said["at"] > now() + DOOR_MODE_AHEAD:        # the door takes none from the future, and it would stand later
        return "the statement's time is in the future by the hub's clock: check this Mac's clock, and answer again"
    held = door_modes_held().get(host)
    if held and said["at"] <= held["at"]:
        return (f"the hub carries a mode of {host} that is as new as this statement or newer, and the door takes only "
                f"a newer one: answer again")
    return None


def approval_kind(approval):
    """The kind of the owner's signed statement that a Needs-you item keeps (door-call or door-mode), or None. Not
    statement_kind, the central vault's reader: a second def of that name replaced it (selftest.py 0c)."""
    try:
        said = json.loads(json.loads(approval)["statement"])
    except (ValueError, TypeError, KeyError, RecursionError):
        return None
    return said.get("kind") if isinstance(said, dict) else None


DOOR_MODES_KEPT = 5         # statements of one server that the hub keeps from its row, and serves to the door
DOOR_MODE_HOSTS = 2000      # names of servers whose modes the hub keeps, at most


def door_mode_rows(host):
    """The statements of one server that came from its own row, as the hub keeps them under door_mode:<host>:
    [{statement, signature, received}], or [] when the row does not read. Before the list, the row was one of them."""
    try:
        kept = json.loads(kv_get(f"door_mode:{host}") or "null")
    except (ValueError, RecursionError):
        return []
    kept = [kept] if isinstance(kept, dict) else kept if isinstance(kept, list) else []
    return [item for item in kept if isinstance(item, dict)]


def door_mode_statements():
    """{host: [{statement, signature, mode, at, received}]}: the owner's signed modes of each server that the hub
    carries, the newest first, whichever way each came: as the second answer of the door's card (a Needs-you item's
    approval) or from the server's own row (POST /ui/door/mode, kept as door_mode:<host>). The newest is the one with
    the latest time in the statement, and of two with the same time the one that the hub got first, because the
    door takes only a statement that is newer than the one it keeps (door.mode_floor). A statement of any age
    stands, because a mode stands. The hub checked the form of each and the signature of none, which is why it
    keeps more than one of a server: a statement in the right form that the door refuses (another key signed it, or
    no key) must not take the place of the signed one before it (door_approvals)."""
    found = []
    for r in q("SELECT approval, answered FROM needs WHERE approval IS NOT NULL AND (door_host IS NOT NULL OR "
               "door_auto IS NOT NULL) ORDER BY id"):
        with contextlib.suppress(ValueError, TypeError, KeyError, RecursionError):
            item = json.loads(r["approval"])
            found.append((item["statement"], item["signature"], r["answered"] or 0))
    for r in q("SELECT k FROM kv WHERE k LIKE 'door_mode:%' ORDER BY k"):
        for item in door_mode_rows(r["k"][len("door_mode:"):]):
            found.append((item.get("statement"), item.get("signature"), item.get("received")))
    held, fleet = {}, kv_get("fleet_id")
    for statement, signature, received in found:
        said = door_mode_form(statement)
        if said is None or not isinstance(signature, str) or type(received) not in (int, float) or \
                received != received:
            continue
        # A statement from the future of its own arrival is none: the door did not take it then, and it would take
        # it later by itself and stand before every statement that the owner signed in between (a card of a hub
        # release before version 1.125, which checked no time).
        if said["at"] > received + DOOR_MODE_AHEAD or said["fleet"] != fleet:
            continue
        held.setdefault(said["host"], []).append({"statement": statement, "signature": signature,
                                                  "mode": said["mode"], "at": said["at"], "received": received})
    for items in held.values():
        items.sort(key=lambda item: (-item["at"], item["received"]))
    return held


def door_modes_served():
    """[{statement, signature}] for GET /door/approvals: of each server its newest DOOR_MODES_KEPT statements, in
    rounds: the newest of every server, then the second of every server, and so on; in each round the servers that an
    agent holds come first, then the others, by name."""
    held = held_servers(TEAM)
    hosts = sorted(door_mode_statements().items(), key=lambda kv: (kv[0] not in held, kv[0]))
    return [{"statement": items[n]["statement"], "signature": items[n]["signature"]}
            for n in range(DOOR_MODES_KEPT) for _, items in hosts if n < len(items)]


def door_modes_held():
    """{host: {statement, signature, mode, at, received}}: the newest statement of each server that the hub carries
    (door_mode_statements): what the owner signed last, by its form."""
    return {host: items[0] for host, items in door_mode_statements().items()}


def held_servers(team):
    """The servers that an agent holds through the door, at any level."""
    return {h for a in (team.get("agents") or {}).values() for h in (a.get("servers") or {})}


def door_mode_servers(team):
    """{host: the agents that hold it at Fix} for each server whose mode the owner can set: a server that an agent
    holds at Fix through the door and that is no machine of the fleet. The door honours Full access nowhere else
    (door.full_access: a host at fix, for an agent that holds it at Fix), and a machine of the fleet is rule-only by
    code (server_mode)."""
    return {host: holders for host in sorted({h for a in (team.get("agents") or {}).values()
                                              for h in (a.get("servers") or {})})
            if server_mode(team, host) == "fix" for holders in [fix_holders(team, host)] if holders}


def door_mode_set(body):
    """POST /ui/door/mode (owner feature door_mode_set; the owner's "Yes, as shown" of 11 November 2026 to the row
    "Managed by <agent>" with Auto and Full access): the owner's signed mode of one server, with no Needs-you item.
    The hub checks the form (door_mode_form), that the statement is of this fleet and of this server, that its time
    is not from the future, that an agent holds the server at Fix (for Auto, also a server whose mode the hub
    carries already, so that Full access can always be ended), and that it is newer than the newest statement of
    that server that the hub carries, because the door takes no other. Then it keeps the statement, in place of the
    one before it from this route, and serves the newest of each server to the door (GET /door/approvals). The hub
    cannot check the owner's signature and does not say that it did: only the door knows whether it takes the
    statement, and GET /ui/servers gives the door's own word beside the hub's (mode_door). Called with LOCK held."""
    host, statement, signature = body["host"], body["statement"], body["signature"]
    said = door_mode_form(statement)        # read() checked the form: this is the same statement
    if said["fleet"] != fleet_id():
        raise Refusal(409, "the statement is not of this fleet: sign it with this fleet's id, which the vault's "
                           "reading gives")
    if said["at"] > now() + DOOR_MODE_AHEAD:
        raise Refusal(409, "the statement's time is in the future by the hub's clock, and the door takes none from "
                           "the future: check this Mac's clock, and sign it again")
    held = door_modes_held().get(host)
    if held and (held["statement"], held["signature"]) == (statement, signature):
        return {"host": host, "mode": said["mode"], "at": said["at"], "changed": False}
    # An Auto is taken for every server's name: it opens nothing, and the door may keep a Full access that the hub
    # no longer carries (a restore of the hub), which would come back with no card when an agent holds the server.
    if said["mode"] == "full" and host not in door_mode_servers(TEAM):
        raise Refusal(409, f"no agent holds {host} at Fix through the door, so it has no mode to set: Full access is "
                           f"for a server that an agent manages")
    # the statements of this row that still read as this server's, the newest first: a row that held anything else
    # (an older shape, something written by hand) loses only that
    rows = [(form["at"], item) for item in door_mode_rows(host)
            for form in [door_mode_form(item.get("statement"))] if form and form["host"] == host]
    rows = [item for _, item in sorted(rows, key=lambda pair: -pair[0])]
    if not rows and not held and \
            q1("SELECT COUNT(*) n FROM kv WHERE k LIKE 'door_mode:%'")["n"] >= DOOR_MODE_HOSTS:
        raise Refusal(409, f"the hub carries the modes of {DOOR_MODE_HOSTS} servers already, and takes no other name")
    if held and said["at"] <= held["at"]:
        e = Refusal(409, f"the hub carries a mode of {host} that is as new as this statement or newer, and the door "
                         f"takes only a newer one: sign it again with a later time")
        e.extra = {"at": held["at"]}
        raise e
    # the newest ones of this row, this one first: the hub cannot tell a signed statement from one that the door
    # will refuse, so one statement must not be the only one that the door gets
    rows = [{"statement": statement, "signature": signature, "received": now()}] + rows
    with transaction():     # the newer mode and the close of an open Set back to Auto card of it, or neither
        kv_set_rows(f"door_mode:{host}", json.dumps(rows[:DOOR_MODES_KEPT], sort_keys=True))
        closed = door_auto_close_rows(host, said["mode"], now())
    log("owner", f"signed mode of {host} carried to the door: {said['mode']} (the door checks the signature)")
    door_auto_told(host, said["mode"], closed)
    return {"host": host, "mode": said["mode"], "at": said["at"], "changed": True}


# The door's stage B, piece H-S (plan of 21 December 2026, section 1a): the record of a key that the owner's Mac wrote
# into a cluster's store. The forms are the Mac's own (StoreForm, app/Sources/FleetCore/StoreKeys.swift) and the door's.
STORE_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STORE_SECRET = re.compile(r"bws://" + STORE_UUID.pattern)       # a reference of the fleet's list, in lower case
STORE_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?![.]{1,2}$)[A-Za-z0-9._-]{1,100}")
STORE_PATH = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.(?:yaml|yml|json)")
STORE_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")       # a store's name and a namespace
STORE_SECRET_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?-[a-z0-9]{6}")     # the stem, a dash, 6 characters
STORE_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
STORE_KINDS = ("ClusterSecretStore", "SecretStore")
STORE_PROVIDER = "bitwardensecretsmanager"
STORE_REGIONS = ("us", "eu")
STORE_STATEMENT_MAX = 4096      # characters of a store-key statement, one line
STORE_SIGNATURE_MAX = 256       # characters of its signature: padded standard base64 of a DER signature
STORE_KEYS_TARGET = 100         # made records of one agent's GitOps repository, at most: the door reads no more
STORE_KEY_STEPS = {"open": {"open_id"}, "none": {"open_id"}, "made": {"secret", "remote", "statement", "signature"},
                   "updated": {"statement", "signature"}}
STORE_KEY_PLACE = ("repo", "store_kind", "store", "namespace", "name")      # where the key is, of a row and a statement
STORE_KEY_RECORD = ("repo", "store_kind", "store", "remote", "namespace", "name", "agent", "need", "statement",
                    "signature")        # one record of GET /ui/door store_keys, as StoreKeyRecord of the Mac reads it


def store_place_form(got):
    """Whether repo, store_kind, store, namespace and name of a dict are in their forms."""
    return all(isinstance(got.get(k), str) for k in STORE_KEY_PLACE) and \
        bool(STORE_REPO.fullmatch(got["repo"])) and got["store_kind"] in STORE_KINDS and \
        bool(STORE_LABEL.fullmatch(got["store"])) and bool(STORE_LABEL.fullmatch(got["namespace"])) and \
        bool(STORE_SECRET_NAME.fullmatch(got["name"]))


def store_signature_form(signature):
    """Whether this is a signature in its form: padded standard base64, as the Mac's StoreForm.signature takes it."""
    if not isinstance(signature, str) or not 0 < len(signature) <= STORE_SIGNATURE_MAX or \
            not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", signature):
        return False
    try:
        return base64.b64encode(base64.b64decode(signature, validate=True)).decode() == signature
    except ValueError:
        return False


def store_key_form(statement):
    """A store-key statement as a dict, or None: {v: 1, kind: "store-key", fleet, need, agent, repo, store_kind,
    store, namespace, name, remote, at} in its canonical form (OwnerStatement.storeKey of the Mac), one line of at
    most STORE_STATEMENT_MAX characters, each field in its form. The form and nothing more: the hub holds no owner
    key and checks no signature, as for a door mode (door_mode_form); the Mac's door round and the door do."""
    if not isinstance(statement, str) or not 0 < len(statement) <= STORE_STATEMENT_MAX or \
            "\n" in statement or "\r" in statement:
        return None
    try:
        said = json.loads(statement)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(said, dict) or \
            set(said) != {"v", "kind", "fleet", "need", "agent", "remote", "at"} | set(STORE_KEY_PLACE) or \
            json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != statement:
        return None
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != "store-key" or \
            not isinstance(said["fleet"], str) or type(said["need"]) is not int or not 0 < said["need"] < 2 ** 63 or \
            not isinstance(said["agent"], str) or not STORE_AGENT.fullmatch(said["agent"]) or \
            not isinstance(said["remote"], str) or not STORE_UUID.fullmatch(said["remote"]) or \
            type(said["at"]) is not int or not store_place_form(said):
        return None
    return said


def store_key_part(item):
    """What a store-key row takes from a Needs-you item, or None: {agent, repo, store_kind, store, namespace, name}
    of a request for an API key (need_secret) whose store part is whole, each of its ten fields in its form
    (StoreKeyTarget of the Mac), and that an agent raised. store_spec writes that part."""
    spec = need_secret(item) if item is not None else None
    store = spec.get("store") if spec else None
    # (a request for a new value, failed, has the part of the first one: its Save updates that one's row)
    if not isinstance(store, dict) or spec.get("kind") != "api_key" or spec.get("failed") or \
            not isinstance(item["by"], str) or not STORE_AGENT.fullmatch(item["by"]):
        return None
    if not store_place_form(store) or not isinstance(store.get("path"), str) or len(store["path"]) > 200 or \
            ".." in store["path"] or not STORE_PATH.fullmatch(store["path"]) or \
            not store_project_form(store):
        return None
    return dict({k: store[k] for k in STORE_KEY_PLACE}, repo=store_repo(store["repo"]), agent=item["by"])


def store_repo(repo):
    """A repository in the spelling of the door's GitOps targets (door.gitops), which the door and the Mac compare
    letter by letter, while GitHub reads Acme/gitops and acme/gitops as one. One with no target stays as it is."""
    return next((r for r in (team_read().get("door") or {}).get("gitops") or {} if r.lower() == repo.lower()), repo)


def store_refusal(code, words):
    """A 409 of POST /ui/door/store-key: its sentence, and store_key, the fixed word that the Mac reads."""
    e = Refusal(409, words)
    e.extra = {"store_key": code}
    return e


def store_key_fits(row, said, remote):
    """Refuse a statement that is not of this row: this fleet, the row's item, its agent and its place in the store
    (not_this_key), the item `remote` of the store, and a time that is not from the future (future)."""
    if said["fleet"] != fleet_id() or said["need"] != row["need"] or said["agent"] != row["agent"] or \
            any(said[k] != row[k] for k in STORE_KEY_PLACE) or said["remote"] != remote:
        raise store_refusal("not_this_key", "the statement is not of this key: it names this fleet, the request's "
                                            "item and its agent, and the request's own repository, store, namespace, "
                                            "name and the store's item")
    if said["at"] > now() + DOOR_MODE_AHEAD:
        raise store_refusal("future", "the statement's time is in the future by the hub's clock: check this Mac's "
                                      "clock, and sign it again")


def store_key_step(body):
    """POST /ui/door/store-key (the door's stage B, piece H-S): one step of the owner's Save of a key for a cluster's
    store, on the row of its Needs-you item in store_keys. The Mac writes the store first and the hub last, so:
    open: the row in `creating` with the command's open_id, once (first); a second command learns that one is at work
        (creating), or what was made (made, with secret and remote). Each answer has the project that the card names
        now, which stays while there is a row: the Mac makes the store's item in no other one.
    none: the command takes back its own open, and nothing else; it is never refused for the row's state.
    made: the owner's signed record of a row in `creating`: the key's reference, the store's item and the statement.
    updated: a later Save of a made row; with a statement, a newer one of the same item.
    The hub checks forms (store_key_form) and holds no owner key: it does not check the signature and does not say
    that it did. Called with LOCK held."""
    need, step = body["need"], body["step"]
    row = q1("SELECT * FROM store_keys WHERE need=?", (need,))
    made = {"need": need, "state": "made", "secret": row["secret"], "remote": row["remote"]} \
        if row and row["state"] == "made" else None
    if step == "none":
        with transaction():
            gone = DB.execute("DELETE FROM store_keys WHERE need=? AND state='creating' AND open_id=?",
                              (need, body["open_id"])).rowcount
            card = DB.execute("SELECT * FROM needs WHERE id=?", (need,)).fetchone() if gone else None
            asks = need_secret(card) if card else None      # no card: its task ended while this Save was at work
            if asks and asks.get("store_project"):      # a writer key that came while this Save was at work
                store_cards_follow(store_reads(asks))
        return {"need": need, "deleted": gone > 0}
    item = q1("SELECT * FROM needs WHERE id=?", (need,)) if row is None or step == "open" else None
    part = store_key_part(item) if row is None else None
    if row is None and (part is None or step == "updated"):
        raise store_refusal("no_request", "this Needs-you item has no record of a key in a store" if part else
                            "this Needs-you item is no request for a key with a store")
    if step == "open":
        project = need_secret(item)["store"]["project"] if item else None       # None: the request is gone
        if made:
            return dict(made, project=project)
        if row:
            return {"need": need, "state": "first" if row["open_id"] == body["open_id"] else "creating",
                    "project": project}
        keys = item.keys()
        if item["answered"] is not None or ("replaced_by" in keys and item["replaced_by"] is not None):
            raise store_refusal("closed", "this request is closed and has no key in a store: a new request takes a "
                                          "new key")
        # the Mac writes the store before the list, and the list takes no second key of one variable name (save_secret)
        spec = need_secret(item)
        env = spec.get("env")
        if key_named(TEAM, env) or q1("SELECT 1 FROM store_keys k JOIN needs n ON n.id=k.need WHERE k.state='creating' "
                                      "AND n.answer IS NULL AND json_extract(n.secret, '$.env')=?", (env,)):
            raise store_refusal("taken", f"the fleet's list has an API key named {env} already, or another Save of "
                                         f"that name is at work: this key needs a request with another name")
        # the row's own copy of what the request alone says (store_key_target): the request can go before the Save ends
        target = {k: spec["store"][k] for k in ("path",) + STORE_PROJECT}
        if spec.get("makes"):
            target["makes"] = spec["makes"]
        with transaction():
            DB.execute("INSERT INTO store_keys(need,agent,repo,store_kind,store,namespace,name,state,open_id,opened,"
                       "target) VALUES(?,?,?,?,?,?,?,'creating',?,?,?)",
                       (need, part["agent"], *(part[k] for k in STORE_KEY_PLACE), body["open_id"], now(),
                        json.dumps(target)))
        return {"need": need, "state": "first", "project": project}
    if row is None or (step == "updated" and not made):
        raise store_refusal("not_open", "this key has no record yet: the step made comes first" if step == "updated"
                            else "no Save of this key is open: the step open comes first")
    said = store_key_form(body["statement"]) if body.get("statement") is not None else None
    if step == "made":
        secret, remote = body["secret"], body["remote"]
        if made:
            if (secret, remote) != (row["secret"], row["remote"]):
                raise store_refusal("other_item", "this key has a record already, of another item of the store or "
                                                  "another reference")
            if (body["statement"], body["signature"]) == (row["statement"], row["signature"]):
                return made
            raise store_refusal("not_open", "this key has its record already: a newer statement of it goes with the "
                                            "step updated")
        store_key_fits(row, said, remote)
        if (logins().get(secret) or {}).get("kind") != "api_key":
            raise store_refusal("no_secret", "the reference is no API key of the fleet's list: the vault step comes "
                                             "before this one")
        if q1("SELECT 1 FROM store_keys WHERE state='made' AND need<>? AND secret=?", (need, secret)):
            raise store_refusal("taken", "another key's record has this reference of the list, and a new value would "
                                         "reach the store's item of only one of them")
        if q1("SELECT need FROM store_keys WHERE state='made' AND need<>? AND "
              "(remote=? OR (lower(repo)=lower(?) AND namespace=? AND name=?))",
              (need, remote, row["repo"], row["namespace"], row["name"])):
            raise store_refusal("taken", "another key's record holds this item of the store, or this name in this "
                                         "namespace of the repository")
        if q1("SELECT COUNT(*) n FROM store_keys WHERE state='made' AND agent=? AND lower(repo)=lower(?)",
              (row["agent"], row["repo"]))["n"] >= STORE_KEYS_TARGET:
            raise store_refusal("full", f"{row['agent']} has {STORE_KEYS_TARGET} keys in the stores of {row['repo']} "
                                        f"already, and the door reads no more for one repository of an agent")
        with transaction():
            DB.execute("UPDATE store_keys SET state='made', secret=?, remote=?, statement=?, signature=?, made=?, "
                       "updated=? WHERE need=? AND state='creating'",
                       (secret, remote, body["statement"], body["signature"], now(), now(), need))
        log("owner", f"store key of N-{need} recorded: {row['namespace']}/{row['name']} of {row['repo']} for "
                     f"{row['agent']} (the door checks the signature)")
        return {"need": need, "state": "made", "secret": secret, "remote": remote}
    # updated, on a made row
    if said is None:
        with transaction():
            DB.execute("UPDATE store_keys SET updated=? WHERE need=?", (now(), need))
        return dict(made, changed=False)
    if said["remote"] != row["remote"]:
        raise store_refusal("other_item", "the statement is of another item of the store than this key's record")
    store_key_fits(row, said, row["remote"])
    if (body["statement"], body["signature"]) == (row["statement"], row["signature"]):
        return dict(made, changed=False)
    kept = store_key_form(row["statement"])
    if kept and said["at"] <= kept["at"]:
        e = store_refusal("not_newer", "the hub keeps a statement of this key that is as new as this one or newer: "
                                       "sign it again with a later time")
        e.extra["at"] = kept["at"]
        raise e
    with transaction():
        DB.execute("UPDATE store_keys SET statement=?, signature=?, updated=? WHERE need=?",
                   (body["statement"], body["signature"], now(), need))
    return dict(made, changed=True)


def store_open_gone(body, stored):
    """Refuse the repeat of an open whose row its own none took back: its receipt still says first, and there is no
    row for the step made (not_open). A repeat of any other open gets its receipt's answer, as every command does.
    `still` of command_run, so a none lands before this check or after the repeat's answer, and never between."""
    if body["step"] == "open" and stored.get("state") == "first" and not q1(
            "SELECT 1 FROM store_keys WHERE need=? AND open_id=?", (body["need"], body["open_id"])):
        raise store_refusal("not_open", "this open was taken back: a new Save takes a new request_id and a new open_id")


def settle_store_keys():
    """At the start, after the hub took in team.json: the store_keys rows of each name that no agent of the team has
    go (B-520). A hub of before the table knows no store_keys, so an agent that it renamed or deleted leaves its row,
    which holds the place in the store (taken); and a hand edit of team.json between two starts never reaches
    forget_removed_agents. As settle_action_yes, a file with no agents forgets nothing, and a fault stops no start."""
    try:
        team = agents()
        if not isinstance(team, dict) or not team:
            return
        with transaction():
            names = sorted({r["agent"] for r in DB.execute("SELECT DISTINCT agent FROM store_keys").fetchall()}
                           - set(team))
            for name in names:
                DB.execute("DELETE FROM store_keys WHERE agent=?", (name,))
            if names:
                log_row("hub", f"forgot the store key records of agents that team.json no longer has: "
                               f"{', '.join(names)}")
    except Exception:
        print_fault()


def store_key_records(gitops, holders):
    """GET /ui/door store_keys: the made rows as records of STORE_KEY_RECORD, the newest statement first (then by
    item), so that the order is fixed. Only a row whose agent holds
    the row's repository, in any letter case, as a GitOps target of the door now (door.gitops, door_holders), and whose
    statement still reads as that row's: after a rename the statement names the old agent, and the record is out until
    the Mac signs one for the new name (the step updated). A record keeps the spelling that was signed. Called with
    LOCK held."""
    held = {(repo.lower(), name) for repo, target in gitops.items() for name in target.get("agents", ())}
    found = []
    for row in read_rows("SELECT * FROM store_keys WHERE state='made' ORDER BY need"):
        said = store_key_form(row["statement"])
        if row["agent"] in holders and (row["repo"].lower(), row["agent"]) in held and \
                said and said["agent"] == row["agent"] and said["need"] == row["need"] and \
                said["remote"] == row["remote"] and all(said[k] == row[k] for k in STORE_KEY_PLACE):
            found.append((-said["at"], row["need"], {k: row[k] for k in STORE_KEY_RECORD}))
    return [record for _, _, record in sorted(found, key=lambda one: one[:2])]


# The door's stage B, the request side (B-525): request_secret with a store. The agent names the store's manifest in
# its GitOps repository, the door says which Bitwarden project that store reads (POST /store), and the owner's Mac
# makes or takes the key and writes it there. The hub never holds a value: of a key pair that the Mac makes it gets the
# public half, with the answer.
STORE_DRAWS = "store_keys"          # APP_DRAWS: an app of before would draw such a request as the form of a plain key
STORE_RENEWS = "store_key_renewals"     # APP_DRAWS: an app that says STORE_DRAWS alone refuses the card of a new value
STORE_STEM = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")
STORE_NAME_MARKS = "abcdefghijklmnopqrstuvwxyz0123456789"
STORE_MAKES = ("rsa-2048",)         # what the Mac can make in place of a typed value
STORE_ASKED = ("repo", "path", "store_kind", "store", "namespace")          # what the door is asked about, with agent
STORE_PROJECT = ("provider", "region", "organization", "project")           # and what it answers
STORE_RECORD = ("need", "remote", "statement", "signature")                 # of a made key, beside its place
STORE_DOOR_WORDS = {
    "no_target": "the door has no GitOps target of that repository for you: ask your requester. A new target reaches "
                 "the door in a few minutes",
    "no_file": "the repository has no such file at the head of the target's branch",
    "not_one": "the file does not hold exactly one store of that kind and name",
    "rendered": "Helm or Kustomize renders that file, so its text is not what the cluster has",
    "other_provider": "that store does not read from Bitwarden Secrets Manager",
    "not_own_address": "that store uses an address that is not Bitwarden's own",
    "no_namespace": "that store does not serve that namespace"}
# DER of an RSA-2048 SubjectPublicKeyInfo: all before the modulus, and the exponent 65537 after it
STORE_RSA_HEAD = bytes.fromhex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100")
STORE_RSA_TAIL = bytes.fromhex("0203010001")


def store_public_half(text):
    """The public half of a key pair that the Mac made, as its PEM with no last line end, or None for any other text:
    one SubjectPublicKeyInfo of RSA with 2048 bits and the exponent 65537, in lines of 64. A private key is none."""
    if not isinstance(text, str) or len(text) > 600:
        return None
    text = text[:-1] if text.endswith("\n") else text
    lines = text.split("\n")
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        return None
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        return None
    whole = base64.b64encode(der).decode()
    if [whole[i:i + 64] for i in range(0, len(whole), 64)] != lines[1:-1]:
        return None
    modulus = der[len(STORE_RSA_HEAD):-len(STORE_RSA_TAIL)]
    if not der.startswith(STORE_RSA_HEAD) or not der.endswith(STORE_RSA_TAIL) or len(modulus) != 256 or \
            modulus[0] < 0x80 or not modulus[-1] & 1:
        return None
    return text


def store_cards_drawn():
    """Refuse a store request while the Mac app draws no card for it."""
    if not app_said(DRAWS_COMPUTER, STORE_DRAWS):
        raise ToolError("The owner's Founderizer app has no card for a key of a cluster's store yet, so nothing was "
                        "asked. Leave store out, or go on without the key.")


def store_request_ahead(agent, a):
    """The store of a request_secret, read before LOCK: None when the call names none, else {asked: what the agent
    named, target: the store's place and its project as the door says it}. Never under LOCK: it asks the door."""
    given = a.get("store")
    if given is None:
        return None
    if role_of(agent) not in ("worker", "lead"):
        raise ToolError("store is asked for by the agent that holds the GitOps repository through the door: give it "
                        "the work, and it asks.")
    if str(a.get("kind") or "api_key").strip() != "api_key" or any(
            a.get(k) not in (None, "") for k in ("failed", "door", "account")):
        raise ToolError("store goes with a new API key only: leave failed, door, account and kind out. A new value of "
                        "a key that is in a store takes failed alone.")
    if not isinstance(given, dict):
        raise ToolError("store is an object: {repo, path, store_kind, store, namespace, name}.")
    extra = sorted(set(given) - set(STORE_ASKED) - {"name", "makes", "writer"})
    if extra:
        raise ToolError("store has only repo, path, store_kind, store, namespace, name, makes and writer.")
    asked = {k: given.get(k) for k in STORE_ASKED}
    for k, form in (("repo", STORE_REPO), ("path", STORE_PATH), ("store", STORE_LABEL), ("namespace", STORE_LABEL)):
        if not isinstance(asked[k], str) or not form.fullmatch(asked[k]) or \
                (k == "path" and (len(asked[k]) > 200 or ".." in asked[k])):
            raise ToolError(f"store.{k} is " + {
                "repo": "the GitOps repository, owner/name.",
                "path": "the file of the store's manifest in the repository, .yaml, .yml or .json, at most 200 "
                        "characters.",
                "store": "the store's name in the cluster.",
                "namespace": "the namespace that gets the Secret."}[k])
    if asked["store_kind"] not in STORE_KINDS:
        raise ToolError("store.store_kind is ClusterSecretStore or SecretStore.")
    asked["repo"] = store_repo(asked["repo"])       # as the row and the owner's signed statement have it
    writer = given.get("writer")
    if writer not in (None, False, True) or not isinstance(writer, (bool, type(None))):
        raise ToolError("store.writer is true for the store's writer key, else left out.")
    makes = given.get("makes")
    if writer:
        if given.get("name") is not None or makes is not None or a.get("note") not in (None, ""):
            raise ToolError("The store's writer key stays on the owner's Mac: leave store.name, store.makes and note "
                            "out.")
        asked["writer"] = True
    else:
        if not isinstance(given.get("name"), str) or not STORE_STEM.fullmatch(given["name"]):
            raise ToolError("store.name is the start of the Secret's name: a-z, 0-9 and -, at most 40 characters. The "
                            "hub adds a dash and 6 characters.")
        if makes is not None and makes not in STORE_MAKES:
            raise ToolError(f"store.makes is {' or '.join(STORE_MAKES)}, or left out for a key that the owner types.")
        asked["name"] = given["name"]
        if makes:
            asked["makes"] = makes
    with LOCK:
        store_cards_drawn()
    conf = door_conf()
    if conf is None:
        raise ToolError("This fleet has no door, and only the door reads a cluster's store: leave store out.")
    status, answer = door_call(conf, "POST", "/store", conf["token"],
                               dict({k: asked[k] for k in STORE_ASKED}, agent=agent))
    word = answer.get("error") if status == 422 and isinstance(answer, dict) else None
    if isinstance(word, str) and word in STORE_DOOR_WORDS:
        raise ToolError(f"The door refused the store: {STORE_DOOR_WORDS[word]}.")
    if status != 200 or not isinstance(answer, dict) or not store_project_form(answer):
        raise ToolError("The door did not say what that store is, so nothing was asked. Try again in a few minutes.")
    return {"asked": asked, "target": dict({k: asked[k] for k in STORE_ASKED},
                                           **{k: answer[k] for k in STORE_PROJECT})}


def store_project_form(got):
    """Whether provider, region, organization and project of a dict are in their forms."""
    return got.get("provider") == STORE_PROVIDER and got.get("region") in STORE_REGIONS and all(
        isinstance(got.get(k), str) and STORE_UUID.fullmatch(got[k]) for k in ("organization", "project"))


def store_write_project(target):
    """The project that this store's writer key writes, as the newest answered writer card says it, or None."""
    for r in read_rows("SELECT secret FROM needs WHERE kind='secret' AND answer IS NOT NULL AND "
                       "json_extract(secret, '$.writes') IS NOT NULL ORDER BY answered DESC, id DESC"):
        spec = json.loads(r["secret"])
        if spec.get("store_writer") == {k: target[k] for k in STORE_PROJECT}:
            return spec["writes"]
    return None


def store_spec(ahead):
    """The fields of a request's spec for its store. Under LOCK. store.project is the one that the Mac writes: the
    writer key's own, once a writer card was answered, and under it the Mac finds the writer key. Two fields stay the
    hub's own: store_project, the project that the store reads, as the door said it, and store_asked, what the agent
    named, which with store_reads tells one request from another (store_apart)."""
    asked, target = ahead["asked"], ahead["target"]
    if asked.get("writer"):
        return {"store_writer": {k: target[k] for k in STORE_PROJECT}, "store_asked": asked}
    taken = {r["name"] for r in read_rows("SELECT name FROM store_keys UNION SELECT json_extract(secret, "
                                          "'$.store.name') FROM needs WHERE kind='secret'")}
    while True:
        name = asked["name"] + "-" + "".join(secrets.choice(STORE_NAME_MARKS) for _ in range(6))
        if name not in taken:
            break
    return dict({"store": dict(target, name=name, project=store_write_project(target) or target["project"]),
                 "store_project": target["project"], "store_asked": asked},
                **({"makes": asked["makes"]} if asked.get("makes") else {}))


def store_reads(spec):
    """The store of a request as the door named it: provider, region, organization and the project that it reads."""
    part = spec.get("store_writer") or dict(spec["store"], project=spec.get("store_project"))
    return {k: part[k] for k in STORE_PROJECT}


def store_cards_follow(reads):
    """Inside the caller's transaction: each open first request for a key of the store that `reads` names takes the
    project that the store's writer key writes, as a request raised after the writer card's answer does. One with a
    Save at work keeps its project, where the Mac may have made the item; its none calls this again."""
    in_transaction("store_cards_follow")
    project = store_write_project(reads)
    for r in DB.execute("SELECT id, secret FROM needs WHERE +kind='secret' AND answer IS NULL AND "
                        "json_extract(secret, '$.store_project')=? AND id NOT IN (SELECT need FROM store_keys)",
                        (reads["project"],)).fetchall() if project else ():
        spec = json.loads(r["secret"])
        if not spec.get("failed") and store_reads(spec) == reads:
            DB.execute("UPDATE needs SET secret=? WHERE id=?",
                       (json.dumps(dict(spec, store=dict(spec["store"], project=project))), r["id"]))


def store_asked_words(spec):
    """What the agent does with its request: the Secret's name, and the writer key when no card of it was answered."""
    if spec.get("store_writer"):
        return "The key stays on the owner's Mac. "
    place = spec["store"]
    return (f"The Secret is {place['namespace']}/{place['name']}: name it so in your GitOps manifests. " +
            ("" if q1("SELECT 1 FROM needs WHERE kind='secret' AND json_extract(secret, '$.writes')=?",
                      (place["project"],)) else
             "No writer key of this store was given yet: ask for it too, with store.writer true. "))


def store_apart(r, spec, ahead):
    """Refuse a request whose variable name an open request has for another place: one answer never fits both. The
    place is what the agent named and the store as the door named it, whose manifest can change between two asks."""
    if spec.get("store_asked") != (ahead["asked"] if ahead else None) or \
            (ahead and store_reads(spec) != {k: ahead["target"][k] for k in STORE_PROJECT}):
        raise ToolError(f"N-{r['id']} already asks the owner for {spec.get('env')}, for another place: give this key "
                        f"another env, or wait for that answer.")


def store_key_target(row):
    """A made row as the Mac's second Save takes it: the ten fields of the request's store part and the four of the
    record, all from the row, whose request can be gone. None for a row of before its copy (target)."""
    if row["target"] is None:
        return None
    kept = dict(json.loads(row["target"]), **{k: row[k] for k in STORE_KEY_PLACE})
    return dict({k: kept[k] for k in STORE_ASKED + ("name",) + STORE_PROJECT}, **{k: row[k] for k in STORE_RECORD})


def store_key_targets():
    """{reference: store_key_target} of the keys of the list that are in a store: logins[ref].store of GET /ui/team."""
    found = {}
    for row in read_rows("SELECT * FROM store_keys WHERE state='made' ORDER BY need"):
        target = store_key_target(row)
        if target:
            found[row["secret"]] = target
    return found


def store_renewal(ref):
    """The spec fields of a request for a new value of a key (failed) that is in a store, or {} for any other key: the
    Mac replaces the store's item too, so an app that does not say both STORE_DRAWS (a card with a store) and
    STORE_RENEWS is asked for nothing."""
    rows = read_rows("SELECT * FROM store_keys WHERE state='made' AND secret=?", (ref.lower(),))
    if not rows:
        return {}
    if not (app_said(DRAWS_COMPUTER, STORE_DRAWS) and app_said(DRAWS_COMPUTER, STORE_RENEWS)):
        raise ToolError("This key is also in a cluster's store, and the owner's Founderizer app has no card for a new "
                        "value of such a key yet, so nothing was asked: ask for a new key with store and another env.")
    if len(rows) > 1:       # (the step made takes no second one)
        raise ToolError("This key has two records in the clusters' stores, and a new value would reach only one of "
                        "them: ask for a new key with store and another env.")
    row = rows[0]
    target = store_key_target(row)
    if not target:
        raise ToolError("This key is also in a cluster's store, and its record does not say where: ask for a new key "
                        "with store and another env.")
    makes = json.loads(row["target"]).get("makes")
    return dict({"store": target}, **({"makes": makes} if makes else {}))


def store_answer_fits(need, spec, body):
    """Refuse an answer that does not fit a request with a store part or a writer part, or that brings their fields to
    another request. A login answers a store request only when the record of that Save is made (for a new value: was
    updated after the request), so a key that an app of before saved plainly never does."""
    ref = body["login"]
    if (body.get("store_writer") is not None) != bool(spec.get("store_writer")) and \
            (ref is not None or body.get("store_writer") is not None):
        raise store_refusal("not_this_key", "this answer is not of the kind that the request asks for")
    if ref is None:
        return
    if bool(spec.get("makes")) != (body.get("public_key") is not None):
        raise store_refusal("not_this_key", "the public half goes with a key pair that the Mac makes, and only with it")
    if spec.get("store"):
        row = read_row("SELECT * FROM store_keys WHERE need=? AND state='made'",
                       (spec["store"].get("need") or need["id"],))
        if not row or row["secret"] != ref.lower() or (spec.get("failed") and row["updated"] < need["raised"]):
            raise store_refusal("not_open", "the store does not have this key yet: the record of its Save comes first")


def store_public_words(spec):
    """The public half of a made key, for the agent that asked: in its events only, never on the owner's card."""
    return f" Its public half:\n{spec['public_key']}" if spec.get("public_key") else ""


def door_auto_close_rows(host, mode, t0, but=None):
    """Inside the caller's transaction, the one that keeps a newer signed mode of `host` (a door card's Full access,
    POST /ui/door/mode, or the Auto of a card "Set <server> back to Auto?"): every other open card "Set <host> back to
    Auto?" asks about a mode that is no longer the newest, so the hub closes it with its line, as it closes a sign-in
    card that is no longer true (need_sign_in_closes). A later press of such a card's Set back to Auto would take away
    the Full access that the owner just gave, and its Keep Full access would keep a mode that is gone. The two writes
    commit together: no stop between them leaves such a card open. `but`: the card that this answer itself closes.
    Returns the ids that it closed, for door_auto_told after the commit."""
    in_transaction("door_auto_close_rows")
    words = f"Closed by the hub: the owner set {host} to {DOOR_MODE_NAMES[mode]} after this card."
    return [r["id"] for r in read_rows("SELECT * FROM needs WHERE door_auto=? AND answer IS NULL AND id IS NOT ? "
                                       "ORDER BY id", (host, but))
            if need_give_close_rows(r, words, t0)[0]]


def door_auto_told(host, mode, closed):
    """After the commit of door_auto_close_rows: the manager hears which cards the hub closed."""
    if closed and manager_name():
        emit(manager_name(), "say", f"[hub] The hub closed {', '.join(f'N-{i}' for i in closed)} (\"" +
             DOOR_AUTO_TITLE.format(host=host) + f"\") on the owner's Needs you: the owner set {host} to "
             f"{DOOR_MODE_NAMES[mode]} after it was raised. Raise it again only when the work that needs Full access "
             f"there is done.", extra=LATER_SAY)


def door_modes_word():
    """{host: {mode, at}} that the hub keeps of the door's own word, or None when it keeps none that reads."""
    try:
        kept = json.loads(kv_get("door_modes_said") or "null")
    except (ValueError, RecursionError):
        return None
    modes = kept.get("modes") if isinstance(kept, dict) else None
    return modes if isinstance(modes, dict) else None


def door_modes_said(answer, t0):
    """What the door says that it keeps as each host's mode, out of its answer to the record read (door.modes_said):
    kept as door_modes_said when it changed, {at, modes: {host: {mode, at[, why]}}}. It is the door's word for the
    owner's page and nothing reads it back: a statement that the door did not take shows there as not taken, and
    `why`, one word of DOOR_MODE_WHY from a door of release 2026.12 or later, says why the door does not honour it."""
    given = answer.get("modes")
    if not isinstance(given, dict):         # a door of an older release says nothing
        return
    modes = {host: dict({"mode": m["mode"], "at": m.get("at") if type(m.get("at")) is int else None},
                        **({"why": m["why"]} if isinstance(m.get("why"), str) and m["why"] in DOOR_MODE_WHY
                           else {}))
             for host, m in sorted(given.items())[:500]
             if isinstance(host, str) and SERVER_HOST.fullmatch(host) and isinstance(m, dict)
             and m.get("mode") in DOOR_MODES}
    old = door_modes_word()
    if old is None or old != modes:
        kv_set("door_modes_said", json.dumps({"at": round(t0), "modes": modes}, sort_keys=True))
        if old is not None:
            door_mode_news(old, modes, t0)
    door_modes_untaken(modes, t0)


def door_mode_news(old, modes, t0):
    """The door's word about a server changed to Full access: one message into the open task of the door card that
    the owner answered with the signed Full access that stands now (incident intake, part 3). On 13 November 2026 the
    door took the owner's Full access 80 seconds after his press, and nothing told the agent: it had been refused
    three times in that minute, and its work waited for a second card all night. The door asks the hub before it
    refuses now (Door.yes_read), so the agent's call has often run when this comes: the words say what to do only
    for a call that the door refused. One time for one statement: a read in which the door names no server, and the
    next one that names it again, are no news. Each other open task whose root script the door refused there hears it
    too (door_full_waiting), and not only the task of the card that the owner answered."""
    held = door_modes_held()
    for host, word in sorted(modes.items()):
        if word["mode"] != "full" or (old.get(host) or {}).get("mode") == "full" or host not in held:
            continue
        key, signed = f"door_news:{host}", str(held[host]["at"])
        if kv_get(key) == signed:
            continue
        kv_set(key, signed)
        told, tasks = set(), []
        for need in q("SELECT approval, door_task_id FROM needs WHERE door_host=? AND door_task_id IS NOT NULL AND "
                      "approval IS NOT NULL AND answered > ? ORDER BY id DESC", (host, t0 - DOOR_APPROVAL_DAYS * 86400)):
            task = q1("SELECT id, owner, state FROM tasks WHERE id=?", (need["door_task_id"],))
            try:            # only the card of this very statement: an older Full access of the server is no news
                signed = json.loads(need["approval"])["statement"] == held[host]["statement"]
            except (ValueError, TypeError, KeyError, RecursionError):
                signed = False
            if signed and approval_kind(need["approval"]) == "door-mode" and task and task["state"] not in TERMINAL:
                tasks.append(task)
        for task in tasks + door_full_waiting(host, t0):
            if task["id"] in told:
                continue
            told.add(task["id"])
            emit(task["owner"], "say", f"[hub] The door has the owner's Full access on {host} now: a root script "
                                       f"with no box runs there with no card. If the door refused your call, send "
                                       f"it again; a call that ran needs nothing more.", task=task["id"])


def door_full_waiting(host, t0):
    """The open tasks whose newest root script with no box (a host's run) on `host` the door refused in the last
    DOOR_APPROVAL_DAYS for want of the owner's word alone, by the task that its caller named on the line of its refusal
    (door_record.task): Full access lets each of their calls through. On 20 November 2026 the Full access of one card
    covered the fixes of a second task on that server, and the hub told only the card's task: the second one waited
    on reminders, asked its manager three times and ended as failed, while nothing had failed. Only a task of the
    caller itself, which holds the server at Fix, because the door honours Full access for no other (door.full_access);
    only a refusal that begins with the door's words for a missing word of the owner (door_targets.NO_BOX), and so no
    refusal of a window, which Full access does not lift; no call that the owner answered No on a card of that task,
    or in words of his own, whenever the task tried it again (RULES.md rule 5); and no call whose Run it once came
    after its refusal, which goes to the task with the card's answer. A Run it once from before the refusal was used,
    as the door asks the hub before it refuses, and one of another task with the same script is that task's own."""
    import door_targets
    holders, newest = set(door_mode_servers(TEAM).get(host) or []), {}
    for line in q("SELECT caller, task, kind, call, why, ts FROM door_record WHERE target=? AND action='run' AND "
                  "task IS NOT NULL AND ts >= ? ORDER BY n", (host, t0 - DOOR_APPROVAL_DAYS * 86400)):
        newest[(line["caller"], line["task"])] = line       # a later line: its call ran, or it sent another one
    found = []
    for (caller, code), line in newest.items():
        if line["kind"] != "refused" or caller not in holders or not DOOR_TASK.fullmatch(code) or \
                not str(line["why"] or "").startswith(f"run {door_targets.NO_BOX}"):
            continue
        task = q1("SELECT id, owner, state FROM tasks WHERE id=?", (int(code[2:]),))
        if not task or task["owner"] != caller or task["state"] in TERMINAL:
            continue
        if line["call"] and any(approval_kind(n["approval"]) not in ("door-mode", "door-call") or
                                n["answered"] >= line["ts"] and approval_kind(n["approval"]) == "door-call" for n in q(
                "SELECT approval, answered FROM needs WHERE door_call=? AND (door_task_id IS NULL OR door_task_id=?) "
                "AND answered IS NOT NULL", (line["call"], task["id"]))):
            continue
        found.append(task)
    return sorted(found, key=lambda t: t["id"])

DOOR_UNTAKEN_FRESH = 3600       # seconds after its arrival in which a statement that the door did not take is news with
                                # no run that waits for it; while one waits for Full access, it is news at any age
DOOR_MODE_NAMES = {"full": "Full access", "auto": "Auto"}      # the modes as the owner reads them


def door_untaken_line(mode, host, waiting=(), why=None):
    """door_modes_untaken's line to the manager of the owner's `mode` on `host` that is not in effect at the door: the
    first tell and the line said again (told_line). Each asks for a step, and never for a card that only tells, which
    rules/manager.md refuses ("Needs-you is not a notification center"). Full access is the owner's to give again, on
    the door's card of a run that waits for it: the line names the card's fixed title and its fields, so that its
    first raise passes the card's checks, and the tasks whose run waits (`waiting`, door_full_waiting); that card holds
    the count. Auto, which the door does not keep while it lets a root script run with no yes, the manager puts in
    effect itself: a hold at rule-only, which the door honours, kept until the owner signs Auto again (a newer
    statement ends the record; the count rests while the door says Auto under the hold). It fails closed. The owner
    signs Auto again on the card "Set <server> back to Auto?" (raise_needs_you door_auto, door_auto_given), which the
    line names with its field, and which holds the count while it is open. `why` is the door's own reason (its word's
    `why`, DOOR_MODE_WHY), which the line gives in place of "the door's own log says why"."""
    because = (f"The door says why: {DOOR_MODE_WHY[why]}. " if isinstance(why, str) and why in DOOR_MODE_WHY else
               "The door's own log says why. ")
    if mode == "full":
        tasks = [f"{shown_role(t['owner'])}'s task T-{t['id']}" for t in waiting]
        card = (f"raise the door's card for that run again, with the title \"{DOOR_CARD_TITLE.format(host=host)}\", "
                f"its door_call, door_host \"{host}\" and door_script, the script as the agent sent it, so that the "
                f"owner can press Full access on {host} once more.")
        return (f"[hub] The owner's Full access on {host} is not in effect at the door: it read the statements that "
                f"the hub carries two times, and it still says Auto for that server, so each root script with no box "
                f"there still needs the owner's yes. " + because
                + (f"The door refused a root script of {' and '.join(tasks)} there for want of that yes: {card}"
                   if tasks else f"When the door refuses a root script of a task there for want of that yes, {card}"))
    return (f"[hub] The owner's Auto on {host} is not in effect at the door: the door read the statements that the "
            f"hub carries two times and still says Full access, so a root script with no box still runs there with "
            f"no yes of the owner's. " + because + f"Hold {host} at rule-only with door_hold now, and say "
            f"in its why that the owner's Auto is not in effect: the door then lets only rule calls run there. Then "
            f"raise \"{DOOR_AUTO_TITLE.format(host=host)}\" again (door_auto \"{host}\"), so that the owner can sign "
            f"Auto once more on the Mac. Keep the hold until a newer Auto of the owner's is in effect.")


def door_modes_untaken(modes, t0):
    """A fresh signed mode of the owner that the hub carries and that is not in effect at the door, said to the
    manager, and said again while it lasts. The door takes a statement only when the owner's key signed it and its time
    fits, and it honours Full access only for a server at Fix with an agent that holds it at Fix; the hub checks the
    form of a statement and the signature of none. So the test is the door's own word after it read what the hub
    carries: its mode for the server is not the statement's. That word cannot say why. The first tell is for a server
    that an agent holds at Fix, and only at the second read that shows it: the first one can be the read of the very
    second in which the door fetched. The two reads need not be back to back: one between them that is no fault by the
    two readings below leaves the mark of the first (door_untaken_seen). It judges a statement of the last hour, and a
    Full access of any age while a run there waits for it (door_full_waiting): the door can lose a mode that it took
    long ago (until the fix of 4 December 2026 a start of the door could end each Full access; four servers lost
    theirs, each root script there asked the owner for a card again, and the hour hid it from the manager).

    Two readings are no fault, and change no record and no count. A server that the door does not name: it names none
    that its view leaves out (no reading of the tailnet's peers yet, or a hold at parts), so it said nothing of the
    mode. And Auto while the manager holds the server, or ended a hold that the owner's Mac has not yet taken out of
    the door's file (door_change_pending): the door says Auto for the hold alone, whatever the owner signed.

    Once told, the fault lasts, past DOOR_UNTAKEN_FRESH too, while that statement is the newest and the door's word
    for the server is not its mode, and the line comes again, quiet, on the count of the door's reads (told_again, the
    design of 28 November 2026, "told again", row 10): only the hub's own card that the line asks for holds the count,
    the door's card of a run on that server for Full access and the card "Set <server> back to Auto?" of that server
    for Auto (door_auto), as the line asks for no plain card, and a plain card that names the server can be about
    anything there. While no agent
    holds the server at Fix, the door honours no Full access there, and nothing counts; nor while no run there waits
    for Full access (door_full_waiting), as the line would ask for a step that cannot be taken: the count goes on when
    one waits again. The record stays through a hold too, so that its end is no new first tell. The door reads a new
    hold about each minute (door.peer_sweep), so while it still says Full access under one, the count goes on. A newer
    statement, or the door's word of the statement's mode with no hold, ends the record.
    The door's reads run outside LOCK (door_sweep), so this takes LOCK for the records."""
    fetched = DOOR.get("approvals_at") or 0.0
    fix = door_mode_servers(TEAM)
    writes, again = {}, []
    with LOCK:
        for host, held in sorted(door_modes_held().items()):
            seen, key, fault = f"door_untaken_seen:{host}", f"door_untaken:{host}", str(held["at"])
            says = (modes.get(host) or {}).get("mode")      # None: the door does not name the server
            told = kv_get(key)
            if told == fault and told_record(key) is None:
                # a record of before the lines said again holds the statement's time alone: its count starts at the
                # line that told it
                door_told_before(key, fault, t0, f"[hub] The owner's {DOOR_MODE_NAMES[held['mode']]} on {host} is "
                                                 f"not in effect at the door", t0, DOOR_TOLD_START)
            record = told_record(key)
            if told and (record is None or record["fault"] != fault):
                kv_set(key, None)       # the mark of an older statement: this newer one is news of its own
                record = None
            if says is None or says == "auto" and (door_hold_of(host) or door_change_pending(f"hold:{host}")):
                continue                # no word of its mode, or Auto for the manager's hold: no fault, no end of one
            if record is not None:
                if host not in fix:
                    continue            # no agent holds it at Fix now: the door honours no Full access there
                if says != held["mode"]:
                    waiting = door_full_waiting(host, t0) if held["mode"] == "full" else ()
                    if held["mode"] == "full" and not waiting:
                        continue        # no run waits for it there: no card of a run can be raised again
                    due = told_again(key, fault, t0, lambda since, host=host: told_acted(
                        [host], since, cards=False,
                        kind=("door_host" if held["mode"] == "full" else "door_auto", host)),
                        t0, writes, start=DOOR_TOLD_START, most=DOOR_TOLD_MOST)
                    if due:
                        again.append(told_line(due, host, door_untaken_line(held["mode"], host, waiting,
                                                                            (modes.get(host) or {}).get("why")), t0))
                    continue
                kv_set(key, None)       # in effect now: the fault ended, and the rules below clear the first read
            news = host in fix and held["received"] < fetched < t0 and says != held["mode"]
            waiting = door_full_waiting(host, t0) if news and held["mode"] == "full" else ()
            if not news or held["received"] < t0 - DOOR_UNTAKEN_FRESH and not waiting:
                if kv_get(seen):
                    kv_set(seen, "")
                continue                # one that the door has not read yet, one in effect, or an old one with no run
            if kv_get(seen) != fault:
                kv_set(seen, fault)     # the first read that shows it
                continue
            # the record, then its line, in one commit, loud, as before (door_full_waiting reads with q, before it)
            line = door_untaken_line(held["mode"], host, waiting, (modes.get(host) or {}).get("why"))
            with transaction():
                told_mark(key, fault, t0, t0, start=DOOR_TOLD_START)
                event_rows([(manager_name(), "say", None, line, None)], t0)
        told_say(writes, again, t0)


def door_policy_facts(team):
    """The owner's facts of the door's policy, from team.json alone: the door's holds of each server, each agent's
    servers and repositories with their levels, and the agents that may use each credential card of the door. GET
    /door/peer-policy gives them (door_peer_policy), and GET /ui/state marks them (owner_work)."""
    door = team.get("door") or {}
    members = team.get("agents") or {}
    return {"holds": door.get("holds") or {},
            "servers": {name: dict(a.get("servers") or {}) for name, a in members.items()},
            "repos": {name: a.get("repos") or {} for name, a in members.items()},
            "credentials": {name: c.get("agents") or [] for name, c in (door.get("credentials") or {}).items()}}


def door_renames(members):
    """{old name: name now} for each agent that the owner renamed (the server job of rename_agent) and whose old name
    names no agent now, also over several renames in a row, each after the one before. The door's file names such an
    agent by its old name until the owner's Mac writes the file again, and door.peer_access gives that entry the limits
    of the name now: a rename is no removal, so it ends none of the agent's access. A rename whose old name a later job
    gave an agent again (an agent added or renamed with that name after it) is over: an entry of that name is the
    later agent's, which may be gone, and never takes the limits of the agent that left the name."""
    rows = q("SELECT id, kind, agent, was FROM server_jobs WHERE kind IN ('rename', 'install') ORDER BY id")
    given = {r["agent"]: r["id"] for r in rows}         # the newest job that gave each name to an agent
    last = {r["was"]: r for r in rows if r["kind"] == "rename" and r["was"] is not None}
    renamed = {}
    for old, step in last.items():
        if old in members or given.get(old, -1) > step["id"]:
            continue
        name, since = step["agent"], step["id"]
        while name not in members:
            step = next((r for r in rows if r["kind"] == "rename" and r["was"] == name and r["id"] > since), None)
            if step is None:
                break
            name, since = step["agent"], step["id"]
        if name in members:
            renamed[old] = name
    return renamed


def door_peer_policy(src):
    """GET /door/peer-policy: the limits on access for the configured door (door_policy_facts), with each server grant
    that resource_grants records and team.json does not give any more as ended (null), and the agents' renames
    (door_renames). This route supplies no caller identity and no host key, and an agent's address here can only end a
    caller of root's file."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    policy = door_policy_facts(TEAM)
    servers = policy["servers"]
    # A recorded grant that is absent from the current configuration was revoked. Its absence
    # must not look like a business host whose grant the Door is seeing for the first time.
    for row in q("SELECT DISTINCT agent, resource FROM resource_grants WHERE resource LIKE 'server:%'"):
        if row["agent"] in servers:
            servers[row["agent"]].setdefault(row["resource"][7:], None)
    # each agent's OS user, which the door matches with the OS user that its operator box answers: an agent that
    # the owner renamed keeps the OS user of its first name, so fleet-<name> alone does not name it
    users = {name: a["user"] for name, a in (TEAM.get("agents") or {}).items()
             if isinstance(a, dict) and isinstance(a.get("user"), str)}
    # where each agent runs: the door ends the caller of an agent that runs elsewhere now, or beside another agent
    places = TEAM.get("addresses") or {}
    addresses = {name: places[a["machine"]] for name, a in (TEAM.get("agents") or {}).items()
                 if a.get("machine") in places}
    return dict(policy, renamed=door_renames(servers), users=users, addresses=addresses)


def door_approvals(src):
    """GET /door/approvals: the owner's signed yeses to door calls of the last DOOR_APPROVAL_DAYS, and his signed mode
    of each server (door-modes proposal, step 4: the newest of each, of any age, because a mode stands; from the
    door's card or from the server's row, door_modes_held), answered only to the door's own address. Each yes lets
    its one call through once, which the door keeps count of; the door keeps the newest mode of each server, and
    checks every signature itself."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    rows = q("SELECT id, approval FROM needs WHERE approval IS NOT NULL AND answered > ? ORDER BY id",
             (now() - DOOR_APPROVAL_DAYS * 86400,))
    DOOR["approvals_at"] = now()        # the door has what the hub carries as of now (door_modes_untaken)
    phones, devices = q("SELECT device, statement, signature FROM owner_device_signing WHERE statement IS NOT NULL "
                        "ORDER BY device"), owner_devices()
    return {"approvals": [dict(json.loads(r["approval"]), need=r["id"]) for r in rows
                          if approval_kind(r["approval"]) != "door-mode"],
            "devices": [{"device": r["device"], "statement": r["statement"], "signature": r["signature"]}
                        for r in phones if r["device"] in devices],
            # of every server, and first of those that an agent holds: the door reads a bounded list, which the
            # names of servers that left the fleet must not push a held server out of, and an Auto of a server that
            # no agent holds now must still reach the door before an agent holds it again
            # The newest DOOR_MODES_KEPT of each: the door takes the newest one whose signature is the owner key's,
            # so a statement that it refuses does not hold back the signed one before it. The newest of every
            # server comes before the second of any, so that the older ones of many names never push the newest
            # one of a name past what the door reads (door.MODES_READ).
            "modes": door_modes_served()}


def door_release(src, runs=None, names=None, host=None):
    """GET /door/release: the signed manifest of the release that this hub runs, answered only to the door's own
    address (DevOps plan 13, item 2). The door's follow timer checks it with the door's own pinned keys and takes it,
    as every machine of the fleet takes the hub's revision, so this route only carries it. A door that lacks the keys
    of the hub's release gets the release that brings them first (key_release).

    runs, names: what the door says of itself, the revision that it runs and the release keys that it holds
    (door.named_keys). host: the name of a host of the door's that refused the hub's release for its keys, for which
    the door asks that first release (door.first_release). All three are hints and let nothing through: they only pick
    which signed release is carried, and the door and its host check it as each other one."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    manifest = hub_release()
    if manifest is None:
        raise Refusal(404, "this hub runs no signed release")
    named = [releases.parse_keys(name) for name in (names if isinstance(names, str) else "").split(",")]
    keys = None if host or len(named) > 2 * releases.MAX_KEYS or any(len(one) != 1 for one in named) else \
        tuple(one[0] for one in named)
    first = key_release(manifest, keys)
    if host:
        said = f"the door asks for its server {host if HOST_NAME.fullmatch(host) else '(no name)'}, which lacks them"
    else:
        runs = runs if isinstance(runs, str) and COMMIT_ID.fullmatch(runs) else None
        row = runs and q1("SELECT version FROM releases WHERE revision=?", (runs,))
        said = (f"the door runs release {row['version'] if row else 'that this hub never took'} ({runs[:12]})" if runs
                else "the door does not say what it runs") + \
            (" and names the keys " + ", ".join(base64.b64encode(key).decode()[:8] for key in keys)
             if keys else " and names no key")
    key_release_said("door " + (host or ""), first, manifest, said)
    return first or manifest


def door_fetched(src, copy, digest):
    """POST /door/sealed/<id>: the door opened that copy. The sealed copy goes, and the hub keeps the value's
    SHA-256, which the vault's own fingerprints can be checked against."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    if not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise Refusal(400, "sha256 is 64 hex characters")
    if not q1("SELECT 1 FROM door_copies WHERE id=? AND fetched IS NULL", (copy,)):
        raise Refusal(404, "no such copy")
    q("UPDATE door_copies SET fetched=?, sha256=?, sealed='' WHERE id=?", (now(), digest, copy))
    return {"id": copy, "fetched": True}


def door_fresh(src, logins):
    """POST /door/sealed/fresh: the door holds these values from before R06, whose kind no copy that the central vault
    signed has classified (door.ask_fresh), and it gives none of them to an app until one does. The door's fetched
    copy of each one that the door holds by the owner's grant goes, so that door_reconcile seals it again at its next
    pass; a copy that waits stays. Answered only to the door's address."""
    door = TEAM.get("door") or {}
    if not door.get("address") or src != door["address"]:
        raise Refusal(403, "this is the door's route")
    if not (isinstance(logins, list) and len(logins) <= 256
            and all(isinstance(login, str) and BWS_REF.fullmatch(login.lower()) for login in logins)):
        raise Refusal(400, "logins is a list of at most 256 references")
    held = {ref.lower(): ref for ref in door.get("secrets") or [] if isinstance(ref, str)}
    fresh = sorted({held[login.lower()] for login in logins if login.lower() in held})
    with transaction():
        for ref in fresh:
            DB.execute("DELETE FROM door_copies WHERE login=? AND fetched IS NOT NULL", (ref,))
    return {"fresh": len(fresh)}


def door_deliver(login, sealed, t0=None):
    """A copy that the central vault sealed to the door's pinned key, for the door to fetch: the central vault's
    reconciler calls this for each secret of team.json "door".secrets. An older copy of the same secret goes.

    t0: the time before this copy was sealed. When the owner replaced the value after it (value_replaced, whose
    record is read here in the transaction that writes the copy), the copy can hold the old value: it is not kept,
    None comes back, and the door's next minute seals the value of then. Without this the door kept an old value
    until the next replace, because a copy row stops a new seal."""
    if login not in ((TEAM.get("door") or {}).get("secrets") or []) or not sealed_copy(sealed):
        raise Refusal(409, "the door holds no such secret, or this is no sealed copy")
    with transaction():
        value = secret_value(login)
        if t0 is not None and value is not None and t0 < value["at"]:
            return None
        DB.execute("DELETE FROM door_copies WHERE login=? AND fetched IS NULL", (login,))
        return DB.execute("INSERT INTO door_copies(login,sealed,created) VALUES(?,?,?)",
                          (login, sealed, now())).lastrowid


# ---------------------------------------------------------------- health and backups (owner API 1.5)

STARTED = time.time()
BACKUP_WARN = 26 * 3600             # an owner backup older than this, or none, is a health warning
# One copy in the making and on its way out at a time (ui_backup): taken before LOCK, never under it
BACKUP_LOCK = threading.Lock()
RESTORE_LOCK = threading.Lock()     # one copy on its way back at a time (ui_restore): taken before LOCK and KIT
INTEGRITY_EVERY = 6 * 3600          # seconds between quick integrity checks of the database
DISK_LOW = 2 * 1024 ** 3


def backups_enabled():
    """Owner backups are on unless team.json has "backup": {"enabled": false}.

    They were off until 18 October 2026, under the owner's rule that no backup, dump, snapshot, archive or copy is
    made on a host unless he asks. That rule is about **copies left on hosts**, and it is kept here exactly: the
    hub keeps nothing and schedules nothing. What this serves is one copy, made when the owner's Mac asks for it, in
    passing files of a folder of mode 700 beside the records (copy_folder), sent to the owner's own machine and gone
    from the hub the moment it is sent.

    Off by default was wrong for a product whose data has one copy on one disk. The hub finds its own corruption
    every six hours (integrity_check) and the owner could do nothing about it; the records hold every task, every
    duty case, every conversation, the grants record and the fleet's own id, `fleet_id`. So the
    routes are on, the health answer says when there is no recent copy, and an owner who does not want them says
    so once in team.json."""
    conf = TEAM.get("backup")
    return not (isinstance(conf, dict) and conf.get("enabled") is False)


# **The copies that this hub served and a client can still confirm** (the audit's finding 9, 24 November 2026): the
# newest BACKUP_RECEIPTS downloads, `{sha256, bytes, at}` each, newest last, in kv `backup_served`. One receipt was kept,
# so a second download (an automatic copy while the save panel waited for a person) made the first copy's confirm a
# 409, also on a retry. 16: between one download and its confirm can come a person's save panel, the automatic copy (at
# most one an hour after a failure), owner commands and the phone's copy (G7), and the value stays near 2 KB. A
# restore's start clears it, with the generation (main). A receipt also has the number of copy_left_out.
BACKUP_RECEIPTS = 16
# Who saved a confirmed copy (G7 H4): the Mac app (Save copy and the automatic copy), an owner command (`take_backup`
# of owner_mcp.py or of the app's own program), the phone (G7). A confirm with none is an older client's: `older`.
BACKUP_MAKERS = ("mac", "command", "phone")


def copy_left_out(number):
    """{"outputs_left_out": number}: how many of the tasks' files in the hub's store a copy left out (`outputs.left` of
    its fleet.json), as its receipt, its kept record and health's data say it; 0 is a copy that left none of them out.
    {} where nobody knows it, which must never read as 0: a copy that was served or confirmed before the hub kept this
    number, and a value that is no count (a restored or hand-edited database)."""
    return {"outputs_left_out": number} if type(number) is int and 0 <= number < 2 ** 63 else {}


def served_copies():
    """The receipts of the copies served last, oldest first. A hub before this version kept one receipt as a dict, which
    reads as one; a value that is neither reads as none, and so does a receipt whose `at` is no JSON number that is a
    finite float (stored_time: text, a bool, NaN, Infinity, or a whole number too large for a float, which json.loads
    gives as an int; a restored or hand-edited database): copy_confirmed compares it, and its confirm answers
    "download it again"."""
    try:
        kept = json.loads(kv_get("backup_served") or "[]")
    except ValueError:
        return []
    kept = [kept] if isinstance(kept, dict) else kept
    return [r for r in kept if isinstance(r, dict) and isinstance(r.get("at"), (int, float)) and
            stored_time(r["at"]) is not None] if isinstance(kept, list) else []


def copy_served(digest, size, at, left=None):
    """One more receipt, under LOCK, before the copy's first byte goes out; the oldest beyond BACKUP_RECEIPTS go. It
    says how many of the tasks' files the copy left out (left: `outputs.left` of the copy's own manifest; None: not
    known, copy_left_out), and so does a line of the hub's log: the copy of a large fleet leaves many out, and only the
    fleet.json inside the zip said so."""
    left_out = copy_left_out(left)
    kept = served_copies() + [{"sha256": digest, "bytes": size, "at": at, **left_out}]
    kv_set("backup_served", json.dumps(kept[-BACKUP_RECEIPTS:]))
    if left_out:
        log("hub", f"the copy of {size} bytes left out {left_out['outputs_left_out']} of the tasks' delivered files")


def copy_confirmed(receipt, keyed, maker):
    """A client saved the served copy `receipt` (G7 H4 and the audit's finding 1): the newest copy of its maker, and,
    when it counts as one that carries the fleet's access key, the newest such copy (kv `backup_at`, `backup_bytes`,
    `backup_sha256`: health's `backup`, which `backup_missing` and `backup_old` judge). Each moves only to a newer
    receipt, so the confirm of a copy served before another that was confirmed already changes neither.

    A confirm that does not say `keyed` (`None`: an older Mac app, whose hand is "app"; ui_backup_confirm reads any
    other such confirm as one with no key) counts as one with the key only while no Mac app that says it has confirmed
    on this hub (kv `backup_mac_contract`). An older Mac app cannot be changed: read as no key, its own Save copy could
    never clear "Your copy is old". Once a Mac app that says the truth has confirmed, with or without the key, a confirm
    that says nothing hides no gap: an older Mac's key step can fail with no word. A fleet whose Macs are all older
    keeps the old meaning: the hub cannot know more.

    A time ahead of the hub's clock (a clock that was put right, a server that booted before its time sync) is moved
    past as well: else no later copy would replace it, and "Your copy is old" could not come until the clock reached it.
    The writes commit together, so a hub that stops between them leaves no `backup_at` without its size.

    A kept time that is no finite number (stored_time: a restored or hand-edited database) is no time, so the confirmed
    copy replaces it.

    The number of the tasks' files that the copy left out (copy_left_out) goes with it from its receipt: into its
    maker's record, and for `backup` into kv `backup_left_out`, after the copy's digest. A hub of before this number,
    which a release can be taken back to, writes the other three for a later copy and leaves that row, and stored_backup
    then sees that it is another copy's."""
    t0 = now()
    copy = {"at": receipt["at"], "bytes": receipt["bytes"], "sha256": receipt["sha256"],
            **copy_left_out(receipt.get("outputs_left_out"))}
    makers = copy_makers()
    one = makers.get(maker or "older")
    one_at = stored_time(one.get("at")) if one else None
    newer = one_at is None or copy["at"] >= one_at or one_at > t0
    if newer:
        makers[maker or "older"] = dict(copy, keyed=keyed)
    counts = keyed is True or (keyed is None and not kv_get("backup_mac_contract"))
    kept_at = stored_time(kv_get("backup_at"))
    with transaction():
        if maker == "mac" and keyed is not None:
            kv_set_rows("backup_mac_contract", "1")
        if newer:
            kv_set_rows("backup_makers", json.dumps(makers, sort_keys=True))
        if counts and (kept_at is None or copy["at"] >= kept_at or kept_at > t0):
            kv_set_rows("backup_at", copy["at"])
            kv_set_rows("backup_bytes", copy["bytes"])
            kv_set_rows("backup_sha256", copy["sha256"])
            kv_set_rows("backup_left_out", f"{copy['sha256']}:{copy['outputs_left_out']}"
                        if "outputs_left_out" in copy else None)
    return dict(copy, keyed=keyed, maker=maker)


def copy_makers():
    """The newest confirmed copy of each maker: {maker: {at, bytes, sha256, keyed}}, with the number of copy_left_out
    where the hub knows it."""
    try:
        makers = json.loads(kv_get("backup_makers") or "{}")
    except ValueError:
        return {}
    makers = {k: v for k, v in makers.items() if isinstance(v, dict)} if isinstance(makers, dict) else {}
    for one in makers.values():
        one.update(copy_left_out(one.pop("outputs_left_out", None)))
    return makers


HANDOVER_UNOPENED = 24 * 3600      # an unopened sealed handover is thrown away after a day
HANDOVERS_DUE = ("SELECT s.id, s.bound_task FROM sealed s LEFT JOIN tasks t ON t.id=s.bound_task WHERE "
                 "s.expired IS NULL AND ((s.bound_task IS NULL AND s.created < ?) OR "
                 "t.state IN ('completed','failed','rejected','canceled'))")   # expire_handovers' rows


def expire_handovers(t0):
    """A sealed handover is used for one task, then thrown away: when the task that opened it ends, or a day
    after it was made if nobody opened it. Only the record stays, without the locked copy."""
    for r in q(HANDOVERS_DUE, (t0 - HANDOVER_UNOPENED,)):
        with write_tx():            # its copy goes, and its line is written, together
            q("UPDATE sealed SET ciphertext=NULL, expired=? WHERE id=?", (t0, r["id"]))
            log("hub", f"threw away sealed handover S-{r['id']}" +
                (f" after {tref(r['bound_task'])} ended" if r["bound_task"] else " that nobody opened in a day"))


# ---------------------------------------------------------------- one copy of this fleet, and the way back
#
# The copy is a zip, because the database alone is not the fleet. A new machine that is to *be* this fleet also
# needs the owner's own configuration — `team.json`, the profiles and the owner's knowledge — and those live only
# in the checkout, whose `origin` is a bare repository on the hub machine. One dead disk takes both.
#
# What the copy cannot carry, and why it says so in its own words: the vault's store key. It is an age identity in
# the broker's state folder on each machine that holds logins, mode 600 and owned by the vault user, and the hub
# user cannot read it (vault.store_init). Making a second one would leave every saved value unreadable, and
# `store_list` gives names and never a value, by design. So a machine whose broker is lost loses the logins that
# broker made — including the passwords of accounts that `create_login` opened, which the owner never saw. The
# manifest names every machine that holds a store, and RESTORE.md says it in plain words.
#
# And what the copy *will* not carry, which is a decision and not a limit: four things in `~/.fleet` on the hub
# machine. Three of them are the hub's own sign-ins — the Google refresh tokens with their client secret, the
# GitHub App private key that mints every agent's token, and the credentials of the connected MCP servers. The
# hub holds no credential in the clear anywhere else: every key in the records is a salt and a SHA-256, but one, and
# `team.json` holds names, which open nothing. The one is the licence of Founderizer for Teams, the token of the
# `entitlement` row (teams_licence): a bearer for our own paid services for this one fleet, which opens nothing on a
# machine of the fleet and reads nothing of it. The copy keeps it on purpose, so that a restore brings Teams back
# with no new claim (teams-design-1-shop-and-licence.md, 3.15). That is what makes this copy a thing the owner can
# keep where they keep their own files, and a zip carrying a live private key would be a different object with a
# different home. The owner decided it on 20 October 2026, on being shown the gap. The fourth is the attachments
# folder — the owner's own files, no credential in it — and it stays out for its own reasons (`hub_only_files`).
#
# So the copy says what it has not got, and says it about *this* hub: `hub_only_files` records whether each one
# is there and how much of it there is, in counts only, and RESTORE.md turns those counts into the paragraph that
# names what stops working and the step that puts it back. A list of things that may not apply would be weaker
# than the truth, and the day somebody reads this file is the wrong day to go looking for it.

BACKUP_FORMAT = 1                   # the shape of fleet.json inside the copy; a restore refuses another number
BACKUP_DB = "fleet.sqlite3"         # the members of the copy, by name
BACKUP_MANIFEST = "fleet.json"
BACKUP_CONFIG = "config/"           # the owner's own files, under the paths CONFIG_FILES allows
RESTORE_SUFFIX = ".restore"         # a copy waiting beside the database for the next start to take it
# how the one small file of a restore begins (bundle_staged), and what follows RESTORE_SUFFIX in the name of its copy
RESTORE_BEGINS, RESTORE_COPY = re.compile(rb'\{"id": "[0-9a-f]{32}", "fleet_id": '), re.compile("-[0-9a-f]{32}")
REFUSED_SUFFIX = ".restore-refused"     # a copy that a start did not take, which no later start tries again
RESTORE_TRIES = (5, 600)            # seconds between two tries of a step that the disk refuses: first, and at most
# What a restore takes of a copy (read_bundle), whatever the copy states, and the backup serves no copy that is more
# (ui_backup), so each copy that the hub serves restores. The Mac app's restore reads a copy before it sends it, with
# the first three limits (app/Sources/FleetCore/FleetRestore.swift: ZipArchive's guard of the central directory, and its
# read of fleet.json, FleetManifest.manifestMember, at 1 << 20), and the hub's follow the app's. A restore reads its
# body and unpacks its records and the tasks' files to files in pieces, so the room on the hub's disk bounds them
# (restore_room), and the owner's files that it holds in memory RESTORE_MEMORY (F14 piece 8).
BACKUP_ENTRIES_MAX = 20_000
# R15: the tasks' delivered files of the hub's store go into a copy, newest task first, each under its own path
# (outputs/T-<id>/...), at most so many and so much: a copy that would pass the limits of a restore with them is no copy
# at all. The manifest's `outputs` says how many it holds and how many it left out.
BACKUP_OUTPUTS_FILES = 10_000
BACKUP_OUTPUTS_BYTES = 1024 * 1024 * 1024
# What backup_outputs keeps free of a client's total for the parts of a copy that come after its choice: fleet.json (at
# most BACKUP_MANIFEST_MAX), RESTORE.md, and what a zip adds to files that do not get smaller in it (its heads, its
# directory and deflate's own bytes: a few MiB for 2 GiB), so that a copy inside RESTORE_UNPACK needs no Zip64.
BACKUP_OUTPUTS_SPARE = 16 * 1024 * 1024
BACKUP_DIRECTORY_MAX = 4 * 1024 * 1024
BACKUP_MANIFEST_MAX = 1024 * 1024
# What a copy unpacks at most for a reader without Zip64 (the Mac app of before F14 piece 8): a copy whose records stay
# inside zipfile.ZIP64_LIMIT keeps the tasks' files inside it beside its other files (backup_outputs), and a copy for a
# client without COPY_ZIP64 holds no more files than this (copy_over_restore).
RESTORE_UNPACK = 2048 * 1024 * 1024
# What a copy unpacks at most for a client of COPY_ZIP64, all its members together: the Mac app keeps no larger copy
# (unpackMost in app/Sources/FleetCore/HubCopyForm.swift, and in CopyShape, the same check of its owner program). It
# checks that only after the whole copy arrived, with words that name no size, so the hub refuses such a copy first.
COPY_UNPACK_ZIP64 = 64 * 1024 * 1024 * 1024
# A copy is made and sent through passing files (copy_folder), so its size is bounded by the room on the hub's disk and
# by the ZIP format that the client reads, never by the hub's memory. Python's zipfile writes the fields of Zip64 for a
# member of more than zipfile.ZIP64_LIMIT bytes (2,147,483,647). A client that reads them says so with the request
# header COPY_ZIP64 (F14 piece 8); for one without it (the Mac app of an older release, which refuses them), records
# that do not fit under COPY_FORMAT_MAX beside the copy's other files make a packed copy (copy_fits), and a copy has no
# Zip64 (backup_packed).
COPY_FORMAT_MAX = 2 ** 31 - 1
COPY_ZIP64 = "X-Fleet-Zip64"        # its value "1"; the hub updates by itself, an app only with the owner's yes
# **A packed copy**: the records are one packed member of the zip (records_packed), whose size needs no Zip64. An
# installed Mac app makes the daily copy by itself, and it changes only with its next update: a fleet that grew past
# COPY_FORMAT_MAX had no new copy until then, and nobody saw the reason. fleet.json names that member under `packed` and
# not in `files`, where such an app refuses a name that it does not know. Its BACKUP_DB, which each app and each older
# hub look for, is a database with no record: its `kv` is a view of a table that is not there, whose name is the
# member's with BACKUP_POINTER. So an older hub, which asks `kv` for the fleet's id, refuses the copy (422) with those
# words in its answer, and writes nothing.
# The member has xz's form (XzPacker), and gzip's where this hub's Python has no lzma (records_form). A restore takes
# both: the packed copies of the first releases that made them (23 December 2026) have gzip's.
BACKUP_DB_PACKED = f"records/{BACKUP_DB}.xz"
BACKUP_DB_GZIP = f"records/{BACKUP_DB}.gz"
BACKUP_POINTER = "which only a newer hub reads: update this hub, then restore this copy again"
BACKUP_POINTER_MAX = 64 * 1024      # a larger BACKUP_DB of a packed copy is refused at a restore (packed_stated)
# How xz packs records: LZMA2's settings, with a preset for the rest. A fleet's records say much again from far back: xz
# finds it 12 MiB back, and gzip 32 KiB. The next larger dictionary of xz's form has 16 MiB, and a restore needs more
# than COPY_XZ_MEMORY for it, here and on each hub of an older release. A block knows nothing of the one in front of it,
# so it is longer than the dictionary. depth 1 is the quickest search, and the client waits 600 seconds for the first
# byte: with depth 4, 11.1 GB of records needed 616 on a server with two processors, for a member some 7 % smaller. On a
# slow server with two processors, 10.8 GB needed 890 with depth 1: there the time ends the copies first, at some 8 GB.
COPY_XZ = {"preset": 1, "dict_size": 12 * 1024 * 1024, "depth": 1}
COPY_BLOCK = 32 * 1024 * 1024       # the bytes of the records in one .xz file of the member (XzPacker)
COPY_PACKERS = 2                    # the threads that pack them; each needs 100 MiB for these settings
COPY_XZ_MEMORY = 16 * 1024 * 1024   # what a restore takes at most to unpack one (XzMember): these settings need 13 MiB
# The most .xz files that a restore takes in one member (XzMember): the largest records in blocks of 8 MiB, which the
# first releases with this form packed (24 December 2026). Not COPY_BLOCK: their copies stay good when that one changes.
COPY_XZ_FILES = COPY_UNPACK_ZIP64 // (8 * 1024 * 1024)
# kv: {bytes, db, at, packing} of the last records that a packed copy could not hold (records_packed), and the seconds
# for which copy_too_large answers with it: an app asks each hour after a failure, and each try costs the hub minutes of
# packing
COPY_OVER = "backup_over"
COPY_OVER_HOLD = 24 * 3600
# The configuration members and the central vault's store, which a restore reads into memory (bundle_read): each no
# further than its stated size and one byte, and all of them together no more than this.
RESTORE_MEMORY = 2048 * 1024 * 1024
COPY_PART = "founderizer-copy-"     # the passing folder of one copy, beside the records; a start removes what is left
COPY_RECORDS = "records"            # the names of its files: fixed, and nothing of a request is in them
COPY_PACKED = "records.packed"
COPY_ZIP = "copy.zip"
COPY_PIECE = 1024 * 1024            # what a copy reads, packs or sums at a time
COPY_SEND_PIECE = 16 * COPY_PIECE   # what one sendfile of a copy's answer sends at most (send_file)
COPY_IDLE = 300                     # seconds in which the client of a copy takes nothing: then the copy's answer ends
BODY_IDLE = 60                      # seconds of silence in a request's body before the hub ends its read (Handler.do_POST)
BODY_MOST = 120                     # seconds in which an ordinary body, not a file's bytes, comes whole (Handler.do_POST)
UPLOAD_RATE = 16384                 # bytes a second at least that a file's body comes at, past BODY_MOST (Handler.do_POST)
# What a copy leaves free on the disk of the records beside its own files: room for what the hub writes in the minutes of
# a copy (the write-ahead file is held at 64 MiB, an attachment is 25 MiB, a delivery 24 MiB). Not DISK_LOW: the copy
# was made in memory before 22 November 2026 and needed no disk, so a reserve of 2 GiB refused the daily copy of a hub on
# a disk that is nearly full, the day on which a copy matters most, and the disk_low warning says that already (the
# validator's finding 1 of piece 1, 22 November 2026).
COPY_RESERVE = 256 * 1024 * 1024
REPLACED_SUFFIX = ".replaced"       # the records a deliberate replacement put aside, which the owner asked for
SQLITE_SIDE = ("-journal", "-wal", "-shm")      # what SQLite keeps beside a database file, under that file's name
WORK_TABLES = ("tasks", "goals", "needs", "owner_reports", "conversations", "responsibilities", "triggers", "pages")


# owner_files(copy=False)'s value of a file of the store that cannot be read now: no bytes equal it
OWNER_FILE_UNREAD = object()


def owner_files(copy=True):
    """The owner's own configuration: exactly the paths the hub itself may write (CONFIG_FILES), from the hub's
    checkout, and since R15 the owner's knowledge files from the hub's store (owner_knowledge), whose text is the one
    for a file that both hold. Everything else in the checkout is code, and a new machine gets that from the release.

    A file of the store that cannot be read now (its blob, or the store's key: OwnerFileUnread) refuses a copy with
    503, as a task's delivered file does (backup_packed): a copy without it would delete it at its restore, which
    makes the copy's files the store's whole (bundle_staged, owner_restored; the R15 second reader's M2, 1 December
    2026). copy False (a restore's look at what this hub holds): such a file is OWNER_FILE_UNREAD, which the restore
    writes over or removes as the copy says."""
    found = owner_checkout_files()
    for r in read_rows("SELECT path FROM owner_knowledge ORDER BY path"):
        if not CONFIG_FILES.match(r["path"]):
            continue
        try:
            data = owner_knowledge_bytes(r["path"])
        except OwnerFileUnread:
            if copy:
                raise Refusal(503, f"the owner's knowledge file {r['path']} cannot be read now, so no copy was "
                                   f"made") from None
            found[r["path"]] = OWNER_FILE_UNREAD
            continue
        if data is not None:
            found[r["path"]] = data
    return dict(sorted(found.items()))


def owner_checkout_files():
    """owner_files' files of the hub's checkout."""
    root, paths, found = kit_dir(), ["team.json"], {}
    for folder in ("profiles", "knowledge", SKILLS):
        for here, _dirs, names in os.walk(os.path.join(root, folder)):
            paths += [os.path.relpath(os.path.join(here, name), root) for name in names]
    for path in sorted(paths):
        path = path.replace(os.sep, "/")
        if not CONFIG_FILES.match(path):
            continue
        try:
            with open(os.path.join(root, path), "rb") as f:
                found[path] = f.read()
        except OSError:
            pass            # a file that cannot be read is not in the copy, and the manifest lists what is
    return found


def vault_holders():
    """Which machine holds a store key, and the public half of it. The private half never leaves that machine and
    is not in the copy; this is what tells the owner which machines he cannot afford to lose."""
    holders = {}
    for name, conf in agents().items():
        if conf.get("vault") and conf.get("vault") != "none":
            holders[name] = {"machine": conf.get("machine"), "mode": conf.get("vault"),
                             "recipient": conf.get("vault_recipient")}
    return holders


def bytes_in_words(n):
    """A weight the owner reads: "2.1 MiB", "840 KiB", "0 bytes". Rounded, because it is a sentence and not a
    measurement, and never "0.0 MiB" for a folder that holds something."""
    if n >= MIB:
        return f"{n / MIB:.1f} MiB"
    return f"{n / 1024:.0f} KiB" if n >= 1024 else f"{n} byte{'' if n == 1 else 's'}"


def hub_only_files():
    """What sits on the hub machine's own disk, outside this copy, and how much of it there is.

    Counts and nothing else. Every value this returns is a number or a yes/no, because the whole reason the copy
    is safe to keep beside the owner's own files is that it carries no credential, and a count of accounts cannot
    become one. The files are read where a count needs reading them — the same readers the hub uses, which also
    refuse a file whose mode is wrong — and nothing of what they hold is kept. A file the reader refuses is
    recorded as there and not counted, which is the truth and is still worth saying.

    It is here so that RESTORE.md can say "your hub had a GitHub App key and two connected Google accounts" and
    be right about this hub, instead of listing four things of which three may not apply."""
    found = {}
    path = CFG.get("google_file") or GOOGLE_FILE
    if not os.path.exists(path):
        found["google"] = {"present": False}
    else:
        saved, problem = google_saved()
        found["google"] = {"present": True} if problem else {
            "present": True, "accounts": len(saved.get("accounts") or {}), "client": bool(saved.get("client_id"))}
        holder = google_holder(path)
        if holder:      # sealed (UI-API.md 1.202): whether the central vault keeps its key, or the hub's key file
            found["google"].update(sealed=True, vault=holder == "vault")
    found["github_app"] = {"present": os.path.exists(CFG.get("github_app") or GITHUB_APP)}
    path = CFG.get("mcp_file") or MCP_FILE
    if not os.path.exists(path):
        found["mcp"] = {"present": False}
    else:
        saved, problem = mcp_saved()
        found["mcp"] = {"present": True} if problem else {"present": True,
                                                          "servers": len(saved.get("servers") or {})}
    files = size = 0
    try:
        with os.scandir(CFG.get("attachment_dir") or ATTACH_DIR) as there:
            for one in there:
                try:
                    if one.is_file(follow_symlinks=False):
                        files, size = files + 1, size + one.stat(follow_symlinks=False).st_size
                except OSError:
                    continue            # a file that went in this moment's sweep is one this copy never had
    except OSError:
        pass                            # no folder, or none the hub user may read: nothing to count
    found["attachments"] = {"present": bool(files), "files": files, "bytes": size}
    # And how many of them he said to keep (attachment_knowledge): the ones the sweep never takes, so the paragraph
    # below cannot go on saying that the hub throws every one of them away after ninety days. Only when there are
    # any, as for the MCP servers: "the 0 files you kept" is the kind of sentence that stops a man reading.
    # `kept_alone` is the ones he kept with no knowledge file made of them -- a screenshot, a mockup, a zip -- and
    # they are counted apart because they are a different loss: the words of a kept text file are in this copy and
    # these bytes are in nothing, which the paragraph then has to say in its own words.
    mine = q1("SELECT COUNT(*) n, COALESCE(SUM(size),0) b, COUNT(*)-COUNT(knowledge) a, "
              "COALESCE(SUM(CASE WHEN knowledge IS NULL THEN size END),0) ab "
              "FROM attachments WHERE kept IS NOT NULL")
    if mine["n"]:
        found["attachments"].update(kept=mine["n"], kept_bytes=mine["b"])
        if mine["a"]:
            found["attachments"].update(kept_alone=mine["a"], kept_alone_bytes=mine["ab"])
    # Teams design 4, S11: the links of the members' Founderizer app, as a count, only while the part is loaded: their
    # keys are in a file of the hub's own, which no copy carries. A fault of the count gives no count, and the copy is
    # made all the same.
    try:
        links = teams_part("person_links")
        if links:
            found["links"] = {"present": True}
            found["links"]["links"] = int(links.count())
    except Exception:
        print_fault()
    return found


def hub_only_notes(found, more=""):
    """(what this hub had and this copy has not, what to do about each) for RESTORE.md, from `hub_only_files`. more: the
    words of what the copy leaves out beside those and the vault keys (packed_notes), or "" for nothing.

    Both halves are written from this hub's own counts: the paragraph says what stops working, and the step says
    where to go and what to bring back. What this hub did not have is one closing line, because the owner reading
    this has enough to do without four paragraphs of which three are about somebody else's fleet.

    The attachments are the one of the four that is not a credential, and they are not in the copy either. They
    are his own files, sent from his own machine, so the hub's copy is the derived one; the hub itself throws
    them away after ninety days (ATTACH_KEEP), so a copy that carried them would keep what the product has
    decided to forget; and a folder that grew would make each copy larger, in each of the copies that his Mac keeps,
    for files that he already has. What it costs him is said plainly below, with the count, because he is the one
    who gets to think it too small a price or not."""
    import textwrap
    github, google = found.get("github_app") or {}, found.get("google") or {}
    servers, files = found.get("mcp") or {}, found.get("attachments") or {}
    said, steps, had_none = [], [], []
    # The GitHub key first in both halves, because it is one file and it unblocks every task that touches code.
    if github.get("present"):
        said.append(
            "**Your GitHub App key.** `~/.fleet/github-app.pem` on the hub machine is the private key of your "
            "GitHub App, and that key is what makes each agent's one-hour token. Without it no agent reads or "
            "writes any repository: every task that touches code stops at its first git step. The App itself, "
            "and its installation on your repositories, are on GitHub's side and are not lost — only the key is.")
        # Whole links, also to the Apps of an organization: the step said "github.com/settings/apps", a personal
        # account's page with no https://, until 21 November 2026 (the area "Door and security")
        steps.append(
            "**Put a GitHub App key back.** This one first: it is a single file and it unblocks every task that "
            "touches code. GitHub never gives a key out twice, so make a new one on your App's page on GitHub: "
            "https://github.com/settings/apps lists the Apps of your own account, and "
            "https://github.com/organizations/YOUR-ORGANIZATION/settings/apps, with your organization's name in it, "
            "those of an organization. Open your App, then Credentials in the left menu, the tab Key pairs, New key, "
            "and paste the key with the App ID into the app, which writes the file. Then delete the old key on that "
            "same tab. `config/team.json` in this copy names your repositories, so the App you want is the one "
            "installed on them.")
    else:
        had_none.append("GitHub App")
    n = google.get("accounts")
    # `n` is None when the hub could not read the file, and 0 on a file that holds an own client and no account:
    # "the 0 Google accounts you connected" is the kind of sentence that stops a man reading. A client alone is
    # nothing to put back: a new hub connects with Founderizer's own Google client, whose ID its release brings and
    # whose secret founderizer.com gives.
    if google.get("present") and (n is None or n):
        lost = (" Without it every Drive and Gmail tool of every agent stops, and the agent is told that Google "
                "refused the saved access. Your files and your mail are untouched: this is a sign-in and not a "
                "copy of anything.")
        if n is None:
            holds = "the Google accounts you connected." + lost
        elif n == 1:
            holds = "the one Google account you connected." + lost
        else:
            holds = f"the {n} Google accounts you connected." + lost
        # The key that seals the file (UI-API.md 1.202) is in the central vault or in a file of its own, also on that
        # machine and also not in this copy: a person who moves ~/.fleet by hand moves its key too, or it opens nothing.
        key = ("" if not google.get("sealed") else
               " It is sealed with a key that the hub's central vault keeps, which this copy does not hold either: "
               "the file is of no use without it." if google.get("vault") else
               " It is sealed with the key in `~/.config/founderizer/google-file.key` on the same machine, which "
               "this copy does not hold either: the file is of no use without it.")
        said.append("**Your Google sign-in.** `~/.fleet/google.json` on the hub machine holds " + holds + key)
        steps.append(
            "**Connect Google again**, one account at a time, in the app under Settings › Apps, signed in to each "
            "account in the browser that opens. `config/team.json` in this copy names the accounts and which agent "
            "had which level, so nothing has to be remembered.")
    else:
        had_none.append("Google account connected")
    n = servers.get("servers")
    if servers.get("present") and n != 0:
        many = "the MCP servers you connected" if n is None else (
            "the one MCP server you connected" if n == 1 else f"the {n} MCP servers you connected")
        said.append(
            f"**Your MCP sign-ins.** `~/.fleet/mcp.json` on the hub machine holds {many}. Without it the agents "
            "that had those tools are told the server is not connected, and the tools do not load.")
        steps.append(
            "**Connect each MCP server again**, in the app under Settings › Apps, MCP servers. A server that signs "
            "you in through your browser needs nothing but that; one with a key of its own needs that key, from "
            "wherever you keep it. `config/team.json` in this copy names the servers and their addresses.")
    else:
        had_none.append("MCP server connected")
    if files.get("present"):
        n, weight = files.get("files") or 0, bytes_in_words(files.get("bytes") or 0)
        kept, alone = files.get("kept") or 0, files.get("kept_alone") or 0
        # What he said to keep, in two halves, because they are two different losses. A file kept as knowledge has
        # its own words in this copy and that knowledge file names the original. A file kept alone -- what could
        # not become text: a screenshot, a mockup, a zip, a PDF -- has nothing here at all, so the only copy of it
        # is the folder itself. Saying "each one became a knowledge file" of those would be false.
        also = ""
        if kept:
            one = kept == 1
            also = (f" {kept} of them, {bytes_in_words(files.get('kept_bytes') or 0)}, "
                    f"{'is one you' if one else 'are ones you'} said to keep, so the hub never sweeps "
                    f"{'it' if one else 'them'} and that much of the folder only grows.")
        if kept and not alone:
            # Every kept file became a knowledge file: the sentence as it was written, for the case it was
            # written for. The two branches below are the ones a file kept alone makes necessary.
            also += (f" What you kept {'it' if kept == 1 else 'them'} for is in this copy: "
                     f"{'it became a knowledge file' if kept == 1 else 'each one became a knowledge file'} under "
                     f"`config/knowledge/owner/`, and that file names the one it was made from.")
        elif kept - alone:
            words, one = kept - alone, kept - alone == 1
            also += (f" {'One of those became a knowledge file' if one else f'{words} of those became knowledge files'}"
                     f" under `config/knowledge/owner/` in this copy, which is what you kept "
                     f"{'it' if one else 'them'} for, and {'that file names' if one else 'each of them names'} "
                     f"the one it was made from.")
        if alone:
            one = alone == 1
            # When every kept file was kept alone, this is the same count and the same weight as the sentence
            # above, so it says neither a second time.
            also += ((f" The other {'one' if one else alone}, "
                      f"{bytes_in_words(files.get('kept_alone_bytes') or 0)}, "
                      f"{'is one you' if one else 'are ones you'} kept as the "
                      f"{'file itself' if one else 'files themselves'}, with no knowledge file made of "
                      f"{'it' if one else 'them'},") if kept - alone else
                     f" No knowledge file was made of {'it' if one else 'them'},")
            also += (f" so {'it is' if one else 'they are'} in no copy at all — the "
                     f"{'original is' if one else 'originals are'} on this hub machine and nowhere else.")
        said.append(
            f"**The files you attached to messages.** `~/.fleet/attachments` on the hub machine held {n} "
            f"file{'' if n == 1 else 's'}, {weight} in all, when this copy was made. These are your own files "
            "and no credential of anybody's, and they are left out on purpose: you sent them from your own "
            "machine, so you hold the originals, and the hub throws them away itself after ninety days. What it "
            "costs you is that the records in this copy still name every one of them — what it was called, how "
            "big it was, which message carried it — and the file itself will not open. If that is the wrong "
            f"trade for you, that folder is an ordinary folder: copy it off the hub machine whenever you like, "
            f"and it is {weight}." + also)
        steps.append(
            "**Put the attachments back**, if you took a copy of that folder: write it to `~/.fleet/attachments` "
            "on the new hub machine, owned by the hub user, mode 700. Nothing breaks if you do not. The messages "
            "keep their text, and an attachment that will not open is the whole of the loss.")
    shares = found.get("links") or {}
    if shares.get("present") and shares.get("links") != 0:
        # Teams design 4, S11: one line, only with the part loaded and a link or an invite to end
        said.append(
            "**Your shared chats in the Founderizer app.** A restore ends each share of your agents with the people "
            "on your People list, also on the same machine: the keys of their devices are not in this copy, and the "
            "hub's own key file names the records of before. Send each of them a new invite from their page in "
            "People.")
    if not said:
        said.append(
            "**Nothing else.** When this copy was made your hub had no GitHub App, no Google account, no "
            f"connected MCP server and no attached file, so {more}the vault keys above are the whole of what is "
            "missing from it.")
    elif had_none:
        said.append("Your hub had no " + " and no ".join(had_none) + ", so there is nothing of those to put back.")
    said = "\n\n".join(textwrap.fill(one, 110) for one in said)
    # a link stays whole on its line, also one with a hyphen and one longer than the line: no link of today needs it,
    # and a later step's words could put one at the end of a line
    wrap = functools.partial(textwrap.fill, width=110, subsequent_indent="   ", break_on_hyphens=False,
                             break_long_words=False)
    steps = "".join(f"{n}. {wrap(one)}\n" for n, one in enumerate(steps, 6))
    if steps:
        steps += "\n" + textwrap.fill(
            "Until each of those is done, an agent that reaches for what is missing is told so and stops. "
            "Nothing quietly half-works, and none of it is urgent at three in the morning.", 110) + "\n"
    return said, steps


def central_notes(entry):
    """RESTORE.md's words about the central vault: (an item for "What is in it", a paragraph for "What is NOT in it",
    the claim that no key is in the copy). A hub with no central vault says nothing of one."""
    import textwrap
    entry, claim = entry or {}, "**There is no password, no token and no key anywhere in this copy**"
    if entry.get("in"):
        return (textwrap.fill(f"- `{CENTRAL_MEMBER}`: your central vault's store and its key, both sealed. The key is "
                              f"sealed to your recovery key, so only your recovery code opens that key. The hub never "
                              f"opens it. The Founderizer app cannot open it either, even with that code, and a "
                              f"restore does not put it back. After a restore on a new hub server you add the logins "
                              f"and keys that you saved again, the API keys of your agents' model accounts too. So "
                              f"keep your own record of them.", 110, subsequent_indent="  ") + "\n", "",
                "The Founderizer app cannot open the vault part of this copy.\n"
                "**The passwords, tokens and keys of your central vault are in this copy only sealed**")
    if entry.get("vault"):
        return ("", textwrap.fill(f"**Your central vault.** Its store is not in this copy: {entry.get('why')}. The "
                                  f"secrets in it are on the hub machine and nowhere else.", 110) + "\n\n", claim)
    return "", "", claim


def packed_notes(manifest):
    """What RESTORE.md says of a packed copy: the name of the member with the records; the words after that member's;
    a paragraph on the tasks' delivered files, which such a copy leaves out; and the words on the hub that takes it.
    For any other copy, the name BACKUP_DB and no words."""
    if "packed" not in manifest:
        return BACKUP_DB, "", "", ""
    name, left = manifest["packed"]["name"], manifest["outputs"]["left"]
    unpacks = "`gunzip`" if name == BACKUP_DB_GZIP else "`xz -d`, which a Linux server has and a Mac has not,"
    return (name, f"""
  This copy has the form for an older Founderizer app, which reads no records of more than 2 GB. So the hub
  packed them. {unpacks} makes the database of this file.
- `{BACKUP_DB}`: no records. It is here because that app looks for this name.""", f"""\
**The files that your agents delivered** ({left:,}). None is in this copy, because that older app refuses a copy with
such a file at the restore. After a restore on a new machine they are gone, and the fleet says so of each. A copy
that a newer Founderizer app saves holds the newest of them.

""" if left else "", """
   The hub must be of the release that made this copy, or of a later one, as a hub that you install today is. An older
   one can refuse the copy. It then changes nothing, and its answer can read as if the copy was damaged. Update that
   hub, then restore this copy again.""")


def restore_notes(manifest):
    """RESTORE.md, written into the copy itself, because the day somebody reads it is the day the hub is gone."""
    holders = "".join(f"- {name} on {one['machine']} ({one['mode']}): {one['recipient'] or 'no recipient recorded'}\n"
                      for name, one in sorted(manifest["vault"].items())) or "- none\n"
    records, pointer, delivered, newer = packed_notes(manifest)
    pages_in, pages_out = pages_notes(manifest.get("pages"))
    elsewhere, reconnect = hub_only_notes(manifest.get("hub_only") or {},
                                          ("the artifacts above and " if pages_out else "") +
                                          ("the delivered files and " if delivered else ""))
    delivered = pages_out + delivered
    central_in, central_out, no_key = central_notes(manifest.get("central_vault"))
    return f"""# This is one copy of your fleet

Made {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(manifest['made_at']))} by your own hub,
fleet {manifest['fleet_id']}, at revision {(manifest['revision'] or 'unknown')[:12]}.

## What is in it

- `{records}`: every record the hub holds — tasks and their results, goals, duties and their cases, every
  conversation, the grants record, the log, and this fleet's own id, `fleet_id`.{pointer}
- `{BACKUP_CONFIG}`: your own configuration — `team.json`, each agent's profile and skills, and your own
  knowledge. These live only in the hub machine's checkout, so they go with that disk.
- `{BACKUP_MANIFEST}`: what is in this copy, with the SHA-256 of each file.
{pages_in}{central_in}
## What is NOT in it

Two kinds of thing: what no copy can carry, and what this one leaves out on purpose. Both are below, and both
are about **your** hub as it stood when this copy was made, not a list of what a fleet might have.

{delivered}**The vault store keys.** Each machine that holds logins has its own key, in a folder only that machine's vault
user can open. Founderizer cannot read it and cannot copy it, and a new key would leave every saved value
unreadable. So the logins a broker made are lost with that machine — including the passwords of accounts your
agents opened, which nobody ever saw. The machines that hold one:

{holders}
Keep anything you cannot afford to lose in your own password manager as well.

{central_out}{elsewhere}

{no_key}, and that is what makes it a thing you can
keep where you keep your own files. Every secret in the records is a salt and a hash; `team.json` holds names —
a repository, an account, a server — and a name opens nothing. A copy carrying a live GitHub key would be a
different object, and it would need somewhere to hide.

**One exception: `owner-access.key`.** A copy that Founderizer for Mac saved (Save copy, and the copies that it
keeps by itself) can hold that file, which the app adds after the hub wrote this one. It is your fleet's owner
access key, with no passphrase: whoever has it and reaches one of your Linux servers over SSH logs in there as
root, and root on the hub's server can read every secret that the fleet keeps there. Keep a copy that holds that
file as you keep the fleet itself, not where others can read it.

## Putting it back when the hub machine is gone

**This is written for the day this file is the only thing you have.** No checkout, no notes, nothing you
remembered. Everything in this section is public and holds no secret of yours, which is exactly why it is in
here: the day somebody reads it is the day nothing else is left.

1. **Founderizer for Mac is at https://founderizer.com.** Download it there and open it. That address is the only
   one you have to know, because the app carries both ways of putting a hub on a machine and asks you for what it
   needs as it goes.
2. **A new small Linux server becomes the hub, one that has run no hub before.** Ubuntu 22.04, 24.04 or 26.04, or
   Debian 12 or 13, with root, and nothing else on port 8765; a €5 VPS is enough.

   **Before the install, give the new server the lost hub's address.** Your other machines look for the hub at that
   address only, so at another one no agent comes back. It is the lost hub's address on your Tailscale network, and
   it starts with `100.`. On the page Machines of Tailscale's admin console
   (https://login.tailscale.com/admin/machines):

   - Choose Add device, then Linux server. Give it the tag that the lost hub has in the list, if it has one. Then, on
     the new server, run the line that you get, as root.
   - Write down the lost hub's address. Then remove the lost hub from the list.
   - Open the new server's menu in the list, and change its IPv4 address to the one that you wrote down.

   **Then install the hub.** For this you type nothing in the server's console: the app either installs over your own
   SSH connection, or hands you one block to paste into the agent you already run. The server keeps the address that
   you gave it. The app claims the hub at the end, which is what makes your Mac its owner, and you now have an empty
   fleet.
3. **Restore copy**, in the app under Settings › Backup, and give it this file. The app's menu Founderizer ›
   Settings… opens Settings, also while a setup fills the window. The app reads this file first and tells
   you what is in it before it sends anything.
4. The hub checks the copy, writes your configuration back onto its configuration ref, puts the records in place
   and restarts itself. It keeps the new machine's own addresses, so the app stays connected, and it takes back
   this fleet's own id, so it is the same fleet as before.{newer}
5. Each agent machine joins again as it did the first time, and each vault store is made again.
{reconnect}
Without the app, on the new hub machine: stop the hub service (`systemctl --user stop fleet-hub`), run
`python3 -m hub --restore <this file>` in the hub's code folder, then start it (`systemctl --user start fleet-hub`).

## Read the open tasks before you let them run

These records are from {time.strftime('%d %B %Y at %H:%M UTC', time.gmtime(manifest['made_at']))}. A task that was
open then is open again now, and its agent cannot know what the old machine did after this copy was made. That is
**rule 9** of RULES.md — check before repeating — and after a restore it is yours, not theirs: go through the open
tasks first and cancel anything whose work may already have left the building. A send, a post, a payment or an ad
launch does not come back.

The hub lets go of the steps of a task's sessions, of its answers to what the agents read and of the start texts of
the task's attempts 90 days after the task ended, and of its answers to what an agent read outside a task 90 days
after it read it. So after a restore, those of each task that ended more than 90 days before go, as the fleet works
again, and this file still holds them.

A copy nobody has ever put back is not a copy. Try it once on a spare machine before you need it. While your hub
still works, leave out the address part of step 2: the spare machine keeps an address of its own.
"""


def disk_room(path):
    """The bytes that this user may still write on the disk of `path`, or None when the system does not say."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return st.f_bavail * st.f_frsize


def size_words(n, rounding=None):
    """A size as the Mac app writes one (FleetHealth.storageWords): 1024-based, with one decimal, "830 KB",
    "117.4 MB", "1.2 GB". `rounding` "down" or "up" rounds its last digit that way, with no error of a float: a
    refusal for room writes what is free rounded down and what is needed rounded up, as the Mac app does, because
    both rounded to the nearest read the same near the bound ("The hub's server has 1.1 GB free. A copy needs 1.1 GB
    there", from 60 MiB under the need: the validator's finding W1 of 22 November 2026)."""
    if n < 1024:
        return f"{max(n, 0):,} B"
    size, unit = n / 1024, 0
    while size >= 1024 and unit < 4:
        size, unit = size / 1024, unit + 1
    if rounding in ("down", "up"):
        scale, whole = (1 if unit == 0 else 10), 1024 ** (unit + 1)
        size = (n * scale // whole if rounding == "down" else -(-n * scale // whole)) / scale
    return f"{int(size):,} KB" if unit == 0 else f"{size:,.1f} {('KB', 'MB', 'GB', 'TB', 'PB')[unit]}"


def records_folder():
    """The folder of the records: where the passing files of a copy go, on the disk whose room they need. The hub's
    start names their file (CFG["db_path"]); without that name, the file that DB has open."""
    return os.path.dirname(os.path.abspath(CFG.get("db_path") or q1("PRAGMA database_list")["file"]))


def copy_folder():
    """A new folder of mode 700 beside the records, for the passing files of one copy: the owner's, or the one that a
    release's schema check reads (release_work). Beside the records, and not in the system's temporary folder: that one
    is memory on some systems (Debian 13 keeps /tmp in memory), and it can be on another disk than the one whose room
    copy_fits or records_room read. A person who can read its files can read the records in the same folder already, so
    they open nothing new."""
    import tempfile
    return tempfile.mkdtemp(prefix=COPY_PART, dir=records_folder())


def copy_leftovers_gone(db_path):
    """At each start, before the records are opened: the passing folders of a copy (COPY_PART) that a hub which was
    killed left beside the records go, because the owner's rule leaves no copy on a host. Only folders of that prefix,
    never a link. Returns how many went."""
    gone = 0
    with contextlib.suppress(OSError):
        with os.scandir(os.path.dirname(os.path.abspath(db_path))) as there:
            for one in there:
                if one.name.startswith(COPY_PART) and one.is_dir(follow_symlinks=False):
                    shutil.rmtree(one.path, ignore_errors=True)
                    gone += 1
    return gone


def copy_fits(zip64=False, pages=0):
    """Before a copy writes anything (ui_backup, under LOCK): whether it is a packed copy (records_packed), for
    backup_read, or a Refusal when the records cannot go into one copy now. Records of more than COPY_FORMAT_MAX bytes
    need Zip64: a client without COPY_ZIP64 (zip64 false) does not read it and gets a packed copy, but not while
    copy_too_large says that such a copy cannot hold them, and not of records that no restore takes back
    (COPY_UNPACK_ZIP64, packed_stated): 413, copy_over_format. It gets one for records just under COPY_FORMAT_MAX too,
    by at most BACKUP_OUTPUTS_SPARE: the owner's files and the vault's member beside them can pass what it unpacks
    (RESTORE_UNPACK), and the hub packed such a copy for minutes and refused it, at each try. The artifacts' files
    (`pages`, their bytes: pages_bytes) count with the records there: such a client gets a packed copy, where the
    records are small, before one that has no room for an artifact. The hub's disk needs room for two files beside each
    other for a moment, and COPY_RESERVE beside them, because a full disk stops the hub itself (507, copy_no_room, with
    what is free and what the copy needs, its files and that reserve, as the Mac app writes a size: so the words never
    say that the disk has more than the copy needs). The two are the records' file and the zip, at most two times the
    records, the tasks' files and the artifacts'. In a packed copy they are the records' file and its member, of at
    most RESTORE_UNPACK, and then, with the records' file gone, that member and the zip, which holds it and the copy's
    other files. Records that hardly get smaller bring these two near the two that are counted, or a few MiB past them
    at most, for which COPY_RESERVE has room. A disk whose room the system does not say is not refused."""
    records = q1("PRAGMA page_count")[0] * q1("PRAGMA page_size")[0]
    packed = records + pages > COPY_FORMAT_MAX - BACKUP_OUTPUTS_SPARE and not zip64
    if packed and (records > COPY_UNPACK_ZIP64 or copy_too_large(records)):
        raise Refusal(413, code="copy_over_format")
    beside = min(records + pages, RESTORE_UNPACK) if packed else records + pages + min(
        q1("SELECT COALESCE(SUM(size), 0) FROM task_output_files WHERE lost IS NULL")[0], BACKUP_OUTPUTS_BYTES)    # R15
    free, need = disk_room(records_folder()), records + beside + COPY_RESERVE
    if free is not None and free < need:
        raise Refusal(507, code="copy_no_room", names={"free": size_words(free, "down"),
                                                       "need": size_words(need, "up")})
    return packed


def copy_too_large(records):
    """Whether copy_fits refuses a packed copy of `records` bytes with no try: at least as many as the last that one
    could not hold (records_packed keeps them in COPY_OVER), of this database and in the last COPY_OVER_HOLD seconds.
    After that time one more copy is tried, because records of the same size can pack smaller. So is one at once after
    a release that packs in another way or gives the member more room (copy_packing): the hub kept what the release
    before could not do. A time ahead of the hub's clock and a value of another form (a restored or hand-edited
    database, or a release that kept no `packing`) count for nothing."""
    try:
        last = json.loads(kv_get(COPY_OVER) or "{}")
    except (ValueError, RecursionError):
        return False
    at = stored_time(last.get("at")) if isinstance(last, dict) else None
    return at is not None and 0 <= now() - at < COPY_OVER_HOLD and last.get("db") == kv_get("db_id") and \
        last.get("packing") == copy_packing() and type(last.get("bytes")) is int and records >= last["bytes"]


def copy_packing():
    """How this hub packs the records of a packed copy, and the most bytes that their member may have: the words by
    which copy_too_large knows its own refusal from one of another release."""
    return f"{records_form()[0]} {COPY_XZ} {COPY_BLOCK} {RESTORE_UNPACK - BACKUP_OUTPUTS_SPARE}"


def records_pinned():
    """(a read connection whose read transaction holds the records of this moment, its turn), or None where DB has no
    read connection (reader: records that are not in WAL mode, a test's own database), or where its read cannot start.
    Call it under LOCK: every writer commits under LOCK, so this moment is the one of the configuration and the facts
    that the caller reads beside it, and the records are then written from it with LOCK free (backup_packed), as
    state_moment reads the state. records_let_go ends it."""
    try:
        got = reader()
    except sqlite3.Error:
        return None
    if got is None:
        return None
    try:
        got[0].execute("BEGIN")
        got[0].execute("SELECT count(*) FROM sqlite_master").fetchone()     # the read begins: the moment
    except sqlite3.Error:
        got[0].close()
        return None
    except BaseException:
        got[0].close()
        raise
    return got


def records_let_go(pinned):
    """The read connection of records_pinned, its read transaction ended, back for the next read (reader_back)."""
    if pinned is None:
        return
    conn, turn = pinned
    try:
        conn.execute("ROLLBACK")            # it read only: this ends its read transaction
    except sqlite3.Error:
        conn.close()
    else:
        reader_back(conn, turn)


def records_file(source, folder):
    """The records of `source` as one database file in `folder`, and its path: DB under LOCK, or a read connection
    whose read transaction holds a moment (records_pinned). SQLite's backup writes them page by page, so each row keeps
    its row id: ui_requests is a table whose row id is a key, and VACUUM INTO gives no such promise in SQLite's
    documentation. The file is new (O_EXCL, O_NOFOLLOW, mode 600) and has the header of rollback mode: bytes 18 and 19
    (the file format's write and read versions) are 1 and 1 where SQLite's backup copies the 2 and 2 of the WAL mode of
    the hub's records (wal_on). A hub from before 22 November 2026 reads a copy's records as an image in memory, and
    SQLite opens no image in WAL mode from memory (https://www.sqlite.org/c3ref/deserialize.html). The pages are the
    whole records either way, and a hub that takes the copy puts them in WAL mode again at its start. Three numbers of
    its first 100 bytes, the change counter, its copy and the schema cookie, are those of a new file, and no restore
    reads them. Never inside a write of DB: SQLite's backup answers "busy" to a source in a write, and Python asks
    again for ever.

    The copy carries no QR of a WhatsApp link that waits (chat_link.qr): it binds the phone that scans it to the fleet's
    number, so only the owner's own hand reads it (UI-API.md 1.395), and a copy goes to a folder and to a tool's
    take_backup. secure_delete writes its text over in the copy's pages."""
    if source is DB and DB.in_transaction:
        raise RuntimeError("records_file runs outside a transaction")
    path = os.path.join(folder, COPY_RECORDS)
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    with contextlib.closing(sqlite3.connect(path)) as target:
        target.execute("PRAGMA journal_mode=OFF")       # a passing file: no journal beside it, and no wait for the disk
        target.execute("PRAGMA synchronous=OFF")
        source.backup(target)
    with open(path, "r+b") as f:
        if f.read(20)[18:20] == b"\x02\x02":
            f.seek(18)
            f.write(b"\x01\x01")
    # the QR, in the file of rollback mode now: no WAL file beside it, and nothing written where no QR waits
    with contextlib.closing(sqlite3.connect(path)) as target:
        for pragma in ("journal_mode=OFF", "synchronous=OFF", "secure_delete=ON"):
            target.execute(f"PRAGMA {pragma}")
        with target:                    # its own transaction, committed at the block's end
            target.execute("UPDATE chat_link SET qr=NULL WHERE qr IS NOT NULL")
    return path


def file_digest(path, into=None):
    """(the size, the SHA-256) of the file at `path`, read in pieces of COPY_PIECE: never whole in memory. With `into`,
    a file open for writing, each piece goes there too: the two are then of the bytes that it got."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for piece in iter(lambda: f.read(COPY_PIECE), b""):
            digest.update(piece)
            size += len(piece)
            if into is not None:
                into.write(piece)
    return size, digest.hexdigest()


@contextlib.contextmanager
def records_opened(path):
    """A connection to the database file at `path` that reads it and nothing else, closed at the end: read-only and
    immutable, so SQLite writes no journal, no WAL and no shared memory file beside it and takes no lock, also for a
    file with the header of WAL mode (a hub's records file put in a zip by hand, or the copy of a hub that wrote that
    header), which a plain read-only open refuses, or opens with a WAL beside it."""
    # "file://" and an empty authority: a path that begins with "//" stays a path
    conn = sqlite3.connect(f"file://{urllib.parse.quote(os.path.abspath(path))}?mode=ro&immutable=1", uri=True)
    try:
        yield conn
    finally:
        conn.close()


def backup_read(folder, central=None, packed=False, zip64=False, ahead=None):
    """What a copy of this fleet reads from the hub, at one moment: the records, the owner's configuration and the
    facts of the manifest. Call it under LOCK. Where DB has a read connection (records_pinned), that connection holds
    the records' moment and backup_packed writes them from it with LOCK free, so LOCK is held for the moment and the
    configuration only; else the records are written into `folder` here (records_file). central: what
    central_backup() gave, asked before LOCK was taken, because the central vault's socket is never asked under it;
    without it, the copy says that the central vault was not asked. packed: what copy_fits gave for this copy. The facts
    of a packed copy have the key `packed`, which backup_packed fills in, and it holds none of the tasks' delivered
    files: `outputs.left` counts them all, because an app that needs a packed copy refuses their names at the restore,
    when the old machine is gone. zip64: the client of the copy reads Zip64, and unpacks more (backup_pages). ahead:
    what pages_ahead gave before LOCK was taken, because it reads the files of every artifact; without it, they are read
    here. What it returns is for backup_packed, which needs no lock, and which ends the read connection's moment and the
    pins of the store's files that the copy holds."""
    export, entry = central or (None, {"in": None, "vault": False, "why": "the central vault was not asked for this "
                                                                          "copy"})
    ahead = pages_ahead() if ahead is None else ahead       # it writes rows of kits: before the records are read too
    fleet = fleet_id()          # before the records are read: it is made on first use, and the copy needs it in
    pinned = records_pinned()
    try:
        # the records themselves: a restore reads them, not the manifest
        records = os.path.join(folder, COPY_RECORDS) if pinned else records_file(DB, folder)
        config = owner_files()
        facts = {"format": BACKUP_FORMAT, "made_at": now(), "fleet_id": fleet, "db_id": kv_get("db_id"),
                 "revision": kit_revision(), "agents": sorted(agents()),
                 # a copy: backup_packed writes these facts with no lock, and this one is TEAM's own object
                 "hub": json.loads(json.dumps(TEAM.get("hub"))),
                 "vault": vault_holders(),
                 # What this hub had on its own disk and this copy has not, in counts only: RESTORE.md turns it
                 # into the paragraph that names what stops working. Never a value (hub_only_files).
                 "hub_only": hub_only_files(),
                 # What the last six-hourly check said about these records. A copy of a corrupt database is worth
                 # taking and is not worth trusting, and a restore refuses one, so the copy says which it is.
                 "integrity": kv_get("integrity"),
                 # Owner feature central_vault: whether this copy carries the central vault's sealed store, and if
                 # not, why, in one line (central_backup). Public keys and a count, never a value.
                 "central_vault": entry}
        member = central_member(export)
        if packed:
            facts["packed"] = {}
        pages, left = backup_pages(facts, config, member, zip64, ahead)
        if pages or left:       # a copy of a fleet with no artifact says nothing of them
            facts["pages"] = pages_facts(pages, left)
        if packed:
            outputs = [], q1("SELECT COUNT(*) FROM task_output_files")[0]
        else:
            outputs = backup_outputs(facts, config, member, pages)
        # R15: the tasks' delivered files of the hub's store that this copy holds, and that it left out
        facts["outputs"] = {"files": len(outputs[0]), "bytes": sum(size for _, _, size in outputs[0]),
                            "left": outputs[1]}
        # under LOCK with the rows that name them, until backup_packed ends: else a new send of a task could leave such
        # a blob with no row before backup_packed pinned it, and the sweep take it (the R15 second reader's B2-4)
        blob_pin([sha for _, sha, _ in outputs[0]])
    except BaseException:
        records_let_go(pinned)
        raise
    return export, (records, pinned), dict(config, **{BACKUP_STORED: outputs[0], BACKUP_PAGES: (pages, left)}), facts


BACKUP_STORED = "\0stored"          # backup_read's list of the store's files in its `config`: no path is this
BACKUP_PAGES = "\0pages"            # and what backup_pages gave


def copy_measures(facts, records, config, member, pages, most, unpack):
    """(the bytes of fleet.json, the bytes of the central directory, the members, the room for more files in bytes,
    whether the copy can have Zip64) of a copy with these `facts`, `records` bytes of records, the owner's files
    `config`, the central vault's member (central_member) and the artifacts' files `pages`, by the weight of each
    artifact (pages_weight): what backup_pages and backup_outputs count from, each file that they add by
    manifest_file_bytes and copy_member_bytes. The room is at most
    `most`, and within what the copy's client unpacks (`unpack`) less BACKUP_OUTPUTS_SPARE. The records' size and
    SHA-256 are known only later (backup_packed sums the file that it writes from the pinned read), so they stand at
    their largest in fleet.json, a few bytes of margin."""
    rest = copy_manifest(facts, (2 ** 63 - 1, "0" * 64), config, member, [])
    brought = [sum(some) for some in zip(*{one[4]["id"]: one[4]["weight"] for one in pages}.values())] or [0] * 4
    others = records + brought[0] + sum(one["bytes"] for name, one in rest["files"].items() if name != BACKUP_DB)
    room = max(0, min(most, unpack - others - BACKUP_OUTPUTS_SPARE))
    # Only a copy whose files can pass ZIP64_LIMIT can have Zip64 (backup_packed): files of more than RESTORE_UNPACK
    # less BACKUP_OUTPUTS_SPARE together, which the room above keeps every other copy under
    zip64 = others + room > RESTORE_UNPACK - BACKUP_OUTPUTS_SPARE
    members = [BACKUP_MANIFEST, "RESTORE.md", *rest["files"], *([BACKUP_DB_PACKED] if "packed" in facts else [])]
    directory = sum(copy_member_bytes(name, zip64) for name in members)
    return (len(manifest_bytes(rest)) + brought[1], directory + brought[2] + brought[3] * COPY_ZIP64_FIELD * zip64,
            len(members) + brought[3], room, zip64)


COPY_ZIP64_FIELD = 4 + 3 * 8        # copy_member_bytes' largest extra field of a member, in a copy that can have Zip64


def copy_key_file(path):
    """Whether the clients of a copy read this path as a name of the fleet's access key, by their own rule (key_member
    of owner_mcp.py, the widest of their three checks): its last part, split at "/" and "\\", is one of COPY_KEY_NAMES,
    in any case of ASCII and with any dots and spaces after it. They keep nothing of a copy that holds such a file,
    because only the app puts the key into a copy, and no hub does. As bytes, like theirs: lower() of text makes ASCII
    letters of some others too."""
    return re.split(rb"[/\\]", path.encode())[-1].rstrip(b". ").lower() in {name.encode() for name in COPY_KEY_NAMES}


def backup_outputs(facts, config, member, pages=()):
    """([(path, sha256, size)] of the tasks' delivered files of the hub's store that a copy holds, (R15), the count of
    those that it leaves out): newest task first, within BACKUP_OUTPUTS_FILES and BACKUP_OUTPUTS_BYTES, within what the
    copy's client unpacks (`unpack` below), and within the copy's fleet.json (BACKUP_MANIFEST_MAX) and central directory
    (BACKUP_DIRECTORY_MAX) that a restore reads, beside what the copy's other members take of the three: the records,
    the facts of its manifest but `outputs`, the owner's files `config`, the central vault's member (central_member) and
    the artifacts' files `pages` (backup_pages). With a fixed 256 MiB kept for the owner's files and that member, a
    fleet with more in them could have every copy refused (copy_over_restore). Each file adds its entry of `files` to
    fleet.json (manifest_file_bytes) and its member to the directory (copy_member_bytes); some 7,000 files of usual
    paths passed the manifest's bound, and every copy was refused. A file of the mark `lost`, whose bytes the copy that
    this hub was restored from did not hold (outputs_not_copied), is left out and counted, and so is a file with a name
    of the fleet's access key (copy_key_file) or with a NUL, where zipfile cuts the member's name, so that it is not the
    one that fleet.json has and can be the key's: no delivery takes a NUL, only a damaged row has one. Under LOCK, with
    the records of the copy's moment."""
    import zipfile
    records, held = q1("PRAGMA page_count")[0] * q1("PRAGMA page_size")[0], sum(one[2] for one in pages)
    # records past ZIP64_LIMIT make a copy that only a client of COPY_ZIP64 takes, and that one unpacks more. So do
    # records and artifacts together that no other client unpacks: backup_pages keeps them under this for each other one
    unpack = COPY_UNPACK_ZIP64 if records > zipfile.ZIP64_LIMIT or (
        held and records + held > RESTORE_UNPACK - BACKUP_OUTPUTS_SPARE) else RESTORE_UNPACK
    rows = read_rows("SELECT path, sha256, size, lost FROM task_output_files ORDER BY task DESC, path")
    # the counts of `outputs` at their largest: backup_readable can still lower them (files, bytes) or raise one (left,
    # at most every row). It also raises `bytes` where the size in a row is too small. No bound here counts that;
    # copy_over_restore asks the bounds of the whole copy.
    manifest, directory, entries, room, zip64 = copy_measures(
        dict(facts, outputs={"files": BACKUP_OUTPUTS_FILES, "bytes": BACKUP_OUTPUTS_BYTES, "left": len(rows)}), records,
        config, member, pages, BACKUP_OUTPUTS_BYTES, unpack)
    kept, total = [], 0
    for r in [r for r in rows if r["lost"] is None]:    # the restored copy did not hold it: none to read now
        if "\0" in r["path"] or copy_key_file(r["path"]):     # one such file, and the clients keep nothing of the copy
            continue
        more = manifest_file_bytes(r["path"], r["sha256"], r["size"]), copy_member_bytes(r["path"], zip64)
        if len(kept) >= min(BACKUP_OUTPUTS_FILES, BACKUP_ENTRIES_MAX - entries) or total + r["size"] > room or \
                manifest + more[0] > BACKUP_MANIFEST_MAX or directory + more[1] > BACKUP_DIRECTORY_MAX:
            break
        kept.append((r["path"], r["sha256"], r["size"]))
        total, manifest, directory = total + r["size"], manifest + more[0], directory + more[1]
    return kept, len(rows) - len(kept)


def copy_manifest(facts, records, config, member, stored, pages=()):
    """fleet.json of a copy, as an object (manifest_bytes): its `facts`, and `files`, each member's size and SHA-256:
    the records' (records: (size, sha256)), the owner's files `config`, the central vault's member (central_member,
    or None), the tasks' delivered files `stored` (backup_outputs) and the artifacts' files `pages` (backup_pages),
    which a packed copy names in its `packed` (backup_packed). backup_packed writes it, and backup_outputs counts with
    it, so the two cannot differ."""
    brought = {name: {"bytes": size, "sha256": sha} for name, sha, size, _data, _row in pages}
    if "packed" in facts and brought:
        facts, brought = dict(facts, packed=dict(facts["packed"], pages=brought)), {}
    return dict(facts,
                files={BACKUP_DB: {"bytes": records[0], "sha256": records[1]},
                       **{BACKUP_CONFIG + path: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                          for path, data in config.items()},
                       **({CENTRAL_MEMBER: {"bytes": len(member), "sha256": hashlib.sha256(member).hexdigest()}}
                          if member else {}),
                       **{path: {"bytes": size, "sha256": sha} for path, sha, size in stored}, **brought})


def sizes_stated(listed):
    """{name: the bytes} that a copy's fleet.json states of the members `listed`; 0 for one that states none."""
    return {name: says["bytes"] if isinstance(says, dict) and type(says.get("bytes")) is int else 0
            for name, says in listed.items()}


def copy_listed(manifest):
    """{name: {bytes, sha256}} of each member of a copy that its fleet.json lists: `files`, and the artifacts' files of
    a packed copy (copy_manifest)."""
    return {**manifest["files"], **manifest.get("packed", {}).get("pages", {})}


def central_member(export):
    """The central vault's member of a copy (CENTRAL_MEMBER), its bytes, from what central_backup() exported; None
    without one."""
    return json.dumps(export, indent=2, sort_keys=True).encode() if export else None


def manifest_file_bytes(path, sha, size):
    """The bytes that one more entry of `files` adds to fleet.json (manifest_bytes), in whichever place its sorting
    puts it: its text and the separator that parts it from its neighbour, counted by manifest_bytes itself."""
    return len(manifest_bytes({"files": {"": 0, path: {"bytes": size, "sha256": sha}}})) - \
        len(manifest_bytes({"files": {"": 0}}))


def copy_member_bytes(name, zip64=False):
    """The bytes of the member `name` in a copy's central directory, which a restore reads (zip_file_shape): zipfile's
    fixed header of 46 bytes and the name as zipfile encodes it (ZipInfo cuts it at a NUL; ASCII or UTF-8 give the same
    length). A copy has no comment. zipfile writes an extra field only for Zip64, for a member whose size, packed size or
    place in the zip passes ZIP64_LIMIT: zip64 true (a copy that can have Zip64, backup_outputs) counts the largest one,
    its header of 4 bytes and three fields of 8, because the packed sizes, and so the places, are known only as the
    copy is written."""
    import zipfile
    named = len(zipfile.ZipInfo(name).filename.encode("utf-8"))
    return zipfile.sizeCentralDir + named + (COPY_ZIP64_FIELD if zip64 else 0)


def backup_readable(stored):
    """(the files of `stored` (backup_outputs) whose blobs the store gives whole now, the count of the others): each is
    read once to its end (blob_pieces), one piece at a time. A blob that is gone (404) or damaged (500) for good is left
    out of the copy and counted in its `left`, as a file that the copy has no room for is, and the restore of the copy
    marks it `lost` (outputs_not_copied): else one such file refused every later copy, and nothing cleared it (the R15
    second reader's B2-2, round 2). A store whose key cannot be read now (503) refuses the copy: that fault passes, and
    a copy without those files would lose them on a new machine. So each file is read twice, here and into the zip:
    fleet.json, which names every file of the copy, comes first in it. The size here is the one of the bytes that the
    store gave, and not the one of the file's row (blob_size, one read of the blob's head at the delivery): with a wrong
    size in the row, fleet.json stated that one, and a restore on a new machine refused each later copy with the
    file."""
    kept, lost = [], 0
    for path, sha, _size in stored:
        try:
            size = sum(map(len, blob_pieces(sha)))
        except BlobFault as e:
            if e.status == 503:
                raise Refusal(503, f"a task's delivered file cannot be read now ({e}), so no copy was made") from None
            lost += 1
            continue
        kept.append((path, sha, size))
    if lost:
        print(f"WARNING: a copy of the fleet left out {lost} delivered file(s) that the hub's store no longer holds "
              f"whole.", flush=True)
    return kept, lost


def backup_packed(read, folder, zip64=False):
    """(the zip's path, its manifest) in `folder`, from what backup_read gave: the records' file where a read
    connection holds their moment, the SHA-256 of each file, RESTORE.md and the compression. It reads nothing of the
    hub but from that read connection, so it runs with LOCK free: for 358 MB of records the sums and the compression
    took 7.4 seconds, and with the lock held the hub answered nobody in that time (measured on 17 November 2026).

    The records are summed and packed in pieces of COPY_PIECE, and their file goes as soon as the zip holds them, so
    the hub's memory holds no copy (the analysis of the owner's question "why is there a backup limit?", 22 November
    2026), and its disk holds the records' file and the zip for a moment, which copy_fits counted. The zip is new
    (O_EXCL, O_NOFOLLOW, mode 600). For a client of COPY_ZIP64 (zip64 true), it has Zip64 only where zipfile needs it:
    records of more than ZIP64_LIMIT bytes (F14 piece 8), or records that pack to more, which are packed once more; a
    copy inside it is the copy of before, byte for byte. For any other client it has no Zip64: a copy that would need
    it is refused (copy_over_format), and records too large for that are in a packed copy (records_packed).
    fleet.json is the zip's first file and states the size and the SHA-256 of each file that a restore reads. So the hub
    has the two of the records' file from a read of it, and those of a packed member from its writing, before it reads
    the file for the zip. A disk can give other bytes then and report no fault: a copy whose zip got other bytes than
    fleet.json states is refused (503). A packed copy's records are read once, for their own sums and for their member:
    bytes that the disk gives wrong there are in both, and nothing here sees them.
    A task's delivered file of the store goes in when its blob reads whole (backup_readable), and an artifact when each
    of its files does (pages_ahead). backup_read's pins of the tasks' files end here, also when it fails.

    The artifacts of a packed copy are in `packed` of fleet.json and not in `files` (copy_listed): the app that needs
    such a copy refuses a name in `files` that it does not know, at the restore, when the old machine is gone; and a hub
    of before this refuses a `packed` with a key that it does not know, so it does not lose them without a word."""
    import zipfile
    export, (records, pinned), config, facts = read
    try:
        config = dict(config)
        stored, (pages, left) = config.pop(BACKUP_STORED, []), config.pop(BACKUP_PAGES, ([], []))
        if pinned is not None:
            try:
                records_file(pinned[0], folder)
            finally:
                records_let_go(pinned)
        stored, lost = backup_readable(stored)
        facts = dict(facts, outputs={"files": len(stored), "bytes": sum(size for _, _, size in stored),
                                     "left": facts["outputs"]["left"] + lost})
        member, small = central_member(export), None
        if "packed" in facts:
            small = os.path.join(folder, COPY_PACKED)
            others = sum(map(len, config.values())) + len(member or b"")
            facts = dict(facts, packed=records_packed(records, small, others))
            pages, over = pages_within(pages, RESTORE_UNPACK - BACKUP_OUTPUTS_SPARE - others - facts["packed"]["bytes"])
            left = left + over
        size, digest = file_digest(records)
        packed = os.path.join(folder, COPY_ZIP)

        def put(zf, info, path, stated, large=False):
            with zf.open(info, "w", force_zip64=large and zip64) as entry:
                sums = file_digest(path, entry)
            if sums != stated:          # after the member's end, where zipfile raises its own error of a size
                print("WARNING: no copy of the fleet was made: the disk gave other bytes of "
                      f"{getattr(info, 'filename', info)} than fleet.json states (stated: {stated[0]} bytes, read: "
                      f"{sums[0]} bytes).", flush=True)
                raise Refusal(503, "Your server's disk gave wrong data while Founderizer made this backup, so no "
                                   "backup was made. Try again. If it happens again, the disk may be failing.")

        def pack(out, large):
            """The zip into `out`; the row of `pages` of an artifact with a file that no longer reads whole, which ends
            it, or None."""
            # The zip's own level counts only for a member that is opened by its name, the packed one: its bytes do not
            # get smaller again, and level 0 costs a twentieth of the time of the default. A ZipInfo has its own level.
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, allowZip64=zip64,
                                 compresslevel=0 if small else None) as zf:
                for name, data in [(BACKUP_MANIFEST, manifest_bytes(manifest)), ("RESTORE.md", notes),
                                   (BACKUP_DB, None),
                                   *((BACKUP_CONFIG + path, data) for path, data in config.items()),
                                   *([(CENTRAL_MEMBER, member)] if member else [])]:
                    # the copy of an hour ago, byte for byte
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    if data is not None:
                        zf.writestr(info, data)
                        continue
                    # a member written in pieces has its Zip64 header only when it is asked for at its start; with
                    # no Zip64 (zip64 false), records past the bound raise zipfile's RuntimeError at their end
                    put(zf, info, records, (size, digest), large)
                if small:
                    put(zf, facts["packed"]["name"], small, (facts["packed"]["bytes"], facts["packed"]["sha256"]))
                for name, sha, held, data, row in pages:    # a file at a time, each at most PAGE_FILE_MAX
                    data = page_bytes(sha, held) if data is None else data
                    if data is None:
                        return row
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    zf.writestr(info, data)
                for path, sha, _size in stored:     # R15: each in pieces from the store, never whole in memory
                    info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    try:
                        with zf.open(info, "w") as entry:
                            for piece in blob_pieces(sha):
                                entry.write(piece)
                    except BlobFault as e:
                        raise Refusal(503, f"a task's delivered file cannot be read now ({e}), so no copy was "
                                           f"made") from None

        with os.fdopen(os.open(packed, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w+b") as out:
            large = size > zipfile.ZIP64_LIMIT
            while True:
                if pages or left:
                    facts = dict(facts, pages=pages_facts(pages, left))
                manifest = copy_manifest(facts, (size, digest), config, member, stored, pages)
                notes = restore_notes(manifest).encode()
                try:
                    gone = pack(out, large)
                # zipfile's two errors of a size that needs Zip64: with allowZip64 off, a directory or a member past
                # ZIP64_LIMIT (LargeZipFile); and a member opened with no Zip64 header that packs to more (RuntimeError)
                except (zipfile.LargeZipFile, RuntimeError):
                    if not zip64:
                        raise Refusal(413, code="copy_over_format") from None
                    if large:       # once more, with the header, for records that pack to more than ZIP64_LIMIT
                        raise
                    large = True
                else:
                    if gone is None:
                        break
                    # its file read whole a moment ago (pages_ahead), and the zip's first member, fleet.json, has it
                    pages, left = [one for one in pages if one[4]["id"] != gone["id"]], [*left, (gone, "damaged")]
                out.seek(0)
                out.truncate()
        if left:
            pages_left_said(facts["pages"])
        os.remove(records)
        if small:
            os.remove(small)
        return packed, manifest
    finally:
        blob_let_go([sha for _, sha, _ in read[2].get(BACKUP_STORED, [])])


def records_packed(records, into, others):
    """`packed` of a packed copy's fleet.json. The records' file at `records` becomes the packed member of that copy
    (records_form), in the new file `into` (O_EXCL, O_NOFOLLOW, mode 600), and then the copy's BACKUP_DB takes its place
    there, the database with no record (BACKUP_POINTER). One read of the records sums them and packs them, because the
    client waits 600 seconds for its first byte. The member holds no name and no time, so equal records give equal
    bytes. The records go once the member is on the disk (fsync), so the two are beside each other only until then
    (copy_fits).

    The member has the room that `others` leaves of what the client unpacks (RESTORE_UNPACK), less BACKUP_OUTPUTS_SPARE:
    the bytes of the owner's files and of the central vault's member. Records that need more are refused with the part
    of the member that passes it (copy_over_format), before that part reaches the disk and before any zip, and their
    size is kept for copy_too_large."""
    most = RESTORE_UNPACK - BACKUP_OUTPUTS_SPARE - others
    sums, sizes = (hashlib.sha256(), hashlib.sha256()), [0, 0]      # of the records, and of their packed member
    (name, packer), piece = records_form(), True
    with open(records, "rb") as source, packer() as squeeze, \
            os.fdopen(os.open(into, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
        while piece:
            piece = source.read(COPY_PIECE)
            parts = piece, squeeze.compress(piece) if piece else squeeze.flush()
            for n, part in enumerate(parts):
                sums[n].update(part)
                sizes[n] += len(part)
            if sizes[1] > most:
                kv_set(COPY_OVER, json.dumps({"bytes": os.path.getsize(records), "db": kv_get("db_id"), "at": now(),
                                              "packing": copy_packing()}))
                raise Refusal(413, code="copy_over_format")
            out.write(parts[1])
        out.flush()
        os.fsync(out.fileno())
    os.remove(records)
    with contextlib.closing(sqlite3.connect(records)) as pointer:
        pointer.execute(f'CREATE VIEW kv AS SELECT * FROM "{name}, {BACKUP_POINTER}"')
    whole, member = ({"bytes": size, "sha256": one.hexdigest()} for size, one in zip(sizes, sums))
    return {"name": name, **member, "records": whole}


def records_form():
    """(the name of the member with a packed copy's records, what makes its packer) of this hub. A packer takes the
    records as zlib's compressobj does. gzip's form is for a Python that was built without lzma: such a hub makes the
    packed copies that each hub made before, until its records outgrow them."""
    if lzma is None:
        return BACKUP_DB_GZIP, lambda: contextlib.nullcontext(zlib.compressobj(wbits=31))      # 31: gzip's own form
    return BACKUP_DB_PACKED, XzPacker


class XzPacker:
    """The packer of xz's form: `compress(piece)` takes the next bytes of the records and gives what is packed of them
    so far, and `flush()` gives the rest. Each COPY_BLOCK bytes of the records become one whole .xz file, and the files
    are one after the other in the order of the records, which `xz -d` reads as one. So COPY_PACKERS threads pack at the
    same time, each its own block, with Python's interpreter free for the hub's other threads but for some 20 ms at the
    start of a block and some 10 at its end: for 10 GB of records, one thread alone needs some nine of the ten minutes
    that the client waits. Of the records, at most COPY_PACKERS + 1 blocks are in memory. An error of a thread comes out
    of the next call here, so no copy has a part missing."""

    def __init__(self):
        self.pool = concurrent.futures.ThreadPoolExecutor(COPY_PACKERS, "copy-packer")
        self.block, self.size, self.going = [], 0, collections.deque()

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.pool.shutdown()

    def compress(self, piece):
        self.block.append(piece)
        self.size += len(piece)
        if self.size < COPY_BLOCK:
            return b""
        self.start()
        return self.going.popleft().result() if len(self.going) > COPY_PACKERS else b""

    def flush(self):
        if self.block:
            self.start()
        return b"".join([one.result() for one in self.going])

    def start(self):
        self.going.append(self.pool.submit(xz_file, self.block))
        self.block, self.size = [], 0


def xz_file(pieces):
    """These bytes of the records as one .xz file."""
    squeeze = lzma.LZMACompressor(filters=[{"id": lzma.FILTER_LZMA2, **COPY_XZ}])
    return b"".join([*map(squeeze.compress, pieces), squeeze.flush()])


def manifest_bytes(manifest):
    """fleet.json, as a copy carries it."""
    return json.dumps(manifest, indent=2, sort_keys=True).encode()


def restore_memory(sizes):
    """The bytes that a restore (read_bundle) holds in memory of a copy whose members have these `sizes` (name: bytes):
    the owner's files and the central vault's member. At most RESTORE_MEMORY; copy_over_restore asks the same of each
    copy that the hub serves, so the two cannot differ."""
    return sum(max(0, size) for name, size in sizes.items()
               if name == CENTRAL_MEMBER or name.startswith(BACKUP_CONFIG))


def copy_over_restore(path, manifest, zip64=False):
    """The words of the first limit of a restore (read_bundle) that the copy at `path` with this manifest passes, or
    None. Each copy that the hub serves is one that a restore takes, on the Mac app and on the hub (ui_backup's 413).
    For a client of COPY_ZIP64 (zip64 true), the room on the disk of a restore is the new machine's, which the hub
    cannot know; the members that a restore holds in memory stay inside RESTORE_MEMORY, and all the copy's members
    together inside COPY_UNPACK_ZIP64, as the Mac app counts them: also fleet.json and RESTORE.md, which the manifest
    does not name. For any other client, the Mac app of an older release, a restore unpacks at most RESTORE_UNPACK:
    records of a raw image with secure_delete and no VACUUM pack 8:1 to 30:1, so a fleet can state more than that in a
    small copy, and its copy would be refused only at the restore, when the old machine is gone. The zip is read from
    its end and its central directory alone (zip_file_shape)."""
    files, most = sum(entry["bytes"] for entry in copy_listed(manifest).values()), RESTORE_UNPACK
    if "packed" in manifest:        # a member too, which `files` does not name
        files += manifest["packed"]["bytes"]
    if zip64:
        files += len(manifest_bytes(manifest)) + len(restore_notes(manifest).encode())
        most = COPY_UNPACK_ZIP64
    if files > most:
        return (f"the copy holds {-(-files // MIB):,} MiB of files, and a restore unpacks at most "
                f"{most // MIB:,} MiB")
    memory = restore_memory({name: entry["bytes"] for name, entry in manifest["files"].items()})
    if memory > RESTORE_MEMORY:
        return (f"the copy holds {-(-memory // MIB):,} MiB of files that a restore holds in memory, and a restore "
                f"holds at most {RESTORE_MEMORY // MIB:,} MiB")
    with open(path, "rb") as f:
        entries, directory = zip_file_shape(f)
    if entries > BACKUP_ENTRIES_MAX:
        return f"the copy holds more than {BACKUP_ENTRIES_MAX:,} files, and a restore takes at most {BACKUP_ENTRIES_MAX:,}"
    if directory > BACKUP_DIRECTORY_MAX:
        return (f"the copy's list of files is larger than {BACKUP_DIRECTORY_MAX // MIB} MiB, and a restore reads at "
                f"most {BACKUP_DIRECTORY_MAX // MIB} MiB")
    if len(manifest_bytes(manifest)) > BACKUP_MANIFEST_MAX:
        return (f"the copy's {BACKUP_MANIFEST} is larger than {BACKUP_MANIFEST_MAX // MIB} MiB, and a restore reads "
                f"at most {BACKUP_MANIFEST_MAX // MIB} MiB")
    return None


def backup_bundle(folder, central=None, zip64=False, packed=False):
    """One copy of this fleet into `folder`, for a caller that holds LOCK for all of it: (the zip's path, its
    manifest), with the arguments of backup_read and backup_packed. ui_backup holds LOCK for backup_read only."""
    return backup_packed(backup_read(folder, central, packed, zip64), folder, zip64)


def read_bundle(path, records_into, ready=None):
    """The copy at `path`, read and checked: {manifest, records, records_bytes, config, central}. It refuses anything it
    cannot stand behind, because what comes next replaces a fleet. Nothing here trusts a name or a size in the zip:
    every member is read and its SHA-256 is compared with the manifest's. records is `records_into`, the file into
    which the records were unpacked in pieces, with a running SHA-256 and no further than the size that the manifest
    states and one byte, so no copy is whole in the hub's memory (the analysis of the owner's question "why is there a
    backup limit?", 22 November 2026). A refusal removes that file. The records of a packed copy come from its packed
    member (packed_stated, packed_unpacked), and everything here is about those. central is the central vault's sealed
    store (CENTRAL_MEMBER) as the copy carries it, or None: it is never a file a restore writes, and the hub never opens
    it.

    The artifacts' files wait in a folder of their own beside the records and go into the hub's store (pages_stored)
    only when all of this passed, and `ready`, the caller's own check of what this returns, which refuses the copy as
    well: a copy that is refused leaves no page in the store. A start removes what a killed hub left of that folder
    (copy_leftovers_gone). An artifact that is not whole here after that refuses nothing: the hub's log names it.

    The configuration members are read into memory, each no further than its stated size and one byte: together with
    the records they stay inside the room on the disk (restore_room), and together inside RESTORE_MEMORY."""
    import tempfile
    try:
        with tempfile.TemporaryDirectory(prefix=COPY_PART, dir=os.path.dirname(os.path.abspath(records_into)),
                                         ignore_cleanup_errors=True) as waiting:
            bundle, pages, kits = bundle_read(path, records_into, waiting)
            if ready is not None:
                ready(bundle)
            pages_stored(pages, kits, waiting)
        with records_opened(records_into) as records:
            short, newer = pages_short(records)
        if short:
            print(f"WARNING: this hub does not hold the files of {', '.join(f'PG-{pid}' for pid in short)} whole after "
                  f"the read of a copy of the fleet. A restore of it brings back the title and the rows of each such "
                  f"artifact, and it stays closed until its agent writes a new version of it.", flush=True)
        if newer:
            print(f"WARNING: {', '.join(f'PG-{pid}' for pid in newer)} of a copy of the fleet needs a newer "
                  f"Founderizer. This hub holds the files of each such artifact whole, and it stays closed here until "
                  f"the hub has the release that made it.", flush=True)
        return bundle
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.remove(records_into)
        raise


def bundle_read(path, records_into, waiting):
    """read_bundle's work, which leaves the records' file to read_bundle on a refusal: (what read_bundle returns,
    {(sha256, size)} of the artifacts' files that the store takes from the folder `waiting`, their kits), the last two
    for pages_stored."""
    import zipfile
    with contextlib.ExitStack() as stack:
        try:
            f = stack.enter_context(open(path, "rb"))
            # before zipfile opens the copy, whose constructor holds some 500 bytes for each entry
            entries, directory = zip_file_shape(f)
            if entries > BACKUP_ENTRIES_MAX or directory > BACKUP_DIRECTORY_MAX:
                raise Refusal(422, "this file is not a copy of a fleet")
            f.seek(0)
            zf = stack.enter_context(zipfile.ZipFile(f))
            names = set(zf.namelist())
            if BACKUP_MANIFEST not in names:
                raise Refusal(422, f"this file carries no {BACKUP_MANIFEST}, so it is not a copy of a fleet")
            # zipfile unpacks an entry of bzip2 or LZMA whole at its first read, whatever its size (a few KB held GB,
            # 22 November 2026); a copy that this hub writes packs each file with deflate (backup_zip), and encrypts none
            if any(info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or
                   info.flag_bits & ZIP_FLAGS_UNREAD for info in zf.infolist()):
                raise Refusal(422, "this file is not a copy of a fleet")
            # the manifest no further than BACKUP_MANIFEST_MAX, where a longer one is cut: 64 MiB of spaces before its
            # object held 141 MiB
            with zf.open(BACKUP_MANIFEST) as entry:
                manifest = json.loads(entry.read(BACKUP_MANIFEST_MAX))
        except (zipfile.BadZipFile, zlib.error, EOFError, ValueError, OSError, RecursionError, NotImplementedError):
            # RecursionError: json's own, for a fleet.json of 200,000 [ (a copy of 435 bytes); NotImplementedError:
            # zipfile's constructor, for an entry that needs a version above 6.3
            raise Refusal(422, "this file is not a copy of a fleet") from None
        if not isinstance(manifest, dict):          # [1], 7 or NaN
            raise Refusal(422, "this file is not a copy of a fleet")
        if manifest.get("format") != BACKUP_FORMAT:
            raise Refusal(422, f"this copy is format {manifest.get('format')!r} and this hub reads format "
                               f"{BACKUP_FORMAT}")
        listed = manifest.get("files")
        if not isinstance(listed, dict) or BACKUP_DB not in listed:
            raise Refusal(422, f"this copy does not list its own {BACKUP_DB}")
        # The sizes that the manifest states are the copy's own word: a copy of 65,523 bytes that stated 64 MiB of
        # records made the hub unpack them and held 128 MiB. Together they stay inside the room on the disk of the
        # records, and those held in memory inside RESTORE_MEMORY, so each read below, of its stated size and one byte,
        # is inside them too.
        stated = sizes_stated(listed)
        packed = packed_stated(manifest, stated, zf)
        if packed and "pages" in packed:        # the artifacts' files of a packed copy, read as those of `files`
            listed = copy_listed(manifest)
            stated = sizes_stated(listed)
        # an artifact's member of a size that none has is not read below, so its number asks for no room either
        files = sum(max(0, size) for name, size in stated.items() if size <= PAGE_FILE_MAX or
                    not page_backup_member(name)) + (packed["records"]["bytes"] if packed else 0)
        memory = restore_memory(stated)
        if memory > RESTORE_MEMORY:
            raise Refusal(422, f"this copy states {-(-memory // MIB):,} MiB of files that a restore holds in memory, "
                               f"and a restore holds at most {RESTORE_MEMORY // MIB:,} MiB")
        restore_room(os.path.dirname(os.path.abspath(records_into)), files)
        read, kits, kit_files, pages = {}, {}, {}, {}
        for name, says in listed.items():
            if name.startswith(BACKUP_CONFIG) and COPY_KEY_NAME.match(name) and \
                    CONFIG_PLACES.match(name[len(BACKUP_CONFIG):]):
                continue        # a skill file of a copy's key name, from a copy of before such names were refused
            output = re.match(r"outputs/(T-[1-9][0-9]{0,17})/", name)     # R15: a task's file, for the hub's store
            output = bool(output and outputs_allow(output.group(1)).match(name))
            page_member = page_backup_member(name)      # an artifact's file, by page-box.json's one rule (C5)
            if name not in (BACKUP_DB, CENTRAL_MEMBER) and not output and not page_member and not (
                    name.startswith(BACKUP_CONFIG) and CONFIG_FILES.match(name[len(BACKUP_CONFIG):])):
                raise Refusal(422, f"this copy carries {name}, which is not a file a restore may write")
            if page_member:
                # A file that is not there, or that is not the one of the manifest, is not kept, and the restore goes
                # on: its artifact stays closed (pages_short names it), and one artifact does not keep a fleet from
                # its owner on the day when the old machine is gone
                pid, rel = PAGE_BACKUP_PREFIX.match(name).groups()
                try:
                    if name not in names or not isinstance(says, dict) or type(says.get("bytes")) is not int or not (
                            0 <= says["bytes"] <= PAGE_FILE_MAX) or not (
                            isinstance(says.get("sha256"), str) and PAGE_SHA.fullmatch(says["sha256"])) or \
                            says["bytes"] != zf.getinfo(name).file_size:
                        raise Refusal(422, "not the file that the copy's manifest describes")
                    with zf.open(name) as entry:
                        if page_path_reserved(rel):     # of its kit, and no file of the artifact's own: kits_restored
                            kit_file_read(entry.read, says["bytes"], says["sha256"], kit_files)
                            kits.setdefault(int(pid), {})[rel] = says["sha256"]
                        else:
                            page_write_stream(entry.read, says["bytes"], says["sha256"], waiting)
                            pages[int(pid), rel] = says["sha256"], says["bytes"]
                except (Refusal, zipfile.BadZipFile, zlib.error, EOFError, ValueError):
                    pass
                except OSError as e:        # a full disk is no fault of one artifact
                    raise Refusal(503, f"the hub cannot keep {name} of this copy now: {e.strerror or e}") from None
                continue
            if name not in names:
                raise Refusal(422, f"this copy lists {name} and does not carry it")
            if output:
                if not isinstance(says, dict) or not (isinstance(says.get("sha256"), str) and
                                                      BLOB_SHA.fullmatch(says["sha256"])):
                    raise Refusal(422, f"{name} in this copy is not the file its own manifest describes")
                if not blob_there(says["sha256"]):  # the store holds these bytes already: nothing to read
                    try:
                        with zf.open(name) as entry:
                            blob_put_stream(entry.read, max(0, stated[name]), says["sha256"])
                    except BlobFault as e:
                        if e.status == 400:
                            raise Refusal(422, f"{name} in this copy is not the file its own manifest describes") \
                                from None
                        raise Refusal(e.status, f"the hub cannot keep {name} of this copy now: {e}") from None
                    except (zipfile.BadZipFile, zlib.error, EOFError, ValueError):
                        raise Refusal(422, "this file is not a copy of a fleet") from None
                continue
            # at most the bytes that the manifest states, and one more: a deflate entry is unpacked only that far. A
            # file that does not unpack (a wrong CRC-32) is no copy, nor one whose local name says that it is UTF-8 and
            # is not: zipfile's open raises UnicodeDecodeError (a copy of 286 bytes)
            most = max(0, stated[name])
            try:
                with zf.open(name) as entry:
                    if name == BACKUP_DB:
                        size, digest = records_unpacked(entry, records_into, most)
                    else:
                        read[name] = entry.read(most + 1)
                        size, digest = len(read[name]), hashlib.sha256(read[name]).hexdigest()
            except (zipfile.BadZipFile, zlib.error, EOFError, ValueError):
                raise Refusal(422, "this file is not a copy of a fleet") from None
            # its size too, exactly: a member one byte longer than both sizes stated, whose digest the manifest gave,
            # passed the read of the stated size and one byte (the validator of R14, 1 December 2026)
            if not isinstance(says, dict) or digest != says.get("sha256") or size != stated[name] or \
                    size != zf.getinfo(name).file_size:
                raise Refusal(422, f"{name} in this copy is not the file its own manifest describes")
            if name == BACKUP_DB:
                records_bytes = packed_unpacked(zf, packed, records_into) if packed else size
    # Two files of the copy that the disk of a Mac holds as one (the case or the form of their letters): the restore
    # would write one over the other there, and a Mac's checkout would hold either (the design "Only the hub's own
    # commits steer a machine", P2).
    seen = {}
    for name in sorted(read):
        other = seen.setdefault(releases.folded(name), name)
        if other != name:
            raise Refusal(422, f"this copy carries {other} and {name}, which the disk of a Mac holds as one file")
    central = read.pop(CENTRAL_MEMBER, None)
    try:
        with records_opened(records_into) as check:
            bad = [str(r[0]) for r in check.execute("PRAGMA quick_check")]
            if bad != ["ok"]:
                raise Refusal(422, "the records in this copy do not pass SQLite's own check: " + "; ".join(bad[:3]))
            row = check.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()
            if not row or not row[0]:
                raise Refusal(422, "the records in this copy carry no fleet id, so they are not a fleet")
            manifest["fleet_id"] = row[0]
            pages, kits = pages_restored(check, pages), kits_restored(check, kits, kit_files)
    except sqlite3.Error as e:
        raise Refusal(422, f"the records in this copy cannot be opened: {e}") from None
    return {"manifest": manifest, "records": records_into, "records_bytes": records_bytes, "central": central,
            "config": {name[len(BACKUP_CONFIG):]: data for name, data in read.items()}}, pages, kits


def records_unpacked(entry, into, most):
    """(the size, the SHA-256) of the records member `entry` of a copy, unpacked into the file `into` in pieces of
    COPY_PIECE, no further than `most` bytes and one, and on the disk (fsync) before this returns. The file is made
    anew (O_TRUNC, O_NOFOLLOW, mode 600): the staged copy is beside the records, under their name (stage_restore)."""
    digest, size = hashlib.sha256(), 0
    with os.fdopen(os.open(into, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as out:
        while size <= most:
            piece = entry.read(min(COPY_PIECE, most + 1 - size))
            if not piece:
                break
            digest.update(piece)
            out.write(piece)
            size += len(piece)
        out.flush()
        os.fsync(out.fileno())
    return size, digest.hexdigest()


def packed_stated(manifest, stated, zf):
    """`packed` of the fleet.json of the copy `zf`, whose `files` state these sizes (stated), or None for a copy without
    that key, whose records are its BACKUP_DB. With the key, the records are in the packed member and nowhere else, so
    any form of it but the one of records_packed is refused before a byte is unpacked, and never read as no key: another
    hub would then restore another fleet from the same copy. The zip holds the member once, with the size that `packed`
    states, and BACKUP_DB is no larger than a database with no record (BACKUP_POINTER_MAX). The two sizes stay inside
    what a hub makes, whatever the room on the disk: a member of at most RESTORE_UNPACK bytes, and records of at most
    COPY_UNPACK_ZIP64. `pages`, which only a copy with artifacts has (copy_manifest), names files of artifacts that
    `files` does not name, and nothing else.

    The member's name says its form: xz's, or gzip's, which the packed copies of the first releases have. No hub writes
    a member of one of these names that `packed` does not name. It can hold another fleet than the one that would come
    back, so a copy with it is refused too."""
    says, there = manifest.get("packed"), zf.namelist()
    named, whole = (says.get("name"), says.get("records")) if isinstance(says, dict) else (None, None)
    for name in (BACKUP_DB_PACKED, BACKUP_DB_GZIP):
        if name in there and name != named:
            raise Refusal(422, f"this copy carries {name}, and its {BACKUP_MANIFEST} does not say that the records are "
                               f"there")
    if "packed" not in manifest:
        return None
    name = BACKUP_DB_GZIP if named == BACKUP_DB_GZIP else BACKUP_DB_PACKED      # another name: no such member
    if not isinstance(whole, dict) or set(says) - {"pages"} != {"name", "bytes", "sha256", "records"} or \
            set(whole) != {"bytes", "sha256"} or \
            any(type(one["bytes"]) is not int or not 1 <= one["bytes"] <= most or not isinstance(one["sha256"], str) or
                not BLOB_SHA.fullmatch(one["sha256"])
                for one, most in ((says, RESTORE_UNPACK), (whole, COPY_UNPACK_ZIP64))) or \
            [info.file_size for info in zf.infolist() if info.filename == name] != [says["bytes"]] or \
            stated[BACKUP_DB] > BACKUP_POINTER_MAX:
        raise Refusal(422, f"{name} in this copy is not the file its own manifest describes")
    pages = says.get("pages", {})
    if not isinstance(pages, dict) or any(not page_backup_member(one) or one in stated for one in pages):
        raise Refusal(422, "this copy names files of artifacts that a restore may not write")
    if name == BACKUP_DB_PACKED and lzma is None:
        raise Refusal(422, f"Founderizer cannot unpack {name} of this copy on this server, because the Python here has "
                           f"no lzma module. Restore the copy on a server whose Python has it")
    return says


def packed_unpacked(zf, packed, into):
    """The size of the records of a packed copy, unpacked from its packed member (packed: packed_stated) into the file
    `into`. That file holds the copy's BACKUP_DB until then, which must have no fleet id: an older hub reads that one,
    so a copy with a fleet in each would put another fleet onto an older hub than onto this one. No further than the
    size that `packed` states for the records and one byte (records_unpacked), and one whole member in its form
    (GzipMember.whole) with the sizes and the SHA-256 of `packed`, its own and the records'."""
    import zipfile
    name, whole = packed["name"], packed["records"]
    with contextlib.suppress(sqlite3.Error), records_opened(into) as pointer:
        if pointer.execute("SELECT 1 FROM kv WHERE k='fleet_id'").fetchone():
            raise Refusal(422, f"this copy carries the records of a fleet in {BACKUP_DB} and in {name}")
    try:
        with zf.open(name) as entry:
            member = (GzipMember if name == BACKUP_DB_GZIP else XzMember)(entry)
            size, digest = records_unpacked(member, into, whole["bytes"])
            ended = member.whole()
    except (zipfile.BadZipFile, zlib.error, EOFError, ValueError):
        raise Refusal(422, "this file is not a copy of a fleet") from None
    if not ended or (size, digest) != (whole["bytes"], whole["sha256"]) or \
            (member.size, member.sha256.hexdigest()) != (packed["bytes"], packed["sha256"]):
        raise Refusal(422, f"{name} in this copy is not the file its own manifest describes")
    return size


class GzipMember:
    """What the one gzip member in `entry` (a file of a zip) unpacks to, as records_unpacked reads it: `read(n)` gives
    at most `n` bytes, so a member that unpacks to more than it states costs no more than those. Not Python's gzip
    module, which reads a second member, and zeros, after the first as a part of it. `size` and `sha256` are of the
    bytes read from `entry`."""

    def __init__(self, entry):
        self.entry, self.inflate, self.left = entry, zlib.decompressobj(31), b""
        self.size, self.sha256 = 0, hashlib.sha256()

    def packed(self):
        piece = self.entry.read(COPY_PIECE)
        self.size += len(piece)
        self.sha256.update(piece)
        return piece

    def read(self, n):
        """The next bytes, at most `n` (1 or more); b"" at the member's end, and where `entry` ends before it."""
        part, piece = b"", True
        while piece and not part and not self.inflate.eof:
            piece = self.left or self.packed()
            part = self.inflate.decompress(piece, n)        # with b"": what zlib holds of the output still
            self.left = self.inflate.unconsumed_tail
        return part

    def whole(self):
        """Whether the member ended, with its own check of its sum and its size, at the last byte of `entry`."""
        return self.inflate.eof and not self.inflate.unused_data and not self.packed()


class XzMember(GzipMember):
    """The same of the member in xz's form: whole .xz files, one directly after the other to the last byte of `entry`
    (XzPacker). The form also allows zeros after a file, and no hub writes them: they are refused here, as any other
    bytes. A file whose head asks for more than COPY_XZ_MEMORY to unpack it is refused before it gets that memory. So is
    a member of more than COPY_XZ_FILES files: an empty file costs 32 bytes, and the hub a little time."""

    def __init__(self, entry):
        super().__init__(entry)
        self.files = 0
        self.next(b"")

    def next(self, left):
        """The next .xz file of the member, whose first bytes are `left`."""
        self.files += 1
        if self.files > COPY_XZ_FILES:
            raise ValueError("more .xz files than a copy has")
        self.inflate, self.left = lzma.LZMADecompressor(lzma.FORMAT_XZ, COPY_XZ_MEMORY), left

    def read(self, n):
        part = b""
        try:
            while not part:
                if self.inflate.eof:
                    left = self.inflate.unused_data or self.packed()
                    if not left:
                        break                       # the member's end
                    self.next(left)
                piece = b""                         # what lzma holds of the input or the output still
                if self.inflate.needs_input:
                    piece, self.left = self.left or self.packed(), b""
                    if not piece:
                        break                       # `entry` ends before it
                part = self.inflate.decompress(piece, n)
        except lzma.LZMAError as e:
            raise ValueError(f"not whole .xz files: {e}") from None
        return part


def restore_room(folder, need):
    """A Refusal (507, restore_no_room) when the disk of `folder` has less room than `need` bytes and COPY_RESERVE,
    which stays free because a full disk stops the hub itself; the sizes as the Mac app writes a size, the need with that
    reserve in it. Not DISK_LOW: yesterday's copy went back onto a hub that had room for its records and less than 2 GiB
    besides (the validator's finding 2 of piece 3, 22 November 2026). A disk whose room the system does not say is not
    refused. ui_restore asks it for the body before it reads a byte of it, and read_bundle for the files that the copy
    states before it unpacks one."""
    free, need = disk_room(folder), need + COPY_RESERVE
    if free is not None and free < need:
        raise Refusal(507, code="restore_no_room", names={"free": size_words(free, "down"),
                                                          "need": size_words(need, "up")})


def fleet_has_records():
    """Whether this hub already holds a fleet's work. A restore puts another fleet's records where these are, so
    it is for a new machine; a hub that has worked keeps what it has unless the owner says to replace it."""
    return any(q1(f"SELECT 1 FROM {table} LIMIT 1") for table in WORK_TABLES)


def restored_team(bundle, reset=None):
    """The `team.json` a restore writes: the saved fleet, standing on the new machine.

    Everything that says who this fleet is — its agents, their roles, machines, runtimes and grants — comes from
    the copy. Everything that says where this fleet is now stays as the new hub's own installer wrote it: the
    addresses (including the owner's Mac, which claimed this hub) and the hub block. Taking the old addresses
    would point the new fleet at the dead machine and lock the owner out of it. The vault store of the hub's own
    server is this machine's too (own_vault_store): `reset` gets the agents there whose vault goes back to none."""
    try:
        team = json.loads(bundle["config"]["team.json"])
        if not isinstance(team, dict):
            raise ValueError("team.json must be an object")
    except (KeyError, ValueError) as e:
        raise Refusal(422, f"the team.json in this copy cannot be read: {e}") from None
    here, there = (TEAM.get("hub") or {}).get("machine"), (team.get("hub") or {}).get("machine")
    try:
        # Each hub's machine has its name in Tailscale, so the two can differ: the copy's agents of its hub machine
        # move to this one first, and a machine of the copy at an address that this hub names otherwise goes
        if here and there and here != there and here not in (team.get("addresses") or {}):
            team = renamed_machine_team(team, there, here)
        ours = TEAM.get("addresses") or {}
        team["addresses"] = dict({m: ip for m, ip in (team.get("addresses") or {}).items()
                                  if m in ours or ip not in ours.values()}, **ours)
        # A device of the copy at an address that is now a machine's (the owner's computer claimed this hub from the
        # owner's other computer, a device of the copy) is that machine from now on
        devices_off_machines(team)
        # A holding of the fleet's own servers (patch) on a machine that this fleet does not have under that name
        # goes: the owner's app records it again for the machines that it reads on this hub.
        named = {h for a in (team.get("agents") or {}).values() if isinstance(a, dict) and
                 isinstance(a.get("servers"), dict) for h in a["servers"]}
        patch_dropped(team, named - set(team["addresses"]))
        if TEAM.get("hub"):
            team["hub"] = TEAM["hub"]
        own_vault_store(team, reset if reset is not None else [])     # the hub's own server: this machine's vault
        # the copy's own MCP servers, as its hub took them: a rule that came later refuses no restore (team_problem
        # says it on the board, and no session gets such a server)
        # The owner's own copy, from before a rule perhaps: two agents of one OS user in it restore, and the hub holds
        # their work until they run in users of their own (os_user_held).
        validate_team(team, kept=team.get("mcp"), shared_ok=os_user_breaches(team) if team_shaped(team) else None,
                      browser_ok=browser_breaches(team))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise Refusal(422, f"this copy and this server do not make a team.json the hub can run: {e}") from None
    return json.dumps(team, indent=2).encode() + b"\n"


OWN_SUFFIX = ".restore.own.json"    # beside the database: this machine's own records, of the copy that waits there
OWN_TAKEN = ".restored.own.json"    # the same file of a copy that an older hub's start took (own_left)


def own_vault_store(team, reset):
    """In the team of a copy, on its way onto this hub (restored_team): the vault store of the hub's own server is
    this machine's. A copy pins the key of the broker that ran on its own hub's server (`vault_stores`, and each
    agent's `vault_recipient`). On another machine that broker is gone: the pin would refuse this machine's broker for
    ever (`vault_store_mismatch`), and a sealed copy for it would be locked to a key that no machine holds. So where
    the copy's pin for that server is another key than this hub's own, this hub's own pin takes its place; and where
    this hub has none, the pin goes, and each agent of that server is back at `"vault": "none"`, to which the hub gives
    the vault again when this machine's broker has reported (default_access_sweep; `reset` gets their names, whose
    marks of a default that ended the start then takes away). A pin for each other machine stays the copy's: that
    machine and its broker did not change. So does the pin of a hub's own server on which the manager holds a broker
    vault, where this hub has no pin of its own."""
    machine = (TEAM.get("hub") or {}).get("machine")
    if not machine or machine not in (team.get("addresses") or {}):
        return
    ours, theirs = store_key(TEAM, machine), store_key(team, machine)
    if theirs is None or theirs == ours:
        return
    there = [a for a in (team.get("agents") or {}).values()
             if isinstance(a, dict) and a.get("machine") == machine and a.get("vault") == "broker"]
    # A manager's vault is set at its installation, and no command and no default gives it one again: where this hub
    # has no pin to give it, the copy's pin stays, as before this function.
    if not ours and any(a.get("role") == "manager" for a in there):
        return
    stores = {m: k for m, k in (team.get("vault_stores") or {}).items() if m != machine}
    if ours:
        stores[machine] = ours
    team.pop("vault_stores", None)
    if stores:
        team["vault_stores"] = stores
    for name, a in (team.get("agents") or {}).items():
        if isinstance(a, dict) and a.get("machine") == machine and a.get("vault") == "broker":
            if ours:
                a["vault_recipient"] = ours
            else:
                a["vault"] = "none"
                a.pop("vault_recipient", None)
                reset.append(name)


OWN_ROWS = {        # {the field of this machine's own records: (its table, that table's key, the columns)}
    # each version of a table has had these columns: a table that lacks one is damaged
    "server": ("server_keys", "server", ("sha256", "created")),
    "reading": ("server_status", "server", ("data", "reported")),
    "first_store": ("first_stores", "machine", ("key", "at", "closed")),
    "agents": ("agent_keys", "agent", ("sha256", "created", "source"))}
OWN_KIT = {"kit_own": KIT_OWN, "kit_restores": KIT_RESTORES, "kit_passed": KIT_PASSED,
           "kit_restore_pending": KIT_RESTORE_PENDING}


def own_server_records(restored, reset=()):
    """What of this hub's records is its own server's and no fleet's, read before a copy replaces the records
    (stage_restore), for the start that takes the copy: {"machine", "server", "reading", "agents", "first_store",
    "here", "vault_reset"}. That start reads the same rows again from the records that it replaces (replaced_own),
    because this hub runs on until then, and takes from here what they do not say.

    `server`: the record of the key of the server service of the hub's own server (sha256, created), or None. Only a
    hub whose own server takes agents has one (hub_shared), and only its installer writes it (hubsetup.hub_server):
    the hub refuses a join from its own address. The key is a file of this machine.
    `reading`: that service's newest reading (data, reported), or None: what this machine said of itself.
    `here`: each agent that runs on the hub's own server now and also in the team of the copy.
    `agents`: the agent key (sha256, created, source) of each of them that has one. Its key is a file in that agent's
    home on this machine.
    `first_store`: the first vault key that the hub kept for this machine (first_stores), or None.
    `vault_reset`: the agents of this server whose vault the copy's team lost on its way here (own_vault_store).
    bundle_staged adds the `id` of the restore and `of`, the db_id of these records (replaced_own).

    A copy's records hold these rows as its own hub had them. On the machine that the copy came from they are the
    same. On a new machine they are of the machine that is gone: until 15 November 2026 a restore there left the new
    server's service unknown to the hub (403 on each of its calls, so no reading and no job), and its manager with a
    key that the hub refused, until root ran the installer again."""
    machine = (TEAM.get("hub") or {}).get("machine")
    here = set(server_agents(machine)) & set(server_agents(machine, restored)) if machine else set()
    own = {field: own_rows_of(field, machine, here, q) for field in OWN_ROWS}
    return dict(own, machine=machine, here=sorted(here), vault_reset=sorted(reset))


def own_rows_of(field, machine, here, read):
    """The `field` of this machine's own records, which `read` gives from its table: the row of the machine or None, and
    of `agents` the row of each agent of `here` that has one."""
    table, key, columns = OWN_ROWS[field]
    of = "" if field == "agents" else f" WHERE {key}=?"
    rows = {r[key]: {c: r[c] for c in columns}
            for r in read(f"SELECT {key}, {', '.join(columns)} FROM {table}{of}", (machine,) if of else ())}
    return rows.get(machine) if of else {name: row for name, row in rows.items() if name in here}


def own_file(path):
    """What the file of this machine's own records at `path` says, always with an id: a file without one gets its
    checksum as its id, and one that is damaged gives that alone, with `damaged`. None where no file is there; an
    OSError where the disk does not give it, which never counts as "none"."""
    try:
        with open(path, "rb") as f:
            text = f.read()
    except FileNotFoundError:
        return None
    id = hashlib.sha256(text).hexdigest()
    try:
        own = json.loads(text)
        for field, (_table, _key, columns) in OWN_ROWS.items():     # only the columns, whatever else it says
            if field in own:
                rows = own[field] if field == "agents" else {"": own[field]}
                rows = {name: row and {c: row[c] if c != "source" else row.get(c) or "helper" for c in columns}
                        for name, row in rows.items()}
                own[field] = rows if field == "agents" else rows[""]
        return dict(own, id=str(own.get("id") or id), vault_reset=list(own.get("vault_reset") or ()),
                    **{"here": list(own["here"])} if "here" in own else {})
    except (ValueError, RecursionError, TypeError, AttributeError, KeyError):
        return {"id": id, "damaged": True}


WITHHELD = {        # {SQLite's code of an error by which the disk or another program did not give the bytes: its words}
    5: "database is locked", 6: "database table is locked", 7: "out of memory",
    8: "attempt to write a readonly database", 10: "disk i/o error", 13: "database or disk is full",
    14: "unable to open database", 15: "locking protocol"}


def withheld(e):
    """Whether the error `e` of a read says that its bytes did not come: the disk, its room, its rights, the memory or
    another program's lock kept them (WITHHELD). Only for that does a start wait, and it never counts as "none". Every
    other error is about bytes that came: they are damaged, and no wait mends them. SQLite's code says which it is from
    Python 3.11 on. Before it, and where an error has no code, its words do: SQLite has one text for each code."""
    if not isinstance(e, sqlite3.Error):
        return isinstance(e, (OSError, MemoryError))
    code = getattr(e, "sqlite_errorcode", None)
    return str(e).lower().startswith((*WITHHELD.values(), "database schema is locked")) if code is None else \
        code & 0xff in WITHHELD             # an extended code has its first one in the last byte


def replaced_own(db_path, own):
    """At the start that takes a copy: this machine's own records as the records at `db_path`, which the copy replaces,
    hold them now, in the form of own_server_records, with their `db_id`. They are newer than `own`, the restore's file:
    the hub ran on after it was written. What is damaged in them (withheld) gives nothing, so the file's counts, and
    `damaged` names it; so does a table that is not there. FileNotFoundError where no records are there, and another
    OSError where the disk does not give them.

    `unread`: they are a copy that an older hub's start left, so their `db_id` can still be the one of the server that
    it came from, and proves nothing about one more copy of that server (copy_made_ready). Their mark of the repository
    writers says so from the start that found that hub's file on (own_left), or the file is still there.

    A row that is not there was removed after the staging, and is None. But the hub can have started empty meanwhile,
    because the old records and the copy were away: then these are `other` records than the ones that the restore was
    staged from (`of` in its file, their db_id), and what they have not says nothing. A file from an earlier version of
    the hub has no `of` and counts as one of these records."""
    os.stat(db_path)
    machine = own["machine"] if "machine" in own else (TEAM.get("hub") or {}).get("machine")
    had = own.get("agents", {})
    here = own.get("here", had if "agents" in own else server_agents(machine))
    found, damaged, kit = {"machine": machine}, [], {}

    def field_of(table, read):
        try:
            return read()
        except Exception as e:
            if withheld(e):
                raise
            damaged.append(table)
    try:
        with contextlib.closing(opened_there(db_path)) as old:
            old.row_factory = sqlite3.Row
            tables = {r["name"] for r in old.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            marks = (*OWN_KIT.values(), KIT_OWN_FLOOR, KIT_FLOOR_WAITS, REPO_WRITERS_MARK, "db_id", "restore_own")
            kv = field_of("kv", lambda: {r["k"]: r["v"] for r in old.execute(
                f"SELECT k, v FROM kv WHERE k IN ({','.join('?' * len(marks))})", marks)} if "kv" in tables else {})
            hurt = {k for k, v in (kv or {}).items() if isinstance(v, bytes)}
            damaged += sorted(hurt)
            other = isinstance(own.get("of"), str) and kv is not None and "db_id" not in hurt and \
                own["of"] != kv.get("db_id") and kv.get("restore_own") != own["id"]
            for field, (table, key, _columns) in OWN_ROWS.items():
                read = field_of(table, lambda: (own_rows_of(field, machine, here, old.execute), {
                    type(r[0]) for r in old.execute(f"SELECT {key} FROM {table}")})) if table in tables else None
                if read is None:
                    continue
                rows, nameless = read[0] or {}, bytes in read[1]        # a damaged name can be any row's
                if field != "agents":
                    rows = {machine: rows} if rows else {}
                names = {*(had if field == "agents" else (machine,))}
                whole = {name: row for name, row in rows.items() if bytes not in map(type, row.values())}
                gone = set() if nameless or other else names - {*rows}
                if len(whole) < len(rows) or nameless and not names <= {*whole}:
                    damaged.append(table)
                if field == "agents":
                    found[field] = {**({} if other else had), **dict.fromkeys(gone), **whole}
                elif whole or gone:
                    found[field] = whole.get(machine)
    except Exception as e:
        if withheld(e):     # the disk, or a program that holds them: not that they have none
            raise e if isinstance(e, OSError) else OSError(errno.EIO, str(e)) from None
        return {"machine": machine, "damaged": ["their file"], "other": False}
    # a write whose fast-forward failed after the restore's commit, or a release push whose follow failed, stays the
    # hub's own, and the next write does not restore over it
    kv = {k: v for k, v in (kv or {}).items() if k not in hurt}
    for field, key in OWN_KIT.items():
        if key not in hurt:
            try:
                kit[field] = json.loads(kv.get(key) or "null")
            except (ValueError, RecursionError):
                damaged.append(key)
    # an empty hub's first start set its floor where the configuration was then (kit_floor_kept), above this machine's
    if not hurt & {KIT_OWN_FLOOR, KIT_FLOOR_WAITS} and not (other and own.get("kit_own_floor")):
        waits = kit_floor_waits(kv)
        kit["kit_own_floor"] = waits["mine"] if waits else kv.get(KIT_OWN_FLOOR)
    unread = kv.get(REPO_WRITERS_MARK) == REPO_WRITERS_NONE or lies_at(db_path + OWN_TAKEN)
    return dict(found, **kit if any(kit.values()) else {}, db_id=kv.get("db_id"), unread=unread, damaged=damaged,
                other=other)


def keep_own_server_records(db, own):
    """Put this machine's own records of its server, `own`, into the records of a copy that `db` has open, inside its
    caller's transaction. Returns the words for the log, a list.

    The server service: this machine's record of its key takes the place of the copy's, and so does this machine's
    reading of itself: the copy's is the reading of a machine that can be gone, and the watch would read that
    machine's facts as this server's (server_watch_sweep). An agent of this server: its key of this machine takes the
    place of the copy's, and the copy's session credentials of it stop. The first vault key of this machine: this
    machine's, or none. An agent whose vault the copy's team lost on its way here gets the hub's default again. The
    hub's own commits (kit_own_kept). A field that `own` has not leaves the copy's."""
    tables = "|".join(table for table, _key, _columns in OWN_ROWS.values())
    for step in sql_steps(SCHEMA):          # a copy from an older version can lack one, and its schema steps come later
        if re.match(rf"CREATE TABLE IF NOT EXISTS ({tables})\b", step):
            db.execute(step)
    kit_own_kept(db, own)
    machine, said = own.get("machine"), []
    if not machine:
        return said

    def replaced(field, name, new):
        """The row of `name` is `new` or gone. The row that was there, {} for none."""
        table, key, columns = OWN_ROWS[field]
        had = db.execute(f"SELECT * FROM {table} WHERE {key}=?", (name,)).fetchone()
        if had and bytes in map(type, tuple(had)):
            said.append(f"the row of {name} in {table} was damaged and counts as none")
        db.execute(f"DELETE FROM {table} WHERE {key}=?", (name,))
        if new:
            db.execute(f"INSERT INTO {table}({key},{','.join(columns)}) VALUES(?{',?' * len(columns)})",
                       (name, *(new[c] for c in columns)))
        return had or {}

    def other(had, new, what):
        return (had[what] if had else None) != (new[what] if new else None)
    if "server" in own:
        service = own["server"]
        if other(replaced("server", machine, service), service, "sha256"):
            said.append(f"the server service of {machine} is this machine's own again" if service else
                        f"the copy's record of a server service of {machine} went: this machine has none")
    if "reading" in own:        # this machine's own reading of itself, or none: never the copy's
        replaced("reading", machine, own["reading"])
    for agent, key in sorted((own.get("agents") or {}).items()):
        if (TEAM.get("agents") or {}).get(agent, {}).get("machine") != machine:
            continue
        if other(replaced("agents", agent, key), key, "sha256"):
            # as each change of an agent's key (revoke_sessions): the copy's session credentials of it stop
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='session_credentials'").fetchone():
                db.execute("UPDATE session_credentials SET revoked=? WHERE agent=? AND revoked IS NULL", (now(), agent))
            said.append(f"{agent} on {machine} has the agent key of this machine again" if key else
                        f"the copy's agent key of {agent} on {machine} went: it was removed on this machine")
    if "first_store" in own:
        first = own["first_store"]
        if other(replaced("first_store", machine, first), first, "key"):
            said.append(f"the first vault key of {machine} is this machine's own again" if first and first["key"] else
                        f"the copy's first vault key of {machine} went: it was of another machine")
    for agent in own.get("vault_reset") or []:      # the default was given on the machine that is gone: it is open again
        kv_put(db, f"default_vault:{agent}", None)
        said.append(f"{agent} on {machine} gets its vault again when this machine's vault has reported")
    return said


def kv_put(db, k, v):
    """kv_set_rows on the connection `db`, inside its transaction: of records that no hub runs on yet."""
    db.execute("DELETE FROM kv WHERE k=?", (k,))
    if v is not None:
        db.execute("INSERT INTO kv(k,v) VALUES(?,?)", (k, str(v)))


def damaged_gone(db):
    """Before a start writes this machine's own records into the ones that `db` has open (copy_made_ready, own_left):
    each mark in kv that is about them and whose text is no UTF-8 counts as none and goes. The start replaces most of
    them, and the hub could read none. Returns the words for the log, a list."""
    marks = (*OWN_KIT.values(), KIT_OWN_FLOOR, KIT_FLOOR_WAITS, REPO_WRITERS_MARK, "db_id", "restored_at",
             "restore_own", "restore_own_rows", "backup_served", "bridge_key_sha256", "bridge_key_rotate")
    hurt = sorted(r["k"] for r in db.execute(f"SELECT k, v FROM kv WHERE k IN ({','.join('?' * len(marks))})", marks)
                  if isinstance(r["v"], bytes))
    for k in hurt:
        kv_put(db, k, None)
    return [f"these marks in the records were damaged and count as none: {', '.join(hurt)}"] if hurt else []


def copy_begins(db, replaced):
    """In the transaction that makes a copy this hub's records (waiting_taken): a new generation, because these records
    came from somewhere else: no helper, session or app state from before the restore may act on them. The fleet id
    comes with the copy and is the one thing kept. So no start finds a copy that looks like this server's own records
    of before: their mark of the repository writers is of another db_id, which proves nothing (repo_writers_mark).

    But a copy of the very records that it replaces (`replaced`, their db_id, None where that proves nothing) is back on
    the server that wrote the later history, so its mark holds on under the new id and the next fill reads what the
    copy lacks."""
    held = dict(tuple(r) for r in db.execute("SELECT k, v FROM kv WHERE k IN ('db_id','restored_at',?)",
                                             (REPO_WRITERS_MARK,)))
    generation = uuid.uuid4().hex[:12]
    if replaced and replaced == held.get("db_id"):
        with contextlib.suppress(WritersUnread):
            commit = repo_writers_mark(held.get(REPO_WRITERS_MARK), held.get)
            kv_put(db, REPO_WRITERS_MARK, json.dumps({"commit": commit, "db": generation}))
    for k, v in (("db_id", generation), ("backup_served", None), ("bridge_key_sha256", None),
                 ("bridge_key_rotate", "1"), ("restored_at", now())):
        kv_put(db, k, v)


def own_left(db_path):
    """What an older hub's start left beside the records at `db_path`: it gave this machine's own records a file
    (OWN_TAKEN) and put them back in a step after the copy's move, so a stop between the two, or a fault, left the
    file. Here they go into the records in one transaction, with the file's id (`restore_own`), and then the file goes.
    A file whose id is in them already only goes. Where such a hub put back all but the floor of the hub's own commits
    (`restore_own_rows`), only the floor is left to do. A damaged file stays, for a person.

    Every row of the file goes in, whatever the times and the log in the records say: they can be of the copy's old
    server, whose clock was another one. So nothing in the records proves that such a hub ran on after that step failed,
    and where one did, this machine's older rows go over the newer ones that it wrote.

    The records keep the generation that the older start left them, a new one or still the copy's: one more would end
    the turn of a session that runs, and lose what a person typed in an app while the hub was away. So where something
    of the file goes in, their mark of the repository writers counts as unread from then on, whatever its db_id
    (REPO_WRITERS_NONE): it can be the copy's.

    Returns the words for the log, a list. Nothing where no records are there: then the file is of the copy that waits
    (own_waiting). An OSError or an sqlite3.Error where it cannot be done now: the file stays."""
    path = db_path + OWN_TAKEN
    own = own_file(path)
    if own is None or not lies_at(db_path):
        return []
    with contextlib.closing(opened_there(db_path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='kv'").fetchone():
            return []                   # an empty database, which a stop in a first start left
        said = damaged_gone(db)
        held = dict(tuple(r) for r in db.execute("SELECT k, v FROM kv WHERE k IN ('restore_own','restore_own_rows')"))
        if held.get("restore_own") != own["id"]:
            kv_put(db, REPO_WRITERS_MARK, REPO_WRITERS_NONE)
            if held.get("restore_own_rows") == own["id"]:
                kit_own_kept(db, {k: v for k, v in own.items() if k == "kit_own_floor"})
            else:
                said += keep_own_server_records(db, own)
            restored_id(db, own["id"])
        db.commit()
    if own.get("damaged"):
        return [f"{os.path.basename(path)}, in which an older version of the hub kept this machine's own records, is "
                f"damaged, so nothing of it could be put back; it stays until a person removes it"]
    with contextlib.suppress(OSError):
        os.remove(path)
    return said


def restored_id(db, id):
    """The records that `db` has open hold this machine's own records of the file with the id `id` (`restore_own`), and
    no mark of an older hub's own two steps (own_left)."""
    for k, v in (("restore_own", id), ("restore_own_rows", None), ("kit_own_floor_waits", None)):
        kv_put(db, k, v)


def own_waiting(db_path):
    """For the copy that waits beside `db_path` (waiting_taken): (this machine's own records, the words for the log).

    Where each of them has two sources, the records that the copy replaces count, because they are the newer one
    (replaced_own), and then the restore's file. That is OWN_SUFFIX, or OWN_TAKEN when an older hub's start stopped
    after it had given it that name and before the copy had its place. What such a start left to do for the records at
    `db_path` themselves goes into them first (own_left). `replaced` says whether there are records to replace. Where
    these are of a hub that started empty meanwhile (`other`), they have only what it got itself, and `file` is the
    restore's file, which counts for the rest. An OSError where the disk does not give one of them now, and never
    FileNotFoundError, which is about the copy."""
    said = []
    try:
        said = own_left(db_path)
    except FileNotFoundError:                           # OWN_TAKEN: a person took it away in this moment
        pass
    except Exception as e:
        if withheld(e):
            raise e if isinstance(e, OSError) else OSError(errno.EIO, str(e)) from None
        said.append(f"the records that the copy replaced could not take in what an older start had left for them "
                    f"({type(e).__name__})")            # damaged records: replaced_own says what they still give
    own = own_file(db_path + OWN_SUFFIX) or own_file(db_path + OWN_TAKEN) or {}
    try:
        old = dict(replaced_own(db_path, own), replaced=True)
    except FileNotFoundError:
        old = {"replaced": False, "damaged": [], "other": False}
    if own.get("damaged"):
        said.append("the file in which the restore kept this machine's own records is damaged" + (
            ", and nothing else holds them" if not old["replaced"] else
            ", so the records that the copy replaced gave them" if not old["damaged"] else ""))
    if old["damaged"]:
        said.append(f"the records that the copy replaced are damaged ({', '.join(old['damaged'])}), so this machine's "
                    f"own records " + ("are as they were when the restore was staged" if own and not own.get("damaged")
                                       else "that they held are gone, and the copy's stay"))
    return {"id": None, **({"id": own["id"], "file": own} if old["other"] else own), **old}, said


def restored_own(db_path):
    """At each start, after the records are open: what a restore left to do for this machine's own records. A copy
    has them in it when it gets its place (waiting_taken), so this is only what an older hub's start left (own_left),
    and the floor of the hub's own commits where git gave no clear answer (kit_floor_settled). It raises nothing: a hub
    that cannot start cannot be reached. What cannot be done now stays for the next start, and the log says so at each
    one. Returns the words for the log, or None."""
    said = []
    try:
        said += own_left(db_path)
    except Exception as e:
        said.append(f"this hub's own records of its server could not be put back ({type(e).__name__}); "
                    f"{os.path.basename(db_path + OWN_TAKEN)} stays for the next start")
        with contextlib.suppress(Exception):        # that mark of own_left still: this hub runs on until then
            if lies_at(db_path + OWN_TAKEN):
                kv_set(REPO_WRITERS_MARK, REPO_WRITERS_NONE)
    try:
        kit_floor_settled()
    except KitFloorUnclear:
        said.append("git gave no clear answer about the floor of this hub's own commits, which the next start decides")
    except Exception as e:
        said.append(f"the floor of this hub's own commits could not be decided ({type(e).__name__}); the next start "
                    f"tries again")
    return "after the copy, " + "; ".join(said) if said else None


def restore_settled(request_id, asked, client, replace):
    """The answer of POST /ui/restore that comes before its staging, as (status, body), or None (ui_restore, under
    kit_lock): the first answer again for the same request_id from the same client with the same copy; 409 for that
    UUID with another client or another copy; 409 for a hub that holds a fleet's work, unless replace=yes."""
    old = q1("SELECT * FROM ui_controls WHERE request_id=?", (request_id,))
    if old:
        if (old["route"], old["body"], old["client"]) != ("restore", asked, client):
            return 409, refusal_words.answer("command_reused")
        return 200, dict(json.loads(old["result"]), replayed=True)
    if fleet_has_records() and not replace:
        return 409, {"error": "This hub already holds a fleet's work. A restore is for a new server."}  # replace=yes
    return None


def restore_ready(bundle):
    """read_bundle's `ready` of each restore: the copy's team is one that this hub can run (restored_team), asked before
    a file of the copy goes into the hub's store. The staging asks again, and writes that answer (bundle_staged)."""
    with LOCK:
        restored_team(bundle)


def stage_restore(path, db_path, commit, replace=False):
    """Put the copy at `path` back: the owner's configuration onto the configuration ref now, and the records beside
    the database for the next start to take (take_restore).

    The records cannot be swapped under a running hub, so this is the two-step: the file is written next to the
    database and the start that follows moves it into place. read_bundle unpacks them into `<database>.restore.part`
    and checks them there, before anything else is written; then the configuration goes, through the same path that
    every owner write uses, so a checkout that is not in order refuses the whole restore before the records have their
    name. Each refusal removes the part file."""
    bundle = bundle_unpacked(path, db_path)
    try:
        return bundle_staged(bundle, db_path, commit, replace)
    finally:
        part_gone(db_path)


def bundle_unpacked(path, db_path):
    """read_bundle for a restore: the records of the copy at `path`, in `<database>.restore.part`. An earlier restore
    that has not given its files their names yet does that first (restore_filled), because that name is its own. What
    is left of one that cannot goes aside (unpublished_aside)."""
    try:
        restore_filled(db_path)
        for copy in restore_copies(db_path):
            with contextlib.suppress(FileNotFoundError):
                lines_told(unpublished_aside(db_path, copy), lambda line: log("hub", line))
    except OSError as e:
        raise not_cleared(e) from None
    return read_bundle(path, db_path + RESTORE_SUFFIX + ".part", restore_ready)


def part_gone(db_path):
    """The end of a restore, and of what a start does for one: the records that it unpacked go, unless they have their
    name already, and so does its small file. While a copy lies there under the id of its restore, both small files
    stay: they alone say what belongs to it (restore_published, unpublished_aside)."""
    with contextlib.suppress(OSError):
        if not restore_copies(db_path):
            for left in (db_path + RESTORE_SUFFIX + ".part", db_path + OWNER_RESTORED + ".part"):
                with contextlib.suppress(OSError):
                    os.remove(left)


def not_cleared(e):
    """The refusal of a restore on a disk that does not let the hub settle what an earlier one left."""
    return Refusal(503, f"Founderizer cannot clear what an earlier restore left on its disk ({e.strerror or e}), so it "
                        f"restores no copy now. Repair the disk of its server, then restore this copy again.")


def lies_at(path):
    """Whether anything has the name `path`. Not os.path.lexists, which says "no" for each fault of the disk."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def numbered(first):
    """`first`, and then `first` with -2, -3 and so on: the names of the refused copies (REFUSED_SUFFIX), and of the
    records that a copy replaced (REPLACED_SUFFIX)."""
    yield first
    for n in itertools.count(2):
        yield f"{first}-{n}"


def unused_name(first):
    """The first of the names numbered(first) with nothing under it, and nothing under the names of the files beside
    such a file: what gets it takes the place of no earlier file."""
    return next(name for name in numbered(first)
                if not any(lies_at(name + beside) for beside in ("", ".json", *SQLITE_SIDE)))


def written_whole(path, what):
    """The file `path` holds `what` as JSON, on the disk, in one step: a stop leaves it as it was or whole, and so does
    a disk that refuses it."""
    fd = os.open(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(what, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(path + ".part", path)
    except Exception:
        with contextlib.suppress(OSError):
            os.remove(path + ".part")
        raise


def restore_copies(db_path):
    """The copies of restores under a name with the restore's own id (bundle_staged)."""
    folder, base = os.path.split(os.path.abspath(db_path))
    return [os.path.join(folder, name) for name in os.listdir(folder)
            if name.startswith(base + RESTORE_SUFFIX) and RESTORE_COPY.fullmatch(name, len(base + RESTORE_SUFFIX))]


def small_summed(says):
    """What a restore writes in its small file (bundle_staged): `says`, and a checksum over all of it."""
    return dict(says, sha256=hashlib.sha256(json.dumps(says).encode()).hexdigest())


def small_file(path):
    """What the small file of a restore at `path` says, when each byte of it is as bundle_staged wrote it, else None: it
    is damaged or gone, or other bytes have its name. An OSError says that the disk does not give it."""
    with contextlib.suppress(FileNotFoundError, ValueError, RecursionError), open(path, "rb") as f:
        if RESTORE_BEGINS.match(f.read(64)):        # not the records that a restore unpacks: they can be large
            f.seek(0)
            whole = f.read()
            says = json.loads(whole)
            says.pop("sha256", None)
            if json.dumps(small_summed(says)).encode() == whole:
                return says
    return None


def restore_published(db_path):
    """(what the small file of a restore says, the path of its copy) while the copy of a published restore has not the
    name yet that a start takes, else None. An OSError says that the disk does not tell; a file that it does not give,
    with no such copy beside it, is only a write that did not finish."""
    try:
        says = small_file(db_path + RESTORE_SUFFIX + ".part")
        copy = says and f"{db_path}{RESTORE_SUFFIX}-{says['id']}"
        return (says, copy) if copy and lies_at(copy) else None
    except OSError:
        if restore_copies(db_path):
            raise
        return None


def unpublished_aside(db_path, copy):
    """What is left of a restore whose copy lies at `copy`, under the restore's id, and which no whole small file
    publishes (restore_published). The lines for the hub's log come back.

    It can be the last copy of a fleet: the small file was damaged, a person moved it or the copy, an older hub removed
    it, or a stop came right in front of the one step of the restore (bundle_staged). So no copy goes here: it goes
    aside as each refused one does (refused_aside). Its marker, for a person to read, is what the small file is by now:
    the damaged one, or the whole one that names this copy and did not get its name."""
    os.stat(copy)       # FileNotFoundError: it has the name that a start takes by now, or a person took it away
    small, unfinished = db_path + RESTORE_SUFFIX + ".part", db_path + OWNER_RESTORED + ".part"
    with contextlib.suppress(OSError):      # one that the disk does not give shows nothing
        if (small_file(unfinished) or {}).get("id") == copy[-32:]:
            small = unfinished
    with contextlib.suppress(FileNotFoundError):
        with open(small, "rb") as f:
            begins = f.read(16)
        if begins not in (b"", b"SQLite format 3\0"):       # not the records that an older hub's restore began to unpack
            os.replace(small, (unused_name(db_path + REFUSED_SUFFIX) if lies_at(copy + ".json") else copy) + ".json")
    why = f"the hub cannot tell what belongs to it: {os.path.basename(db_path)}{RESTORE_SUFFIX}.part is damaged or gone"
    return [not_taken("unknown", why, refused_aside(db_path, copy), "it took the place of no copy and of no records")]


def restore_filled(db_path):
    """What is left of a restore after its one step (bundle_staged): its copy and the files beside it get the names that
    a start reads. The restore does it at once. Where a stop or the disk ends it, the next start does it, or the next
    restore before it unpacks its own copy, from the start of it: each step gives the same again. The copy that waited
    goes first, so at no moment does a copy lie beside the files of another one, also for an older hub, which does not
    know the small file and removes it. An OSError says that something is left."""
    found = restore_published(db_path)
    if found:
        says, copy = found
        staged = db_path + RESTORE_SUFFIX
        with contextlib.suppress(FileNotFoundError):
            gone = os.stat(staged).st_mtime_ns
            os.remove(staged)
            with contextlib.suppress(Exception), open(db_path + OWN_SUFFIX, encoding="utf-8") as f:
                own = json.load(f)
                if own["copy"] == gone:     # the copy that went is its own, and not one that a person put there
                    os.remove(texts_list(own["id"]))
        lone_files_aside(staged, db_path + REFUSED_SUFFIX)
        written_whole(db_path + OWNER_RESTORED, says["knowledge"])
        written_whole(staged + ".json",
                      {key: says[key] for key in ("fleet_id", "made_at", "keep_replaced", "asked_at")})
        written_whole(db_path + OWN_SUFFIX, dict(says["own"], copy=os.stat(copy).st_mtime_ns))
        os.replace(copy, staged)
        with contextlib.suppress(OSError):      # with no copy under its id it says nothing, and the next start
            os.remove(staged + ".part")         # clears it


def lone_files_aside(path, first, say=None):
    """What SQLite kept beside a file that is gone from the name `path` gets a free name (unused_name of `first`), and
    so does the marker that lies there with it. Nothing here is removed: a person may have moved the file a moment ago,
    and it is not whole without its journal. The marker goes first, so a stop between the moves leaves the journal for
    the next look. A marker alone stays. When the disk refuses a move, what moved gets its old name again, and the
    OSError goes on. There is one line for each file that has a new name, with both names (lines_told)."""
    moved = []
    try:
        left = [path + side for side in (".json", *SQLITE_SIDE) if lies_at(path + side)]
        if left not in ([], [path + ".json"]):
            aside = unused_name(first)
            for old in left:
                new = aside + old.removeprefix(path)
                os.replace(old, new)
                moved.append((old, new))
    except OSError:
        for old, new in moved[::-1]:
            with contextlib.suppress(OSError):
                os.replace(new, old)
                moved.remove((old, new))
        raise
    finally:                    # also a file that did not get its old name again
        lines_told([f"A file that an earlier copy left beside the records has a new name: {os.path.abspath(old)} is "
                    f"now {os.path.abspath(new)}." for old, new in moved], say)


def lines_told(lines, say=None):
    """Each of `lines`: all in the service's output first, and then each to `say`. One that cannot be written stops
    nothing (the log on a full disk)."""
    for tell in filter(None, (functools.partial(print, flush=True), say)):
        for line in lines:
            with contextlib.suppress(Exception):
                tell(line)


def restore_name_cleared(staged, say=None):
    """Before a restore writes anything: nothing that SQLite kept beside an earlier copy stays beside the name
    `staged`, or SQLite would play it back into the copy that gets the name. When that copy still waits, a start was
    stopped in its own write, and only the two together are whole: neither is touched, and the restore is refused
    until a start has settled them. One start does, also for a copy that it cannot take (take_restore: it goes aside,
    or that start waits for the disk and says why). A disk that does not say what is there refuses the restore too.

    When that copy is gone, what it left gets a free name (lone_files_aside), and a disk that refuses that refuses the
    restore. A marker alone stays, and the one of this restore takes its place."""
    try:
        left = any([lies_at(staged + side) for side in SQLITE_SIDE])
        waits = lies_at(staged)
        if left and not waits:
            lone_files_aside(staged, staged.removesuffix(RESTORE_SUFFIX) + REFUSED_SUFFIX, say)
    except OSError as e:
        raise not_cleared(e) from None
    if waits and left:
        raise Refusal(503, "Founderizer was stopped while it took an earlier copy, and that copy still waits. Start "
                           "Founderizer again, then restore this copy.")


def bundle_staged(bundle, db_path, commit, replace):
    """stage_restore's work after bundle_unpacked, which leaves the part file to its caller on a refusal (part_gone).

    A copy that waits, with the files beside it, stays as it is until the one step that publishes this restore: the
    copy has a name with the restore's own id by then, which no start takes, and one small file, renamed into place,
    says all that belongs to it. A stop in front of that step leaves the next start the copy that waited, and one after
    it this copy (restore_filled). Only the configuration is not in that step, because it goes to the repository: a stop
    between its commit and that step leaves this copy's configuration with the records that the next start has, and the
    same restore again, or one of the copy that waited, puts both right."""
    # in the hub's log too, which goes with the records when the next start takes the copy
    restore_name_cleared(db_path + RESTORE_SUFFIX, lambda line: log("hub", line))
    files, reset = dict(bundle["config"]), []
    files["team.json"] = restored_team(bundle, reset)
    # Before anything is written: this machine's own records of its server, for the start (own_waiting). Records
    # that cannot be read now refuse the whole restore, as each read of this function does.
    # `of` is read as bytes, because a db_id that is no UTF-8 is no reason to refuse a restore.
    of = q1("SELECT CAST(v AS BLOB) AS v FROM kv WHERE k='db_id'")
    own = dict(own_server_records(json.loads(files["team.json"]), reset), id=uuid.uuid4().hex,
               of=of["v"].decode(errors="replace") if of and of["v"] else None)
    here = owner_files(copy=False)      # a file of the store that cannot be read now is one that the copy replaces
    on_ref = owner_checkout_files()
    try:        # the same team written out again is not a change: keep this checkout's own bytes and commit none
        if json.loads(here.get("team.json") or b"null") == json.loads(files["team.json"]):
            files["team.json"] = here["team.json"]
    except ValueError:
        pass
    gone = {path: None for path in here if path not in files}       # agents and knowledge the copy has not
    # Only what differs, because a commit with nothing staged fails — and the likeliest replacement of all is
    # yesterday's copy onto the machine it was taken from, whose configuration has not moved since.
    changed = {path: body for path, body in files.items() if here.get(path) != body}
    written = sorted(changed)
    # Design B1 (backlog 25): the secrets of this hub's catalog that the copy lacks are kept out of removal, in a list
    # beside the records for the next start (kept_staged, kept_restored), which makes it this server's list when it
    # takes the records and joins it to that list when it does not: a refusal after the commit below has moved the
    # catalog all the same. Before the configuration moves, so that a list that cannot be written refuses the whole
    # restore.
    kept_staged(db_path, json.loads(files["team.json"]).get("logins"), now())
    # R15: the copy's own knowledge files, for the store of the records that the next start takes
    owner = {path: data for path, data in bundle["config"].items() if owner_store_path(path)}
    copy = f"{db_path}{RESTORE_SUFFIX}-{own['id']}"
    # A copy from after step (c) closes the configuration before it reaches the ref, and opens it again when the
    # staging does not finish and the copy's configuration did not reach the ref (config_keyed_restoring)
    with config_keyed_restoring(bundle["records"], bundle["manifest"]["fleet_id"], now()) as note, \
            texts_listed(own["id"], owner.values(), copy):
        # The owner's knowledge files are the store's, and not of this commit, but for one that the checkout still
        # holds: this server keeps its own until a start takes the copy (owner_restored), or a restore that stops here
        # would leave the records that run on without them, and no other copy of them is there.
        writes = {path: body for path, body in {**changed, **gone}.items()
                  if not owner_store_path(path) or path in on_ref}
        if writes:
            first = "team.json" if "team.json" in writes else min(writes)
            note(commit(first, writes.pop(first), "Owner restored this fleet from a copy", writes, pushing=note),
                 "landed")
        # the copy's own: their bytes in the hub's store now, and their list in this restore's small file
        try:
            listed = {path: {"sha256": blob_put(data), "bytes": len(data)} for path, data in sorted(owner.items())}
        except BlobFault as e:
            raise Refusal(e.status if e.status >= 500 else 503, f"the hub cannot keep the copy's knowledge files now: "
                                                                f"{e}") from None
        # What a start reads beside the copy: what the owner asked (keep_replaced), without which it does not know if
        # the old records may go, this machine's own records and the list of the knowledge files. It is whole on the
        # disk before the copy has a name, and its own name is the unpacked records': a start of any release removes a
        # file there that it does not know, so an older hub takes no restore that is half published. Its checksum shows
        # a start that it is still as it was written here (small_file).
        part, says = bundle["records"], db_path + OWNER_RESTORED + ".part"
        what = {"id": own["id"], "fleet_id": bundle["manifest"]["fleet_id"],        # RESTORE_BEGINS
                "made_at": bundle["manifest"].get("made_at"), "keep_replaced": bool(replace), "asked_at": now(),
                "own": own, "knowledge": listed}
        fd = os.open(says, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(small_summed(what), f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, copy)              # read_bundle synced it to the disk
        os.replace(says, part)              # the one step: where it fails, the copy goes (texts_listed)
    with contextlib.suppress(OSError):      # a disk that stops this does not undo the restore: the next start goes on
        restore_filled(db_path)
    return {"fleet_id": bundle["manifest"]["fleet_id"], "made_at": bundle["manifest"].get("made_at"),
            "records_bytes": bundle["records_bytes"], "files": sorted(files), "changed": written,
            "removed": sorted(gone), "keep_replaced": bool(replace)}


def once_the_disk_does(step, staged, why):
    """take_restore: `step()`, a move of the copy at `staged` or a look at it that the start cannot go on without, tried
    again until the disk does it. The start waits here and does not end: the service starts a hub that ended again after
    5 seconds, without end, and each start reads the whole copy. The wait doubles from the first of RESTORE_TRIES to the
    second. The first try says in one line what stands in the way and what a person can do, and each try at the longest
    wait says it again, for a person who opens the log late. systemd ends a start that is not ready after 30 minutes
    (lifecycle.HUB_WATCH; WATCHDOG_EXEC_USEC after a restart in place), and the next one checks the copy again.
    FileNotFoundError ends the wait: no copy is there, or a person took it away."""
    wait, most = RESTORE_TRIES
    folder, name = os.path.split(os.path.abspath(staged))
    small = f"the file {name[:-33]}.part, which belongs to it, and " if RESTORE_COPY.fullmatch(name[-33:]) else ""
    while True:
        try:
            return step()
        except FileNotFoundError:
            raise
        except OSError as e:
            if wait in RESTORE_TRIES:
                print(" ".join(f"The hub does not start yet: {why} ({e.strerror or e}). The copy is the file {name} in "
                               f"the folder {folder}, with {small}the files that have .json, {', '.join(SQLITE_SIDE)} "
                               f"after its name. Nothing is lost: that copy and the hub's own records stay as they "
                               f"are. If the hub ran now, a later start could put that copy in the place of newer "
                               f"work. What you can do: repair the disk or make room on it, or let the hub write in "
                               f"that folder again, or move the copy with all its files to another folder. The hub "
                               f"tries again by itself, at most {most // 60} minutes apart, and then starts. Remove "
                               f"the copy only when nobody needs it.".splitlines()), flush=True)
        time.sleep(wait)
        wait = min(2 * wait, most)


def name_beside(path, name):
    """moved_whole: the file at `path` has the name `name` too, whole on the disk; nothing where there is no such file.
    A disk that knows no second names, and the system for a file of another user (a restore that somebody ran as root),
    get a copy of it, of mode 600: neither is a fault of the disk that a hub should wait for."""
    with contextlib.suppress(FileNotFoundError):
        try:
            os.link(path, name)
        except OSError:
            with open(path, "rb") as source, open(name, "xb", opener=lambda new, how: os.open(new, how, 0o600)) as to:
                shutil.copyfileobj(source, to, COPY_PIECE)
                to.flush()
                os.fsync(to.fileno())


def moved_whole(path, to, sides):
    """The file at `path` moves to the free name `to`, which this returns, with its files of `sides`. What is beside it
    has both names when it moves (name_beside), so a stop anywhere here leaves each of them beside it. An OSError leaves
    it as it was; FileNotFoundError says that a person took it away. No step here removes the only name of a file: a
    second name that this made goes only while the file has its own one, and what a person took away in between leaves
    its second names to that person (refused_said names them)."""
    try:
        for beside in sides:
            try:
                name_beside(path + beside, to + beside)
            except PermissionError:     # a marker that this hub may not read told the start nothing: it only moves,
                if beside != ".json":   # after the copy
                    raise
        os.replace(path, to)
    except OSError:
        for beside in sides:
            with contextlib.suppress(OSError):      # samefile: a file that has its own name no more keeps this one
                if os.path.samefile(path + beside, to + beside) or lies_at(path):
                    os.remove(to + beside)
        os.stat(path)                       # a person may have taken it away and left its journal, say
        raise
    for beside in sides:                    # SQLite would play a journal back into the next file here: one that stays
        with contextlib.suppress(OSError):  # gets a free name before that comes (lone_files_aside)
            os.replace(path + beside, to + beside)      # which does nothing where both are names of one file, so the
            os.remove(path + beside)        # old one goes here; a file whose move failed keeps it
    for beside in ("", *sides):             # they stay until a person removes them: for the hub's own user alone
        with contextlib.suppress(OSError):
            os.chmod(to + beside, 0o600)
    return to


def refused_aside(db_path, staged):
    """Move the copy at `staged`, which this start does not take, to a name that no start takes, and return that name.
    Each such copy has a name of its own (unused_name), so none takes the place of an earlier one, which can be the
    better of the two. Its marker, without which a start does not know what the owner asked (keep_replaced), and the
    journal that a stop in a start's own write left, without which the copy is not whole, go with it (moved_whole)."""
    os.stat(staged)                         # a copy that is gone gets no second names for what it left
    return moved_whole(staged, unused_name(db_path + REFUSED_SUFFIX), (".json", *SQLITE_SIDE))


def not_taken(fleet, why, aside, kept):
    """The line of a copy that went aside, to the name `aside` (refused_aside)."""
    return " ".join((f"a copy of fleet {fleet} was waiting beside these records and was not taken, because {why}. It "
                     f"is now at {os.path.basename(aside)}, and no later start takes it; {kept}. To take that copy, "
                     f"restore again from your own file, and keep a second copy of that file in another folder until "
                     f"the restore has gone through.").splitlines())


def refused_said(db_path):
    """At every start (main): one line for each refused copy beside the records (refused_aside), with its size and the
    time of its file, and one for the files of a copy that is not with them (moved_whole, lone_files_aside). Nothing in
    the hub removes one, so each start says what a person can remove. A line for each copy, because the hub's log cuts
    a long one (LOG_MOST)."""
    folder, base = os.path.split(os.path.abspath(db_path))
    name = re.compile(re.escape(base + REFUSED_SUFFIX) + r"(?:-([0-9]+))?(\.json|-journal|-wal|-shm)?")
    copies, beside = {}, {}
    try:
        with os.scandir(folder) as there:
            for file in there:
                if (found := name.fullmatch(file.name)) and found[2]:
                    beside.setdefault((int(found[1] or 1), file.path.removesuffix(found[2])), []).append(found[2])
                elif found:
                    st = file.stat(follow_symlinks=False)
                    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st.st_mtime))
                    copies[int(found[1] or 1), file.path] = f"{size_words(st.st_size)}, {when}"
    except (OSError, OverflowError, ValueError) as e:       # lines for a person: no fault here may stop the start
        return [f"the hub could not see which refused copies of a fleet lie in {folder}: {e}."]
    return [f"a copy of a fleet that no start took is at {at[1]} ({copies[at]}). It stays until a person removes it, "
            f"with the files that have .json, {', '.join(SQLITE_SIDE)} after its name." for at in sorted(copies)] + [
            f"a copy of a fleet that is gone left files that it can need to be whole: {at[1]} with "
            f"{', '.join(sorted(beside[at]))} after that name. They stay until a person removes them."
            for at in sorted(beside) if at not in copies]


def opened_there(path):
    """The SQLite database at `path`, to read and to write, and never a new one: where nothing has that name, a
    connection by the path alone makes an empty file and removes the journal beside it, and a person who moved the
    database a moment ago still needs that journal.

    A text in it that is no UTF-8 comes as its bytes: sqlite3's own reading raises an OperationalError there, as for a
    disk that does not answer, and the caller tells the two apart (withheld)."""
    def text(raw):
        try:
            return raw.decode()
        except UnicodeDecodeError:
            return raw
    db = sqlite3.connect(f"file://{urllib.parse.quote(os.fsencode(os.path.abspath(path)))}?mode=rw", uri=True)
    db.text_factory = text
    return db


def records_aside(db_path, kept, sides, sure):
    """take_restore, in front of the copy's move: the old records get the free name `kept` (REPLACED_SUFFIX), and keep
    their own name too, where the disk knows second names, until the copy takes it. Records with a journal (`sides`)
    that SQLite could not take back only move, with it. An empty `.json` beside the name says that nobody could read
    what the owner asked (not `sure`): no later replacement writes over them (replaced_settled)."""
    if not sure:
        os.close(os.open(kept + ".json", os.O_WRONLY | os.O_CREAT, 0o600))
    with contextlib.suppress(OSError):
        if not sides:
            return os.link(db_path, kept)
    moved_whole(db_path, kept, sides)


def records_back(db_path, kept):
    """take_restore, when the copy did not take the place: the old records have only their own name again. Where another
    file has that name by now, they stay at `kept`, their only one."""
    with contextlib.suppress(FileNotFoundError):        # they did not get the name `kept`
        if not lies_at(db_path):
            moved_whole(kept, db_path, SQLITE_SIDE)
        elif os.path.samefile(kept, db_path):
            os.remove(kept)                             # their second name
        else:
            return
    with contextlib.suppress(OSError):
        os.remove(kept + ".json")


def records_removed(path):
    """A set of old records goes, with what is beside it."""
    for beside in (*SQLITE_SIDE, ""):
        with contextlib.suppress(FileNotFoundError):
            os.remove(path + beside)


def replaced_settled(db_path, kept):
    """take_restore, once the copy has its place: the old records at `kept`, which the owner asked to keep, get the
    first name of REPLACED_SUFFIX that no records in doubt have (records_aside), in the place of the ones that an
    earlier replacement put there. Returns their name."""
    name = next(name for name in numbered(db_path + REPLACED_SUFFIX) if not lies_at(name + ".json"))
    if name == kept:
        return kept
    if lies_at(name):
        records_removed(name)
    lone_files_aside(name, db_path + REPLACED_SUFFIX)
    return moved_whole(kept, name, SQLITE_SIDE)


def replaced_newest(db_path):
    """The file name of the last old records that a replacement put aside, for a line of the log, or None."""
    names = [None, *itertools.takewhile(os.path.exists, numbered(db_path + REPLACED_SUFFIX))]
    return names[-1] and os.path.basename(names[-1])


def take_restore(db_path):
    """Before the database is opened: a copy that a restore left beside it takes its place. Returns
    (whether it was taken, the line that says what happened); (False, None) when nothing was waiting.

    A restore that stopped after its one step (bundle_staged) goes on first (restore_filled). What one that stopped
    before that step left goes, but for a copy that has its restore's id already: that one goes aside, and so does a
    published one whose small file is damaged or gone (unpublished_aside).

    This is the one moment a hub's records can be replaced, because nothing holds them yet. The replaced file is
    kept as `<database>.replaced` only when the owner asked to replace a fleet that had work — he asked for that
    copy, so the rule about copies on hosts is met — and is removed otherwise, because a fresh hub's empty
    database is worth nothing and the rule says leave nothing behind. It holds the one previous set and not a
    history: a second replacement writes over it, so two in a row leave only what the second replaced. A marker that
    is missing, unreadable or not one says nothing about that, so the replaced file is kept too, and no later
    replacement writes over that one: the next gets `<database>.replaced-2`, and so on (records_aside). The old records
    go only when the copy has its place, and where the copy is gone before that they stay as they were.

    A copy that does not pass the check here goes aside at once, with its marker (refused_aside): this hub runs on with
    its own records, so no later start may put the copy in the place of the work since then. It can be the last one that
    its owner has, so nothing in the hub removes it, also not when a later copy is taken: a person does, when nobody
    needs it, and each start names it (refused_said). When the disk does not let it go aside, or does not say whether a
    copy waits, the start waits for the disk (once_the_disk_does): with no hub there is no work that a later start could
    lose."""
    staged, copies, said = db_path + RESTORE_SUFFIX, [], []
    unsaid = "the disk does not say whether a copy of a fleet waits beside its records"
    with contextlib.suppress(OSError):          # what this start does not see stays for the next one
        copies = sorted(restore_copies(db_path))
    if found := once_the_disk_does(lambda: restore_published(db_path), copies[0] if copies else staged, unsaid):
        def filled():
            try:
                restore_filled(db_path)
            except FileNotFoundError as e:
                if lies_at(found[1]):       # only a file beside it went, and that copy still waits
                    raise OSError(str(e)) from None
                raise
        with contextlib.suppress(FileNotFoundError):        # a person took that copy away
            once_the_disk_does(filled, found[1],
                               f"a copy of fleet {found[0]['fleet_id']} waits beside its records, and the disk does "
                               f"not let the hub make it ready")
    for copy in copies:
        with contextlib.suppress(FileNotFoundError):        # it has the name that a start takes, or a person took it
            said += once_the_disk_does(functools.partial(unpublished_aside, db_path, copy), copy,
                                       "a copy of a fleet waits beside its records, the hub cannot tell what belongs "
                                       "to it, and the disk does not let the hub move it aside")
    part_gone(db_path)
    taken, line = waiting_taken(db_path, staged, unsaid)
    if said:
        line, *own = (line or "").split("\n")
        line = "\n".join(["; ".join(one.removesuffix(".") for one in (line, *said) if one), *own])
    return taken, line


def waiting_taken(db_path, staged, unsaid):
    """take_restore, once what an earlier restore left is settled: the copy at `staged`, the name that a start takes."""
    marker = staged + ".json"
    try:                            # not os.path.exists, which says "no" for each fault of the disk
        once_the_disk_does(lambda: os.stat(staged), staged, unsaid)
    except FileNotFoundError:       # what lies beside that name stays: a person may be moving the copy with all its
        return False, None          # files, and the next restore gives a journal another name (restore_name_cleared)
    try:
        with open(marker, encoding="utf-8") as f:
            asked = json.load(f)
    except (OSError, ValueError, RecursionError):
        asked = {}
    asked = asked if isinstance(asked, dict) else {}
    sure = type(asked.get("keep_replaced")) is bool
    keep = asked["keep_replaced"] if sure else True
    # The last gate before a move that cannot be undone. The records passed this check on the way in (read_bundle)
    # and nothing should have touched them since, so a failure here means the disk did, and the hub keeps what it
    # has and says so rather than putting a broken database in its place. It is that whole check, with the fleet id: an
    # empty file passes SQLite's own, as an empty database.
    # And the copy's record of the secrets that its catalog has had (catalog_record) goes before the copy moves. It is
    # about the copy's own time and counts for the generation that the copy has until this start gives it a new one: a
    # hub that stops between the two would have the central vault remove by it. A copy that keeps it is not taken.
    # The same write puts this machine's own records of its server into the copy, with the id of their file, and makes
    # the copy this hub's records of a new generation (copy_begins). So the one move that follows brings all of it or
    # nothing: after it nothing of this machine's own waits in a second file, and a stop before it leaves the old
    # records whole. The next start writes the same again. What the disk does not give now is not "none": the start
    # waits for it (own_waiting). A copy that does not pass the check gets none of that, and the old records stay as
    # they were.
    fleet = asked.get("fleet_id") or "unknown"
    why = "it does not pass SQLite's own check"
    try:
        waiting = opened_there(staged)
        with contextlib.closing(waiting):
            bad = [str(r[0]) for r in waiting.execute("PRAGMA quick_check")]
            if bad == ["ok"]:
                why = "it does not hold the records of a fleet"
                row = waiting.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()
                if not row or not row[0] or isinstance(row[0], bytes):
                    raise sqlite3.DatabaseError("no fleet id")
                why = "the hub could not make it ready"
                own, own_said = once_the_disk_does(
                    lambda: os.stat(staged) and own_waiting(db_path), staged,
                    f"a copy of fleet {fleet} waits beside its records, and the disk does not give the hub this "
                    f"machine's own records, which go into that copy: they are in {os.path.basename(db_path)}, and "
                    f"those of the time of the restore in {os.path.basename(db_path + OWN_SUFFIX)}")
                mode = waiting.execute("PRAGMA journal_mode=DELETE").fetchone()[0]     # the change is in the file
                if mode != "delete":                                                   # that moves, not beside it
                    raise sqlite3.OperationalError(f"its journal mode stays {mode}")
                own_said += copy_made_ready(waiting, own)
    except FileNotFoundError:               # a person took the copy away while this start waited
        return take_restore(db_path)
    except Exception as e:                  # also a fault of this code: no start may end here, again and again
        bad = [str(e) or type(e).__name__]
    if bad != ["ok"]:                       # it can fail once, on a disk that did not answer, and pass at the next start
        check = " ".join("; ".join(bad[:3]).split())        # SQLite says some faults in more than one line
        try:
            aside = once_the_disk_does(lambda: refused_aside(db_path, staged), staged,
                                       f"a copy of fleet {fleet} waits beside its records, {why} ({check}), and the disk "
                                       f"does not let the hub move it aside")
        except FileNotFoundError:           # a person took the copy away while this start waited
            return take_restore(db_path)
        kept = "this hub kept its own records"
        if not os.path.exists(db_path):         # an earlier start stopped after they went and before the copy came
            aged = replaced_newest(db_path) if keep else None
            kept = "this hub starts with no records" + (f", and the ones that it had are at {aged}" if aged else "")
        return False, not_taken(fleet, f"{why}: {check}", aside, kept)

    def left_gone():
        if lies_at(db_path + OWN_SUFFIX):   # else it is the file of this copy, and a later start knows its id
            with contextlib.suppress(FileNotFoundError):
                os.remove(db_path + OWN_TAKEN)
    once_the_disk_does(left_gone, staged,
                       f"a copy of fleet {fleet} waits beside its records, and the disk does not let the hub remove "
                       f"{os.path.basename(db_path + OWN_TAKEN)}, whose older values would go into that copy later")
    # A stop in the middle of a commit (the restore's own restart can be one) leaves the old records' rollback journal
    # beside them, and SQLite plays a journal back into whatever file has its name when it is next opened: the copy
    # moved in under that name took the old pages and was a malformed database. So the old records took their own
    # journal back first (own_waiting), and what is still beside them goes where they go (records_aside).
    kept = None
    try:
        # A journal of the old records would be played back into the copy, and without it they are not whole, so where
        # one is left they go aside with it, also when nobody asked to keep them, until the copy has its place.
        sides = [side for side in SQLITE_SIDE if lies_at(db_path + side)]
        if (keep or sides) and lies_at(db_path):
            kept = unused_name(db_path + REPLACED_SUFFIX)
            records_aside(db_path, kept, sides, sure)
        lone_files_aside(db_path, db_path + REPLACED_SUFFIX)    # a journal of records that are gone, or that stayed
        os.replace(staged, db_path)
    except OSError as e:            # no copy came: this hub has its own records again, under their own name
        if kept:
            records_back(db_path, kept)
        if isinstance(e, FileNotFoundError):        # a person took the copy away after its check
            return take_restore(db_path)
        raise
    for file in (OWN_SUFFIX, OWN_TAKEN):    # the copy has its id: one that stays says nothing at a later start
        with contextlib.suppress(OSError):
            os.remove(db_path + file)
    with contextlib.suppress(OSError):
        if kept and sure:
            kept = replaced_settled(db_path, kept) if keep else records_removed(kept)
    with contextlib.suppress(OSError):
        os.remove(marker)
    aged = os.path.basename(kept) if kept else replaced_newest(db_path) if keep else None
    line = f"this hub took a copy of fleet {fleet} in place of its own records" + \
           (f"; the records it replaced are in {aged}" if aged else "")
    return True, line + ("\nafter the copy, " + "; ".join(own_said) if own_said else "")


def copy_made_ready(db, own):
    """waiting_taken, in one transaction: the copy that `db` has open becomes this hub's records of a new generation
    (copy_begins), with this machine's own records in them, `own` (own_waiting). Returns the words for the log.

    What waited in the records of its old server, for a file or for git, is not of this machine and goes. A copy with
    the id of `own` went through here before, at a start that stopped: it keeps its generation, and where the records
    that it replaces are away already, also what it got from them: then the records at that place, if any, are of a hub
    that started empty meanwhile, and only what that one got itself goes over it. A copy of the very records that run
    now can have that id too, and with it their db_id: that one is new."""
    db.row_factory = sqlite3.Row
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM kv WHERE k=?", (CATALOG_HAD,))
    said = damaged_gone(db)
    held = dict(tuple(r) for r in db.execute("SELECT k, v FROM kv WHERE k IN ('restore_own','db_id')"))
    again = held.get("restore_own") == own["id"] is not None and held.get("db_id") not in (None, own.get("db_id"))
    if not again:
        copy_begins(db, None if own.get("unread") else own.get("db_id"))
    if own["replaced"] or not again:
        if not (again and own["other"]):
            kv_put(db, KIT_FLOOR_WAITS, None)
            if own["other"]:
                said += keep_own_server_records(db, own["file"])
        said += keep_own_server_records(db, own)
        restored_id(db, own["id"])
    db.commit()
    return list(dict.fromkeys(said))


def restore_by_hand(path, db_path):
    """`python3 -m hub --restore <copy>` on the hub machine: the same staging the owner's app asks for, for a
    person who has a shell and an app that cannot reach this hub: stop the hub service, run this, then start it. It
    refuses while the service holds the records (their lock file); this process stages the copy and stops.

    It opens the database only to read what the staging needs, and it keeps whatever is already there, because a
    person at a console is not the ordinary path and is not the place to decide that records may go."""
    global DB
    path = os.path.expanduser(path)
    try:
        with open(path, "rb"):          # read in pieces by read_bundle, never whole
            pass
    except OSError as e:
        print(f"That copy could not be read: {e}", flush=True)
        return 1
    held = os.open(db_path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)     # hub_lock's file: never beside the service
    try:
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"The hub service runs on {db_path}, so the copy was not put back: stop it first (systemctl --user "
                  f"stop fleet-hub), then run this again.", flush=True)
            return 1
        if lies_at(db_path + RESTORE_SUFFIX) and not lies_at(db_path):
            # a start stopped between the move of the old records and the copy's: only that copy has this machine's own
            # records now, and new empty ones here would give this restore none (own_server_records)
            print("Founderizer was stopped while it took an earlier copy, and that copy still waits. Start Founderizer "
                  "again, then restore this copy.", flush=True)
            return 1
        DB = sqlite3.connect(db_path, check_same_thread=False)
        DB.row_factory = sqlite3.Row
        build_schema()
        try:
            with CODE_KEYED_LOOK:
                staged = stage_restore(path, db_path, commit_kit_file, replace=fleet_has_records())
        except Refusal as e:
            print(f"That copy was not put back: {e}", flush=True)
            return 1
    finally:
        os.close(held)
    print(f"Fleet {staged['fleet_id']} is staged: {staged['records_bytes']} bytes of records beside "
          f"{db_path}, and {len(staged['files'])} configuration file(s) on the configuration ref.")
    print("Start the hub to take it: systemctl --user start fleet-hub", flush=True)
    return 0


# integrity_check: [the DB connection whose integrity this process tried last, the tick time of that try while it has
# not ended (it runs, or it raised), else None]
INTEGRITY_CHECKED = [None, None]
INTEGRITY_RUN = {"thread": None}        # the one check that may run at a time (integrity_sweep)


def integrity_read():
    """Run PRAGMA quick_check on a fresh read-only WAL connection closed at once, never on a pooled reader of
    READERS. SQLite's FTS5 xIntegrity caches index structure on a reused read connection and reports a false
    'malformed inverted index' after the writer updates knowledge_fts, memory_fts or history_fts (verified on
    SQLite 3.45.1 and 3.49.1). The connection opens the file read-only (mode=ro, as history_unindex's own
    connection does), so a records file that is not there is never made again, empty, to pass the check. Falls back
    to DB under LOCK (holding LOCK for all of the check, as db_read does) when WAL readers are off, this thread holds
    LOCK, or opening the read connection raises sqlite3.Error. Never reads through SNAP.conn, which is a pooled
    reader."""
    if not LOCK._is_owned():
        with READERS_LOCK:
            path = READERS["path"] if READERS["db"] is DB else None
        if path is not None:
            conn = None
            try:
                conn = sqlite3.connect(f"file://{urllib.parse.quote(os.path.abspath(path))}?mode=ro", uri=True,
                                       isolation_level=None, check_same_thread=False)
                conn.execute("PRAGMA query_only=ON")
            except sqlite3.Error:
                if conn is not None:
                    conn.close()
                conn = None
            except BaseException:
                if conn is not None:
                    conn.close()
                raise
            if conn is not None:
                try:
                    return [str(r[0]) for r in conn.execute("PRAGMA quick_check").fetchall()]
                finally:
                    conn.close()
    with LOCK:
        return [str(r[0]) for r in DB.execute("PRAGMA quick_check").fetchall()]


def stored_time(raw):
    """A time that the hub keeps in kv (text, as kv_set writes it) or in a JSON record as a float, or None for none: no
    row, "", a bool, and a value that is no finite number ("abc", "nan", "inf", "1e999", a whole number too large for
    a float, a value of a restored or hand-edited database), so a bad stamp reads as no stamp and raises nowhere."""
    if isinstance(raw, bool):
        return None
    try:
        at = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return at if math.isfinite(at) else None


def stored_count(raw):
    """A count that the hub keeps in kv (text, as kv_set writes it) as an int, or None for none: no row, "", and a value
    that is no whole number ("abc", "1.5", "nan", a value of a restored or hand-edited database). stored_time's twin."""
    if isinstance(raw, (bool, float)):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        return None


def stored_backup(t0):
    """health's `backup`: the newest confirmed copy with the fleet's access key (copy_confirmed's kv `backup_at`,
    `backup_bytes`, `backup_sha256`) with its `age`, or None for none. A record that both apps refuse (FleetHealth's
    validate, in Swift and in C#: a time that is no finite number above 0, a size that is no whole number from 1 to
    Int64's top, a digest that is no 64 lowercase hex) is no copy as well, so the page answers, with `backup_missing`.
    `outputs_left_out` is how many of the tasks' files this very copy left out (kv `backup_left_out`), and is not there
    where nobody knows it (copy_left_out)."""
    at, size, digest = stored_time(kv_get("backup_at")), stored_count(kv_get("backup_bytes")), kv_get("backup_sha256")
    if at is None or at <= 0 or size is None or not 0 < size < 2 ** 63 or \
            not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
        return None
    of, _, left_out = str(kv_get("backup_left_out")).partition(":")
    return {"at": at, "bytes": size, "sha256": digest, "age": t0 - at,
            **copy_left_out(stored_count(left_out) if of == digest else None)}


def integrity_check(t0):
    """A quick SQLite integrity check every six hours, from the hub tick. Runs PRAGMA quick_check on a fresh
    read-only connection outside LOCK (integrity_read), so writers do not wait and SQLite's FTS5 check never reads
    stale virtual-table state on a pooled reader. A failure stored before this process started (or on a restored DB)
    is checked on the first pass instead of waiting six hours; a stamp in the future is checked once; a clock jump
    backward after a failure runs once and records the new stamp without looping. A check that raises stores nothing
    (the result and the stamp of the last check that ended stay), and this process tries DB again only
    INTEGRITY_EVERY after it, whatever the stored stamp is (a stored failure, a stamp in the future or an old one), so
    a check that keeps raising never runs at each tick; a new process tries at once. A stored stamp that is no finite
    number (stored_time) is no stamp: the check runs once and stores a good one. The hub goes on while a check runs
    (integrity_sweep), so a check whose DB is not the hub's any more at its end stores nothing."""
    db = DB
    if not integrity_due(t0):
        return
    INTEGRITY_CHECKED[:] = [db, t0]
    rows = integrity_read()
    result = "ok" if rows == ["ok"] else "; ".join(rows[:5])[:500]
    with write_tx():
        if DB is not db:
            return
        kv_set("integrity", result)
        kv_set("integrity_at", t0)
    INTEGRITY_CHECKED[1] = None


def integrity_due(t0):
    """Whether integrity_check runs a check at t0, by the rules that it names: the stored result and stamp, and the last
    try of this process (INTEGRITY_CHECKED)."""
    last_at = stored_time(kv_get("integrity_at"))
    checked, raised_at = INTEGRITY_CHECKED[0] is DB, INTEGRITY_CHECKED[1]
    recheck = not checked and kv_get("integrity") not in (None, "ok")
    if not recheck and last_at is not None and 0 <= t0 - last_at < INTEGRITY_EVERY:
        return False
    return not (checked and raised_at is not None and 0 <= t0 - raised_at < INTEGRITY_EVERY)


def integrity_sweep(t0):
    """Once a pass of the tick (under LOCK): start integrity_check, when one is due, in a thread of its own, and only
    while no other one runs, however long that one takes. The check reads the whole records file: 35 to 100 seconds for
    3.5 GB (December 2026). As a step of the pass, it held every reminder, rule, duty and restart for that time, and
    when it took longer than TICK_WARN, the hub said that its timers had stopped. Nothing waits for the thread: a stop
    of the hub or a release's exec ends it with nothing stored, and the next process begins again."""
    thread = INTEGRITY_RUN["thread"]
    if (thread is not None and thread.is_alive()) or not integrity_due(t0):
        return

    def run():
        try:
            integrity_check(t0)
        except Exception:
            print_fault()
    thread = INTEGRITY_RUN["thread"] = threading.Thread(target=run, name="integrity-check", daemon=True)
    thread.start()


