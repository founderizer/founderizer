# hub/auth.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the key swap; the
# key of the owner's computer and what that computer is; what the owner's apps draw; pings to the owner's phone.

import base64, cloud_hub, contextlib, hashlib, hmac, json, lifecycle, math, os, push, re, secrets
import sqlite3, stat, threading, wakeups


# ---------------------------------------------------------------- the key swap (VAULT.md, "The key swap")
#
# An API key that an agent reads can stay out of its sessions. On a machine whose vault swaps keys, the session holds
# a placeholder, and the vault's proxy puts the key into the Authorization header, or the one header that its form
# names, of an HTTPS request to the key's own site (vault.py). The hub's part: it names the site and the form of each
# key that can swap in its answer to the
# vault's read, and it answers the vault's question at each use, "does this agent still read this key at this site?".
# Whether a machine swaps is its vault's own root-owned setting, and no report of an agent's side: the hub does not
# ask it, and its answers to a vault do not decide by it. What the hub SAYS about an agent's keys (the settings check,
# a start text) goes by the owner's own word for the agent's server: team.json "servers", "key_swap": true, which
# the owner's command writes after root's step there (key_swaps, server_key_swap).

def key_swap(agent, ref):
    """(the primary site, the form) of an API key that a session of this agent holds as a placeholder on a machine whose
    vault swaps keys, or None: the rule is lifecycle.key_swap, and each part of it is the owner's setting in team.json."""
    return lifecycle.key_swap(TEAM, agent, ref)


def key_swap_sites(agent, ref):
    """((site, ...), form) of an API key that a session of this agent holds as a placeholder, or None."""
    return lifecycle.key_swap_sites(TEAM, agent, ref)


def key_swaps(agent, ref):
    """(the site, the form) of an API key that the sessions of this agent hold as a placeholder and not as the key, or
    None: the rule (key_swap), on a server that swaps keys by the owner's own word. That word is `"key_swap": true` in
    the entry of the agent's server in team.json "servers". Only the owner's command writes it (server_key_swap),
    after root's step on that server; no report of a helper, a vault or an agent is read for it. It opens nothing
    and refuses nothing: three readers say what is so by it (session_keys, the settings check's words, key_words)."""
    team = team_read()                  # one moment for the agent, its server and the rule
    entry = (team.get("servers") or {}).get(((team.get("agents") or {}).get(agent) or {}).get("machine"))
    return lifecycle.key_swap(team, agent, ref) if isinstance(entry, dict) and entry.get("key_swap") is True else None


def swap_token(agent, ref):
    """The token of one agent and key, which the vault of the agent's machine gets with a read and sends back with each
    question (helper_vault_swap): an HMAC under the hub's own key, the one of its fingerprint salts, so it is the same
    after a restart and the hub keeps no list. It opens nothing: its question has the answers yes and no. Under the
    caller's LOCK, as fingerprint_salt may write that key at its first use."""
    fingerprint_salt("key swap")
    return hmac.new(bytes.fromhex(kv_get("fingerprint_key")),
                    f"key swap\n{kv_get('db_id')}\n{agent}\n{ref.lower()}".encode(), hashlib.sha256).hexdigest()


# The table of well-known services (the changed key swap, Part C; the owner's choices C29, C30 and C34): a key of such
# a service gets its site at its birth, from the address that the owner gave with it (Add secret, a request's card, an
# import row), when nothing holds it. The mark "table" ({row, on}) says that the table made the site. A site that the
# owner sets (save_login) ends the mark: that site is the owner's lock. The fleet manager switches a table-made site
# off and on again (switch_key_site). The site is a default, not a lock: a manager that an agent persuades gives the
# key as a value.

def key_table_mark_ok(entry):
    """True for the shape of the mark of a table-made site: {"row": a row's name, "on": true or false}, on an API key.
    On: the entry has a site that can swap (key_site) and a form. Off: it has neither. The row is not compared with
    the table: a later release can change a row or take one out, and a team.json that it marked loads all the same;
    only switch_key_site's "on" reads the row again."""
    mark = entry.get("table")
    if entry.get("kind") != "api_key" or not isinstance(mark, dict) or set(mark) != {"row", "on"} \
            or not (isinstance(mark["row"], str) and re.fullmatch(r"[a-z][a-z0-9-]{0,39}", mark["row"])) \
            or not isinstance(mark["on"], bool):
        return False
    if mark["on"]:
        return bool(lifecycle.key_sites(entry)) and lifecycle.key_form(entry.get("form"))
    return "site" not in entry and "sites" not in entry and "form" not in entry


def key_hold_index(team):
    """What holds the catalog's keys, read once for a write of many entries: (the references that a grant of an agent
    at any level, a profile or an account names, the variables that an MCP server or a saved check names). A "use"
    grant counts, because a site limits where the vault sends the key (vault.py swap_call). A saved check is a wake-up
    rule or a duty's watch, whose arguments name a variable (as checks/url_lines.py's args.key does). A profile that git
    does not give now may name a key: 503 profile_unread, never a profile that names none, so that the table gives no
    site to a key that a profile holds (a finding of the area "Hub core", 20 November 2026)."""
    refs, envs, rev = set(), set(), kit_revision(fresh=True)
    for name, a in (team.get("agents") or {}).items():
        try:
            listed = profile_logins(name, rev, strict=True)
        except KitUnread:
            raise Refusal(503, code="profile_unread", names={"agent": shown_role(name)}) from None
        refs |= set((a.get("secrets") or {}) if isinstance(a, dict) else {}) | listed
    refs |= {x.get("secret") for x in (team.get("accounts") or {}).values() if isinstance(x, dict)}
    for server in (team.get("mcp") or {}).values():
        if isinstance(server, dict):
            envs |= {server.get("key")} | set((server.get("env") or {}).values())
    for r in q("SELECT check_spec FROM triggers WHERE check_spec IS NOT NULL"):
        if '"form": "read"' in (r["check_spec"] or "") and wakeups.is_read(json.loads(r["check_spec"])):
            continue                # a read's arguments name labels (INBOX), never a variable
        envs |= set(re.findall(r'"([A-Z][A-Z0-9_]{0,59})"', r["check_spec"] or ""))
    return refs, envs


def key_table_site(team, ref, env, row, index):
    """The fields that the table gives the API key `ref`, whose variable is `env`, at its birth: {site, form, table},
    or {} when a condition does not hold: the row is in the table now, the key's entry in `team` (if any) has no site
    and no mark, and nothing holds the key or names its variable (key_hold_index). The row comes from the address that
    the owner gave (lifecycle.key_table_row)."""
    entry = (team.get("logins") or {}).get(ref) or {}
    found = lifecycle.KEY_TABLE.get(row) if isinstance(row, str) else None
    refs, envs = index
    if not found or entry.get("site") or entry.get("sites") or entry.get("table") or ref in refs or env in envs:
        return {}
    out = {"site": found["site"], "form": found["form"], "table": {"row": row, "on": True}}
    if "sites" in found:
        out["sites"] = list(found["sites"])
    return out


def key_kept_fields(before, entry):
    """The fields that an entry which is saved again keeps of the one before it (save_secret, save_secrets): its site(s),
    and an API key's form and mark. A site that the table made goes with its mark: an entry that is saved again as
    another kind keeps neither, so no table-made site stays without its mark, which would make it the owner's lock
    that the owner never set."""
    api_key = entry.get("kind") == "api_key"
    if before.get("table") and not api_key:
        return ()
    # its note too, with its writer: the same secret under the same reference is the same account or key
    return ("site", "sites", "note", "note_by") + (("form", "table") if api_key else ())


def switch_key_site(by, key, to, why):
    """The fleet manager's switch of a table-made site (switch_key_site): "off" takes the site and the form out of an
    entry with the mark when no agent holds a grant of it, and the mark says off; "on" writes the site(s) and the
    form of the mark's row as the table has them now. Refuses "off" while any agent holds the key, to read or to use,
    so a session cannot be silently downgraded from swap placeholder to plaintext environment variable."""
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    catalog = dict(team.get("logins") or {})
    refs = [key.lower()] if BWS_REF.fullmatch(key.lower()) else key_named(team, key)
    if len(refs) != 1 or (catalog.get(refs[0]) or {}).get("kind") != "api_key":
        raise Refusal(404, f"The list has no API key {key}.")
    ref = refs[0]
    entry = catalog[ref]
    mark = entry.get("table")
    if not isinstance(mark, dict):
        raise Refusal(409, f"{entry['env']} has no site from the table of well-known services: its site is the "
                           f"owner's own, or it has none, and only the owner changes it.")
    if mark["on"] == (to == "on"):
        return entry["env"], False, None
    if to == "off":
        # any level: a grant to use it could become a read once the site is off, which hands a session the plaintext
        holders = sorted(n for n, a in (team.get("agents") or {}).items()
                         if isinstance(a, dict) and secret_grants(n, team).get(ref))
        if holders:
            raise Refusal(409, f"Cannot switch the site of {entry['env']} off while {key_names(holders)} "
                               f"{'holds' if len(holders) == 1 else 'hold'} it: taking the site off would expose the "
                               f"plaintext key to a session. Take the grant back first, or raise a Needs-you item.")
        new = {k: v for k, v in entry.items() if k not in ("site", "sites", "form")}
        new["table"] = {"row": mark["row"], "on": False}
    else:
        found = lifecycle.KEY_TABLE.get(mark["row"])
        if not found:
            raise Refusal(409, f"The table of well-known services has no row {mark['row']} any more, so "
                               f"{entry['env']} gets no site from it.")
        new = {k: v for k, v in entry.items() if k != "sites"}
        new.update(site=found["site"], form=found["form"], table={"row": mark["row"], "on": True})
        if "sites" in found:
            new["sites"] = list(found["sites"])
    team["logins"] = dict(catalog, **{ref: new})
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    commit = commit_kit_file("team.json", data, f"{by.capitalize()} switched the table's site of {entry['env']} {to}: "
                                                f"{CONTROL.sub(' ', why)}")     # no control character in a message
    apply_team(team)
    log(by, f"switched the table's site of {entry['env']} ({ref}) {to} in {commit[:12]}: {CONTROL.sub(' ', why)}")
    return entry["env"], True, commit


# The form of a key's placeholder in a request (lifecycle.KEY_FORMS), in the words of a start text: the proxy puts the
# key in only in that form (vault.py swap_found), so the words name it beside the host (the changed key swap, Part D)
KEY_FORM_WORDS = {"bearer": "as Bearer", "token": "as token", "basic-user": "as the user name of Basic",
                  "basic-password": "as the password of Basic", "key": "as Key"}


def key_form_said(form):
    """A key's form in the words of a start text: KEY_FORM_WORDS, a header form's own words, or the form by its name
    (a later release's form)."""
    if form in KEY_FORM_WORDS:
        return KEY_FORM_WORDS[form]
    if isinstance(form, str) and form.startswith(lifecycle.KEY_HEADER_FORM):
        return f"as the whole value of the header {form[len(lifecycle.KEY_HEADER_FORM):]}"
    return f"in the form {form}"


def key_names(names):
    """"A", "A and B", "A, B and C": each name, for a clause that must name each key that it is true of."""
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def key_words(agent, short=False):
    """What a start text says of this agent's keys that can swap, after their names, or "": which host each one is
    for, and what a placeholder is. On a server that swaps keys by the owner's word (key_swaps), the words say that
    the variable holds a placeholder, for an agent whose sessions get the variable (session_keys' first rule); they
    keep the prefix, so a session sees a wrong word of the owner's itself. Elsewhere the hub does not know whether
    the agent's machine swaps keys, so the words say how the session sees it: the value begins with vaultswap_, and
    they stay the words of before Part D but for each key's form (its brief, section 4, and the manager's point 6).
    From team.json only: a start text reads nothing else.

    The changed key swap, Part D (the manager's choice C41): each key's form beside its host, in the long and the
    short words (KEY_FORM_WORDS), because the proxy refuses another form and a duty's run sends requests too. On a
    server with the owner's word the words also say that a placeholder in a file or a configuration does not work,
    and when a program cannot use one, the agent asks its requester (RULES.md: nobody skips a level) with which key,
    which program and what it answered, and does not look for the key. Then one clause for the keys whose site the
    table made (the entry's mark is on: the fleet manager can switch it off, switch_key_site) and one for the keys
    whose site the owner set (only the owner changes it), each naming only its own keys. The manager's own words name
    its own acts, under its rule's condition (a program cannot use the placeholder and the work needs the key):
    switch_key_site for a table's site, and one Needs-you item for an owner's site.
    A key whose mark is off has no site, so key_swap gives nothing and it gets no words here: it is a value. An owner
    chat reads none of this: its start text (fleet.chat_instructions) names no key, and its work goes to a task
    (start_task), whose start text has these words."""
    gone = vault_missing(agent)         # C11: a key that the last read did not give has no placeholder to speak of
    catalog = (TEAM.get("logins") if isinstance(TEAM, dict) else None) or {}
    held = []
    for ref, name in read_secrets(agent):
        found = key_swap_sites(agent, ref) if name not in gone else None
        if found:
            entry = catalog.get(ref) if isinstance(catalog.get(ref), dict) else {}
            mark = entry.get("table")
            hosts_label = key_names([s.split("://", 1)[1] for s in found[0]])
            held.append((name, hosts_label, found[1], isinstance(mark, dict) and mark.get("on") is True))
    if not held:
        return ""
    said = key_form_said
    sure = not shell_off(agent) and (agents().get(agent) or {}).get("vault") == "broker" \
        and any(key_swaps(agent, ref) for ref, _name in read_secrets(agent))    # one server, so each of them or none
    if not sure:                # the words of before Part D with each key's form, and no new clause (its section 4)
        if short:
            return " (a placeholder when its value begins with vaultswap_: " \
                + ", ".join(f"{name} for {host} {said(form)}" for name, host, form, _made in held) + ")"
        return (" (" + ", ".join(f"{name} is for {host} only, {said(form)}" for name, host, form, _made in held)
                + ": when its value begins with vaultswap_, it is a placeholder, and this machine's vault puts the key "
                "into an HTTPS request to that host, in that form, and nowhere else; a program that needs "
                "the key itself does not work with a placeholder, so ask your requester then, and do not look for the "
                "key)")
    manager = role_of(agent) == "manager"
    table = [name for name, _host, _form, made in held if made]
    owner = [name for name, _host, _form, made in held if not made]
    if short:
        return (" (a placeholder, which begins with vaultswap_, and not the key: "
                + ", ".join(f"{name} for {host} {said(form)}" for name, host, form, _made in held)
                + "; never in a file or a configuration"
                + ((f"; when a program cannot use {key_names(table)} and the work needs it, switch that key's site off "
                    "with switch_key_site" if table else "")
                   + (f"; when a program cannot use {key_names(owner)} and the work needs it, raise a Needs-you item"
                      if owner else "")
                   if manager else
                   "; when a program cannot use it, ask your requester"
                   + (f"; the fleet manager can give your next session {key_names(table)} itself" if table else ""))
                + ")")
    return (" (" + ", ".join(f"{name} is for {host} only, {said(form)}" for name, host, form, _made in held)
            + ": the variable holds a placeholder, which begins with vaultswap_, and not the key, and this machine's "
            "vault puts the key in its place only in an HTTPS request to that host, in "
            "that form, and nowhere else; a request with the placeholder in another form or another place gets a "
            "refusal; never write a placeholder into a file or into an application's configuration, on a server or "
            "in a repository: it works only in this session's own requests; when a program needs the key itself, "
            "sends it in another form, or the work must put a key into a configuration, "
            + ("do not look for the key" if manager else
               "ask your requester, say which key, which program and what it answered, and do not look for the key")
            + (f"; {key_names(table)} {'has its site' if len(table) == 1 else 'have their sites'} from the fleet's "
               "table of well-known services: "
               + ("when a program cannot use the placeholder of such a key and the work needs the key, switch its "
                  "site off with switch_key_site" if manager else
                  "the fleet manager can switch such a site off")
               + ", and your next session then holds that key itself" if table else "")
            + (f"; {key_names(owner)} {'has' if len(owner) == 1 else 'have'} the owner's own "
               f"{'site' if len(owner) == 1 else 'sites'}, which only the owner changes"
               + (": when a program cannot use the placeholder of such a key and the work needs the key, raise one "
                  "Needs-you item" if manager else "") if owner else "")
            + ")")


def machine_agents(name):
    """The agents on the address of this agent's machine (owner API 1.12), itself included."""
    here = address_of(name)
    return [n for n in agents() if here and address_of(n) == here]


def shared_machine(name):
    """True when other agents use the address of this agent's machine: then the address alone names nobody."""
    return len(machine_agents(name)) > 1


def agent_key(name):
    """{sha256, created} of the agent's registered key (owner API 1.12), or None. The hub keeps only the SHA-256."""
    row = db_read_one("SELECT sha256, created FROM agent_keys WHERE agent=?", (name,))
    return dict(row) if row else None


def key_matches(name, token):
    """True when token is this agent's registered key."""
    row = agent_key(name)
    return bool(row and token) and hmac.compare_digest(row["sha256"], hashlib.sha256(token.encode()).hexdigest())


def revoke_sessions(name, t0):
    """Inside a transaction: every session credential of the agent stops at once (its key changed or was removed)."""
    in_transaction("revoke_sessions")
    DB.execute("UPDATE session_credentials SET revoked=? WHERE agent=? AND revoked IS NULL", (t0, name))


def revoked_windows(name):
    """The windows of the standing session and the owner chat of this agent whose newest session credential is
    revoked: revoke_sessions stopped it (the owner replaced or removed the key), and no newer one replaced it. Such a
    window can make no MCP call. The helper's poll answer names them (revoked), so that its helper closes them and
    each starts again with a new credential (fleet.Helper.close_revoked), also a helper that started after the change.
    A new credential for the same session revokes the older one, so the newest one is the one its window holds. An
    agent without a key gets none: alone on its address, its helper starts these windows without a credential, so a
    revoked row would close them in every round, and the first round with a key closes them (close_keyless)."""
    if agent_key(name) is None:
        return []
    # One read for both: `revoked` of the newest row of each kind (as chat_session_ready, this generation's rows
    # only; a session of another one starts again for its generation). The newest is the one written last: each part
    # reads one row of session_credential_generation, by rowid. With MAX() and GROUP BY it read every credential of
    # the agent of both kinds at each answer of the poll, and by `created` a clock that went back made an older row
    # the newest.
    newest = q1("SELECT (SELECT revoked FROM session_credentials WHERE agent=? AND kind='standing' AND generation=? "
                "ORDER BY rowid DESC LIMIT 1) AS standing, (SELECT revoked FROM session_credentials WHERE "
                "agent=? AND kind='chat' AND generation=? ORDER BY rowid DESC LIMIT 1) AS chat",
                (name, kv_get("db_id"), name, kv_get("db_id")))
    return [window for kind, window in (("standing", "manager"), ("chat", "owner-chat")) if newest[kind] is not None]


# UI_FEATURES, the owner features that this hub serves, stands in hub/ui_features.py, the next part of PARTS.


OWNER_DEVICE_LIMIT = 4          # the owner's own devices (MOBILE-APP.md): the phone, and three more
DEVICE_CODE_LIFE = 600          # seconds an enrollment code works
DEVICE_TRIES = 5                # wrong codes from one device in an hour before the hub stops answering it
MOBILE_TASKS = 20               # task heads that the phone reads beside the open ones
# Owner API 1.166: a device's read of every ended task (phone_ended), for an Ended lane that counts and opens all ended
# tasks of its period as the Mac's does (the owner, 14 November 2026: "Yes, as the Mac"). Its heads carry the schedule
# that a task ran for, so the lane groups a schedule's runs as the Mac does (EndedTasks.groups).
ENDED_STATES = "('completed','failed','rejected','canceled')"
MOBILE_CHAT = 30                # chat items in one page for the phone
MOBILE_PREVIEW = 120            # characters of a chat preview in the phone's agent list
MOBILE_HEAD = ("id", "title", "state", "owner", "requester", "goal", "needs", "attempt", "accepted", "created",
               "started", "last_activity", "delivered", "checked_at", "waiting_on", "follows",
               # what the Mac's own state word reads, so that the phone's Tasks row says "Stalled" as its page does
               "stalled_since", "nudge_level", "missing_since",
               # owner API 1.162: the task it is a subtask of, so a device's board puts a task that waits for its open
               # subtasks in Waiting, as the Mac's (HubState.subtaskWaits)
               "parent",
               # owner API 1.189: the owner's message that the task's work began from (owner feature asks), so the
               # phone's chat shows one row for each thing that the owner asked for there, as the Mac's does
               "ask")
MOBILE_ANSWERED = 50            # answered Needs-you items that the phone reads, for the folded cards of its chats
MOBILE_SEEN = 60                # seconds: a helper seen this recently is online in both apps (helperIsRecent)
DEVICE_PATHS = (("/ui/mobile", ("GET",)), ("/ui/state", ("GET",)), ("/ui/knowledge", ("GET",)),
                ("/ui/owner/devices", ("GET",)), ("/ui/messages", ("POST",)),
                ("/ui/tasks", ("GET", "POST")), ("/ui/wait", ("GET",)),
                ("/ui/cloud/certs/renew", ("POST",)))      # C-M10: a phone renews its own cloud certificate
DEVICE_ALONE = (("GET", "/ui/repo-work"),)      # Local Work Bridge: that path alone, and nothing below it
DEVICE_PUSH = re.compile(r"/ui/owner/devices/[a-z][a-z0-9-]{1,30}/(push|recovery/held)")   # a device's own token
#                                                       (push), and that it holds its copy of the recovery code (V12)
# The owner's files (owner feature attachments), by their own rule: POST /ui/attachments sends one before its message,
# and GET /ui/attachments/<id> reads the bytes of one that a chat shows (ui_attachment_file). The prefix rule of
# DEVICE_PATHS would also take POST /ui/attachments/<id>/keep, which stays on the owner's Mac.
DEVICE_FILE = re.compile(r"/ui/attachments/[^/]+")
# An item: POST /ui/needs/<id> answers it, POST /ui/needs/<id>/secret its secret request and POST /ui/needs/<id>/talk
# takes his message under its card (Needs clarification, owner API 1.272), and no other route under /ui/needs is a
# device's. Build plan 04, S6: the one-time password of a Linux agent's screen (POST
# /ui/needs/<id>/takeover) goes to the owner's Mac app only, which opens the tunnel to it. A prefix would give a device
# each later route under /ui/needs with nobody having said so (test_access_refusals.DeviceRoutes), and a path as it
# came (/ui/needs/12/%74akeover, which the router reads as the take-over) matches no entry here.
DEVICE_NEED = re.compile(r"/ui/needs/[^/]+(?:/secret|/talk|/later)?")
# Agent artifacts (stage 1, piece 1 step C, H16): exact routes under /ui/pages/ that an enrolled device may reach.
# Never under /ui/wait/, /ui/tasks/, or /ui/mobile/, and never a broad prefix.
DEVICE_PAGE = re.compile(
    r"/ui/pages(?:/PG-[1-9][0-9]{0,17}(?:/(?:rows|wait|"
    r"files/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*)))?)?"
)
DEVICE_PAGE_WRITE = re.compile(r"/ui/pages/PG-[1-9][0-9]{0,17}/(?:rows|controls|press)")


def owner_devices():
    """The owner's devices from team.json (MOBILE-APP.md): name -> {label, address}. The owner Mac is not one."""
    return TEAM.get("owner_devices") or {}


def owner_device_at(address):
    """The owner device of this address, or None. validate_team gives each device an address of its own."""
    return next((name for name, d in sorted(owner_devices().items()) if d.get("address") == address), None)


# The class of an enrolled owner device in the header of an owner message (T3 Code idea 5). Only the class goes to the
# agent, never the device's name or a client id.
OWNER_DEVICE_VIA = "iPhone"

# The kinds of owner device (owner API 1.149, the plan of the Windows app, section 5): the app sends its kind at its
# enrollment, and a device with none is an iPhone, so the phones and the App Store build of before the kind change
# nothing. Each kind: the name and the label that the hub gives a new device of it in team.json (enroll_new_device),
# and the class that the header of its messages says (owner_message_text).
OWNER_DEVICE_KINDS = {"iphone": {"name": "iphone", "label": "iPhone", "via": OWNER_DEVICE_VIA},
                      "windows": {"name": "pc", "label": "PC", "via": "Windows"}}


def device_kind(form):
    """The kind that an enrollment names, "iphone" when it names none. Checked before the code, so that a wrong kind
    burns no code."""
    kind = form.get("kind")
    if kind is None:
        return "iphone"
    if not isinstance(kind, str) or kind not in OWNER_DEVICE_KINDS:
        raise Refusal(400, "kind is " + " or ".join(sorted(OWNER_DEVICE_KINDS)))
    return kind


def owner_device_class(device):
    """The class of an enrolled owner device for the header of its messages ("iPhone", "Windows"), or None when
    device is None. A device whose key came before the kind is an iPhone."""
    if device is None:
        return None
    row = db_read_one("SELECT kind FROM owner_devices WHERE device=?", (device,))
    return OWNER_DEVICE_KINDS.get((row["kind"] if row else None) or "iphone", OWNER_DEVICE_KINDS["iphone"])["via"]


# The hand that sent an owner request (the review of the hand-over of 20 November 2026, issue 4). Card N-230 ("Raise
# the Amazon UK check start window from 70 to 80?") was answered in the owner's voice by a Claude Code session on his
# Mac, through founderizer-cli: the hub told the manager "The owner wrote this in their own words", the manager kept the
# words as the owner's standing item I-98 for the whole fleet, and a production setting changed 78 seconds later. Each
# program on the Mac that holds the Mac key is the owner to ui_allowed, so the hub keeps, with each owner message,
# answer, steer and command, the kind of program that sent it, and the session that it names:
#   "app"       the Mac app's own screen (its label, OWNER_APP_LABELS)
#   "device"    an app on an enrolled device of the owner's, by its checked key (owner_device_at) and its label
#               (OWNER_DEVICE_LABELS), with no session
#   "connected" a connected app (capp_connections), "chat" a chat app's message (its origin)
#   "job"       the release job on the owner's Mac (autopublish.py, under launchd, OWNER_JOB_LABELS), also when it names
#               a session: a session that runs the job by hand still sends the job's words. Its POST /ui/messages is
#               a note of the hub's to the manager and no message of the owner's (job_message); on each other route
#               it is a program's ("[owner via program]", request_via)
#   "tool"      the owner tools that his AI sessions use (the MCP server and the shell forms of founderizer-cli and
#               owner_mcp.py, OWNER_TOOL_LABELS), or any request that names a session (X-Fleet-Session), from the
#               owner's computer or from an enrolled device alike
#   "other"     any other label: a script, a test, from the owner's computer or from an enrolled device alike
# A label is the client's own claim (SECURITY.md): this tells an honest AI session from the owner's hand, never a
# program that lies about itself.
OWNER_TOOL_LABELS = ("founderizer-cli/", "founderizer-mcp/")
# The User-Agent of the owner tools' two programs (founderizer-cli in the app, owner_mcp.py), whose reads send no label:
# GET /ui/chat-apps/<id>/link reads a request with no label by it (UI-API.md 1.395). As a label, it is a claim.
OWNER_TOOL_AGENTS = ("founderizer-cli/", "founderizer-owner/")
# The release job's label (owner API 1.325). Until then the job sent the owner tools' own label, so its message to the
# manager was the owner's own bubble in his apps, and the manager read "[owner via ai-session]".
OWNER_JOB_LABELS = ("founderizer-release/",)
OWNER_APP_LABELS = ("founderizer-swift/", "founderizer-windows/")     # the Mac app's screen, the PC app's
# The apps of the owner's devices (piece E3b, 23 November 2026). On a computer, a program of the same user can send with
# the device's key, as each program on the Mac can with the Mac key. So only these labels are the owner's own hand on a
# device, and a program that gives its own name (`curl/8.7.1`) is "other", as on the owner's computer. The iPhone app's
# label is in this list alone: no iPhone is the owner's computer.
OWNER_DEVICE_LABELS = OWNER_APP_LABELS + ("founderizer-ios/",)
OWNER_SESSION = re.compile(r"[A-Za-z0-9._:/-]{1,128}")      # X-Fleet-Session, e.g. claude-code/<session id>
OWNER_TOOL_VIA = "ai-session"           # the mark of a tool's request in its header: [owner via ai-session]
OWNER_PROGRAM_VIA = "program"           # and of an "other" request (any label that no app of the owner's gives)
MANAGER_MARK = "[fleet manager]"        # the whole mark of an act with the fleet manager's hand (MANAGER_HAND)
# The hands whose words are the owner's own (Fable's check of 20 November 2026, finding 1: a request with any label
# that no client lists, `curl/8.7.1` for one, had the owner's force, so the whole chain of N-230 ran again): the Mac
# app's own screen, an app on an enrolled device and a chat app's message. No hand (None) is none of them (owner API
# 1.336).
OWNER_FORCE_HANDS = ("app", "device", "chat")


def board_hand():
    """The hand of a write of the hub's own board form (/needs/<id>, /say): a program's ("other") on a hub that holds
    an owner key, which no browser sends, and the owner's (None) on a hub that holds none, where the owner's own
    browser may use the board."""
    return "other" if owner_key() else None


def owner_force(hand):
    """True when words with this hand (request_hand) are the owner's own: they can be the source of the owner's
    standing item, the owner's words of a decision card, and the answer in words of a card that has its own answers.
    No hand has no force (owner API 1.336; the security read of 22 November 2026, claim 9): a caller that forgot its
    hand, or an act of the manager without its own, must not count as the owner. So a row of before the hand
    was kept (21 November 2026) is no longer the owner's word for a new standing item or a skill's retire."""
    return hand in OWNER_FORCE_HANDS


# What links a device or an app to the owner is made only by the owner's own hand (Door's finding of 28 November 2026,
# rows A2 and A3; its rules 1 and 5): an AI session that the owner tools steer, or a program, never adds or changes an
# owner device, never gets a device's code or a new phone's code, and never makes a connected app's code. A phone gets
# 403 on these routes (device_may), so the words name the owner's computer, a Mac or a PC.
OWNER_DEVICE_HAND = ("An owner device is added, changed or given a code only with Add device in Founderizer on the "
                     "owner's computer, never by an AI session or a program.")
CONNECT_CODE_HAND = ("A connected app's code is made only in Founderizer on the owner's computer, never by an AI "
                     "session or a program.")


REFUSED_HANDS = set()           # the (hand, route) pairs that owners_own_hand logged since the start


def owners_own_hand(handler, words, route):
    """Refuses (409, `words`) a request whose hand (`request_hand`) is not the owner's own (`owner_force`: the app, an
    owner device, a chat of the owner's). The one check of each route that links a device or an app to the owner, so
    that a statement that only a press in the app signs can join it here later (the finding's rule 1). The hand is the
    client's own label: this stops an owner tool that says what it is, not a shell on the computer that reads the owner
    key and sends the app's label, nor a computer-use session that presses Add device and reads its QR (the finding's
    limits, written there). A refused try is a security event, so it is logged, by the route's own name (`route`), never
    by the request's path, which a caller writes; once for each hand and route until the hub starts again, so a loop
    of tries cannot fill the log (as REFUSED_HOSTS does)."""
    session = (handler.headers.get("X-Fleet-Session") or "").strip() or None
    hand = request_hand(handler.headers.get("X-Fleet-Client", "").strip(), handler.ui_device, None, None, session)
    if not owner_force(hand):
        if (hand, route) not in REFUSED_HANDS:
            REFUSED_HANDS.add((hand, route))
            log("owner", f"refused {route}: the hand {hand or 'none'} is not the owner's own")
        raise Refusal(409, words)


def request_via(hand):
    """The mark of a request's header for its hand: ai-session for a tool, program for any other label that is no app
    of the owner's and for the release job ("job"), None for the owner's own hand (whose device or app the caller marks
    as before). A hand that is no owner's hand always has a mark: None would say that the owner wrote it. For the fleet
    manager's own `admin` (MANAGER_HAND) it is the whole mark MANAGER_MARK, "[fleet manager]", with no "owner" in it:
    words with that hand are never the owner's, nor "[owner via ...]", which RULES.md tells an agent to do as the
    owner's request (claim 9 of the F6 design). No route writes such a line yet: each route that writes a line into an
    agent's chat or task as the owner is the owner's in MANAGER_OPS, and the manager's admin is refused there until
    piece M1 decides how its line reads."""
    return OWNER_TOOL_VIA if hand == "tool" else OWNER_PROGRAM_VIA if hand in ("other", "job") else \
        MANAGER_MARK if hand == MANAGER_HAND else None


def request_hand(client, device=None, connection=None, origin=None, session=None):
    """The hand that sent an owner request (OWNER_TOOL_LABELS above): "app", "device", "connected", "chat", "job",
    "tool" or "other". client: its X-Fleet-Client; device: true when it came from an enrolled owner device whose key
    the route checked; connection: the connected app that sent it; origin: the chat app message that brought it;
    session: its X-Fleet-Session.
    The release job's label (OWNER_JOB_LABELS) counts before a session: a session that runs the job by hand sends the
    job's words, not its own. It counts only on the owner's computer, where the job runs: on an enrolled device it is a
    program's label like any other, so no program on a PC or a phone makes a note that says it is the owner's Mac's.
    A tool's label counts before the device (the equal-Macs design of 22 November 2026, hazard 4.9 and piece E3): a
    device that runs the owner tools, as a second main Mac does, gives their calls the hand "tool", never the owner's
    own words (OWNER_FORCE_HANDS), as on the owner's computer. A device's own hand needs the label of an app of the
    owner's devices (OWNER_DEVICE_LABELS, piece E3b): any other label on a device is "other"."""
    label = str(client or "")
    if connection is not None:      # the hub's own record of a connected app; its label alone is a program's claim
        return "connected"
    if origin:
        return "chat"
    if label.startswith(OWNER_JOB_LABELS) and not device:   # the release job, on the owner's computer only
        return "job"
    if session or label.startswith(OWNER_TOOL_LABELS):      # an AI session's request, from any machine
        return "tool"
    if device:
        return "device" if label.startswith(OWNER_DEVICE_LABELS) else "other"
    return "app" if label.startswith(OWNER_APP_LABELS) else "other"


# Owner feature message_hands (UI-API.md 1.332). On 24 November 2026 an AI session sent a message to the manager through
# the owner tools, and the owner's Mac chat showed it as his own filled bubble: "why does it look like I sent that
# message? I didn't". His answer to the pictures ("B, go ahead"): the apps draw words that he did not type with an
# outlined bubble, and an AI session's with the mark of its AI. So each owner's message, steer and entry of a card's
# talk, and the owner's side of agents[].last of GET /ui/mobile, give the apps their hand, and the AI program of a
# session, from this list only: the part of X-Fleet-Session before its first "/" (owner_mcp.session_label sends
# claude-code/<session id>). The session's id stays in the hub's records.
# The names are the runtime table's own (lifecycle.RUNTIMES, the one home of a runtime's facts: test_runtime_table):
# each entry's label in lower case, its words joined by "-", so Claude Code's sessions give claude-code.
MESSAGE_RUNTIMES = tuple(sorted({re.sub(r"[^a-z0-9]+", "-", entry["label"].lower()).strip("-")
                                 for entry in RUNTIMES.values()}))
# The hands that the apps read: a closed list, so that a hand that a later change adds to request_hand (the release
# job's "job", for one) goes to the apps as "other", whatever the order of the merges, and never as a value that an app
# may draw as the owner's own words.
MESSAGE_HANDS = ("app", "device", "chat", "connected", "tool", "other")


def message_hand(hand, session):
    """{hand, runtime} of one owner's message, steer or entry of a card's talk, for the apps (owner feature
    message_hands): hand is the row's request_hand when MESSAGE_HANDS names it, "other" for any other hand, and None
    for a row of before it was kept (owner API 1.289); runtime is the AI program of a "tool" row's session when
    MESSAGE_RUNTIMES names it, else None."""
    hand = None if hand is None else hand if hand in MESSAGE_HANDS else "other"
    runtime = str(session or "").split("/", 1)[0] if hand == "tool" else None
    return {"hand": hand, "runtime": runtime if runtime in MESSAGE_RUNTIMES else None}

# The place of a row of attachments and of ui_requests (their column `device`): where the request that wrote it came
# from (the review of 24 November 2026). An enrolled owner device is its name (ENTRY_ID), the owner's computer is
# OWNER_COMPUTER_PLACE, and a message that came through the hub itself (a chat app's, a connected app's) has the
# computer's place too. NO_OWNER_PLACE, the column's default, is no place of the owner's: a file that no app of his
# sent up (an agent's attach_file, a chat app's file), a row whose place the hub did not keep (of before the column,
# or written by an older hub after a rollback), and the rows of a device that the owner removed (save_owner_device).
# Neither mark is a device's name (ENTRY_ID), and a request's place is never NO_OWNER_PLACE or NULL, so no request
# takes such a file (owner_upload_rows) or corrects or edits such a message (phone_submit): what the hub does not know
# lets nothing act.
NO_OWNER_PLACE = "?"
OWNER_COMPUTER_PLACE = "@computer"
# The body of a push registration's claim (ui_controls) whose device setup ended (setup_ended, and the first migration
# of phone_answer_receipts): its request_id stays taken, and a repeat of it gets 403 (ui_owner_device_push).
PUSH_CLAIM_ENDED = '{"setup_ended": true}'


def owner_place(device):
    """The place of an owner request (attachments.device, ui_requests.device): device, the enrolled owner device that
    the route found by its address and its key, or OWNER_COMPUTER_PLACE for None, the owner's computer (and a connected
    app, which reaches the hub through it)."""
    return device if device is not None else OWNER_COMPUTER_PLACE


def place_cleared(device):
    """Inside the caller's transaction: the setup of the place `device` ends (setup_ended), and its cloud
    certificates with it. A device's place is its name, and a new device of the same kind gets the name again
    ("iphone", "pc"), so a name that leaves a device (save_owner_device) and a name that the hub gives a device
    (enroll_new_device, a new one in save_owner_device) clears it: each one alone misses a removal or an addition
    through git, a restore or a reload of team.json, a stop between team.json's commit and these rows, and a request
    that passed ui_allowed before the removal (the review of 24 November 2026, rounds 3 and 4)."""
    in_transaction("place_cleared")
    # Track B · B1 (S-R1): also revoke any active cloud mTLS certs bound to this device name so an old phone's
    # cert can never reactivate if a new phone later receives the reused device name.
    cloud_cert_revoke_device_rows(device)
    setup_ended(device)


def setup_ended(device):
    """Inside the caller's transaction: what the hub gave an earlier setup of the device name `device` acts for no
    later one. Its owner requests lose the place (NO_OWNER_PLACE), and keep their request_id, so a press of an old
    request_id is still that answer's replay or a refusal (phone_replay), and the receipt read (phone_receipt_read)
    gives the new setup `none`; and its pings lose their random word and their buttons, so a notice of before is
    need_expired and its card stays open, and a ping that is still queued gets a new word when it goes (send_ping).
    A new key of the same name (enroll_device) and a name that leaves or reaches a device (place_cleared) end it: the
    name stays, so each check by name (phone_decision_refusal) would take the old setup's rows (Vera's N1 and Hugo's
    points 1 and 2, T-13924 and T-13925). Its files that no message took lose the place too, so the new setup's
    message or answer that names one by its label gets 409 (owner_upload_rows), and its push registrations keep
    their request_id but no body (PUSH_CLAIM_ENDED), so a repeat of one gets 403 and not the old setup's result, also
    from the new setup with the same body (ui_owner_device_push; Vera's B1 and Hugo's point 2, T-14018 and T-14019)."""
    in_transaction("setup_ended")
    DB.execute("UPDATE attachments SET device=? WHERE device=? AND message IS NULL", (NO_OWNER_PLACE, device))
    DB.execute("UPDATE ui_requests SET device=? WHERE device=?", (NO_OWNER_PLACE, device))
    DB.execute("UPDATE ui_controls SET body=? WHERE route=?", (PUSH_CLAIM_ENDED, f"owner/devices/{device}/push"))
    DB.execute("UPDATE pings SET token=NULL, buttons=NULL WHERE device=?", (device,))


def owner_device_key(device):
    """{sha256, created} of the device's enrolled key, or None. The hub keeps only the SHA-256."""
    row = q1("SELECT sha256, created FROM owner_devices WHERE device=?", (device,))
    return dict(row) if row else None


def device_key_matches(device, token):
    """True when token is this device's enrolled key."""
    row = owner_device_key(device)
    return bool(row and token) and hmac.compare_digest(row["sha256"], hashlib.sha256(token.encode()).hexdigest())


def device_contact(device, auth):
    """One device reached the hub: when, and what the hub answered (an `auth` code, or None when it passed). It is
    not proof of a read: `last_seen` stays the time of a request that the hub accepted."""
    with area("quiet"):
        q("INSERT INTO owner_device_contacts(device,ts,auth) VALUES(?,?,?) ON CONFLICT(device) DO UPDATE SET "
          "ts=excluded.ts, auth=excluded.auth", (device, now(), auth))


def device_may(path, method):
    """A device reaches the phone's own routes only, each with its own methods (MOBILE-APP.md, decision D7). The
    setup routes - the team, profiles, secrets, the vault, machines, onboarding and the integrations -
    stay on the owner's Mac, and so does every write of the owner's knowledge."""
    path = path.split("?", 1)[0].rstrip("/") or "/"
    method = "GET" if method == "HEAD" else method
    if (method, path) == ("GET", "/ui/stream"):
        return True
    if method == "POST" and DEVICE_PUSH.fullmatch(path):      # the one device write under /ui/owner/devices
        return True
    if (method, path) in DEVICE_ALONE:
        return True
    if (method, path) == ("POST", "/ui/attachments") or (method == "GET" and DEVICE_FILE.fullmatch(path)):
        return True                                             # a file of a chat, never its keep (DEVICE_FILE)
    if method == "POST" and DEVICE_NEED.fullmatch(path):       # an item and its secret request, and no other route
        return True
    if method == "GET" and DEVICE_PAGE.fullmatch(path):        # exact artifact read/wait/file routes (H16)
        return True
    if method == "POST" and DEVICE_PAGE_WRITE.fullmatch(path):  # exact artifact row and press routes (H16)
        return True
    return any(method in methods and (path == p or path.startswith(p + "/")) for p, methods in DEVICE_PATHS)


# The form of a Teams member's join code (the Teams join wire, build design (a), version 16, section 3 and limit 11):
# 8 of these 20 letters, and the last is the check letter of the 7 before it. An app reads a code by its form, also
# on a fleet with no Teams, and sends a code of this form to the mailbox's find, not to the owner's enrollment. So the
# hub draws an owner's device code again while it has this form (owner_device_raw). teams_links.py has the same rule,
# but Core imports no Teams file: this is Core's own copy, and test_teams_links.py keeps the two copies equal.
MEMBER_LETTERS = "BCDFGHJKLMNPQRSTVWXZ"         # 20 consonants: no vowel and no Y
MEMBER_WEIGHTS = (3, 1, 7, 9, 11, 17, 13)       # the weights of the first 7 letters


def member_form(raw):
    """True when the 8 symbols `raw` have the form of a Teams member's join code: each is one of MEMBER_LETTERS, and
    the last is the letter at the place (sum of weight * place of letter) mod 20 of the 7 letters before it."""
    if len(raw) != 8 or any(ch not in MEMBER_LETTERS for ch in raw):
        return False
    total = sum(weight * MEMBER_LETTERS.index(ch) for weight, ch in zip(MEMBER_WEIGHTS, raw))
    return MEMBER_LETTERS[total % len(MEMBER_LETTERS)] == raw[7]


def owner_device_raw(choice=None):
    """The 8 symbols of a new owner's device code (new_device_code, new_phone_code): random symbols of LINK_ALPHABET,
    drawn again while they have a member's form (member_form; about 1 draw in 860). `choice` is secrets.choice when
    it is None; a test gives its own source. A source that gives no code in 1000 draws is not random: RuntimeError."""
    choice = choice or secrets.choice
    for _ in range(1000):
        raw = "".join(choice(LINK_ALPHABET) for _ in range(8))
        if not member_form(raw):
            return raw
    raise RuntimeError("no owner's device code in 1000 draws: the source of symbols is not random")


def new_device_code(device):
    """POST /ui/owner/devices/<device>/code: one code, ten minutes, once. The hub keeps only its SHA-256, and a new
    code replaces the device's open one. A repeat of the command gives code null: make a new code. A new code also
    clears the device's count of wrong codes, so that after too many the device can use the new code at once (F7 A3
    of the owner's feedback of 22 November 2026; UI-API.md and the apps say "Wait an hour, or make a new code"). A
    guesser still gets five tries for each code that the owner's computer makes."""
    if device not in owner_devices():
        raise Refusal(404, "no such owner device")
    t0, raw = now(), owner_device_raw()
    with transaction():
        DB.execute("DELETE FROM owner_device_codes WHERE device=? AND used IS NULL", (device,))
        DB.execute("INSERT INTO owner_device_codes(device,sha256,created,expires) VALUES(?,?,?,?)",
                   (device, hashlib.sha256(raw.encode()).hexdigest(), t0, t0 + DEVICE_CODE_LIFE))
        DB.execute("DELETE FROM owner_device_tries WHERE device=?", (device,))     # a new code ends the wait (F7 A3)
    log("owner", f"made an enrollment code for the owner device {device}")
    return {"device": device, "label": owner_devices()[device]["label"], "code": f"{raw[:4]}-{raw[4:]}",
            "expires": t0 + DEVICE_CODE_LIFE}


# owner_device_codes.device of the open code of Add device: for a phone that team.json does not hold yet
# (enroll_new_device), or for one that it holds, which takes the code for itself (enroll_device)
NEW_DEVICE = ""


def new_phone_code():
    """POST /ui/owner/devices/code (owner feature device_by_code; the owner, 3 November 2026: Add device shows the QR
    at once, with no fields): one code for a phone that team.json does not hold yet, ten minutes, once. The phone that
    brings it to POST /ui/owner/enroll is added with the address it calls from (enroll_new_device). One such code is
    open at a time, and the hub keeps only its SHA-256. A phone whose address is a device already takes it for that
    device (enroll_device). A new code clears the wrong codes of every address that may bring it: each address that is
    no device, and each device (F7 A3; as new_device_code does for its one device)."""
    if len(owner_devices()) >= OWNER_DEVICE_LIMIT:
        raise Refusal(409, f"a fleet has at most {OWNER_DEVICE_LIMIT} devices; remove one first")
    t0, raw = now(), owner_device_raw()
    with transaction():
        DB.execute("DELETE FROM owner_device_codes WHERE device=? AND used IS NULL", (NEW_DEVICE,))
        DB.execute("INSERT INTO owner_device_codes(device,sha256,created,expires) VALUES(?,?,?,?)",
                   (NEW_DEVICE, hashlib.sha256(raw.encode()).hexdigest(), t0, t0 + DEVICE_CODE_LIFE))
        DB.execute("DELETE FROM owner_device_tries")      # each address and each device may bring it (F7 A3)
    log("owner", "made an enrollment code for a new owner device")
    return {"device": None, "code": f"{raw[:4]}-{raw[4:]}", "expires": t0 + DEVICE_CODE_LIFE}


def hide_device_code(result):
    """What the hub keeps of an enrollment command: no code. A repeat gives code null; make a new code."""
    return dict(result, code=None)


def device_signing(form):
    """The phone's own signing key and the HMAC that binds it to the one-time value of the Mac's QR (owner feature
    door_calls), from its enrollment, or None. Both come, or neither."""
    key, binding = form.get("signing_key"), form.get("binding")
    if key is None and binding is None:
        return None
    try:
        raw, mac = base64.b64decode(key, validate=True), base64.b64decode(binding, validate=True)
    except (TypeError, ValueError):
        raise Refusal(400, "signing_key and binding are base64") from None
    if len(raw) != 65 or raw[0] != 4 or len(mac) != 32:
        raise Refusal(400, "signing_key is an uncompressed P-256 point and binding an HMAC-SHA256")
    found = {"key": key, "binding": binding}
    rkey, rbinding = form.get("recovery_key"), form.get("recovery_binding")     # plan V12, from a newer phone
    if rkey is not None or rbinding is not None:
        try:
            raw, mac = base64.b64decode(rkey, validate=True), base64.b64decode(rbinding, validate=True)
        except (TypeError, ValueError):
            raise Refusal(400, "recovery_key and recovery_binding are base64") from None
        if len(raw) != 65 or raw[0] != 4 or len(mac) != 32 or rkey == key:
            raise Refusal(400, "recovery_key is a second uncompressed P-256 point and recovery_binding an HMAC-SHA256")
        found.update(recovery_key=rkey, recovery_binding=rbinding)
    return found


def certify_device(device, statement, signature):
    """POST /ui/owner/devices/<device>/certify: the owner key's certificate of a phone's signing key, {v: 1, kind:
    "owner-device", fleet, device, key, at} in its canonical form, for the key that this phone sent at enrollment.
    The door checks the signature; the hub keeps the certificate and serves it to the door (door_approvals)."""
    row = q1("SELECT key FROM owner_device_signing WHERE device=?", (device,))
    if not row:
        raise Refusal(404, "this device sent no signing key at its enrollment")
    try:
        said = json.loads(statement) if isinstance(statement, str) else None
    except (ValueError, RecursionError):
        said = None
    fleet_id = kv_get("fleet_id")
    if not isinstance(said, dict) or set(said) != {"v", "kind", "fleet", "device", "key", "at"} or \
            json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != statement or \
            type(said["v"]) is not int or said["v"] != 1 or type(said["at"]) is not int or \
            said["kind"] != "owner-device" or said["device"] != device or \
            said["key"] != row["key"] or not fleet_id or said["fleet"] != fleet_id:
        raise Refusal(400, "the statement is not the owner's certificate of this phone's key")
    q("UPDATE owner_device_signing SET statement=?, signature=? WHERE device=?", (statement, signature, device))
    log("owner", f"certified the signing key of the owner device {device}")
    return {"device": device, "certified": True}


# The owner's "OpenSSL as a second check" (20 November 2026; the central vault since a7ff7da18, the door since
# c7ca3a0e2): a phone's yes counts here only when our own ECDSA and this machine's OpenSSL both take its signature, as
# the door that it lets through checks it (vault.owner_signed_twice); with our ECDSA alone the hub could record a yes
# that the door then refuses, and close the owner's item for nothing. OpenSSL takes about 15 ms, and a phone's answer
# is written under LOCK, so phone_submit asks first, before it takes LOCK, and each answer is kept for this process by
# the hash of the key, the statement and the signature. Under LOCK OpenSSL never runs (an OpenSSL that hangs waits
# seconds): the check there reads the kept answer, and with none (OpenSSL could not be asked, or the key changed
# meanwhile) the yes does not count this time (503 signature_unchecked), and the next press asks again.
PHONE_SIGNED, PHONE_SIGNED_MOST = {}, 4096


def phone_signed(device, statement, signature, ask=True):
    """True when this phone's own signing key, which the owner's Mac certified (owner feature door_calls), signed the
    statement, by both checks; False when not; None when OpenSSL could not be asked this time. The door counts a
    phone's yes only through that certificate, so the hub records no other: a key that the Mac has not certified yet,
    or one that the phone replaced, would let nothing through. The hub keeps the certificate as the Mac sent it: its
    signature is the door's to check, as the Mac's own yes is. ask=False, under LOCK: the answer that a check before
    it kept, and None for none, with no run of OpenSSL."""
    row = q1("SELECT key FROM owner_device_signing WHERE device=? AND statement IS NOT NULL", (device,))
    if not row or not isinstance(statement, str) or not isinstance(signature, str):
        return False
    key = hashlib.sha256(json.dumps([row["key"], statement, signature]).encode()).hexdigest()
    said = PHONE_SIGNED.get(key)
    if said is None and ask:
        said = owner_signed_twice({"owner_keys": [row["key"]]}, statement, signature)
        if said is not None:
            if len(PHONE_SIGNED) >= PHONE_SIGNED_MOST:
                PHONE_SIGNED.clear()
            PHONE_SIGNED[key] = said
    return said


def enroll_device(device, code, signing=None, kind="iphone", address=None, code_id=None):
    """POST /ui/owner/enroll, from the device's own address: one unused code gives one key, once. The hub keeps only
    the SHA-256, and a new key replaces the device's old one. A lost answer burns the code: make another one. A phone's
    own signing key (device_signing) replaces its old one, which loses its certificate; an enrollment with none drops
    it. kind (device_kind): the kind of app that takes the key, which the header of its messages says.

    The code is the device's own (new_device_code) or the open code for a new phone (new_phone_code), which the owner's
    Mac shows at Add device: a phone that was linked before has an address that is a device already, and Add device is
    what its owner presses (F7 A2 of the owner's feedback of 22 November 2026). That code then gives this device what
    its own code gives, with no second device and no change of team.json. Only the owner's computer makes either
    code, the device is at its own address already, and a wrong code counts against the device as before.

    One take of LOCK holds the count of wrong codes, the code and the record of a wrong one: with a take for each,
    parallel wrong codes from one address all met a count of less than five (enroll_new_device holds kit_lock for the
    same steps). The handler reads the device from the address with no lock, so a device that the owner removed since
    then is refused here, under LOCK, where TEAM is current (apply_team): else Add device's code, which a removal
    leaves open, gave a removed device a key and rows. address: the calling address, for the words of that refusal.
    A key ends the device's other open codes: its row's code gave one more key at that address.

    code_id: the row of the code for a new phone that enroll_new_device checked, against the clock and the count of
    wrong codes, before its commit of team.json. That row, while it is unused, gives the key: the commit (a git commit
    and its push) can take longer than the code's time, and a device that the commit added and that then got no key
    stayed in team.json with none."""
    raw = re.sub(r"[^A-Z0-9]", "", code.upper()) if isinstance(code, str) else ""
    t0, key = now(), None
    with LOCK:
        if code_id is None and q1("SELECT COUNT(*) n FROM owner_device_tries WHERE device=? AND ts>?",
                                  (device, t0 - 3600))["n"] >= DEVICE_TRIES:
            raise Refusal(429, "too many wrong codes; wait an hour, or make a new code on the owner's Mac")
        with transaction():
            if device not in owner_devices():       # the owner removed it after the handler read the address
                raise Refusal(403, code="not_owner_device", names={"address": address or device})
            label = owner_devices()[device]["label"]
            digest = hashlib.sha256(raw.encode()).hexdigest()
            if not raw:
                row = None
            elif code_id is not None:       # checked already, before the commit: its time may have ended since
                row = DB.execute("SELECT id, device FROM owner_device_codes WHERE id=? AND device IN (?,?) AND "
                                 "sha256=? AND used IS NULL", (code_id, device, NEW_DEVICE, digest)).fetchone()
            else:
                row = DB.execute("SELECT id, device FROM owner_device_codes WHERE device IN (?,?) AND sha256=? AND "
                                 "used IS NULL AND expires>?", (device, NEW_DEVICE, digest, t0)).fetchone()
            if row:
                key, added = secrets.token_urlsafe(32), row["device"] == NEW_DEVICE
                DB.execute("DELETE FROM owner_device_codes WHERE device=? AND used IS NULL AND id<>?",
                           (device, row["id"]))
                # the code for a new phone is this device's from now on, as enroll_new_device makes it for a new one
                DB.execute("UPDATE owner_device_codes SET used=?, device=? WHERE id=?", (t0, device, row["id"]))
                DB.execute("INSERT INTO owner_devices(device,sha256,created,last_seen,kind) VALUES(?,?,?,NULL,?) "
                           "ON CONFLICT(device) DO UPDATE SET sha256=excluded.sha256, created=excluded.created, "
                           "last_seen=NULL, kind=excluded.kind, receipts=NULL",    # a new app says it again
                           (device, hashlib.sha256(key.encode()).hexdigest(), t0, kind))
                # and on its push token, which the enrollment keeps until the new app registers (Vera's M3, T-13765)
                DB.execute("UPDATE owner_device_push SET receipts=NULL WHERE device=?", (device,))
                DB.execute("DELETE FROM owner_device_tries WHERE device=?", (device,))
                setup_ended(device)         # the old key's answers and notices are not the new key's
                if signing:
                    DB.execute("INSERT INTO owner_device_signing(device,key,binding,created,recovery_key,"
                               "recovery_binding) VALUES(?,?,?,?,?,?) ON CONFLICT(device) DO UPDATE SET "
                               "key=excluded.key, binding=excluded.binding, created=excluded.created, statement=NULL, "
                               "signature=NULL, recovery_key=excluded.recovery_key, "
                               "recovery_binding=excluded.recovery_binding",
                               (device, signing["key"], signing["binding"], t0, signing.get("recovery_key"),
                                signing.get("recovery_binding")))
                else:
                    DB.execute("DELETE FROM owner_device_signing WHERE device=?", (device,))
                DB.execute("DELETE FROM owner_device_recovery WHERE device=?", (device,))  # a new key: no copy yet
        if key is None:               # the record of a wrong code comes after the transaction, which rolls back
            ins("INSERT INTO owner_device_tries(device,ts) VALUES(?,?)", (device, t0))
            raise Refusal(403, "that code is not valid")
    # never the key itself; and which code gave it, since the used row of Add device's code has this device's name now
    log("owner", f"the owner device {device} took its key" + (" with the code of Add device" if added else ""))
    return {"device": device, "label": label, "key": key, "since": t0}


def device_name_free(kind, taken):
    """(name, label) of a new owner device of this kind: "iphone" and "iPhone", then "iphone-2" and "iPhone 2", and so
    on, the first name that `taken` does not hold (enroll_new_device, cloud_pair_device)."""
    number, named = 1, OWNER_DEVICE_KINDS[kind]
    while (named["name"] if number == 1 else f"{named['name']}-{number}") in taken:
        number += 1
    return (named["name"], named["label"]) if number == 1 else \
        (f"{named['name']}-{number}", f"{named['label']} {number}")


def enroll_new_device(address, code, signing=None, kind="iphone", bucket=None):
    """POST /ui/owner/enroll from an address that no owner device has (device_by_code): the open code for a new phone
    adds it to team.json as "iPhone" (then "iPhone 2", ...) with the address it calls from, and then gives its key as
    enroll_device does. A PC (kind windows, owner API 1.149) is added as "PC" (then "PC 2", ...) in the same way. validate_team refuses the address of a machine of the fleet, so no agent's machine becomes an
    owner device; a refusal leaves the code open. Wrong codes count against the address (or cloud cert bucket), five in an hour. Run under
    LOCK: the team.json write and the code are one step."""
    raw = re.sub(r"[^A-Z0-9]", "", code.upper()) if isinstance(code, str) else ""
    t0, tries = now(), "@" + (bucket or address)
    if q1("SELECT COUNT(*) n FROM owner_device_tries WHERE device=? AND ts>?", (tries, t0 - 3600))["n"] >= DEVICE_TRIES:
        raise Refusal(429, "too many wrong codes; wait an hour, or make a new code on the owner's Mac")
    row = q1("SELECT id FROM owner_device_codes WHERE device=? AND sha256=? AND used IS NULL AND expires>?",
             (NEW_DEVICE, hashlib.sha256(raw.encode()).hexdigest(), t0)) if raw else None
    if not row:
        ins("INSERT INTO owner_device_tries(device,ts) VALUES(?,?)", (tries, t0))
        raise Refusal(403, code="not_owner_device_no_code", names={"address": address})
    device, label = device_name_free(kind, owner_devices())

    def change(team):
        team["owner_devices"] = dict(sorted(dict(team.get("owner_devices") or {},
                                                 **{device: {"label": label, "address": address}}).items()))
        return True
    with transaction():         # the name is no device's now, so its rows lose its place before it has one again
        place_cleared(device)
    cloud_sync_revocations(best_effort=True)
    save_integration(None, change, f"Owner added the device {device} with a code")
    # The code is the new device's now, and the device starts with no wrong code: the count of an earlier device of
    # the same name is not this one's (a removal through git or a restore takes no row of the hub's)
    with transaction():
        q("UPDATE owner_device_codes SET device=? WHERE id=?", (device, row["id"]))
        q("DELETE FROM owner_device_tries WHERE device IN (?,?)", (tries, device))
    return enroll_device(device, code, signing, kind, address, code_id=row["id"])


def save_owner_device(body):
    """One owner device saved in or removed from team.json. A removal also makes its key and its codes invalid, and its
    files that no message took and its owner requests lose its place (NO_OWNER_PLACE): a device's place is its name,
    and a new device of the same kind gets the name again (enroll_new_device: "iphone", "pc"), which took the removed
    device's files and corrected or edited its messages (the review of 24 November 2026, round 3). A save of a name
    that team.json does not hold gives a device that name, so its rows lose the place first too (place_cleared)."""
    device = body["device"]
    if not body.get("delete") and device not in owner_devices():
        with transaction():     # the name is no device's now (save_integration's turn checks team.json again)
            place_cleared(device)
        cloud_sync_revocations(best_effort=True)

    def change(team):
        devices = dict(team.get("owner_devices") or {})
        if body.get("delete"):
            if device not in devices:
                raise Refusal(404, "no such owner device")
            del devices[device]
        else:
            devices[device] = {"label": body["label"], "address": body["address"]}
        if devices == (team.get("owner_devices") or {}):
            return False
        if devices:
            team["owner_devices"] = dict(sorted(devices.items()))
        else:
            team.pop("owner_devices", None)
        return True

    word = "removed" if body.get("delete") else "saved"
    result = save_integration(body["base_sha256"], change, f"Owner {word} the device {device}")
    if body.get("delete"):
        with transaction():
            for table in ("owner_devices", "owner_device_codes", "owner_device_tries", "owner_device_contacts",
                          "owner_device_push", "owner_device_signing", "owner_device_recovery"):
                DB.execute(f"DELETE FROM {table} WHERE device=?", (device,))
            cloud_cert_revoke_device_rows(device, now())
            place_cleared(device)
            draws_forget(device)        # and what its app said that it draws
        cloud_sync_revocations(best_effort=True)
    return dict(result, device=device, deleted=bool(body.get("delete")))


CLOUD_REVOKE_LOCK = threading.Lock()
# **A Founderizer Cloud hub** (C-M4, C-M8): root's first boot writes its settings to CLOUD_HUB_CONFIG (hubsetup.py
# cloud_hub_text), which the hub reads at its start (cloud_load_config), so its unit stays `python3 -m hub` and neither
# `fleet.py service hub` nor unit_follows_code can take them away. On such a hub no address is the owner's: team.json
# names the owner CLOUD_OWNER, an owner device has the address CLOUD_DEVICE_ADDRESS, and the hub's port refuses
# every owner and device route (Handler.cloud_tcp_refused). The owner and the owner's devices reach the hub only through
# the gate, with a certificate of the Hub CA, on the cloud socket (CloudUnixHandler). Neither word is an address, so
# validate_team takes both on every hub (C2b-M2): verify.py, releases.py and join.sh check a cloud team.json with an
# empty CFG, and no caller of a self-hosted hub has either word as its address.
CLOUD_HUB_CONFIG = "/etc/founderizer/cloud/hub.json"
CLOUD_OWNER = "cloud-owner"
CLOUD_DEVICE_ADDRESS = "cloud-device"               # what pairing writes (cloud_pair_device), and no other word
CLOUD_BOOTSTRAP_TAKEN = "cloud_bootstrap_taken"     # kv: cloud_hub.bootstrap_mark of the bootstrap-owner.json taken
CLOUD_CERT_DAYS = 90                # a device or owner certificate's life (cloud_hub.issue_device_cert's default)
CLOUD_CERT_WARN = 14 * 86400        # the hub says so when an identity's newest certificate ends within this (C-M10)
CLOUD_CERTS_PER_DEVICE = 8          # live certificates of one name (role, device, cn): renewals that a lost answer
                                    # left stay until their end, and a client that renews in a loop meets this; each
                                    # owner computer has a name of its own, so one does not fill the others' place
CLOUD_OWNER_EVERY = 5.0             # seconds between looks at bootstrap-owner.json while a cloud hub has no owner
                                    # certificate and keeps its socket shut (cloud_owner_waiting, C2b-S3)
CLOUD_PAIR_KEEP = 86400             # seconds that a pairing's request_id gives its device again (cloud_pairs, C2b-S5)
CLOUD_JOIN_LIFE = 3600              # a cloud join code: vault.py LAUNCH_MAX_TTL, the owner's launch window (C-M3)
CLOUD_JOIN_CODE = re.compile(r"[A-Za-z0-9_-]{12,128}")     # the platform's (CONTRACTS.md) and join.sh --cloud's form
CLOUD_JOIN_BYTES = 24               # random bytes of a cloud join code: secrets.token_urlsafe gives 32 characters
CLOUD_MANAGED = "This fleet runs on Founderizer Cloud; server updates and setup run automatically without SSH."
CLOUD_TCP_REFUSED = ("this is a Founderizer Cloud hub: the owner and the owner's devices reach it only through its "
                     "gate, with their certificate")


def cloud_mode():
    """True on a Founderizer Cloud hub: hub.json says cloud_mode, also when the rest of it could not be taken (then the
    socket stays shut and the owner is still nobody on the hub's port)."""
    return CFG.get("cloud_mode") is True


def cloud_root_step_refusal():
    """C-M11: the one answer of an owner route that asks for a root step over SSH on the hub (a key's proof file, a
    join line that installs Tailscale): a cloud hub has no SSH, and its first boot and root's maintenance do those
    steps. (status, body), and as a Refusal: cloud_root_step_refused()."""
    return 409, {"error": CLOUD_MANAGED, "code": "cloud_managed"}


def cloud_root_step_refused():
    return Refusal(409, CLOUD_MANAGED, extra={"code": "cloud_managed"})


def cloud_load_config(path=None):
    """hub.json at the hub's start, before cloud_start (C-M8, C2a-S7): its settings into CFG (cloud_configure, and
    cloud_mode, the fleet's id, its private range and the hub's private address). None when there is no file: no cloud
    hub. A file that is there and cannot be read or checked still makes this a cloud hub, with its socket shut
    (cloud_config_error, which cloud_start says): such a hub never falls back to an owner known by an address."""
    path = path or CFG.get("cloud_hub_config") or CLOUD_HUB_CONFIG
    CFG.update(cloud_servers=None, cloud_servers_error=None)
    try:
        raw = cloud_hub.read_json_file(path)
        conf = cloud_hub.hub_config(raw)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        CFG.update(cloud_mode=True, cloud_config_error=f"{path}: {type(e).__name__}: {e}"[:400])
        print(f"Founderizer Cloud: {CFG['cloud_config_error']}. The cloud socket stays shut.", flush=True)
        return None
    if not conf["cloud_mode"]:
        return conf
    CFG.update(cloud_mode=True, cloud_fleet_id=conf["fleet_id"], cloud_private_cidr=conf["private_cidr"],
               cloud_hub_ip=conf["hub_private_ip"], cloud_config_error=None)
    cloud_configure(socket_path=conf["socket"], ca_dir=conf["ca_dir"], revoked_path=conf["revoked"],
                    hosts=conf["hosts"], gate_uid=conf["gate_uid"], socket_mode=conf["socket_mode"],
                    revoked_lock=conf["revoked_lock"], bootstrap_owner=conf["bootstrap_owner"])
    try:            # last and by itself: a bad `servers` object never shuts the owner's socket
        CFG["cloud_servers"] = cloud_servers_config(raw, conf)
    except ValueError as e:
        CFG["cloud_servers_error"] = f"{path}: {e}"[:400]
    return conf


CLOUD_SERVERS_KEYS = {"socket", "gate_uid", "socket_mode", "hosts"}    # hub.json's `servers`: these four, and no other
CLOUD_OWNER_FOLDER = "/var/lib/founderizer-cloud"       # the owner's socket and its gate's files: no servers' socket there


def cloud_servers_config(raw, conf):
    """hub.json's `servers` object, checked whole: what the hub needs to open the Cloud servers' own socket, or None
    for a file without one, which keeps that socket shut (as each hub does until root writes the object). ValueError
    for one that is not in its form: that socket stays shut then, with one line in the log (cloud_servers_start), and
    the owner's socket and the port go on. `conf`: hub_config's answer for the same file, because the servers' gate is
    another user than the owner's gate, and answers to no name of the owner's."""
    if "servers" not in raw:
        return None
    said = raw["servers"]
    if not isinstance(said, dict) or set(said) != CLOUD_SERVERS_KEYS:
        raise ValueError(f"servers must be an object with {', '.join(sorted(CLOUD_SERVERS_KEYS))} and no other key")
    path, uid, mode, hosts = said["socket"], said["gate_uid"], said["socket_mode"], said["hosts"]
    if not isinstance(path, str) or not cloud_hub.FILE_PATH.fullmatch(path) or os.path.normpath(path) != path:
        raise ValueError("servers.socket must be the absolute path of a file")
    if path == conf["socket"] or path.startswith(CLOUD_OWNER_FOLDER + "/"):
        raise ValueError(f"servers.socket must not be the owner's socket, nor under {CLOUD_OWNER_FOLDER}")
    if type(uid) is not int or uid <= 0 or uid in (conf["gate_uid"], os.getuid()):
        raise ValueError("servers.gate_uid must be the uid of the servers' own gate: not 0, not Founderizer's and not the "
                         "owner's gate's")
    if type(mode) is not int or not 0 < mode <= 0o777 or mode & 0o007:
        raise ValueError("servers.socket_mode must be an integer mode with no bit for others (0o660 is 432)")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= cloud_hub.HOSTS_MOST \
            or not all(isinstance(h, str) and cloud_hub.HOSTNAME.fullmatch(h) for h in hosts):
        raise ValueError("servers.hosts must list lowercase DNS names")
    shared = sorted({conf["hub_hostname"], *conf["hosts"]} & set(hosts))
    if shared:
        raise ValueError(f"servers.hosts must not name a host of the owner's ({shared[0]})")
    return {"socket": path, "gate_uid": uid, "socket_mode": mode, "hosts": frozenset(hosts)}


def cloud_fleet_checked():
    """A cloud hub's records are of hub.json's fleet: the hub keeps that id as its own (fleet_id) when it has none yet,
    and a hub whose records name another fleet opens no socket (ValueError), since the owner signs statements for the
    fleet that hub.json names (C-M2 e). main() asks it as soon as the records are open, before any thread of the hub
    can ask fleet_id() (C2b-S2); cloud_start asks it again before its socket."""
    fleet = CFG.get("cloud_fleet_id")
    if not fleet:
        return
    with LOCK:
        held = kv_get("fleet_id")
        if held is None:
            kv_set("fleet_id", fleet)
        elif held != fleet:
            raise ValueError(cloud_fleet_mismatch(held, fleet))


def cloud_fleet_mismatch(held, fleet):
    """The words of a cloud hub whose records are of another fleet than hub.json's (cloud_fleet_checked, fleet_id)."""
    return f"fleet id mismatch: this hub's records are of the fleet {held}, and hub.json names {fleet}"


def cloud_take_bootstrap(path=None):
    """bootstrap-owner.json (cloud_hub.bootstrap_owner) at the hub's start, before its socket opens (C-M1, C2a-M1,
    C2a-M2). Root writes it in root's own folder, so the hub reads it at each start and takes each content once
    (CLOUD_BOOTSTRAP_TAKEN): a key that the owner's computer registered later is never put back by a restart.

    Taking it: after a reclaim (`reclaimed`), every certificate but the new owner's is revoked, and with only
    `revoke_before` each one that the hub registered at or before that time; the owner's certificate is registered as
    the owner's (never taken out of revoked); the owner key's SHA-256 is kept (keep_owner_key) when it is not the
    one there. The mark goes last, so a hub that stops in the middle takes it all again at its next start, which
    changes nothing that is done. cloud_start then writes revoked.txt, under its shared lock, before it binds.

    The owner's certificate is bound to the owner's signing key (owner_p256_pub, B4: owner_key_sha256), and so, at each
    start, is that certificate's row and each owner renewal of it that a hub of before the binding left bound to no key
    (cloud_cert_bound_backfill): root issued it for that key, so a recovery may keep it.

    "none" (no file), "same" (taken before) or "taken". A file that is there and cannot be taken raises (OSError,
    ValueError), and the socket stays shut: a reclaim that the hub cannot read must not let a lost device in."""
    path = path or CFG.get("cloud_bootstrap_owner")
    if not path:
        return "none"
    try:
        raw = cloud_hub.read_json_file(path)
    except FileNotFoundError:
        return "none"
    said = cloud_hub.bootstrap_owner(raw, CFG.get("cloud_fleet_id"))
    mark = cloud_hub.bootstrap_mark(said)       # C2b-S8: a key that a later release reads makes no new mark
    bound = cloud_bootstrap_bound(raw)
    if owner_key_path() is None:
        raise OSError("this hub keeps no file of the owner's key, so it cannot take bootstrap-owner.json")
    tbs = said["owner_cert_tbs_sha256"]
    with LOCK:
        if kv_get(CLOUD_BOOTSTRAP_TAKEN) == mark:
            if bound is not None:
                with transaction():
                    cloud_cert_bound_backfill(tbs, bound)
            return "same"
        ts = now()
        with transaction():
            if said["reclaimed"]:
                revoked = DB.execute("UPDATE cloud_device_certs SET revoked_at=? WHERE revoked_at IS NULL AND "
                                     "tbs_sha256<>?", (ts, tbs)).rowcount
            elif said["revoke_before"]:
                revoked = DB.execute("UPDATE cloud_device_certs SET revoked_at=? WHERE revoked_at IS NULL AND "
                                     "tbs_sha256<>? AND created<=?", (ts, tbs, said["revoke_before"])).rowcount
            else:
                revoked = 0
            revoked += cloud_cert_descendants_revoked(ts, keep=tbs)
            DB.execute("INSERT OR IGNORE INTO cloud_device_certs(tbs_sha256, device, role, cn, not_after, created, "
                       "revoked_at, owner_key_sha256) VALUES(?, 'owner', 'owner', ?, ?, ?, NULL, ?)",
                       (tbs, said["owner_cert_cn"], float(said["owner_cert_not_after"]), ts, bound))
            if bound is not None:
                cloud_cert_bound_backfill(tbs, bound)
            row = DB.execute("SELECT role, revoked_at FROM cloud_device_certs WHERE tbs_sha256=?", (tbs,)).fetchone()
        if row["role"] != "owner" or row["revoked_at"] is not None:
            log("hub", f"the owner certificate {tbs[:12]} of bootstrap-owner.json is revoked or no owner's in this "
                       f"hub's records: it stays so")
        held = owner_key()
        if not held or held.get("sha256") != said["owner_key_sha256"]:
            keep_owner_key(said["owner_key_sha256"])
        kv_set(CLOUD_BOOTSTRAP_TAKEN, mark)
    log("hub", f"took bootstrap-owner.json: the owner certificate {tbs[:12]}"
               + (f", and revoked {revoked} certificates of before the reclaim" if revoked else ""))
    return "taken"


def cloud_bootstrap_bound(raw):
    """The hash of the owner's signing key that bootstrap-owner.json names (owner_p256_pub, which hubsetup's
    cloud_owner_text writes), or None for a file of before it, or one whose value is no P-256 point: the certificate is
    then bound to no key, so no recovery keeps it, and the hub's start goes on as before the binding (root checks the
    key before it writes the file)."""
    key = raw.get("owner_p256_pub") if isinstance(raw, dict) else None
    if key is None:
        return None
    try:
        vault_owner_key(key)
    except (ValueError, TypeError):
        log("hub", "bootstrap-owner.json's owner_p256_pub is no P-256 public key, so its owner certificate is bound "
                   "to no owner key")
        return None
    return hashlib.sha256(base64.b64decode(key)).hexdigest()


def cloud_cert_bound_backfill(tbs, key):
    """Inside a transaction (B4): the owner certificate `tbs` of bootstrap-owner.json bound to the owner key `key`, and
    each live or revoked owner certificate that renewed from a certificate bound to `key`, where the row is bound to no
    key yet (a hub of before the binding). A renewal is the same device's key, so it has its parent's binding
    (cloud_cert_row). A row bound to a key already is never changed. The rows that it bound."""
    in_transaction("cloud_cert_bound_backfill")
    total = DB.execute("UPDATE cloud_device_certs SET owner_key_sha256=? WHERE tbs_sha256=? AND role='owner' AND "
                       "owner_key_sha256 IS NULL", (key, tbs)).rowcount
    while True:
        done = DB.execute("UPDATE cloud_device_certs SET owner_key_sha256=? WHERE role='owner' AND owner_key_sha256 IS "
                          "NULL AND renewed_from IN (SELECT tbs_sha256 FROM cloud_device_certs WHERE role='owner' AND "
                          "owner_key_sha256=?)", (key, key)).rowcount
        if done <= 0:
            return total
        total += done


def cloud_cert_register(tbs_sha256, device, role, cn, not_after, created=None, renewed_from=None,
                        owner_key_sha256=None):
    """Persist an issued cloud mTLS device certificate in SQLite (`role` is 'owner' or 'device')."""
    with transaction():
        cloud_cert_row(tbs_sha256, device, role, cn, not_after, created, renewed_from, owner_key_sha256)


def cloud_cert_row(tbs_sha256, device, role, cn, not_after, created=None, renewed_from=None, owner_key_sha256=None):
    """cloud_cert_register's row, inside the caller's transaction (cloud_pair_device writes it with the device's key,
    ui_cloud_cert_renew with the certificate that renewed into it: renewed_from, C2b-S6). owner_key_sha256 (B4): the
    hash of the owner key that an owner certificate is bound to (enroll's signed binding), or None. A renewal takes its
    parent's, whatever the caller gave: the same device's key, bound to the same owner key."""
    in_transaction("cloud_cert_row")
    if role not in ("owner", "device"):
        raise ValueError("cloud cert role must be owner or device")
    if not isinstance(tbs_sha256, str) or not cloud_hub.HEX64.fullmatch(tbs_sha256.lower()):
        raise ValueError("invalid tbs_sha256")
    if not isinstance(cn, str) or not cloud_hub.DEVICE_CN.fullmatch(cn):
        raise ValueError("invalid cn")
    if renewed_from is not None and not cloud_hub.HEX64.fullmatch(renewed_from):
        raise ValueError("invalid renewed_from")
    if renewed_from is not None:
        parent = DB.execute("SELECT owner_key_sha256 FROM cloud_device_certs WHERE tbs_sha256=?",
                            (renewed_from,)).fetchone()
        owner_key_sha256 = parent["owner_key_sha256"] if parent is not None else None
    if owner_key_sha256 is not None and (role != "owner" or not isinstance(owner_key_sha256, str)
                                         or not cloud_hub.HEX64.fullmatch(owner_key_sha256)):
        raise ValueError("invalid owner_key_sha256")
    ts = now() if created is None else float(created)
    DB.execute(
        "INSERT INTO cloud_device_certs(tbs_sha256, device, role, cn, not_after, created, revoked_at, renewed_from, "
        "owner_key_sha256) VALUES(?, ?, ?, ?, ?, ?, NULL, ?, ?)",
        (tbs_sha256.lower(), device, role, cn, float(not_after), ts, renewed_from, owner_key_sha256),
    )


def cloud_cert_descendants_revoked(ts, keep=None):
    """Inside a transaction (C2b-S6): each live certificate that a revoked one renewed into (renewed_from), and each
    one that those renewed into, is revoked too, so a revocation of a lost device's certificate also ends what a thief
    renewed it into. A renewal keeps the certificate that renewed (a lost answer costs nothing), so the two cannot be
    told apart: the chain goes as a whole. `keep`: the one certificate that stays (the owner's of a bootstrap). The
    number that this revoked. Records with no renewed_from (a copy of before the column that no migration reached
    yet) hold no renewal, so they have no chain to end, and a write of revoked.txt still goes.

    A certificate that root's last recovery kept (the record's kept, vault_sync.cloud_recovery_kept, Hugo 7) is no
    renewal of the parent that the recovery revoked, which it may be: the device that the owner's statement kept
    stays, while that parent and the parent's other renewals go. A kept certificate whose parent is kept too is still
    revoked with it. When the record cannot be read or trusted, the cascade spares nothing (Vera NEW-4): revoking
    less is the unsafe side, so the owner's revoke of a lost device still ends its whole chain; a kept device revoked
    so enrolls again, and the last live owner certificate stays guarded by its own check (cloud_owner_live)."""
    in_transaction("cloud_cert_descendants_revoked")
    if not any(r[1] == "renewed_from" for r in DB.execute("PRAGMA table_info(cloud_device_certs)").fetchall()):
        return 0
    kept = cloud_recovery_kept()
    if kept is None:
        log("hub", "the recovery record cannot be read, so the revocation cascade spares no kept certificate")
        kept = set()
    spared = sorted(kept)
    marks = ",".join("?" * len(spared))
    exempt = f" AND NOT (tbs_sha256 IN ({marks}) AND renewed_from NOT IN ({marks}))" if spared else ""
    total = 0
    while True:
        done = DB.execute("UPDATE cloud_device_certs SET revoked_at=? WHERE revoked_at IS NULL AND tbs_sha256<>? AND "
                          "renewed_from IN (SELECT tbs_sha256 FROM cloud_device_certs WHERE revoked_at IS NOT NULL)"
                          + exempt, (ts, keep or "", *spared, *spared)).rowcount
        if done <= 0:
            return total
        total += done


def cloud_renew_registered(cert, issued, device, role):
    """From outside LOCK (ui_cloud_cert_renew): the renewal's checks asked again and its new row, or the refusal
    (status, body). On a hub with revoked.txt, this holds revoked.txt's shared lock from the check to the row, and
    refuses a certificate that revoked.txt holds already, also when the hub's records have not taken that revocation
    yet (Hugo 7): root's recovery holds the same lock from its read of the records to its write, so a renewal registers
    before that read, and is revoked with its parent, or after the write, and is refused.

    The order is that of cloud_sync_revocations: the file's lock (cloud_revoked_flock), then LOCK, then
    CLOUD_REVOKE_LOCK, so no request waits while root holds the file's lock. It takes no KIT there: it writes rows and
    no file of the hub, and a turn that holds KIT without LOCK (kit_turn) waits for the file's lock when its apply_team
    prunes, so a wait for KIT under the file's lock would be the opposite order. OSError when the file's lock is not
    taken. A hub with no revoked.txt registers under kit_lock."""
    target = CFG.get("cloud_revoked_path")
    with contextlib.ExitStack() as held:
        if target:
            held.enter_context(cloud_revoked_flock(target))
            held.enter_context(LOCK)
            held.enter_context(CLOUD_REVOKE_LOCK)
            if cert["tbs_sha256"].lower() in cloud_hub.read_revocation_list(target):
                return 403, {"error": "this certificate was revoked, ended or lost its device",
                             "auth": "cloud_cert_revoked"}
        else:
            held.enter_context(kit_lock())
        refused = cloud_renew_refusal(cert)
        if refused is None:
            cloud_cert_register(issued["tbs_sha256"], device, role, issued["cn"], issued["not_after"],
                                renewed_from=cert["tbs_sha256"])
        return refused


def cloud_owner_live(t0=None):
    """True while the records hold a live owner certificate: registered as the owner's, not revoked, not ended. No
    revoke may leave a cloud hub with none (C2b-S6)."""
    return q1("SELECT 1 FROM cloud_device_certs WHERE role='owner' AND revoked_at IS NULL AND not_after>?",
              (now() if t0 is None else t0,)) is not None


def cloud_owner_seen():
    """True once the records hold an owner certificate in any state: a bootstrap-owner.json was taken. A cloud hub
    opens its socket only then (cloud_start, C2b-S3). An owner certificate that ended later keeps it open (N1): while
    the owner's computer stays closed past its certificate's end, each phone with a live certificate still reaches the
    hub after a restart, and renews itself."""
    return q1("SELECT 1 FROM cloud_device_certs WHERE role='owner' LIMIT 1") is not None


def cloud_cert_revoke_device_rows(device, ts=None):
    """Inside an active transaction: mark every non-revoked cloud cert of `device` revoked."""
    in_transaction("cloud_cert_revoke_device_rows")
    at = now() if ts is None else float(ts)
    cur = DB.execute(
        "UPDATE cloud_device_certs SET revoked_at=? WHERE device=? AND revoked_at IS NULL",
        (at, device),
    )
    return cur.rowcount


def cloud_cert_prune_removed_devices(ts=None):
    """Revoke any active role='device' cloud certificates whose device is no longer in team.json, and those of a Cloud
    server that left it (cloud_server_certs_prune), then sync. The number of the devices' certificates."""
    at = now() if ts is None else float(ts)
    servers = cloud_server_certs_prune(at)
    active_devices = set(owner_devices())
    rows = q("SELECT DISTINCT device FROM cloud_device_certs WHERE role='device' AND revoked_at IS NULL")
    removed = [r["device"] for r in rows if r["device"] not in active_devices]
    if not removed and not servers:
        return 0
    total = 0
    with transaction():
        for dev in removed:
            total += cloud_cert_revoke_device_rows(dev, at)
    cloud_sync_revocations(best_effort=True)
    return total


def cloud_cert_revoke_tbs(tbs_sha256, ts=None):
    """Revoke one specific cloud certificate by its 64-hex `tbs_sha256` digest, each one that it renewed from
    (cloud_cert_ancestors_revoked, backlog 46 M1), and each one that any of those renewed into
    (cloud_cert_descendants_revoked, C2b-S6): its whole renewal chain."""
    with transaction():
        return cloud_cert_revoke_tbs_rows(tbs_sha256, ts)


def cloud_cert_revoke_tbs_rows(tbs_sha256, ts=None):
    """cloud_cert_revoke_tbs inside the caller's transaction: the number of certificates that it revoked."""
    in_transaction("cloud_cert_revoke_tbs_rows")
    if not isinstance(tbs_sha256, str) or not cloud_hub.HEX64.fullmatch(tbs_sha256.lower()):
        raise ValueError("tbs_sha256 must be 64 lowercase hex characters")
    at = now() if ts is None else float(ts)
    cur = DB.execute(
        "UPDATE cloud_device_certs SET revoked_at=? WHERE tbs_sha256=? AND revoked_at IS NULL",
        (at, tbs_sha256.lower()),
    )
    return cur.rowcount + cloud_cert_ancestors_revoked(tbs_sha256.lower(), at) + cloud_cert_descendants_revoked(at)


def cloud_cert_ancestors_revoked(tbs_sha256, ts):
    """Inside a transaction (backlog 46 M1): each live certificate that `tbs_sha256` renewed from (renewed_from), and
    the one that that one renewed from, to the first of the chain. A renewal keeps the certificate that renewed valid
    until its own end (ui_cloud_cert_renew), so a revoke of a stolen phone's newest certificate left the one before it
    live, which renewed again. cloud_cert_descendants_revoked then ends each renewal of those. The number that this
    revoked; records with no renewed_from column hold no chain."""
    in_transaction("cloud_cert_ancestors_revoked")
    if not any(r[1] == "renewed_from" for r in DB.execute("PRAGMA table_info(cloud_device_certs)").fetchall()):
        return 0
    total, seen, digest = 0, {tbs_sha256}, tbs_sha256
    while True:
        row = DB.execute("SELECT renewed_from FROM cloud_device_certs WHERE tbs_sha256=?", (digest,)).fetchone()
        digest = row["renewed_from"] if row is not None else None
        if not digest or digest in seen:        # the first of the chain, or a loop that no renewal makes
            return total
        seen.add(digest)
        total += DB.execute("UPDATE cloud_device_certs SET revoked_at=? WHERE tbs_sha256=? AND revoked_at IS NULL",
                            (ts, digest)).rowcount


# ---------------------------------------------------------------- the Cloud servers' certificates (T-18135)

# On the servers' own socket (http_server.CloudServersHandler) a caller is known by its certificate and not by its
# address. The digest of the certificate gives its row, and the row gives the server. These rows never stop the
# owner's part of revoked.txt: each read of them there has its own way out of a fault (cloud_server_certs_revoked,
# cloud_server_revoked_entries).

def cloud_server_cert_register(tbs_sha256, server, not_before, not_after, created=None, renewed_from=None):
    """Persist an issued certificate of the Cloud server `server`, whose name it holds (cn). ValueError for a digest
    that is no SHA-256 or that the records hold already, as a server's or as a device's, for a name that is no
    server's, for a server that the fleet does not have, and for dates in the wrong order."""
    if not isinstance(tbs_sha256, str) or not cloud_hub.HEX64.fullmatch(tbs_sha256):
        raise ValueError("invalid tbs_sha256")
    if renewed_from is not None and (not isinstance(renewed_from, str) or not cloud_hub.HEX64.fullmatch(renewed_from)):
        raise ValueError("invalid renewed_from")
    if not isinstance(server, str) or not cloud_hub.WORKER_ID.fullmatch(server) \
            or server in cloud_hub.WORKER_ID_RESERVED:
        raise ValueError("invalid server name")
    start, end = float(not_before), float(not_after)
    if not start < end < float("inf"):
        raise ValueError("a certificate ends after its start")
    with transaction():
        if server not in server_names():
            raise ValueError(f"{server} is no server of this fleet")
        for table in ("cloud_server_certs", "cloud_device_certs"):
            if DB.execute(f"SELECT 1 FROM {table} WHERE tbs_sha256=?", (tbs_sha256,)).fetchone():
                raise ValueError("this certificate is registered already")
        DB.execute("INSERT INTO cloud_server_certs(tbs_sha256, server, cn, not_before, not_after, created, revoked_at, "
                   "renewed_from) VALUES(?, ?, ?, ?, ?, ?, NULL, ?)",
                   (tbs_sha256, server, server, start, end, now() if created is None else float(created), renewed_from))


def cloud_server_of(tbs_sha256, cn):
    """Which server calls with this certificate: (server, None), or (None, why) with the reason that it is none now.
    revoked: in its own row, or among the devices' rows, where the merge of revoked.txt keeps a digest that a restored
    copy does not know; unknown: no row; invalid: another name than the one that it was issued with; expired: out of
    its dates; removed: its server left the fleet. Read again at each question: a certificate can end while a call
    waits."""
    if not isinstance(tbs_sha256, str) or not cloud_hub.HEX64.fullmatch(tbs_sha256):
        return None, "invalid"
    with LOCK:                          # never between a rename's records and its team.json (rename_machine)
        row = q1("SELECT server, cn, not_before, not_after, revoked_at FROM cloud_server_certs WHERE tbs_sha256=?",
                 (tbs_sha256,))
        gone = q1("SELECT 1 FROM cloud_device_certs WHERE tbs_sha256=? AND revoked_at IS NOT NULL", (tbs_sha256,))
        if gone or (row and row["revoked_at"] is not None):
            return None, "revoked"
        if not row:
            return None, "unknown"
        if row["cn"] != cn:
            return None, "invalid"
        if not row["not_before"] <= now() < row["not_after"]:
            return None, "expired"
        return (row["server"], None) if row["server"] in server_names() else (None, "removed")


def cloud_server_cert_revoke(tbs_sha256, ts=None):
    """Revoke one certificate of a server. True when it was live. It answers only when revoked.txt holds a revoked
    certificate (cloud_server_certs_unkept), also one that an earlier call revoked; else OSError: the records refuse the
    certificate all the same, and the timers write the file again (cloud_servers_kept_sweep)."""
    with transaction():
        done = DB.execute("UPDATE cloud_server_certs SET revoked_at=? WHERE tbs_sha256=? AND revoked_at IS NULL",
                          (now() if ts is None else float(ts), tbs_sha256)).rowcount
    cloud_sync_revocations(best_effort=True)
    if tbs_sha256 in cloud_server_certs_unkept():
        raise OSError("revoked.txt does not hold the certificate yet")
    return done > 0


CLOUD_SERVERS_REVOKED = "SELECT tbs_sha256, server, not_after FROM cloud_server_certs WHERE revoked_at IS NOT NULL"
CLOUD_KEPT_EVERY = 60.0     # seconds from one failed write of revoked.txt by cloud_servers_kept_sweep to the next


def cloud_server_certs_unkept():
    """{digest: server} of the servers' revoked certificates that revoked.txt does not hold, read back from the file. The
    file alone keeps a revocation over a restore: with older records, in which the certificate is live, it would open
    the hub again. So nobody hears that a revocation or a removal is done while its certificate is in here (T-18292).
    Left out is what the file never holds: a certificate that ended REVOKE_SKEW_GRACE ago, a row with no digest, and
    all of them on a hub with no revoked.txt, which has no servers' gate. A file that cannot be read holds none."""
    target, t0 = CFG.get("cloud_revoked_path"), now()
    if not target and not CFG.get("cloud_config_error"):        # a hub.json that was not taken: the file is out of reach
        return {}
    entries, _ = cloud_server_entries(q(CLOUD_SERVERS_REVOKED))
    unkept = {digest: server for digest, end, server in entries
              if end is None or end + cloud_hub.REVOKE_SKEW_GRACE > t0}
    if unkept and target:
        with contextlib.suppress(OSError, ValueError):
            for digest in cloud_hub.read_revocation_list(target):
                unkept.pop(digest, None)
    return unkept


def cloud_servers_kept_sweep(t0):
    """A write of revoked.txt that failed is tried again until the file holds each revoked certificate of a server: at
    the next pass of the timers, and then each CLOUD_KEPT_EVERY seconds. Each try that fails writes its line in the
    log (cloud_sync_revocations), and the one that is good says so. A try cannot mend a merge that failed
    at the hub's start (CLOUD["revoked_dirty"]): nothing writes over the file then, so each try fails until a start
    of the hub whose merge is good (cloud_merge_revocation_file)."""
    if not q1(CLOUD_SERVERS_REVOKED):
        return
    if not CFG.get("cloud_revoked_path") or 0 <= t0 - CLOUD["revoked_tried"] < CLOUD_KEPT_EVERY or \
            not cloud_server_certs_unkept():
        return
    CLOUD["revoked_tried"] = t0
    cloud_sync_revocations(best_effort=True)
    if not cloud_server_certs_unkept():
        CLOUD["revoked_tried"] = 0.0
        cloud_servers_said("revoked.txt holds each revoked certificate of a Cloud server again")


def cloud_server_certs_revoke_rows(server, ts):
    """Inside the caller's transaction (remove_server): each live certificate of `server` is revoked. The number."""
    in_transaction("cloud_server_certs_revoke_rows")
    return DB.execute("UPDATE cloud_server_certs SET revoked_at=? WHERE server=? AND revoked_at IS NULL",
                      (ts, server)).rowcount


def cloud_servers_said(text):
    """One line of the log about a fault of the servers' rows. The log is in the same records, so records that take no
    line lose this one, and the owner's part goes on all the same."""
    with contextlib.suppress(sqlite3.Error):
        log("hub", text)


def cloud_server_certs_prune(ts):
    """Each live certificate of a server that the fleet does not have is revoked: one that left with another way than
    remove_server, or one that a restored copy of the records brought back. The number, and 0 with a line in the log
    after a fault of these rows, so that the owner's part goes on (cloud_cert_prune_removed_devices)."""
    try:
        with transaction():
            here = set(server_names())
            held = [r[0] for r in DB.execute("SELECT DISTINCT server FROM cloud_server_certs WHERE revoked_at IS NULL"
                                             ).fetchall()]
            return sum(cloud_server_certs_revoke_rows(server, ts) for server in held if server not in here)
    except sqlite3.Error as e:
        cloud_servers_said(f"the certificates of removed Cloud servers could not be revoked ({type(e).__name__})")
        return 0


def cloud_server_certs_revoked(digests, ts):
    """Before the merge of revoked.txt's digests into the devices' rows (cloud_revocations_merged): each one that is a
    server's certificate is revoked in its own row. The set of those, which need no row among the devices'. A fault
    of these rows names none, so each digest is kept there: revoked all the same (cloud_server_of asks both)."""
    try:
        with transaction():
            held = {r[0] for r in DB.execute("SELECT tbs_sha256 FROM cloud_server_certs").fetchall()} & set(digests)
            for digest in sorted(held):
                DB.execute("UPDATE cloud_server_certs SET revoked_at=? WHERE tbs_sha256=? AND revoked_at IS NULL",
                           (ts, digest))
            return held
    except sqlite3.Error as e:
        cloud_servers_said(f"the Cloud servers' certificates could not be merged with revoked.txt ({type(e).__name__})")
        return set()


def cloud_server_revoked_entries(target):
    """The servers' part of revoked.txt: (digest, not_after) of each revoked certificate of a server. A row with a bad
    digest is left out, and one with a bad end is written with no end, so that no fault here makes the owner's part
    bad. Records that cannot be read give the digests that the file holds, with no end, so none of them is lost."""
    try:
        rows = q(CLOUD_SERVERS_REVOKED)
    except sqlite3.Error as e:
        cloud_servers_said(f"the Cloud servers' revoked certificates could not be read ({type(e).__name__}): "
                           f"revoked.txt keeps each digest that it holds")
        return sorted(cloud_hub.read_revocation_list(target))
    entries, bad = cloud_server_entries(rows)
    if bad:
        cloud_servers_said(f"{bad} revoked certificate(s) of Cloud servers have no digest and are not in revoked.txt")
    return [(digest, end) for digest, end, _ in entries]


def cloud_server_entries(rows):
    """([(digest, its end or None, server)], the number of rows with a bad digest) of the servers' revoked rows."""
    entries = []
    for row in rows:
        digest, end = row["tbs_sha256"], row["not_after"]
        if isinstance(digest, str) and cloud_hub.HEX64.fullmatch(digest):
            good = isinstance(end, (int, float)) and math.isfinite(end)
            entries.append((digest, end if good else None, row["server"]))
    return entries, len(rows) - len(entries)


CLOUD_SOCKET_ACTIVE = False  # Set True while the cloud Unix socket server is actively serving (Track B · B2b).
CLOUD = {"server": None, "thread": None, "socket_path": None, "socket_id": None, "revoked_dirty": None,
         "owner_wait": None,      # owner_wait: the Event of cloud_owner_waiting while it runs (C2b-S3)
         "revoked_pending": None, # (thread, target, joined) of the cloud_sync_later that has not read the records yet
         "revoked_retry": None,   # the newest thread of cloud_sync_later (backlog 46 L2)
         "revoked_tried": 0.0,    # under LOCK: when cloud_servers_kept_sweep last tried a write that failed (T-18292)
         "servers": None,         # (server, thread, path, id) of the servers' own socket while it is open (T-18135)
         "port": None}            # the server of the hub's port, whose limits the servers' socket shares (main)
# Invariant: NEVER acquire LOCK or call log()/q()/ins() while holding CLOUD_LOCK.
# Canonical lock order is strictly: LOCK -> CLOUD_REVOKE_LOCK -> CLOUD_LOCK.
CLOUD_LOCK = threading.Lock()


def cloud_configure(*, socket_path=None, ca_dir=None, revoked_path=None, hosts=None, gate_uid=None, socket_mode=None,
                    revoked_lock=None, bootstrap_owner=None):
    """Store opt-in Founderizer Cloud runtime settings in CFG (Track B · B2b; hub.json's through cloud_load_config).

    Passing None leaves an existing key unchanged (so callers cannot reset `gate_uid` or `socket_mode` to None here).
    """
    if revoked_lock is not None:
        CFG["cloud_revoked_lock"] = os.path.expanduser(revoked_lock) if revoked_lock else None
    if bootstrap_owner is not None:
        CFG["cloud_bootstrap_owner"] = os.path.expanduser(bootstrap_owner) if bootstrap_owner else None
    if socket_path is not None:
        CFG["cloud_socket"] = os.path.expanduser(socket_path) if socket_path else None
    if ca_dir is not None:
        CFG["cloud_ca_dir"] = os.path.expanduser(ca_dir) if ca_dir else None
    if revoked_path is not None:
        CFG["cloud_revoked_path"] = os.path.expanduser(revoked_path) if revoked_path else None
    if hosts is not None:
        CFG["cloud_hosts"] = [h.strip().lower() for h in hosts if isinstance(h, str) and h.strip()]
    if gate_uid is not None:
        CFG["cloud_gate_uid"] = gate_uid
    if socket_mode is not None:
        CFG["cloud_socket_mode"] = socket_mode


def _cloud_detach_locked():
    """Inside CLOUD_LOCK: clear and return active (server, thread, socket_path, socket_id)."""
    global CLOUD_SOCKET_ACTIVE
    CLOUD_SOCKET_ACTIVE = False
    state = (CLOUD["server"], CLOUD["thread"], CLOUD["socket_path"], CLOUD["socket_id"])
    CLOUD["server"] = None
    CLOUD["thread"] = None
    CLOUD["socket_path"] = None
    CLOUD["socket_id"] = None
    return state


def _cloud_teardown(srv, th, sock_path, sock_id, unlink=True):
    """Shut down a detached cloud Unix-socket server outside CLOUD_LOCK and unlink only our own socket inode."""
    if srv is not None:
        with contextlib.suppress(Exception):
            srv.shutdown()
        with contextlib.suppress(Exception):
            srv.server_close()
    if th is not None and th.is_alive():
        th.join(timeout=2.0)
    if unlink and sock_path and sock_id is not None:
        with contextlib.suppress(OSError):
            st = os.lstat(sock_path)
            if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == sock_id:
                os.unlink(sock_path)


def _cloud_servers_detach_locked():
    """Inside CLOUD_LOCK: clear and return the servers' own socket, in _cloud_teardown's order."""
    state, CLOUD["servers"] = CLOUD["servers"], None
    return state or (None, None, None, None)


def cloud_servers_start(srv):
    """The Cloud servers' own socket, opened after the owner's (`srv`, cloud_start's) and only when root's hub.json
    names it (its `servers` object: cloud_servers_config). Whatever goes wrong here leaves this one socket shut, with
    one line in the log, and the owner's socket open. Its folder is root's to make: a hub that finds none makes none,
    because one that it made would have the hub's own rights."""
    if CFG.get("cloud_servers_error"):
        log("hub", f"the Cloud servers' socket stays shut: {CFG['cloud_servers_error']}")
        return
    conf = CFG.get("cloud_servers")
    if not conf or not cloud_mode():
        return
    path, state, why = conf["socket"], None, None
    if not os.path.isdir(os.path.dirname(path)):
        why = f"there is no folder {os.path.dirname(path)}"
    else:
        try:
            mine = CloudServersServer(path, conf, CLOUD["port"])
            info = os.lstat(path)
            thread = threading.Thread(target=mine.serve_forever, name="cloud-servers", daemon=True)
            state = (mine, thread, path, (info.st_dev, info.st_ino))
            with CLOUD_LOCK:
                if CLOUD["server"] is not srv or CLOUD["servers"] is not None:      # a stop or a later start came
                    why = "the owner's socket was closed or opened again meanwhile"
                else:
                    thread.start()
                    CLOUD["servers"], state = state, None
        except Exception as e:
            why = f"{type(e).__name__}: {e}"
    if state is not None:               # its thread never ran, so it has no loop for shutdown() to wait for
        state[0].server_close()
        _cloud_teardown(None, None, state[2], state[3])
    log("hub", f"the Cloud servers' socket stays shut: {why}" if why else
        f"the Cloud servers' socket listening on {path} for {', '.join(sorted(conf['hosts']))}")


def cloud_start(waiter=None):
    """Start the Founderizer Cloud Unix-socket listener after merging/syncing `revoked.txt` fail-closed (Track B · B2b).

    - Canonical lock order is strictly `LOCK -> CLOUD_REVOKE_LOCK -> CLOUD_LOCK`: `cloud_merge_revocation_file()`
      runs BEFORE taking `CLOUD_LOCK`.
    - Dormant (returns None, CLOUD_SOCKET_ACTIVE=False) when neither `cloud_revoked_path` nor `cloud_socket` is set.
    - Fail-closed for the cloud socket ONLY (B1 R4 nit #4): any error in `cloud_merge_revocation_file()` marks
      `revoked_dirty` (preventing later syncs from overwriting the unmerged file) and leaves the cloud socket OFF
      while letting the hub's normal TCP listener run so the owner is never locked out of their hub.
    - A cloud hub (C2b-S2, C2b-S3): records of another fleet keep the socket shut for good; records with no owner
      certificate at all (a start between root's hub.json and its bootstrap-owner.json) keep it shut until that file
      comes, which cloud_owner_waiting reads again (`waiter`: its Event, when it is the caller: once set, nothing
      binds). An owner certificate that ended keeps it open (cloud_owner_seen, N1).
    """
    global CLOUD_SOCKET_ACTIVE
    with CLOUD_LOCK:
        if waiter is not None and waiter.is_set():      # cloud_stop, or a start that bound, ended this waiter
            return None
        prev, servers = _cloud_detach_locked(), _cloud_servers_detach_locked()
    for state in (servers, prev):
        if state[0] is not None:
            _cloud_teardown(*state, unlink=True)

    if CFG.get("cloud_config_error"):
        log("hub", f"cloud socket disabled: hub.json was not taken ({CFG['cloud_config_error']})")
        return None
    revoked_path = CFG.get("cloud_revoked_path")
    socket_path = CFG.get("cloud_socket")
    if not revoked_path and not socket_path:
        return None
    if socket_path and not revoked_path:
        log("hub", "cloud socket disabled: cloud_revoked_path is required when cloud_socket is set")
        return None
    if cloud_mode():
        try:            # main() asked it first (C2b-S2): records of another fleet keep the socket shut for good
            cloud_fleet_checked()
        except Exception as e:
            log("hub", f"cloud socket disabled: {e}" if isinstance(e, ValueError) else
                f"cloud socket disabled: the fleet id of the records could not be checked ({type(e).__name__}: {e})")
            return None
        try:            # the owner of root's first boot or reclaim, before revoked.txt is written and the socket opens
            cloud_take_bootstrap()
        except Exception as e:
            log("hub", f"cloud socket disabled: bootstrap-owner.json was not taken ({type(e).__name__}: {e})")
            cloud_owner_wait_later(waiter)      # a file that root writes again (a reclaim) is read again
            return None
    try:
        cloud_merge_revocation_file(revoked_path)
    except Exception as e:
        with CLOUD_LOCK:
            CLOUD["revoked_dirty"] = os.path.realpath(revoked_path)
        log("hub", f"cloud socket disabled: startup revocation merge failed ({type(e).__name__}: {e})")
        return None
    if not socket_path:
        return None
    if cloud_mode() and not cloud_owner_seen():
        if waiter is None:
            log("hub", f"cloud socket waits: the records hold no owner certificate, and the hub reads "
                       f"bootstrap-owner.json again each {CLOUD_OWNER_EVERY:g} seconds")
        cloud_owner_wait_later(waiter)
        return None
    raw_hosts = CFG.get("cloud_hosts") or ()
    hosts = frozenset(
        h.strip().lower() for h in raw_hosts
        if isinstance(h, str) and h.strip() and not any(c.isspace() for c in h.strip())
    )
    if not hosts:
        log("hub", "cloud socket disabled: at least one valid cloud_hosts entry is required")
        return None
    gate_uid = CFG.get("cloud_gate_uid")
    if gate_uid is not None and (type(gate_uid) is not int or gate_uid < 0):
        log("hub", "cloud socket disabled: cloud_gate_uid must be a non-negative integer")
        return None
    mode = CFG.get("cloud_socket_mode", 0o600)
    if type(mode) is not int:
        log("hub", "cloud socket disabled: cloud_socket_mode must be an integer octal mode")
        return None
    if (mode & 0o070) != 0 and gate_uid is None:
        log("hub", "cloud socket disabled: group-accessible socket mode requires --cloud-gate-uid")
        return None

    bind_err = None
    srv = None
    with CLOUD_LOCK:
        if waiter is not None and waiter.is_set():      # cloud_stop came while this waiter looked: it binds nothing
            return None
        try:
            srv = cloud_hub.create_cloud_socket(socket_path, CloudUnixHandler, mode=mode, allow_uid=gate_uid)
        except Exception as e:
            bind_err = e
        if bind_err is None:
            sock_id = None
            try:
                st = os.lstat(socket_path)
                sock_id = (st.st_dev, st.st_ino)
                srv.cloud_hosts = hosts
                th = threading.Thread(target=srv.serve_forever, name="cloud-unix", daemon=True)
                th.start()
                CLOUD["server"] = srv
                CLOUD["thread"] = th
                CLOUD["socket_path"] = socket_path
                CLOUD["socket_id"] = sock_id
                CLOUD_SOCKET_ACTIVE = True
                ended, CLOUD["owner_wait"] = CLOUD["owner_wait"], None
                if ended is not None:           # the socket is open: no waiter binds it again
                    ended.set()
            except BaseException:
                CLOUD_SOCKET_ACTIVE = False
                CLOUD["server"] = None
                CLOUD["thread"] = None
                CLOUD["socket_path"] = None
                CLOUD["socket_id"] = None
                with contextlib.suppress(Exception):
                    srv.server_close()
                if sock_id is not None:
                    with contextlib.suppress(OSError):
                        st2 = os.lstat(socket_path)
                        if stat.S_ISSOCK(st2.st_mode) and (st2.st_dev, st2.st_ino) == sock_id:
                            os.unlink(socket_path)
                raise
    if bind_err is not None:
        log("hub", f"cloud socket disabled: bind failed ({type(bind_err).__name__}: {bind_err})")
        return None
    log("hub", f"cloud Unix socket listening on {socket_path} for {', '.join(sorted(hosts))}")
    cloud_servers_start(srv)
    return srv


def cloud_stop(unlink=True):
    """Stop the Founderizer Cloud Unix-socket listeners (the owner's, and the servers' own) cleanly and unlink only our
    own bound socket inodes, and end a cloud_owner_waiting that waits to open them."""
    with CLOUD_LOCK:
        ended, CLOUD["owner_wait"] = CLOUD["owner_wait"], None
        if ended is not None:
            ended.set()
        states = _cloud_servers_detach_locked(), _cloud_detach_locked()
    for state in states:
        _cloud_teardown(*state, unlink=unlink)


def cloud_owner_wait_later(waiter=None):
    """C2b-S3: a cloud hub that keeps its socket shut for want of an owner (no owner certificate, or a
    bootstrap-owner.json that it could not take) reads that file again: root's first boot writes hub.json before it,
    and a hub that starts in between must open its socket once the owner is there, with no restart. One waiting thread
    at a time (CLOUD["owner_wait"]); a call from that thread itself (`waiter`) starts none."""
    if waiter is not None:
        return
    with CLOUD_LOCK:
        if CLOUD["owner_wait"] is not None:
            return
        stop = CLOUD["owner_wait"] = threading.Event()
    threading.Thread(target=cloud_owner_waiting, args=(stop,), name="cloud-owner-wait", daemon=True).start()


def cloud_bootstrap_seen():
    """What changes when root writes bootstrap-owner.json (its inode, size and time), or None with no such file."""
    path = CFG.get("cloud_bootstrap_owner")
    try:
        info = os.stat(path) if path else None
    except OSError:
        return None
    return (info.st_ino, info.st_size, info.st_mtime_ns) if info else None


def cloud_owner_waiting(stop):
    """cloud_owner_wait_later's thread: each CLOUD_OWNER_EVERY seconds, while `stop` is not set, a look at
    bootstrap-owner.json; when it changed (and once at first, for a file that came while this thread began), one
    cloud_start, which takes it and opens the socket once the records hold an owner certificate. It ends when the
    socket is open or cloud_stop ends it."""
    seen = object()
    try:
        while not stop.wait(CLOUD_OWNER_EVERY):
            now_seen = cloud_bootstrap_seen()
            if now_seen == seen:
                continue
            seen = now_seen
            try:
                if cloud_start(waiter=stop) is not None:
                    return
            except Exception:
                print_fault()
    finally:
        with CLOUD_LOCK:
            if CLOUD["owner_wait"] is stop:
                CLOUD["owner_wait"] = None


def cloud_device_still_valid(device, tbs_sha256):
    """Re-verify under LOCK / per stream frame that a cloud certificate is still active (not revoked, not expired)
    and, for role='device', that its device is still enrolled in team.json owner_devices()."""
    if not isinstance(tbs_sha256, str) or not cloud_hub.HEX64.fullmatch(tbs_sha256.lower()):
        return False
    row = q1("SELECT tbs_sha256, device, role, not_after, revoked_at FROM cloud_device_certs WHERE tbs_sha256=?",
             (tbs_sha256.lower(),))
    if not row or row["revoked_at"] is not None or float(row["not_after"]) <= now():
        return False
    if device is None:
        return row["role"] == "owner"
    return row["role"] == "device" and row["device"] == device and device in owner_devices()


def cloud_revoked_lock_path(target):
    """revoked.txt's shared lock (C2a-M2): hub.json's revoked_lock, else revoked.lock beside revoked.txt, the name that
    root's first boot gives it (hubsetup.CLOUD_REVOKED_LOCK)."""
    return CFG.get("cloud_revoked_lock") or os.path.join(os.path.dirname(os.path.abspath(target)), "revoked.lock")


def cloud_revocations_merged(target, ts):
    """Under revoked.txt's shared lock and LOCK, before each write of it (C2a-M2): every digest that revoked.txt holds
    is revoked in the records too. That is a digest that root added while the hub ran (`cloud-reclaim`), and one of a
    certificate that a restored copy of the records does not know (kept as a tombstone with `not_after = now + 365
    days`, so it stays in revoked.txt for 366 days with REVOKE_SKEW_GRACE). So the write keeps each of them, and a
    digest leaves revoked.txt only when its certificate ended, by the records, more than REVOKE_SKEW_GRACE ago. A file
    that is there and is not in its form (no `# end`, a line that is no digest) raises ValueError: nothing is written
    over it. Last, each certificate that a revoked one renewed into is revoked too (cloud_cert_descendants_revoked,
    C2b-S6), so no write of revoked.txt leaves a renewal of a revoked certificate out."""
    existing = cloud_hub.read_revocation_list(target)
    servers = cloud_server_certs_revoked(existing, ts)      # a server's certificate is revoked in its own row
    with transaction():
        for digest in sorted(existing - servers):
            row = DB.execute("SELECT revoked_at FROM cloud_device_certs WHERE tbs_sha256=?", (digest,)).fetchone()
            if row is not None:
                if row["revoked_at"] is None:
                    DB.execute("UPDATE cloud_device_certs SET revoked_at=? WHERE tbs_sha256=?", (ts, digest))
            else:
                DB.execute(
                    "INSERT INTO cloud_device_certs(tbs_sha256, device, role, cn, not_after, created, revoked_at) "
                    "VALUES(?, 'restored', 'revoked', 'revoked', ?, ?, ?)",
                    (digest, ts + 365 * 86400, ts, ts),
                )
        cloud_cert_descendants_revoked(ts)


def cloud_sync_revocations(revoked_path=None, best_effort=False, now_ts=None):
    """Atomically rewrite `revoked.txt` (ending in `# end`) with canonical lock order `LOCK -> CLOUD_REVOKE_LOCK -> CLOUD_LOCK`
    (deadlock-free with callers that hold `LOCK`, such as `save_owner_device` and `apply_team`) and a 24h skew grace.
    From its read to its write it holds revoked.txt's shared lock (cloud_hub.revocation_lock), as root's `cloud-reclaim`
    does, and it merges the file into the records first (cloud_revocations_merged), so a digest that root added is
    never written away (C2a-M2).

    No thread waits for root's lock while it holds LOCK (backlog 46 L2): a caller outside LOCK takes root's lock first,
    waiting up to cloud_hub.REVOKED_LOCK_WAIT, and LOCK after it; a caller that holds LOCK already tries root's lock
    once (cloud_revoked_flock). If root holds it then, the write is left to a retry thread (cloud_sync_later), which
    reads the records only after this caller lets LOCK go: the answer is None with best_effort, else TimeoutError,
    since nothing confirms the write yet."""
    target = revoked_path or CFG.get("cloud_revoked_path")
    if not target:
        return None
    outside = not LOCK._is_owned() and not getattr(REVOKED_FLOCK, "held", False)
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(cloud_revoked_flock(target))
        except OSError as e:
            return cloud_revoked_busy(target, e, best_effort, outside)
        with LOCK, CLOUD_REVOKE_LOCK:
            return cloud_sync_revocations_held(target, best_effort, now_ts)


REVOKED_FLOCK = threading.local()       # .held: this thread holds revoked.txt's shared lock (cloud_revoked_flock)


@contextlib.contextmanager
def cloud_revoked_flock(target):
    """revoked.txt's shared lock for this thread (cloud_hub.revocation_lock, backlog 46 L2): a thread outside LOCK
    waits for it up to REVOKED_LOCK_WAIT, one that holds LOCK tries it once (TimeoutError), and one that holds it
    already (cloud_merge_revocation_file, then its cloud_sync_revocations) takes nothing again: a second open of the
    file in this process would wait for its own flock."""
    if getattr(REVOKED_FLOCK, "held", False):
        yield
        return
    with cloud_hub.revocation_lock(cloud_revoked_lock_path(target), wait=0 if LOCK._is_owned() else None):
        REVOKED_FLOCK.held = True
        try:
            yield
        finally:
            REVOKED_FLOCK.held = False


def cloud_revoked_busy(target, error, best_effort, outside):
    """cloud_sync_revocations when revoked.txt's shared lock was not taken (`error`): a caller that holds LOCK always
    leaves the write to a retry that reads the records after it (cloud_sync_later), also while another writer of this
    hub holds that lock, since that one can have read the records already (PR 284 review); any other fault is the
    write's failure, as before."""
    if not outside and isinstance(error, TimeoutError):
        cloud_sync_later(target)
        log("hub", "cloud revocation list write waits for root's lock: a retry thread writes it")
        if best_effort:
            return None
        raise error
    log("hub", f"cloud revocation list write failed: {type(error).__name__}")
    if best_effort:
        return None
    raise error


def cloud_sync_later(target, after=None):
    """Under LOCK (cloud_revoked_busy): a thread that writes revoked.txt once root lets its lock go, outside LOCK, so
    it waits for root's lock as any caller outside LOCK does. Requests coalesce: while a retry of this target is
    pending (CLOUD["revoked_pending"]) it starts none and marks that retry as joined, since that retry clears the flag
    under LOCK before it reads the records (cloud_sync_revocations_held), so it reads what this caller committed.
    CLOUD["revoked_retry"] is the newest.

    With `after` (cloud_sync_retry, outside LOCK), the retry thread `after` has ended: if it is still pending, it never
    read the records (it gave up on root's lock, or failed before), so in one step under CLOUD_LOCK it is retired
    and, if a request joined it, one new retry takes its place: no request finds a pending retry that will not write
    (PR 284 review). A request that joins the new one is its own, so retries go on only while requests come."""
    with CLOUD_LOCK:
        pending = CLOUD["revoked_pending"]
        if after is not None:
            if pending is None or pending[0] is not after:
                return
            CLOUD["revoked_pending"] = None
            if not pending[2]:
                return
            target = pending[1]
        elif pending is not None and pending[1] == target:
            CLOUD["revoked_pending"] = (pending[0], target, True)
            return
        thread = threading.Thread(target=cloud_sync_retry, args=(target,), name="cloud-revoked-later", daemon=True)
        CLOUD["revoked_pending"] = (thread, target, False)
        CLOUD["revoked_retry"] = thread
    try:
        thread.start()
    except BaseException:
        cloud_sync_later(target, after=thread)
        raise


def cloud_sync_retry(target):
    """The body of cloud_sync_later's thread: a best-effort write; however it ends, its pending flag goes, and with
    it unread each request that joined it gets a new retry (cloud_sync_later with `after`)."""
    try:
        cloud_sync_revocations(revoked_path=target, best_effort=True)
    finally:
        cloud_sync_later(target, after=threading.current_thread())


def cloud_sync_revocations_held(target, best_effort, now_ts):
    """cloud_sync_revocations under revoked.txt's shared lock, LOCK and CLOUD_REVOKE_LOCK: the merge and the write. A
    pending retry (cloud_sync_later) clears its flag here, under LOCK and before it reads the records: a request that
    comes after this starts a new retry, and one that came before is read below."""
    with CLOUD_LOCK:
        pending = CLOUD["revoked_pending"]
        if pending is not None and pending[0] is threading.current_thread():
            CLOUD["revoked_pending"] = None
        dirty = CLOUD["revoked_dirty"]
    if dirty and dirty == os.path.realpath(target):
        log("hub", "cloud revocation list write refused: startup merge failed; preserving unmerged revoked.txt")
        if best_effort:
            return None
        raise OSError("refusing to overwrite unmerged revoked.txt after failed startup merge")
    ts = now() if now_ts is None else now_ts
    try:
        cloud_revocations_merged(target, ts)
        rows = q("SELECT tbs_sha256, not_after FROM cloud_device_certs WHERE revoked_at IS NOT NULL")
        entries = [(r["tbs_sha256"], r["not_after"]) for r in rows] + cloud_server_revoked_entries(target)
        return cloud_hub.write_revocation_list(target, entries, now_ts=ts)
    except (OSError, ValueError) as e:
        log("hub", f"cloud revocation list write failed: {type(e).__name__}")
        if best_effort:
            return None
        raise


def cloud_merge_revocation_file(revoked_path=None):
    """Startup / post-restore safeguard: merge any digests from existing `revoked.txt` into SQLite so an older
    backup restore can never un-revoke a revoked certificate, prune removed devices, and rewrite `revoked.txt`
    (cloud_sync_revocations, whose merge under the shared lock is cloud_revocations_merged).
    Acquires `LOCK` before `CLOUD_REVOKE_LOCK` and `CLOUD_LOCK` to preserve canonical lock ordering, and revoked.txt's
    shared lock before `LOCK` (cloud_revoked_flock, backlog 46 L2), so neither its prune nor its write waits for root
    while it holds LOCK."""
    target = revoked_path or CFG.get("cloud_revoked_path")
    if not target:
        return 0
    with cloud_revoked_flock(target), LOCK:
        ts = now()
        cloud_hub.read_revocation_list(target)      # a file that is not in its form stops here, before any write
        cloud_cert_prune_removed_devices(ts=ts)
        with CLOUD_LOCK:
            if CLOUD["revoked_dirty"] == os.path.realpath(target):
                CLOUD["revoked_dirty"] = None
        return cloud_sync_revocations(target, best_effort=False, now_ts=ts)


def cloud_pair_device(device, label, kind, issued, request=None):
    """POST /ui/cloud/devices/pair (C-M5), under kit_lock, with the device's certificate signed already: the device in
    team.json with no address (CLOUD_DEVICE_ADDRESS: its certificate is the device), its rows of an earlier device of
    that name gone first (place_cleared, which revokes that name's certificates, and the device tables, as a removal
    clears them), then its device key's row and its certificate's row in one transaction (C2b-S5), with the row of
    the request (`request`: its request_id and the SHA-256 of its fields, or None). A fault in that transaction takes
    the device out of team.json again, so a pairing that failed holds none of the owner's places. The answer holds
    the key, which the hub never keeps."""
    if device in owner_devices():
        raise Refusal(409, f"another device took the name {device} while this one paired: pair it again")

    def change(team):
        team["owner_devices"] = dict(sorted(dict(team.get("owner_devices") or {}, **{
            device: {"label": label, "address": CLOUD_DEVICE_ADDRESS}}).items()))
        return True

    def gone(team):
        devices = dict(team.get("owner_devices") or {})
        if devices.pop(device, None) is None:
            return False
        team["owner_devices"] = devices
        return True
    with transaction():
        place_cleared(device)
        for table in ("owner_device_codes", "owner_device_tries", "owner_device_contacts", "owner_device_push",
                      "owner_device_signing", "owner_device_recovery"):
            DB.execute(f"DELETE FROM {table} WHERE device=?", (device,))
        draws_forget(device)
    save_integration(None, change, f"Owner paired the device {device} with its certificate")
    key, t0 = secrets.token_urlsafe(32), now()
    answer = {"device": device, "label": label, **{k: issued[k] for k in (
        "cert_pem", "ca_pem", "tbs_sha256", "cn", "not_after")}}
    try:
        with transaction():
            DB.execute("INSERT INTO owner_devices(device,sha256,created,last_seen,kind) VALUES(?,?,?,NULL,?) "
                       "ON CONFLICT(device) DO UPDATE SET sha256=excluded.sha256, created=excluded.created, "
                       "last_seen=NULL, kind=excluded.kind, receipts=NULL",        # a new app says it again
                       (device, hashlib.sha256(key.encode()).hexdigest(), t0, kind))
            DB.execute("UPDATE owner_device_push SET receipts=NULL WHERE device=?", (device,))   # Vera's M3
            cloud_cert_row(issued["tbs_sha256"], device, "device", issued["cn"], issued["not_after"], t0)
            DB.execute("DELETE FROM cloud_pairs WHERE created<?", (t0 - CLOUD_PAIR_KEEP,))
            if request is not None:
                DB.execute("INSERT INTO cloud_pairs(request_id, sha256, device, tbs_sha256, answer, created) "
                           "VALUES(?,?,?,?,?,?)", (request[0], request[1], device, issued["tbs_sha256"],
                                                   json.dumps(answer, sort_keys=True), t0))
    except Exception:
        with contextlib.suppress(Exception):
            save_integration(None, gone, f"Owner's pairing of the device {device} failed, so it left the team again")
        raise
    cloud_sync_revocations(best_effort=True)
    log("owner", f"paired the device {device} with its key and its cloud certificate {issued['tbs_sha256'][:12]}")
    return dict(answer, device_key=key)


def cloud_pair_again(request_id, asked):
    """Under kit_lock (C2b-S5): the answer of a pairing whose request_id came before, again, or None for a new one. The
    same fields within CLOUD_PAIR_KEEP give the same device and certificate with a new device key, which replaces the
    one of the answer that was lost; other fields with that request_id are refused (409), and so is a device that is
    gone, whose certificate is not live, or that called the hub since (last_seen: that answer was not lost)."""
    row = q1("SELECT sha256, device, tbs_sha256, answer FROM cloud_pairs WHERE request_id=? AND created>=?",
             (request_id, now() - CLOUD_PAIR_KEEP))
    if row is None:
        return None
    if row["sha256"] != asked:
        raise Refusal(409, "this request_id was used for another pairing: pair with a new request_id",
                      extra={"code": "command_reused"})
    device = row["device"]
    held = q1("SELECT last_seen FROM owner_devices WHERE device=?", (device,))
    if held is None or held["last_seen"] is not None or not cloud_device_still_valid(device, row["tbs_sha256"]):
        raise Refusal(409, f"the device {device} of this pairing is gone or in use already: pair with a new "
                           f"request_id", extra={"code": "pair_used"})
    key = secrets.token_urlsafe(32)
    # no setup_ended here: only a device that never called the hub (last_seen NULL, above) gets a new key this way,
    # so no answer, push claim or upload of its own setup exists yet. A change that lets a device that called take
    # this path must end its setup as enroll_device does (Vera's note 3, T-14116)
    with transaction():
        DB.execute("UPDATE owner_devices SET sha256=? WHERE device=?", (hashlib.sha256(key.encode()).hexdigest(),
                                                                       device))
    log("owner", f"gave the device {device} of a pairing again, with a new device key: the first answer was lost")
    return dict(json.loads(row["answer"]), device_key=key)


def cloud_renew_refusal(cert, t0=None):
    """(status, body) of POST /ui/cloud/certs/renew when the caller's certificate `cert` (its cloud_device_certs row) may
    not renew now, or None (C2b-M5). ui_cloud_cert_renew asks it before the CSR is signed, and again under LOCK before
    the new row: the certificate is live and not revoked, a device's is of a device that team.json still holds and
    that still holds its device key, and its name (role, device, cn: one owner computer, or one device) holds fewer
    than CLOUD_CERTS_PER_DEVICE live certificates."""
    t0 = now() if t0 is None else t0
    role, device = cert["role"], cert["device"]
    if not cloud_device_still_valid(device if role == "device" else None, cert["tbs_sha256"]) or \
            role == "device" and owner_device_key(device) is None:
        return 403, {"error": "this certificate was revoked, ended or lost its device", "auth": "cloud_cert_revoked"}
    live = q1("SELECT COUNT(*) n FROM cloud_device_certs WHERE role=? AND device=? AND cn=? AND revoked_at IS NULL "
              "AND not_after>?", (role, device, cert["cn"], t0))["n"]
    if live >= CLOUD_CERTS_PER_DEVICE:
        return 429, {"error": f"{cert['cn']} holds {live} live certificates: it renews again when one of them ends"}
    return None


def cloud_cert_expiry_warnings(now_ts=None, within=CLOUD_CERT_WARN):
    """C-M10: each identity (the owner, or one device of team.json) whose newest live certificate ends within `within`
    seconds, so the hub says so before the gate cuts it: the apps renew at two thirds of a certificate's life, and an
    owner whose last certificate ended can come back only through the operator's reclaim. A renewed identity's older
    certificate is no warning. [{role, device, cn, tbs_sha256, not_after, days_left}], soonest first (health_view)."""
    t0 = now() if now_ts is None else float(now_ts)
    newest, devices = {}, owner_devices()
    for r in q("SELECT role, device, cn, tbs_sha256, not_after FROM cloud_device_certs WHERE revoked_at IS NULL "
               "AND role IN ('owner', 'device') AND not_after>?", (t0,)):
        if r["role"] == "device" and r["device"] not in devices:
            continue
        held = newest.get((r["role"], r["device"]))
        if held is None or r["not_after"] > held["not_after"]:
            newest[(r["role"], r["device"])] = r
    return sorted(({"role": r["role"], "device": r["device"], "cn": r["cn"], "tbs_sha256": r["tbs_sha256"],
                    "not_after": r["not_after"], "days_left": round((r["not_after"] - t0) / 86400, 1)}
                   for r in newest.values() if r["not_after"] <= t0 + within), key=lambda w: w["not_after"])


def devices_off_machines(team):
    """In `team`, on its way to team.json: each owner device whose address is now a machine's leaves owner_devices,
    which validate_team allows no other way ("a device has its own address"). The owner's other computer, a device
    of owner_devices, is the owner's computer when a second claim (hubsetup.py cmd_claim) or a restore (restored_team)
    gives the hub's owner its address: else either one stopped on that rule, and the owner of a lost Mac could reach
    the hub from no computer of theirs. An empty owner_devices goes, as save_owner_device leaves it. Returns the
    names of the devices that left."""
    devices = team.get("owner_devices")
    if not isinstance(devices, dict):
        return []
    machines = {ip for ip in (team.get("addresses") or {}).values() if isinstance(ip, str)}
    gone = sorted(device for device, entry in devices.items()
                  if isinstance(entry, dict) and entry.get("address") in machines)
    for device in gone:
        del devices[device]
    if not devices:
        team.pop("owner_devices", None)
    return gone


def device_rows(source, caller_device=None):
    """GET /ui/owner/devices: each device with its key, its last read and its open code, never a code itself."""
    t0, out = now(), []
    for name, d in sorted(owner_devices().items()):
        key = owner_device_key(name)
        code = q1("SELECT expires FROM owner_device_codes WHERE device=? AND used IS NULL AND expires>? "
                  "ORDER BY id DESC LIMIT 1", (name, t0))
        row = q1("SELECT last_seen, kind FROM owner_devices WHERE device=?", (name,))
        seen = q1("SELECT ts, auth FROM owner_device_contacts WHERE device=?", (name,))
        pings = q1("SELECT 1 FROM owner_device_push WHERE device=?", (name,))
        signing = q1("SELECT key, binding, statement, recovery_key, recovery_binding FROM owner_device_signing "
                     "WHERE device=?", (name,))
        copy = q1("SELECT sealed IS NOT NULL sealed, held FROM owner_device_recovery WHERE device=?", (name,))
        out.append({"device": name, "label": d["label"], "address": d["address"], "key": key is not None,
                    # owner API 1.149: the kind of app that took the key, null while the device has none
                    "kind": ((row["kind"] if row else None) or "iphone") if key else None,
                    "since": key["created"] if key else None, "last_seen": row["last_seen"] if row else None,
                    "last_contact": seen["ts"] if seen else None, "last_answer": seen["auth"] if seen else None,
                    "code_expires": code["expires"] if code else None,
                    "this_device": (name == caller_device) if caller_device is not None else (d["address"] == source),
                    "push": pings is not None, "signing_key": signing["key"] if signing else None,
                    "binding": signing["binding"] if signing else None,
                    "certified": bool(signing and signing["statement"]),
                    # plan V12: the key that the Mac seals the recovery code to, and whether this phone holds it
                    "recovery_key": signing["recovery_key"] if signing else None,
                    "recovery_binding": signing["recovery_binding"] if signing else None,
                    "recovery": {"sealed": bool(copy["sealed"]), "held": copy["held"]} if copy else None})
    return out


# ---------------------------------------------------------------- The key of the owner's computer (owner feature owner_key)
#
# The hub knew the owner's computer by its address alone. A VM or a container on that computer leaves through the
# computer's own address (NAT), so the hub took such a guest for the owner (proved three times on 14 November 2026).
# So the owner's computer proves itself with its address AND a key, as an owner device does (device_allowed). The
# computer makes the key and the hub keeps only its SHA-256, in one file beside its records: not in team.json, which
# every machine reads, and not in the records, which a restore replaces with the records of another time.
#
# Three things write that file, and each one proves more than the address:
#   - the claim of a new hub and a second claim (hubsetup.py cmd_claim): the one-time code of the hub's own server;
#   - POST /ui/owner/key with a proof: the one-time value that the hub wrote into a file of its own server, which the
#     owner's computer read over its SSH connection to that server (owner_key_proof);
#   - nothing else. No route gives, replaces or removes the key for a caller that has only the address.
# The rule itself is in Handler.allowed("owner"), which every route of the owner goes through: ui_allowed, the board,
# the records, the older writes and GET /events/owner.
# A hub that holds no key file (a fleet from before the key, until its owner's computer registers one) keeps the
# address rule. What the key does not guard against: a program that runs on the owner's computer as the owner's user
# reads the key there, as it reads the owner's SSH keys.
OWNER_KEY_FILE = "owner-key.json"       # {"sha256", "since", "kind"?, "can"?}, mode 600, in CFG owner_key_dir (the
#                                         folder of --db); kind and can: owner_computer
OWNER_PROOF_FILE = "owner-key.proof"    # the one-time value of a registration, mode 600, in the same folder
OWNER_PROOF_LIFE = 600                  # seconds that one value works
OWNER_KEY_SHA = re.compile(r"[0-9a-f]{64}")
OWNER_KEY_LOCK = threading.Lock()
OWNER_KEY = {"stamp": None, "value": None}      # the file as it was last read: (mtime_ns, size, inode) and its key
OWNER_PROOF = {"value": None, "expires": 0.0,   # the open one-time value, in memory only: a restart ends it
               "stamp": None}                   # its file as this hub wrote it (owner_key_proof)
OWNER_KEY_BROKEN = {"sha256": "", "since": None}    # a key file that cannot be read matches no key: the hub refuses
OWNER_REFUSALS = {}     # (auth code, address) -> the calls from an address that the key's rule refused (refuse_counted)


def owner_key_path(name=OWNER_KEY_FILE):
    """Where the hub keeps the key's SHA-256 (or, with `name`, the one-time value), or None for a hub with no such
    folder: main() sets it beside --db, so a hub that a test imports as a module holds no key and reads no file of
    the machine that the test runs on."""
    folder = CFG.get("owner_key_dir")
    return os.path.join(folder, name) if folder else None


def owner_key():
    """{sha256, since, computer} of the key that the owner's computer registered, or None while it registered none.
    computer is (kind, can) of what that computer said it is (computer_said). A file that is there and cannot be read,
    or that holds no SHA-256, is OWNER_KEY_BROKEN: it matches no key, so a damaged file never opens the owner's routes
    to the address alone. Read again only when the file changed."""
    path = owner_key_path()
    if not path:
        return None
    with OWNER_KEY_LOCK:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            gone = bool(OWNER_KEY["value"] and OWNER_KEY["value"].get("sha256"))
            OWNER_KEY.update(stamp=None, value=None)
            # Nothing at all at the path is "no key". A link whose file is gone is a key file that is damaged.
            if os.path.islink(path):
                return dict(OWNER_KEY_BROKEN)
            if gone:        # in the service's own output, as the line of a start with no key (main)
                print("The file of the key of the owner's computer is gone, so this hub knows that computer by its "
                      "address alone again, and so does a VM or a container on it. Founderizer on that computer "
                      "registers a key by itself; a second claim does too: sh hub.sh --reclaim", flush=True)
            return None
        except OSError:
            return dict(OWNER_KEY_BROKEN)
        # the mode, the owner, the group and ctime too: a chmod or a chown that repairs a file that could not be read
        # changes nothing else of it, and the hub must read it again, with no restart; ctime alone can stay the same on
        # Linux, where it moves in coarse steps, so a chmod 0 and a chmod 600 of one step look alike
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, st.st_mode, st.st_uid, st.st_gid)
        if OWNER_KEY["stamp"] != stamp:
            try:
                with open(path, encoding="utf-8") as f:
                    held = json.loads(f.read(4096))
                ok = isinstance(held, dict) and isinstance(held.get("sha256"), str) and \
                    OWNER_KEY_SHA.fullmatch(held["sha256"]) is not None
            except (OSError, ValueError, RecursionError):
                ok = False
            since = held.get("since") if ok else None
            OWNER_KEY.update(stamp=stamp, value={"sha256": held["sha256"], "since": since if isinstance(
                since, (int, float)) and not isinstance(since, bool) else None,
                "computer": computer_said(held)} if ok else dict(OWNER_KEY_BROKEN))
        return dict(OWNER_KEY["value"])


def owner_key_again():
    """How a computer that lost the owner's key gets a new one, for the words of a refusal: a second claim over SSH on
    the hub's server, or on a Founderizer Cloud hub, which has no SSH, the operator's reclaim of the fleet."""
    return ("a reclaim of this Founderizer Cloud fleet by its operator" if cloud_mode() else
            "a second claim on the hub's server: sh hub.sh --reclaim")


def owner_key_matches(token):
    """True when token is the key that the owner's computer registered."""
    held = owner_key()
    return bool(held and held["sha256"] and token) and \
        hmac.compare_digest(held["sha256"], hashlib.sha256(token.encode()).hexdigest())


def write_owner_file(path, text):
    """One file of the key's folder, mode 600 from its first byte, in place of anything that was there."""
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def keep_owner_key(digest):
    """The SHA-256 of the key of the owner's computer, in place of any earlier one. The time it was kept."""
    t0 = now()
    with OWNER_KEY_LOCK:
        write_owner_file(owner_key_path(), json.dumps({"sha256": digest, "since": t0}) + "\n")
        # The next read takes the file as it is now. Until then this is the key, so a file that goes before that
        # read is a key that went, and the hub says so (owner_key). A new key starts again from the default
        # (owner_computer): the file has no kind.
        OWNER_KEY.update(stamp=None, value={"sha256": digest, "since": t0, "computer": OWNER_DEFAULT})
        OWNER_PROOF.update(value=None, expires=0.0, stamp=None)
        with contextlib.suppress(OSError):
            os.remove(owner_key_path(OWNER_PROOF_FILE))
    log("owner", "the owner's computer registered its key")     # the hub never has the key itself
    return t0


def owner_key_proof():
    """(path, expires) of the one-time value of a key registration: 32 random bytes in a file that only the hub's
    own user and root read. The owner's computer reads it over its SSH connection to this server and sends it back
    with the SHA-256 of its key (owner_proof_taken), which a guest behind that computer cannot do: it has the
    address and no SSH key. An open value is given again and not replaced, so a second asker cannot take the value
    away from the one that reads it now. The path is the real one, with no link in it. The owner's computer reads it
    as the file's own user, never as root (OwnerMacKeyRegistration.program in the app), so whatever this hub names
    there, the read gets nothing that the hub's own user could not read."""
    path, t0 = os.path.realpath(owner_key_path(OWNER_PROOF_FILE)), now()
    with OWNER_KEY_LOCK:
        if not OWNER_PROOF["value"] or OWNER_PROOF["expires"] <= t0:
            OWNER_PROOF.update(value=secrets.token_urlsafe(32), expires=t0 + OWNER_PROOF_LIFE, stamp=None)
        # Written once for each value, and again only when the file is not as this hub left it: a caller with the
        # address alone can ask as often as it likes, and each owner call takes this lock.
        try:
            st = os.lstat(path)
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino, stat.S_IMODE(st.st_mode), stat.S_ISREG(st.st_mode))
        except OSError:
            stamp = None
        if stamp is None or stamp != OWNER_PROOF.get("stamp"):
            write_owner_file(path, OWNER_PROOF["value"] + "\n")
            st = os.lstat(path)
            OWNER_PROOF["stamp"] = (st.st_mtime_ns, st.st_size, st.st_ino, stat.S_IMODE(st.st_mode),
                                    stat.S_ISREG(st.st_mode))
        return path, OWNER_PROOF["expires"]


def owner_proof_taken(proof):
    """True when proof is the open one-time value, which this call then takes: the compare and the end of the value
    are one step, so two calls that bring one value at the same time register one key. Whether it matches or not, a
    value is compared in constant time and never written to the log."""
    with OWNER_KEY_LOCK:
        value, expires = OWNER_PROOF["value"], OWNER_PROOF["expires"]
        if not (value and isinstance(proof, str) and expires > now()
                and hmac.compare_digest(value.encode(), proof.strip().encode())):
            return False
        OWNER_PROOF.update(value=None, expires=0.0, stamp=None)
        with contextlib.suppress(OSError):
            os.remove(owner_key_path(OWNER_PROOF_FILE))
        return True


# ---------------------------------------------------------------- What the owner's computer is (owner feature
# owner_computer, owner API 1.273; windows-app-plan-v2.md 5.3, H1)
#
# The owner's computer is a Mac or a PC, and its app may not have every page yet. It says both with POST
# /ui/owner/computer, and the hub keeps them in the key's file beside the key's SHA-256: a restore of the records
# changes neither, and a new key (keep_owner_key, a claim) starts again from the default, because its file has no kind.
# The default, for a file with no kind and for a hub with no key file (a Mac fleet from before the key), is a Mac that
# can do every name of OWNER_CAN: a Mac fleet reads what it read before, with one field more.
OWNER_KINDS = {"mac": "Mac", "windows": "PC"}       # kind -> the label that the owner and the agents read
# A page name says that the app has those pages; a card in a chat needs no name.
OWNER_CAN = {                                       # name -> what the owner's app does with it, in words for an agent
    "run": "run a card's command on their computer",
    "takeover": "take over an agent's screen",
    "door": "set up the door to the servers and approve its calls",
    "agents": "add or change an agent by hand, on the Agents pages",
    "servers": "add, check or remove a server by hand, on the Servers page",
    "secrets": "add a secret with no request, or change who may use one, on the Secrets page",
    "apps": "connect apps: Google, MCP servers and the GitHub App",
    "people": "add people and give them access",
    "channels": "link chat apps and read conversations",
    "knowledge": "write knowledge files",
    "backup": "make a copy of the fleet and restore one",
    "devices": "add and remove the owner's devices",
}
OWNER_DEFAULT = ("mac", tuple(OWNER_CAN))


def can_names(names):
    """The names of OWNER_CAN that `names` holds, in the table's order and each once. A name that the table does not
    have, and a value that is no text, is dropped: a newer app may send a name that this hub does not know yet."""
    said = {name for name in names if isinstance(name, str)} if isinstance(names, list) else set()
    return tuple(name for name in OWNER_CAN if name in said)


def computer_said(held):
    """(kind, can) of the key's file `held`: OWNER_DEFAULT for a file with no kind, or with a kind that this hub does
    not know."""
    kind = held.get("kind")
    if not isinstance(kind, str) or kind not in OWNER_KINDS:
        return OWNER_DEFAULT
    return kind, can_names(held.get("can"))


def owner_computer():
    """owner_computer of GET /ui/state and GET /ui/mobile: {kind, label, can} of the owner's computer, from the key's
    file, and the default where there is no key or the file has no kind."""
    kind, can = (owner_key() or {}).get("computer") or OWNER_DEFAULT
    return {"kind": kind, "label": OWNER_KINDS[kind], "can": list(can)}


def keep_owner_computer(digest, kind, can):
    """POST /ui/owner/computer after its checks: `kind` and the names `can` (can_names) in the key's file, beside the
    key whose SHA-256 is `digest`, the key that the call came with. True when the file changed; False when it said
    them already, so the same body twice writes nothing; None when the file holds another key now, or cannot be read:
    a registration came between the call's check and this write, and that key starts from the default. Every writer
    of the file in a hub that runs takes OWNER_KEY_LOCK; a claim writes it while the hub is stopped, because the
    claim's listener takes the hub's port."""
    path = owner_key_path()
    with OWNER_KEY_LOCK:
        try:
            with open(path, encoding="utf-8") as f:
                held = json.loads(f.read(4096))
        except (OSError, ValueError, RecursionError):
            return None
        if not (isinstance(held, dict) and isinstance(held.get("sha256"), str)
                and OWNER_KEY_SHA.fullmatch(held["sha256"]) and hmac.compare_digest(held["sha256"], digest)):
            return None
        if computer_said(held) == (kind, can):
            return False
        kept = {name: held[name] for name in ("sha256", "since") if name in held}
        write_owner_file(path, json.dumps(dict(kept, kind=kind, can=list(can))) + "\n")
        OWNER_KEY.update(stamp=None)        # the next read takes the file as it is now
    return True


# ---------------------------------------------------------------- What the owner's apps draw (owner API 1.285)
#
# The owner, 20 November 2026: "the idea would be that Needs You shows multiple options as images too, so I can choose
# between different ads or designs for example without going to the chat". The hub must not give the owner's apps a
# thing that they cannot show: an item whose pictures no app draws would be a choice that the owner makes blind. No way
# existed for the hub to know what an app draws: ui_features goes the other way, a Mac app sends no owner_computer
# (whose default is every name), and a phone cannot call that route. So each app says it with one request header on
# its own read of the state, X-Fleet-Draws, the names with commas between them:
#   - on each GET /ui/state (also ?head=1) and each GET /ui/mobile that it makes, from the computer or a device;
#   - a build sends a name only when that build draws it, so silence is "no";
#   - each read says it again, so a restore, a new key and a new enrollment repair themselves at the next read, and a
#     read of an app of before, which has no header, takes the word back (draws_heard).
# The hub keeps what each app said in app_draws, with the key that the read came with and the generation, and asks
# apps_draw(name) before it takes what only such an app shows. Pictures and files of an item it always takes (B-72):
# each app gets them by its own word, and for an app that did not say it they stand in the chat before the card
# (card_files_to_chat). No word of this goes to the owner.
DRAWS_HEADER = "X-Fleet-Draws"
APP_DRAWS = {"need_pictures": "pictures as the options of a Needs-you item",     # name -> what such an app draws
             "need_files": "the files of a Needs-you item: pictures or a PDF, with no option each",     # B-72
             # the Mac only: its first answer is the owner key's signed Auto of the server (door_auto_given)
             "door_auto": "the card Set <server> back to Auto?",
             # the Mac only, and a word of readiness that opens nothing: the press still needs the signed grant itself
             "key_give": "the owner key's signature of the grant that a card's Give of a key gives",
             # not a picture: an app of the owner's computer whose machine update (the Mac app's
             # MachineInstall.update, the PC app's InstallPlan.Update) fetches the configuration with the agent's
             # key, which step (c) of who reads the configuration waits for (CODE_APP_FEATURE)
             "machine_update_keyed": "a machine update that fetches the configuration with the agent's key",
             # the Mac only: the forms of a key for a cluster's store and of a store's writer key (store_request_ahead)
             "store_keys": "the cards of a key for a cluster's store",
             # the Mac only, and no app says it yet: such an item has secret.store and secret.replaces (store_renewal)
             "store_key_renewals": "the card of a new value of a key that is in a cluster's store",
             "need_steps": "steps on a Needs-you item",         # owner API 1.404: two or three questions, one card
             "pages": "interactive artifacts that an agent keeps",   # artifacts stage 1, piece 1 step A (dormant)
             "need_proposal": "a proposal box on a Needs-you item",  # owner API 1.432: draft email or change diff
             # not need_proposal: the apps of 2 December 2026 say that one, with the layout for which the send is held
             "need_proposal_send": "the whole email of a Needs-you item wherever its Send it can be pressed",
             # onboarding item T-A0: Microsoft 365's connect, its consent and its Access Receipt (microsoft_drawn). A
             # hub of before 20 December 2026 reads a name with a digit as no header at all, so an app says it only to
             # a hub whose ui_features has "microsoft" (api/changes/onboarding_contract.md)
             "microsoft_365": "the Microsoft 365 connect, its consent and its Access Receipt",
             "signin_renew_button": "the button of the card that renews a Claude sign-in"}  # renewal_cards
DRAWS_NAME = re.compile(r"[a-z0-9_]{1,40}")
MICROSOFT_DRAWS = "microsoft_365"   # the name in APP_DRAWS of an app that shows Microsoft 365 (microsoft_drawn)
DRAWS_NAMES_MOST = 16           # names in one header
DRAWS_CHARS = 512               # characters of one header
DRAWS_COMPUTER = "computer"     # app_draws.app of the owner's computer; a device's is device/<name> (device_app)
# What app_draws holds for each app, as this process last read or wrote it: {app: (key, db, names), or None for no
# row}. A read that says what the table has then costs one comparison and no write. It is of one connection
# (DRAWN["db"]): the records of a hub change only at its start, and a test opens its own.
DRAWN = {"db": None, "apps": {}}


def device_app(device):
    """app_draws.app of an owner device. A device's name has no slash, so it is never DRAWS_COMPUTER."""
    return f"device/{device}"


def draws_names(value):
    """The names of APP_DRAWS that a value of X-Fleet-Draws holds, in the table's order and each once. A name that
    the table does not have is dropped: a newer app may send a name that this hub does not know yet, and so is a name
    that is not [a-z0-9_]{1,40} (spaces around a name are no part of it), by itself, so that one later name never takes
    out the app's other words (onboarding item T-A0; a hub of before read the whole value as empty then). A value of
    more than DRAWS_CHARS characters or DRAWS_NAMES_MOST names is an empty value, so no value opens a guard by
    accident."""
    if not isinstance(value, str) or len(value) > DRAWS_CHARS:
        return ()
    said = [name.strip(" \t") for name in value.split(",")]
    if len(said) > DRAWS_NAMES_MOST:
        return ()
    return tuple(name for name in APP_DRAWS if name in said and DRAWS_NAME.fullmatch(name))


def draws_row(row):
    """(key, db, names) of a row of app_draws. Names that cannot be read are no names."""
    try:
        names = json.loads(row["names"])
    except (ValueError, TypeError, RecursionError):
        names = []
    return row["key"], row["db"], tuple(n for n in names if isinstance(n, str)) if isinstance(names, list) else ()


def draws_heard(app, key, value, front=False):
    """One read of the state (GET /ui/state or GET /ui/mobile) by one of the owner's apps, after ui_allowed said yes
    (Handler.draws_heard): what the hub keeps of what that app draws. app: DRAWS_COMPUTER or device/<name>; key: the SHA-256 of the key that the read came
    with ("" for a computer on a hub with no key file); value: the read's X-Fleet-Draws, None for none; front: the
    read had X-Fleet-Present: 1.
    - With the header: its names (draws_names), with the key and the generation.
    - With none, from a device: its row goes. A device has one app, so this is an app of before.
    - With none, from the computer, with X-Fleet-Present: its row goes. Only the Mac app sends that header, so this
      is a Mac app of before, in front.
    - With none, from the computer, without it: nothing. It can be owner_mcp.py, the board or the CLI, which draw
      nothing and take no app's word back.
    A device's read never writes the computer's row, and the computer's never a device's: the caller names the app
    from the address that ui_allowed checked. The hub writes only when the row changes, quietly, because no screen
    shows it, and logs each change. True when it wrote."""
    if value is None and app == DRAWS_COMPUTER and not front:
        return False
    if app == DRAWS_COMPUTER:
        config_app_seen(now())          # an app of the owner's computer read: step (c) waits for its word
    with LOCK:
        if DRAWN["db"] is not DB:
            DRAWN.update(db=DB, apps={})
        generation = read_row("SELECT v FROM kv WHERE k='db_id'") if value is not None else None
        want = None if value is None else (key, generation["v"] if generation else "", draws_names(value))
        if app in DRAWN["apps"] and DRAWN["apps"][app] == want:
            return False                # the usual read: it says what the table has
        row = read_row("SELECT key, db, names FROM app_draws WHERE app=?", (app,))
        wrote = (draws_row(row) if row else None) != want
        if wrote:
            with area("quiet"), write_tx():
                if want is None:
                    DB.execute("DELETE FROM app_draws WHERE app=?", (app,))
                else:
                    DB.execute("INSERT INTO app_draws(app,key,db,names,said) VALUES(?,?,?,?,?) ON CONFLICT(app) DO "
                               "UPDATE SET key=excluded.key, db=excluded.db, names=excluded.names, said=excluded.said",
                               (app, want[0], want[1], json.dumps(list(want[2])), now()))
        DRAWN["apps"][app] = want
    if wrote:
        who = "the owner's computer" if app == DRAWS_COMPUTER else f"the owner device {app.split('/', 1)[1]}"
        log("owner", f"{who} no longer says what it draws" if want is None else
            f"{who} draws: {', '.join(want[2])}" if want[2] else f"{who} draws nothing that this hub names")
    return wrote


def draws_forget(device):
    """Removing an owner device removes what its app said (save_owner_device). Inside the caller's transaction."""
    in_transaction("draws_forget")
    DB.execute("DELETE FROM app_draws WHERE app=?", (device_app(device),))
    DRAWN["apps"].pop(device_app(device), None)


def app_not_drawing(name):
    """The first of the owner's apps that did not say that it draws `name` (DRAWS_COMPUTER or device/<name>), or None
    when each one said it: the app on the owner's computer, and the app on each owner device of team.json that has a
    key. A device with no key reads nothing, so it is not asked, and a fleet with no device needs the computer alone.
    An app's word counts only with the key that the app has now and in this generation of the records: a new key of
    the computer, a new enrollment of a device and a restore each end it until that app's next read says it again.
    Silence is "no". read_rows only: tools_for asks it inside the transactions of a call."""
    devices = owner_devices()
    apps = [DRAWS_COMPUTER] + [device_app(r["device"]) for r in read_rows(
        "SELECT device FROM owner_devices ORDER BY device") if r["device"] in devices]
    return next((app for app in apps if not app_said(app, name)), None)


def app_said(app, name):
    """True only while this one app of the owner's (DRAWS_COMPUTER, or device/<name> of an owner device of team.json
    that has a key) said that it draws `name`, with the key that it has now and in this generation of the records
    (app_not_drawing asks it of each app). Any other value of `app` (None for a caller that is no app of the owner's,
    such as a connected app, or a device that left) said nothing. Silence is "no". read_rows only, and the team through
    team_read (owner_devices' own value), so that a function of a read of the state may ask it (need_view's
    computer_draws)."""
    if app == DRAWS_COMPUTER:
        held = owner_key()
        # "" on a hub with no key file, as the computer's reads have no key there; a damaged key file matches no row
        key = "" if held is None else (held["sha256"] or None)
    elif isinstance(app, str) and app.startswith("device/") and \
            app[len("device/"):] in (team_read().get("owner_devices") or {}):
        row = read_row("SELECT sha256 FROM owner_devices WHERE device=?", (app[len("device/"):],))
        key = row["sha256"] if row else None
    else:
        return False
    generation = read_row("SELECT v FROM kv WHERE k='db_id'")
    row = read_row("SELECT key, db, names FROM app_draws WHERE app=?", (app,))
    said = draws_row(row) if row else None
    return bool(said and key is not None and generation and said[:2] == (key, generation["v"]) and name in said[2])


def apps_draw(name):
    """True only while the app on the owner's computer and the app on each owner device said that it draws `name`
    (app_not_drawing)."""
    return app_not_drawing(name) is None


# **The wall of agent artifacts** (Door's ruling of 3 December 2026, recorded in lanes/agent-artifacts.md):
# pages_open() is False while this is False, read first, before any row or key. No claim, key, word or setting opens
# it: a program on the owner's computer that can read its key file could send the word "pages". Opening it is one
# commit that sets this literal to True, after Door's PASS on a box tip and on the conditions of that ruling, with the
# gate's pass line in lanes/agent-artifacts.md, which only the gate's session writes, alone on its line:
# "GATE-PASS pages-constant <40 hex>". test_page_store.PageGuard holds both, and that this line is the only write of the
# name in this file; the tests of the page routes, tools and kit patch it True to hold the conditions behind the wall.
PAGES_SHIPPED = False


def pages_open():
    """True only while the wall is open (PAGES_SHIPPED), the hub holds a valid key of the owner's computer AND the
    owner's computer said that it draws artifacts (APP_DRAWS 'pages', Mac-first). On a keyless hub computer_draws can be
    True, so checking owner_key() enforces design 4.1 (H6): no artifact is offered or served without an owner key."""
    if not PAGES_SHIPPED:
        return False
    held = owner_key()
    return bool(held and held.get("sha256") and computer_draws("pages"))


def pages_for(app):
    """What one calling app gets of agent artifacts (the gate's M1, 3 December 2026): True only while artifacts are
    open on this hub (pages_open: the wall, the owner computer's key and its word "pages") AND this app said "pages"
    itself (app_said). So a phone or a PC app whose build never said the word gets no "pages" feature and no artifact on
    a report, whatever the Mac said. app: DRAWS_COMPUTER for the owner's computer, device/<name> for an enrolled device
    (Handler.draws_app), None for a caller that is no app of the owner's (a connected app): False. A read of the state
    asks it once, inside its state_moment() (its reads are of that moment, SNAP, and take no LOCK; team_read is the
    moment's team), and passes the answer in (app_features, the report readers, the marks of the older reports), so
    that its features, its reports and its `seq` follow one answer."""
    return pages_open() and (app == DRAWS_COMPUTER or app_said(app, "pages"))


def computer_draws(name, device=None):
    """True only while the app on the owner's computer said that it draws `name`, with its key of now and in this
    generation (app_said): what only the Mac does, such as the owner key's signature at the press of a key's Give
    (need_give_key_refusal). device: the app of that enrolled owner device in its place, for a press that only an
    app which shows the thing may make (need_draft_hand). read_rows only."""
    return app_said(DRAWS_COMPUTER if device is None else device_app(device), name)


def microsoft_drawn(device=None):
    """The gate of each Microsoft 365 step that an app shows (activation brief 1.4, Compatibility Gate First): True
    only while the hub serves Microsoft 365 (microsoft_open) AND the app that makes the step, the owner's computer or
    that enrolled device, said MICROSOFT_DRAWS with its key of now (computer_draws). A Mac app of before says nothing,
    so it is never handed a step that it cannot show. read_rows only."""
    return microsoft_open() and computer_draws(MICROSOFT_DRAWS, device)


def save_recovery_copy(device, sealed):
    """POST /ui/owner/devices/<device>/recovery (owner feature recovery_copy, DevOps plan V12): the recovery code of
    the central vault, which the owner's Mac sealed to this phone's own recovery key once the key's HMAC of its QR's
    one-time value matched. The hub carries the sealed box only, until the phone confirms that it holds the code. None
    is taken while the central vault has the list of the owner's devices (central_listed): the code opens nothing
    then. No person meets that refusal, because ui_features leaves the feature out."""
    if central_listed():
        raise Refusal(409, "the central vault has the list of your devices, so it makes no copy that a recovery code "
                           "opens, and no phone keeps one")
    row = q1("SELECT recovery_key FROM owner_device_signing WHERE device=?", (device,))
    if not row or not row["recovery_key"]:
        raise Refusal(404, "this device sent no recovery key at its enrollment")
    q("INSERT INTO owner_device_recovery(device,sealed,created,held) VALUES(?,?,?,NULL) ON CONFLICT(device) DO "
      "UPDATE SET sealed=excluded.sealed, created=excluded.created, held=NULL", (device, sealed, now()))
    log("owner", f"sealed the recovery code to the owner device {device}")         # never the code, never the box
    return {"device": device, "sealed": True}


def recovery_held(device, digest=None):
    """POST /ui/owner/devices/<device>/recovery/held, from that phone: it opened its copy and keeps it on that phone
    alone, so the hub deletes the sealed box and keeps only the time. With `digest` (`sealed_sha256`, owner API 1.436:
    the SHA-256 of the box that the phone opened, as its GET gave it), only that box: a late POST must not delete a box
    that the Mac sealed again in the meantime, or the phone keeps the old code and the hub no box (Hub core's reader B
    of the iPhone store's T10, 3 December 2026). No app sends it yet (4 December 2026). Another box is a 409 with
    "sealed": true, and no box a 409 with "sealed": false: after either the phone reads the box again.
    A POST with no digest (a phone of before) deletes the box that is there, as before. Under LOCK (ui_command), so
    the Mac's save of a new box (save_recovery_copy) comes before the read or after the delete; the delete names the
    box that it read all the same."""
    row = q1("SELECT sealed FROM owner_device_recovery WHERE device=?", (device,))
    if not row or row["sealed"] is None:
        raise Conflict("the hub holds no sealed copy for this device", sealed=False)
    if digest is not None and not hmac.compare_digest(hashlib.sha256(row["sealed"].encode()).hexdigest(), digest):
        raise Conflict("the hub holds another sealed copy for this device: read it again", sealed=True)
    q("UPDATE owner_device_recovery SET sealed=NULL, held=? WHERE device=? AND sealed=?",
      (now(), device, row["sealed"]))
    log("owner", f"the owner device {device} holds its copy of the recovery code")
    return {"device": device, "held": True}


# ---------------------------------------------------------------- Pings to the owner's phone (owner feature push)

PUSH_ENVIRONMENTS = push.ENVIRONMENTS   # the app's own build: production from TestFlight, development from Xcode
PUSH_TEXT = 178         # characters of an item's title in a ping: about four lines of a notification
# All that a ping says to a phone that cannot open its sealed part, and a rule of the wire: our side's push route takes
# a ping only when its `aps.alert` is exactly {"title": PUSH_BANNER} (the website's BANNER in src/lib/push.ts, and
# docs/CONTRACTS.md). A new banner needs that change on the website first.
PUSH_BANNER = "Needs you"
# Characters that an answer button shows whole; an item with a longer option opens the app. iOS 27 draws a button
# title on three lines at most and cuts the rest: on an iPhone 18 Pro, about 70 characters at the default text size
# and about 60 at extra-extra-large (measured in the simulator, 20 October 2026).
PUSH_BUTTON = 50
PUSH_KEEP = 86400       # seconds that Apple keeps a ping for a phone that is switched off
PING_EVERY = 30         # seconds between two looks at the queue when nothing woke the sender
PING_WAKE = threading.Event()
_ping_hold = {"until": 0.0, "licence": None}    # no ping goes before this time: our side held one back (a count is
                                                # full, a 503...); `licence`: the entitlement that a 401 or 402 refused
                                                # ("" for none), whose hold another one ends (owner_hold_until); None
                                                # for each other hold
PHONE_HOLDS = {}                # an owner's device -> the time until which Apple holds its pings (PHONE), under LOCK
                                # (the member thread reads it too); in memory, so after a restart that phone asks again
PING_FLIGHT = {"n": 0}          # owner's pings (Needs-you, replies) between 'sending' and their end, under LOCK
PING_HELD_EVERY = 3600          # seconds between two log lines of the owner's pings that one kind of hold queued again
PING_HELD_LINE = {}             # the kind of a hold (its words) -> {"n": tries since its last line, "at": that line}
# **The number on the app's icon** (the owner's yes of 12 November 2026, "Yes, all four", point 1): the count of what
# needs the owner now (owner_count), and no number at zero. Each Needs-you ping carries it as aps.badge; when it changes
# and no Needs-you ping is about to carry it, the sender sends each phone one push that holds only {"aps": {"badge": n}}
# (badge_look): no banner, no sound, no sealed part, and so no word. In memory only, so that a restart tries again:
BADGE = {"off": False,          # our side refused that shape (400, a site from before it): no badge-only push now
         "until": 0.0}          # our side held a badge-only push back (429): no badge-only push before this time
BADGE_TRIED = {}                # device -> the number of its last badge-only push that did not get through
PUSH_BADGE_MOST = 9999          # the highest aps.badge that our side takes (the website's MAX_BADGE in src/lib/push.ts)
# **The owner is at the Mac app** (quiet phone, plan section 10): a read of the owner's Mac (ui_allowed) with
# X-Fleet-Present: 1, which the Mac app sends while it is in front, the screen is unlocked and his last input is less
# than two minutes old. He then sees each new item in the sidebar, so the sender holds the Needs-you pings in the queue
# until PRESENCE_HOLD seconds after the last such read, and then sends each one whose item is still open. In memory
# only, by caller address: a hub restart forgets it, and the held pings go. A phone's read never sets it.
PRESENCE_HEADER = "X-Fleet-Present"
PRESENCE_HOLD = 10              # seconds that one read of the Mac app counts the owner as present
PRESENT = {}                    # the caller address of an owner's Mac -> the time until which the owner is present
PRESENT_LOCK = threading.Lock()


def owner_present_until(t0=None):
    """The time until which the owner is at a Mac app, or 0.0 when no Mac counts him present now."""
    t0 = now() if t0 is None else t0
    with PRESENT_LOCK:
        for address in [a for a, until in PRESENT.items() if until <= t0]:
            del PRESENT[address]
        return max(PRESENT.values(), default=0.0)


def owner_seen_present(address, t0=None):
    """One read of the owner's Mac that said the owner is present: he is, for PRESENCE_HOLD seconds from now."""
    with PRESENT_LOCK:
        PRESENT[address] = (now() if t0 is None else t0) + PRESENCE_HOLD


def save_push_token(device, token, environment, seal=None, receipts=False):
    """POST /ui/owner/devices/<device>/push: the token that Apple gave this phone, which the app sends at each start,
    and the phone's own key that seals what a ping says (sealed_push; an app from before it sends none). A new token
    replaces the old one with its key, and removing the device removes both. The icon's number that Apple took for
    the old token is not known for a new one (badge_look). `receipts`: the app gives back what a ping showed with each
    press (owner feature phone_answer_receipts), so its pings may carry buttons; each start says it again."""
    q("INSERT INTO owner_device_push(device,token,environment,updated,seal,receipts) VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(device) DO UPDATE SET token=excluded.token, environment=excluded.environment, "
      "updated=excluded.updated, seal=excluded.seal, receipts=excluded.receipts, "
      "badge=CASE WHEN owner_device_push.token=excluded.token THEN owner_device_push.badge END",
      (device, token, environment, now(), seal, 1 if receipts else None))
    phone_device_receipts(device, receipts)     # and on the enrollment, which a token's end leaves alone
    BADGE_TRIED.pop(device, None)       # the app started again: one more try of a number that did not get through
    log("owner", f"the owner device {device} gave its push token ({environment})")      # never the token itself
    return {"device": device, "push": True, "environment": environment}


def ping_need(nid):
    """A Needs-you item that the owner is told about: one ping for each owner device that gave a push token. The row
    holds no text: the sender reads the item when it sends, and an item that was answered by then gets no ping."""
    queue_pings("needs", nid)


def ping_reply(talk):
    """The manager's reply under a card (discuss_need, owner feature need_clarify), which the owner is told about: a
    ping of its own kind, whose row names the reply (need_talk's id), and whose words say that the manager replied,
    with no options (ping_payload). The area of Needs-you, 20 November 2026, from the review of the iPhone's part: the
    reply rang with the card's own ping, which said nothing of a reply, and whose buttons answered the card and closed
    it before he had read the reply. It goes as a card's ping goes: held while he is at a Mac app, with the icon's
    number, and none for a card that was answered by then, but by the close whose reason is this reply (withdraw_need
    after his message, owner API 1.316)."""
    queue_pings("talk", talk)


def queue_pings(kind, item):
    """One ping of `kind` for `item` to each owner device that gave a push token, which the sender sends."""
    devices = [r["device"] for r in q("SELECT device FROM owner_device_push ORDER BY device")
               if r["device"] in owner_devices()]
    if not devices:
        return
    t0, generation = now(), kv_get("db_id")
    with transaction():
        for device in devices:
            DB.execute("INSERT INTO pings(device,kind,item,db,state,created,token) VALUES(?,?,?,?,'queued',?,?)",
                       (device, kind, item, generation, t0, ping_token()))
    PING_WAKE.set()


def owner_count():
    """The count of what needs the owner now: the open Needs-you items, and each task that only he can move once (an
    outcome that no agent can check, a stop that the helper did not confirm). It is the iPhone's Needs you tab count,
    and its twin is MobileStore.needsYouCount in app/ios/Sources/MobileStore.swift, which counts the same rows of GET
    /ui/mobile (mobile_state): a change to one is a change to the other. It commits nothing. At most PUSH_BADGE_MOST,
    the most that our side's push route takes, so that no count can make it refuse a Needs-you ping.

    An unknown outcome is the owner's only when its checker is 'owner' (outcome_step): a session of the task's own
    agent checks it first while one comes, and else the agent above it on the chain (outcome_check_sweep). The owner,
    19 November 2026, of a task's orange check: "what does this mean?? who needs to check?", and 23 November 2026, of
    the cards that were left: "this sohuld be automatically reattempted or reviewed by the agents!". The apps read the
    same column (FleetCore's TaskOutcome.waitsOnOwner)."""
    with LOCK:
        needs = read_row("SELECT COUNT(*) n FROM needs WHERE answer IS NULL AND (later_until IS NULL OR later_until <= ?)",
                         (now(),))["n"]
        tasks = {r["task"] for r in read_rows("SELECT task FROM outcomes WHERE state='unknown' AND resolved IS NULL "
                                              "AND checker='owner'")}
        tasks |= {r["task"] for r in read_rows("SELECT task FROM holds WHERE released IS NULL AND state='not_confirmed'")}
    return min(needs + len(tasks), PUSH_BADGE_MOST)


def badge_look():
    """Queues a badge-only push for each phone whose icon shows another number than owner_count, unless a Needs-you
    ping for it waits that carries the number when it goes (not while the owner is at a Mac app, which holds those
    pings). At most one badge-only push waits for each phone: a newer number takes the place of the older one. A
    number whose push did not get through is not tried again until the number changes, the app gives its token again
    or the hub starts again, so that nothing loops. True when it queued or changed one."""
    if BADGE["off"]:
        return False
    with LOCK:
        count, present, generation = owner_count(), owner_present_until() > 0, kv_get("db_id")
        devices = owner_devices()
        changes = []
        for row in read_rows("SELECT device, badge FROM owner_device_push ORDER BY device"):
            device = row["device"]
            if device not in devices or (row["badge"] or 0) == count or BADGE_TRIED.get(device) == count:
                continue
            if not present and read_row("SELECT 1 FROM pings WHERE device=? AND kind IN ('needs','talk') AND "
                                        "state='queued'", (device,)):
                continue
            waiting = read_row("SELECT id, item FROM pings WHERE device=? AND kind='badge' AND state='queued' "
                               "ORDER BY id LIMIT 1", (device,))
            if not waiting or waiting["item"] != count:
                changes.append((device, waiting["id"] if waiting else None))
        if not changes:
            return False
        with transaction():
            for device, waiting in changes:
                if waiting:
                    DB.execute("UPDATE pings SET item=?, db=? WHERE id=?", (count, generation, waiting))
                else:
                    DB.execute("INSERT INTO pings(device,kind,item,db,state,created) VALUES(?,'badge',?,?,'queued',?)",
                               (device, count, generation, now()))
    return True


def push_words(text):
    """Words in a ping's sealed part: screened as /ui/state screens them, and at most PUSH_TEXT characters."""
    text = scrub(text)
    return text if len(text) <= PUSH_TEXT else text[:PUSH_TEXT - 1].rstrip() + "…"


def ping_payload(need, generation, seal=None, badge=None, reply=None, ping=None, buttons=True):
    """What a ping carries for one Needs-you item. **Sealed** (the owner, 3 November 2026): our side and Apple carry
    the item's number, the hub's generation and a sealed part, and no word of the item. The banner that they see,
    "Needs you", is all that a phone shows when it cannot open that part; a device that gave no key, an app from
    before the seal, gets that banner alone, and a tap opens the app.

    The sealed part is what the phone's notification service extension shows instead, with the phone's own key:
    **the agent that asks** (T-39), "Atlas" as the apps name it, over the item's title, so he sees who asks before
    he opens anything ("Needs you" for an item that names no agent); and its options, only when each one fits a
    button whole, because a label that is cut can be pressed for the wrong answer. Its text passes the screening of
    /ui/state. The part names the item and the generation again, and the phone answers the item that it names.

    `badge` is the number for the app's icon (owner_count) when the sender gives one: a number, never a word.

    `reply`: the manager's reply under the card (ping_reply, a row of need_talk). Its sealed part says "<Role> replied
    about: <title>", as the Mac's notice says it, over the reply's first words, **and has no options**: a press would
    answer the card and close it before he has read the reply, and a tap opens the card, where the reply stands.

    The sealed part of both forms says which hub sent it, `hub`, this fleet's id (kv fleet_id), which a wipe of the
    records does not change: a phone of two hubs shares one seal key between them, and it answers the hub that sent
    the ping, not the hub that it shows. Sealed, so that our side and Apple cannot change where the answer goes. A hub
    with no fleet id sends no `hub`.

    `ping`: the row of the ping (send_ping). Its sealed part then says the card's decision version, the ping's id and
    the end of its window (phone_ping_said), which a press from it gives back (owner feature phone_answer_receipts).
    `buttons`: whether the phone gives them back (owner_device_push.receipts): an app from before cannot, and its
    ping carries no options, so that a press from a notice never answers a card that changed since it was shown."""
    payload = {"need": need["id"], "db": generation,
               "aps": {"alert": {"title": PUSH_BANNER}, "sound": "default", "thread-id": "needs"}}
    if badge is not None:
        payload["aps"]["badge"] = badge
    if not seal:
        return payload
    decided = phone_ping_said(need, ping) if ping is not None else {}
    if reply:
        said = {"need": need["id"], "db": generation, "body": push_words(reply["text"]),
                "title": push_words(f"{shown_role(reply['who']) or PUSH_BANNER} replied about: {need_title(need)}")}
        return sealed_ping(payload, dict(said, **decided), seal)
    said = dict({"need": need["id"], "db": generation, "title": shown_role(need["by"]) or PUSH_BANNER,
                 "body": push_words(need_title(need))}, **decided)
    # which cards a ping may carry buttons for: ping_buttons, whose answer send_ping keeps on the ping's row, and which
    # a press from the ping meets again at the hub (phone_decision_refusal)
    # a list: the options that the sender screened already (send_ping), carried as they are
    options = buttons if isinstance(buttons, list) else ping_buttons(need, seal, reply, buttons)
    if options:
        said["options"] = options         # the phone's notification content extension draws one button for each
    return sealed_ping(payload, said, seal)


def sealed_ping(payload, said, seal):
    """`payload` with `said` sealed with the phone's own key (seal), which its notification service extension opens,
    and with `hub` (this fleet's id) in `said` when the hub has one (ping_payload)."""
    hub = kv_get("fleet_id")
    if hub:
        said = dict(said, hub=hub)
    sealed = push.seal(push.seal_key(seal), json.dumps(said, ensure_ascii=False, separators=(",", ":")).encode())
    payload["sealed"] = base64.b64encode(sealed).decode()
    payload["aps"]["mutable-content"] = 1
    return payload


def settle_pings():
    """At the start of the hub: Apple may have taken a ping that was sending when the hub stopped, so that ping is
    unknown and is never sent a second time."""
    q("UPDATE pings SET state='unknown', error='the hub stopped while it was sending' WHERE state='sending'")


def ping_sender():
    """The one thread that sends pings: in order, and each one once. While our side holds the queue back (send_ping)
    it looks again when that time ends; a ping that is queued meanwhile wakes it, and it sends nothing before then.
    When the queue is empty, it looks whether a phone's icon shows another number than now (badge_look): each change of
    the records wakes it (changed). When a ping that may go now still waits after its look (the owner's presence at a
    Mac app ended after send_ping read it), it looks again at once in place of PING_EVERY later: member pings wait for
    it (owner_pings_now). Its wait is read before that second look, so a presence or a hold that ends after the look
    still ends the wait on time."""
    while True:
        wait = None
        try:
            while send_ping() or badge_look():
                pass
            wait = ping_wait()      # before the second look: an end of his presence or of a hold after it is in it
            if owner_pings_now() > 0:
                continue            # his presence at the Mac ended after send_ping read it: the ping goes now
        except Exception:
            print_fault()
        try:                        # ping_wait reads the records in a hold of the licence: a fault there ends no thread
            wait = ping_wait() if wait is None else wait
        except Exception:
            print_fault()
            wait = PING_EVERY
        PING_WAKE.wait(wait)
        PING_WAKE.clear()


def ping_wait():
    """The seconds until the sender looks at the queue again: PING_EVERY, or less when our side's hold ends sooner,
    or when the owner's presence at a Mac app ends sooner, so that the pings it held go then."""
    t0 = now()
    with LOCK:                      # the member thread ends a phone's hold under LOCK too (owner_pings_now)
        phones = [PHONE_HOLDS[d] for d in phones_held(t0)]
    ends = [until - t0 for until in (owner_hold_until(), owner_present_until(t0), BADGE["until"], *phones)
            if until > t0]
    return min([PING_EVERY] + ends)


def phones_held(t0=None):
    """The owner's devices whose pings Apple holds now (PHONE_HOLDS), sorted; a hold that ended goes. Under LOCK, as
    each write of PHONE_HOLDS: the sender and the member thread (owner_pings_now) both read it."""
    t0 = now() if t0 is None else t0
    with LOCK:
        for device in [d for d, until in PHONE_HOLDS.items() if until <= t0]:
            PHONE_HOLDS.pop(device, None)
        return sorted(PHONE_HOLDS)


def owner_hold_until():
    """The time until which our side holds the owner's pings back (_ping_hold), or 0.0. A hold for the licence (a 401
    or 402 of the entitlement that it names, "" for none) ends as soon as the fleet holds another entitlement (a first
    one too), also one stored while that ping's call ran, before the hold was set; the sender looks again then. A hold
    whose time ended names no entitlement any more."""
    with LOCK:
        hold = dict(_ping_hold)
        if hold.get("licence") is None:
            return hold["until"]
        if hold["until"] <= now():
            _ping_hold.update(until=0.0, licence=None)
            return 0.0
        row = read_row("SELECT token FROM entitlement WHERE id=1")     # a read that commits nothing: its caller may
        if ((row["token"] if row else None) or "") == hold["licence"]:  # hold a transaction (teams_moved)
            return hold["until"]
        if _ping_hold.get("licence") == hold["licence"]:                # not another hold that came meanwhile
            _ping_hold.update(until=0.0, licence=None)
    PING_WAKE.set()
    return 0.0


def owner_pings_now():
    """The count of the owner's pings that may go now, by send_ping's own conditions: the queued Needs-you pings and
    replies, none while our side holds the owner's pings back (_ping_hold) or while the owner is at a Mac app, no
    badge-only push, and the one that send_ping took and has not ended (PING_FLIGHT, in memory: a row that a fault left
    in 'sending' holds nothing back). The mark and the rows are read in one hold of LOCK, and send_ping sets the mark
    in the same hold that makes its row 'sending', so no read falls between the two. It commits nothing.

    The one read of the Teams part person_links in this region (B9, b9-phone-members.md, section 5): the part's own
    thread sends no ping to a member's phone while this count is above 0, so the owner's pings go first, and a ping of
    his that waits for him at the Mac or for our side's hold stops no member ping. A member ping never sets
    _ping_hold, and the part never reads or writes the table pings: it holds its own pings, in memory."""
    with LOCK:
        flying = PING_FLIGHT["n"]
        if now() < owner_hold_until() or owner_present_until() > 0:
            return flying
        held = phones_held()        # a phone that Apple holds sends nothing now, so its rows stop no member ping
        return flying + read_row("SELECT COUNT(*) n FROM pings WHERE state='queued' AND kind IN ('needs','talk') AND "
                                 f"device NOT IN ({','.join('?' * len(held))})", tuple(held))["n"]


PING_COLLAPSE_LABEL = b"founderizer owner ping collapse v1"


def ping_collapse(fleet, generation, need):
    """Apple's collapse id of an owner ping (`collapse` of the push route, which our side puts in apns-collapse-id
    unchanged): one notification for each Needs-you item of one fleet's records, so a ping that goes again, or a reply
    under the same card, takes the place of the one before it on the phone. Apple joins the alerts of one phone that
    have the same id, so the id is of this fleet (kv fleet_id, kept by a wipe and by a restore), of these records (the
    generation, kv db_id, new at each wipe and each restore) and of the item: two fleets, or a restored copy, with the
    same item number on one phone never take each other's place. It names none of them: 32 hexadecimal characters of
    SHA-256 over a label of its own and the three, as JSON, so that no two inputs run into each other. It is no secret
    and needs none: our side and Apple see the item number and the generation in the ping already, and the fleet id is
    sixteen random hex characters. A hub with no fleet id yet takes null for it, and its generation still keeps it
    apart. Its 32 bytes are well inside Apple's 64."""
    said = json.dumps([fleet, generation, need], separators=(",", ":")).encode()
    return hashlib.sha256(PING_COLLAPSE_LABEL + b"\0" + said).hexdigest()[:32]


def send_ping():
    """Sends the oldest queued ping, through our side (push.py): with this fleet's entitlement as the bearer when it
    holds one, and with no Authorization header when it does not, because our side's route asks for no account. False
    when none waits. push.outcome's one table decides its state (below): a token that Apple calls gone (410, 400
    BadDeviceToken or DeviceTokenNotForTopic) or that push.py's own checks refuse is dropped, so that phone gets no
    ping until the app gives a new one at its next start; a ping that our side refuses for its own fault fails with
    the one line that says why.

    A ping that our side held back because a count of its is full (429) is queued again, first of the queue, and no
    ping goes before the time that our side named (push.PushError.retry_after): our side sent nothing to Apple, so
    the ping still reaches Apple once at most. It goes again as it was, except that Apple keeps it until PUSH_KEEP
    after the ping was made, and a ping that would be older than that by then fails with our side's line, at the 429
    or, after a hub that was down, before it goes. The time is kept in memory only: after a restart the queue asks
    once more.

    A badge-only push (badge_look) goes after every Needs-you ping that may go now, so that it never stands before one,
    with the number of the moment it goes. Its refusals touch no Needs-you ping: a 429 holds back only the badge-only
    pushes (BADGE["until"]), and a 400, our side's answer to a shape that it does not take, ends them until the hub
    starts again (BADGE["off"]). Apple keeps no badge-only push for a phone that is off (expires 0), so it never takes
    the place of a Needs-you ping that Apple keeps for that phone.

    Each answer goes through push.outcome's one table, as for the members' pings, for a development build's ping too:
    held (our side's 502, 503, 401, 402, 429, no connection, a 3xx, 403, 404, 405, 408, 421, 425, 426 or 431, a channel
    or a bearer that cannot go out; Apple's 5xx, its 403 of a production ping, its 429 TooManyProviderTokenUpdates)
    queues the ping again first while inside PUSH_KEEP and holds every owner ping for its time (a row past PUSH_KEEP
    fails and holds nothing); Apple's other 429 holds only that phone's pings (PHONE_HOLDS, in memory: after a restart
    that phone asks again); may have gone (status 0, our side's 500, 504 or other 5xx) makes it unknown and holds the
    next pings RETRY_DEFAULT; the ping's own fault fails it, also Apple's 403 of a development ping (our side's key is a
    production key for the app alone, UI-API 1.76: such a ping never arrives), and the token goes when the table says so
    (push.py's own refusal of it, Apple's 410, its 400 BadDeviceToken or DeviceTokenNotForTopic). A 502 that is not our
    side's own (a proxy's, when our side stops at a deploy) holds a ping one time, and the row keeps it (status 502)
    while it stays queued, through the other holds in between and across a restart: one second send, which can ring
    twice; the second such 502 of the same row makes it unknown. Apple names no 502 of its own, so a row's 502 is a
    proxy's.

    The end of the call goes to the row only while it is 'sending': a row that went meanwhile (join_items_gone_rows),
    or a new row whose id came back, takes none of it.

    While a held Needs-you ping stays queued, up to PUSH_KEEP, badge_look sends that phone no badge-only push, so its
    icon's number waits with it: a badge-only push never stands before a Needs-you ping, and it would meet the same
    hold."""
    if now() < owner_hold_until():
        return False
    present = owner_present_until() > 0     # the owner is at a Mac app: a Needs-you ping waits in the queue
    badges_wait = BADGE["off"] or now() < BADGE["until"]
    with LOCK:
        held = phones_held()
        row = q1("SELECT * FROM pings WHERE state='queued' AND NOT (? AND kind IN ('needs','talk')) AND NOT "
                 f"(? AND kind='badge') AND device NOT IN ({','.join('?' * len(held))}) ORDER BY kind='badge', id "
                 "LIMIT 1", (present, badges_wait, *held))
        if not row:
            return False
        q("UPDATE pings SET state='sending' WHERE id=?", (row["id"],))
        badge = row["kind"] == "badge"
        # a reply's row names the reply (ping_reply), and the reply its card
        reply = q1("SELECT * FROM need_talk WHERE id=?", (row["item"],)) if row["kind"] == "talk" else None
        nid = reply["need"] if reply else None if row["kind"] == "talk" else row["item"]
        need = None if badge or nid is None else q1("SELECT * FROM needs WHERE id=?", (nid,))
        device = q1("SELECT * FROM owner_device_push WHERE device=?", (row["device"],))
        generation, channel, entitlement = kv_get("db_id"), release_channel(), entitlement_token()
        if not badge and need is not None and device:
            # phone_answer_receipts: what this send offers, on the row, in the hold that sends it: its random word (a
            # row of before has none), the card's version that its sealed part says, and whether it carries buttons;
            # a press from it is held to them (phone_decision_refusal). A send again says them again, and gets a new
            # word when it offers another version or other buttons than the send before it, which a proxy's 502 may
            # have delivered: that notice's word then passes no check of this offer (Hugo's point 2, T-13766). Its
            # buttons need receipts both on the token and on the enrollment, which a new enrollment clears (Vera's M3)
            enrolled = q1("SELECT receipts FROM owner_devices WHERE device=?", (row["device"],))
            receipts = device["receipts"] and enrolled is not None and enrolled["receipts"]
            # a send that comes after its window (a hub that was down) offers no buttons, which no press could use
            # (Hugo, T-14054): it is a notice only
            receipts = receipts and now() < row["created"] + PHONE_PRESS_WINDOW
            # a door call's Yes counts from a phone only with its own signing key, which the Mac certified
            # (phone_signed, in phone_submit): a phone with none gets a plain notice that opens the card, and keeps
            # the buttons of every other card (the owner's AI session, M-155765)
            if receipts and "door_call" in need.keys() and need["door_call"]:
                receipts = q1("SELECT 1 FROM owner_device_signing WHERE device=? AND statement IS NOT NULL",
                              (row["device"],)) is not None
            version = decision_version(need)
            buttons = 1 if ping_buttons(need, device["seal"], reply, receipts) else 0
            same = row["token"] and row["version"] == version and row["buttons"] == buttons
            row = dict(row, token=row["token"] if same else ping_token(), version=version, buttons=buttons)
            device = dict(device, receipts=receipts)
            q("UPDATE pings SET token=?, version=?, buttons=? WHERE id=?",
              (row["token"], row["version"], row["buttons"], row["id"]))
        count = owner_count()
        if not badge:       # last, in the hold that made the row 'sending': owner_pings_now counts it from now on
            PING_FLIGHT["n"] += 1
    if badge:
        return send_badge(row, device, count, generation, channel, entitlement)
    try:
        state, status, error, hold, got, licence, kind = "skipped", None, None, None, None, False, ""
        phone_until, again = None, None
        if not device or row["device"] not in owner_devices():
            error = "the device has no push token now"
        elif not need or row["db"] != generation:
            error = "the item is not in these records"
        elif need["answer"] is not None and not (reply and need["answered_by"] == reply["who"] and
                                                 need["answered"] == reply["ts"]):
            # (a close whose reason is the agent's reply to his message, made in the same moment, is that reply's own
            # end: it goes, t_withdraw_need, owner API 1.316)
            error = "the item was answered before the ping went"
        elif row["kind"] == "needs" and "later_until" in need.keys() and need["later_until"] is not None and \
                float(need["later_until"]) > now():
            error = "the item was set aside for later before the ping went"
        elif row["error"] and now() >= row["created"] + PUSH_KEEP:
            state, error = "failed", row["error"]       # our side held it back, and its day ended (a hub that was down)
        else:
            # A ping that our side held back has its line in `error` while it is queued again, and keeps the day from
            # its making; a first try gets a day from now, as always.
            expires = (row["created"] if row["error"] else now()) + PUSH_KEEP
            # buttons only of the offer that the hold saved on the row (its token is that offer's: a later screening
            # may drop them but never add them), and only while a press from them still counts, read again after the
            # payload is made, as its words wait for the lock (Hugo, T-14070 and T-14093). A notice past the window
            # is made again as a plain notice, with a plain notice's day; a press of the row's offer is refused by the
            # window all the same (phone_decision_refusal)
            deadline = row["created"] + PHONE_PRESS_WINDOW
            offer = bool(device["receipts"]) and "buttons" in row.keys() and bool(row["buttons"]) and now() < deadline
            # the payload's screening, once: when it drops the offer's buttons inside the window, the row takes a plain
            # offer of a new word before the notice goes, so that a resend that may carry them again (a proxy's 502)
            # never shares the word of this plain notice (Hugo, T-14095)
            options = ping_buttons(need, device["seal"], reply, offer) if offer else None
            if offer and not options:
                offer, plain = False, ping_token()
                with LOCK:
                    if q1("SELECT 1 FROM pings WHERE id=? AND token=? AND version=? AND buttons=1",
                          (row["id"], row["token"], row["version"])):
                        q("UPDATE pings SET token=?, buttons=0 WHERE id=?", (plain, row["id"]))
                row = dict(row, token=plain, buttons=0)
            payload = ping_payload(need, generation, device["seal"], count, reply, ping=row, buttons=options or [])
            if offer and now() >= deadline:
                offer = False
                payload = ping_payload(need, generation, device["seal"], count, reply, ping=row, buttons=False)
            if offer:                       # Apple keeps a notice with buttons no longer than that window
                expires = min(expires, deadline)
            # the row still holds the offer that this notice carries, and its buttons are still inside their window:
            # a new setup of the device (setup_ended), a plain offer that could not be saved or a window that ended
            # while the lock was awaited ends it, and the ping is queued again, to be made of what the row holds then.
            # Read under the lock, and the call to our side after it, outside (Hugo, T-14106 and T-14115)
            collapse = ping_collapse(kv_get("fleet_id"), generation, need["id"])
            with LOCK:
                if not q1("SELECT 1 FROM pings WHERE id=? AND state='sending' AND token IS ? AND version IS ? AND "
                          "buttons IS ?", (row["id"], row["token"], row["version"], row["buttons"])) or \
                        (offer and now() >= deadline):
                    q("UPDATE pings SET state='queued' WHERE id=? AND state='sending'", (row["id"],))
                    return True
            refused = None
            try:
                status, reason = push.send(channel, entitlement, device["token"], payload,
                                           device["environment"], expires=expires,
                                           collapse=collapse)
                got = push.outcome(status, reason, environment=device["environment"])
            except push.PushError as e:
                refused, got = e, push.outcome(error=e, environment=device["environment"])
            if refused is not None and refused.status == 502 and refused.word != "unreachable" and \
                    got.kind == push.HELD:
                # A proxy's 502 holds his ping one time (a second send, which can ring twice), and the row keeps it
                # (status 502), also across a restart; at the second one of this row its first call may well have
                # reached Apple, so it never goes again.
                if row["status"] == 502:
                    got = push.Outcome(push.MAYBE, push.RETRY_DEFAULT, False, False, got.words)
                status = 502
            # push.outcome's one table: held (queued again while inside PUSH_KEEP), may have gone (unknown, and the
            # next pings wait), the ping's own fault (failed), sent
            error = got.words or None
            kind = (f"our side: {refused.status} {refused.word or refused.setting or ''}" if refused is not None
                    else f"Apple: {status} {reason}")       # the kind of a hold, for its log line
            if got.kind == push.SENT:
                state = "sent"
            elif got.kind in (push.PHONE, push.HELD):
                state = "queued" if now() + got.wait - row["created"] < PUSH_KEEP else "failed"
                if state == "queued":           # a row past PUSH_KEEP fails and holds nothing
                    again = got.wait
                    if got.kind == push.PHONE:  # that phone's pings wait; the others go
                        phone_until = now() + got.wait
                    else:
                        hold, licence = got.wait, got.licence
            elif got.kind == push.MAYBE:
                state, hold = "unknown", got.wait
            else:
                state = "failed"
            if state == "queued" and row["status"] == 502:
                status = 502                    # the proxy's mark stays through each other hold until the row ends
            if state == "sent":                 # the cause of each hold ended: a new outage says its first line again
                PING_HELD_LINE.clear()
        with LOCK:
            q("UPDATE pings SET state=?, sent=?, status=?, error=? WHERE id=? AND state='sending'",
              (state, now(), status, error, row["id"]))
            if phone_until:
                PHONE_HOLDS[row["device"]] = phone_until
            if hold:
                # The next ping too. A full count of this caller or of all pings would hold it back as well. Our
                # side's count of one phone holds the pings of the other phones back for that time too, push.RETRY_MOST
                # at most: our side's answer to the owner's route does not say which count is full. Apple's PHONE
                # answers hold only that phone (PHONE_HOLDS). A hold of the licence names the entitlement of this call
                # ("" for none).
                _ping_hold.update(until=now() + hold, licence=(entitlement or "") if licence else None)
            if status == 200:           # the icon shows the number that the ping carried
                q("UPDATE owner_device_push SET badge=? WHERE device=? AND token=?",
                  (count, row["device"], device["token"]))
                BADGE_TRIED.pop(row["device"], None)
            if got is not None and got.token_gone:
                q("DELETE FROM owner_device_push WHERE device=? AND token=?", (row["device"], device["token"]))
        line = (f"ping {row['id']} to {row['device']} for " + (f"N-{nid}" if nid else "a reply that is gone")
                + (" (a reply)" if reply else "") + f": {state}" + (f" ({error})" if error else "")
                + (f"; it goes again in {again} seconds" if state == "queued" else ""))
        if state != "queued":
            log("hub", line)
        else:                       # each kind of hold says its first line, then a count, one line an hour at most
            t0 = now()
            if len(PING_HELD_LINE) >= 64 and kind not in PING_HELD_LINE:
                PING_HELD_LINE.clear()
            seen = PING_HELD_LINE.setdefault(kind, {"n": 0, "at": 0.0})
            if t0 - seen["at"] >= PING_HELD_EVERY:
                more = seen["n"]
                seen.update(n=0, at=t0)
                log("hub", line + (f" ({more} more held tries since the last line)" if more else ""))
            else:
                seen["n"] += 1
        return True
    finally:
        with LOCK:
            PING_FLIGHT["n"] -= 1


def send_badge(row, device, count, generation, channel, entitlement):
    """send_ping for a badge-only push: {"aps": {"badge": count}}, the number of now, and nothing else. A phone that
    shows that number already gets none."""
    state, status, error, hold = "skipped", None, None, None
    if not device or row["device"] not in owner_devices():
        error = "the device has no push token now"
    elif row["db"] != generation:
        error = "the number is not of these records"
    elif BADGE["off"]:
        error = "our side takes no badge-only push"
    elif (device["badge"] or 0) == count:
        error = "the icon shows that number already"
    else:
        try:
            status, reason = push.send(channel, entitlement, device["token"], {"aps": {"badge": count}},
                                       device["environment"], collapse="badge", expires=0)
            state, error = ("sent" if status == 200 else "unknown" if status == 0 else "failed"), reason or None
        except push.PushError as e:
            state, error, hold = "failed", str(e), e.retry_after
            if hold:
                state = "queued"            # it goes again after our side's time, with the number of then
            elif e.status == 400:
                BADGE["off"] = True         # a site from before badge-only pushes: none until the hub starts again
    with LOCK:
        q("UPDATE pings SET state=?, item=?, sent=?, status=?, error=? WHERE id=? AND state='sending'",
          (state, count, now(), status, error, row["id"]))     # a row that went meanwhile takes none of it
        if status == 200:
            q("UPDATE owner_device_push SET badge=? WHERE device=? AND token=?", (count, row["device"], device["token"]))
        if status == 410 or (status == 400 and error in push.GONE_REASONS):
            q("DELETE FROM owner_device_push WHERE device=? AND token=?", (row["device"], device["token"]))
    if status == 200 or state == "queued":
        BADGE_TRIED.pop(row["device"], None)
    elif state != "skipped":
        BADGE_TRIED[row["device"]] = count  # not again until the number changes
    if hold:
        BADGE["until"] = now() + hold
    log("hub", f"ping {row['id']} to {row['device']} for the icon's number {count}: {state}"
        + (f" ({error})" if error else "") + (f"; it goes again in {hold} seconds" if state == "queued" else ""))
    return True


