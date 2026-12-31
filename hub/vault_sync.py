# hub/vault_sync.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds secret requests; the
# manager saves an MCP server; a task that waits on the owner's secret; a key into each machine's own vault; the central
# vault; the kept licence of Founderizer for Teams.

import base64, cloud_hub, cloud_recovery, contextlib, hashlib, json, lifecycle, math, mcp, os, re, releases, secrets
import socket, stat, threading, time
import urllib.error, urllib.parse, urllib.request, uuid, wakeups


# ---------------------------------------------------------------- secret requests (owner feature secret_requests)
# The owner, 22 October 2026: "can we setup a system so that I can enter secrets/api keys in an input to the manager,
# so he can save them into the fleet?" The manager asks with request_secret, and that is a Needs-you item of its own
# kind; since 28 October 2026 a worker or a lead also asks in its owner chat, in reply to his message ("If I tell the
# agent that I want to use the ahrefs website, it can ask me for credentials"). The app answers it with its secure
# form: the owner types the value, Fleet Vault on his Mac writes it into the vault, the hub registers its fingerprints
# and its catalog entry (POST /ui/secrets/add) and the agents he chose (POST /ui/secrets/grant), and only then does
# the request get its answer (POST /ui/needs/<id>/secret), whose words are the hub's own, read from the catalog: the
# name, the reference and who holds it. No value passes the agent that asked, its runtime or this file, and an answer
# in words is refused, so a key cannot reach the chat by that route either.
SECRET_REQUESTS_OPEN = 5        # requests of one agent's that may wait for the owner at once: each rings his phone
SECRET_ASKS_PER_MESSAGE = 5     # a worker's or a lead's requests in reply to one owner message, answered ones too
SECRET_ASKS_PER_TASK = 5        # a task's requests in all, answered ones too
SECRET_HOST_MAX = 80            # "Enter the API key " + 60 + " for " + 80 is under PUSH_TEXT: no push cuts it
SECRET_SITE_MAX = 200
SECRET_GIVE_MAX = 12
SECRET_DECLINE_MAX = 300
# Needs clarification (owner feature secret_clarify; the owner, 19 November 2026: "There should be a way to Reply or
# comment to the card, to give more context or clarify something", then "Build it. I prefer Needs clarification" to the
# picture of the card). A key card took no words at all, because a key typed there would be in the asker's
# conversation. Its link in the app opens a field for words about the request: they close the item as the words of
# every other item do, and go to the agent that asked with the hub's words after them. The guards of every owner text
# stand: the app holds text that looks like a key, and command_run refuses a registered login. The board and the chat
# apps still take no words for such an item (SECRET_NO_WORDS): they have no such guard before the send. The iPhone's
# card has the link since owner API 1.252 (the owner's "Yes, build it" of 20 November 2026 to its picture), with the
# same guard.
SECRET_CLARIFY_MAX = 2000       # characters of the owner's words
SECRET_CLARIFIED = ("\n(The hub: the owner saved nothing. The words before this line are theirs, about your request, "
                    "and they hold no value. When they settle what to ask for, ask again with request_secret, once "
                    "for each account or key that they name: with account for a login, and with note where a name "
                    "does not say which one it is. A task session writes the note of a secret that the fleet holds "
                    "already with note_secret. In a task your next request_secret for the same key or site takes "
                    "this card's place, and the owner sees their words over it: put the answer to their words in "
                    "its why or its steps. Else answer their words where you answer the owner. Never ask for a value "
                    "in words.)")
SECRET_SITE = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?")
SECRET_TODO = ("Open this request in Founderizer on your Mac and type it into its secure form: it goes straight into "
               "the vault, and no agent sees it. Never type the key or the password in a message.")
SECRET_NO_WORDS = ("N-{id} asks for a secret, so it takes no answer in words: a key typed here would be in the "
                   "conversation of the agent that asked before anything could mask it. Answer it in Founderizer on "
                   "the owner's Mac, whose secure form puts the value into the vault.")
# the same words for a clarify that an AI session or a program sent (request_hand): the words are not the owner's own
SECRET_CLARIFIED_NOT_HIS = SECRET_CLARIFIED.replace(
    "The words before this line are theirs", "An AI session or a program wrote the words before this line for the owner")


def t_door_rollout(agent, a):
    """door_rollout (the manager, new-projects plan N8 (b)): team.json door.rollout. With it false, the app puts the
    door's parts on the first server only; with it true, on the others too, one each round. The coordinator's word of
    6 November 2026: the manager sets it once the Operator's normal work on the first server passed (test 6)."""
    go = a.get("go")
    if not isinstance(go, bool):
        raise ToolError("go is true, to let the app put the door's parts on the other servers, or false, to stop it "
                        "after the server it is on.")
    why = str(a.get("why") or "").strip()
    if not why or len(why) > GRANT_WHY_MAX:
        raise ToolError(f"why is what made you decide, in 1 to {GRANT_WHY_MAX} characters: the record keeps it.")
    guard(agent, why)
    command, stored = agent_write(agent, "door_rollout", a, {"go": go, "why": why})
    if stored:
        return stored["text"]
    if not isinstance(TEAM.get("door"), dict) or not TEAM["door"].get("address"):
        raise ToolError("This fleet has no door, so there are no door parts to put on its servers.")

    def change(team):
        door = team.get("door") or {}
        if (door.get("rollout") is True) == go:
            return False
        if go:
            door["rollout"] = True
        else:
            door.pop("rollout", None)
        return True
    try:
        result = save_integration(None, change, f"the door's parts go on {'every' if go else 'no further'} server "
                                                f"({why})", by=agent)
    except Refusal as e:
        raise ToolError(f"The hub refused it: {e}") from None
    text = ("The app now puts the door's parts on the other servers, one each round, and checks each one as it did "
            "the first." if go else "The app puts the door's parts on no further server.") + \
        ("" if result["changed"] else " It was so already.")
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


def t_switch_key_site(agent, a):
    """switch_key_site (the manager; the changed key swap, Part C, the owner's choice C30 of 14 November 2026): the
    table's site of one API key off, so that the sessions of the agents that read it hold the key itself at their next
    start, or on again. With no approval, and with the manager's own why in the commit of team.json and in the hub's
    log (switch_key_site)."""
    key = str(a.get("key") or "").strip()
    to = str(a.get("to") or "").strip().lower()
    why = str(a.get("why") or "").strip()
    if not key or len(key) > 60:
        raise ToolError("key is the variable name of an API key of the list, or its bws://<uuid> reference.")
    if to not in ("off", "on"):
        raise ToolError("to is off (the key's sessions hold the key itself) or on (the table's site again).")
    if not why or len(why) > GRANT_WHY_MAX or "\n" in why:
        raise ToolError(f"why is one line of 1 to {GRANT_WHY_MAX} characters: why the key is a value now, or a "
                        f"placeholder again. The owner reads it in the record.")
    guard(agent, why)
    command, stored = agent_write(agent, "switch_key_site", a, {"key": key, "to": to, "why": why})
    if stored:
        return stored["text"]
    try:
        env, changed, commit = switch_key_site(agent, key, to, why)
    except Refusal as e:
        raise ToolError(str(e)) from None
    if not changed:
        text = f"The table's site of {env} was {to} already. Nothing changed."
    elif to == "off":
        text = (f"The table's site of {env} is off (revision {commit[:12]}). From now on the vault puts the key into no "
                f"request: each session that runs with a placeholder of {env} gets no key until its next start, for "
                f"each agent that reads it, and the next session holds the key itself. So the work that runs of each "
                f"agent that reads {env} needs a new session. switch_key_site with to=on switches it back.")
    else:
        text = (f"The table's site of {env} is on again (revision {commit[:12]}). On a server that swaps keys, the next "
                f"session of an agent that reads it holds a placeholder for that site.")
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


# ---------------------------------------------------------------- the manager saves an MCP server (add_mcp_server)
#
# The piece "the Manager saves an MCP server with a pool key" (~/dev/founderizer-plans/manager-mcp-save-2026-11-29/
# design-v1.md, with the Vault lead's positions and Door's ruling of 29 November 2026): the one exception to Door's row
# A7 (binding_mcp_refusal). The fleet manager saves a new url server with auth "mint" whose key the grantable pool
# holds, with no card, and only at exactly that key's own site: https, the same host and the same port, no subdomain
# (a subdomain can be another tenant's). Only the vault reads the key, outside each session, for the token of one case
# (helper_mint, vault.py curl_config). The entry carries the mark lifecycle.MCP_MARK, which only this tool writes; each
# session's start checks the site again (lifecycle.mcp_manager_refusal). Auth "key" is a later piece of its own, after
# the measure of how the runtimes' MCP clients send a header through the key swap's proxy.

# The hosts that tenants share by path, beside KEPT_APP_HOSTS["gateway"] (Door's S1): a server there at another path
# is a stranger's, so the host of a key is no proof of whose server it is (VAULT.md limit 38 says what such a host
# looks like, for the next host that a reader adds)
MCP_SHARED_HOSTS = ("mcp.zapier.com", "mcp.pipedream.net", "server.smithery.ai", "gitmcp.io")
MANAGER_MCP_FIELDS = ("title", "url", "key", "mint", "mint_field")


def mcp_shared_host(url):
    """The host of the gateway list (KEPT_APP_HOSTS) or of MCP_SHARED_HOSTS that this url is at, itself or as a
    subdomain, or None."""
    host = (url_host(url) or "").rstrip(".")
    return next((h for h in KEPT_APP_HOSTS["gateway"] + MCP_SHARED_HOSTS if host == h or host.endswith("." + h)), None)


def mcp_private_host(url, team):
    """True for a host of a url that is no outside service's (the coordinator's reader, round 2): the request of the
    save's check would go to the fleet's own network or to the hub itself, and its error comes back to the manager.
    A one-word name (a machine of a local network: hub, w1, localhost), a host whose last part is a number in any form
    that a url reader takes for an IP address (2130706433, 0x7f.0.0.1; lifecycle.key_site refuses a dotted IPv4 and
    each IPv6 already), a loopback name (localhost, *.localhost), a tailnet name (*.ts.net), the hub's own names
    (TAILNET_NAMES, hub.extra_hosts), and each address or machine of team.json (fleet_network_host)."""
    host = (url_host(url) or "").rstrip(".")
    last = host.rsplit(".", 1)[-1]
    own = {str(n).rstrip(".").lower() for n in TAILNET_NAMES.get("names") or ()}
    own |= {str(e).rsplit(":", 1)[0].lower() for e in ((team.get("hub") or {}).get("extra_hosts") or [])}
    return ("." not in host or bool(re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last)) or host.endswith(".localhost") or
            host.endswith(".ts.net") or host in own or fleet_network_host(host, team))


def manager_mcp_call(a):
    """(name, the entry of the new server or None for a removal, why) of one add_mcp_server call, checked for its
    shape, or ToolError with the reason. The entry has auth "mint" and no mark: the mark goes on at the commit."""
    name, why = str(a.get("name") or "").strip(), str(a.get("why") or "").strip()
    if not MCP_NAME.fullmatch(name):
        raise ToolError("name is the server's name: 1 to 31 characters a-z 0-9 - that start with a letter. The names "
                        "of its tools start with it.")
    if not why or len(why) > GRANT_WHY_MAX or "\n" in why:
        raise ToolError(f"why is one line of 1 to {GRANT_WHY_MAX} characters: the work that needs the server, or why "
                        f"it goes. It goes into the record.")
    if a.get("remove") is not None and not isinstance(a["remove"], bool):
        raise ToolError("remove is true to remove a server that you saved, or left out.")
    if a.get("remove"):
        named = [f for f in MANAGER_MCP_FIELDS if a.get(f) not in (None, "")]
        if named:
            raise ToolError(f"A removal takes only name and why: leave out {', '.join(named)}.")
        return name, None, why
    entry = {"auth": "mint"}        # the one kind: the tool takes no auth, so a call with one is refused whole
    for field in ("title", "url", "key", "mint"):
        if not isinstance(a.get(field), str) or not a[field].strip():
            raise ToolError(f"{field} is needed: the server's title, its https address, the variable name of its "
                            f"key and the path at the key's site that makes a token.")
        entry[field] = a[field].strip()
    if a.get("mint_field") is not None:
        if a["mint_field"] == "" or not isinstance(a["mint_field"], str):
            # Door's ruling, Q8: a token of a manager's server names one case; "" would mint a token that no case limits
            raise ToolError("mint_field is the field of the mint's body that names the task's case, such as ticketId, "
                            "or left out for case. A token that names no case is the owner's to set up, in the app.")
        entry["mint_field"] = a["mint_field"]
    return name, entry, why


def manager_mcp_refusal(name, entry, team):
    """Why the fleet manager may not save this new server now, in words for the manager, or None. The name is new to
    team.json (only the owner changes a server that it has), and the server passes the owner's own write
    (lifecycle.mcp_server with new). Its host is not one that tenants share by path (mcp_shared_host). Its key is
    exactly one API key of the catalog (key_named), in the grantable pool (resource_standing) and kept by no rule
    (resource_kept: Fleet's own, an account's, the door's, a money key, "Only you"). Its url's origin is exactly that
    key's site (lifecycle.mcp_manager_refusal). Asked before the hub asks the server, and again at the commit."""
    servers = team.get("mcp") or {}
    if name in servers:
        mine = isinstance(servers[name], dict) and servers[name].get("by") == lifecycle.MCP_MARK
        return (f"You saved an MCP server {name} already: remove it with add_mcp_server and remove true first, then "
                f"save it again." if mine else
                f"The fleet has an MCP server {name}, and it is the owner's: only the owner changes it, in the app. "
                f"Choose another name for a new server.")
    if len(servers) >= MCP_LIMIT:
        return (f"team.json holds at most {MCP_LIMIT} MCP servers, and it holds that many: a new one waits until one "
                f"that nobody needs is removed.")
    try:
        made = mcp_server(name, entry, new=True)
    except ValueError as e:
        return f"The hub refused the server: {e}."
    if mcp_private_host(entry["url"], team):
        return (f"{url_host(entry['url'])} is a host of the fleet's own network, of this hub or of a local network, "
                f"and no outside service's: a server that you save is at the site of an outside service's key.")
    shared = mcp_shared_host(entry["url"])
    if shared:
        return (f"{shared} is a host that many customers share by path, so a server there can be a stranger's, also "
                f"under the site of the owner's key: only the owner adds one there, in the app.")
    key = entry["key"]
    refs = key_named(team, key)
    if not refs:
        return f"The list has no API key {key}: a server that you save mints its token with a key of the pool."
    if len(refs) > 1:
        return f"The list has {len(refs)} API keys named {key}, so nothing says which one mints the token."
    kept = resource_kept(f"secret:{refs[0]}", team)
    if kept or resource_standing(f"secret:{refs[0]}", team) is None:
        return (f"You cannot give {key}: {RESOURCE_KEPT.get(kept, 'it is not in the grantable pool')}. So a server "
                f"with it is the owner's to add, in the app: ask with raise_needs_you.")
    site = lifecycle.mint_key_site(team, key)
    if not site:
        return (f"{key} names no site, so nothing says where its server may be: the owner names the key's site, or "
                f"adds the server in the app.")
    if lifecycle.mcp_manager_refusal(team, made):
        return (f"The address {entry['url']} is not at the site of {key}, which is {site}. A server that you save is "
                f"at exactly that site: https, the same host and the same port, and no subdomain. The owner adds any "
                f"other server, in the app.")
    return None


def manager_mcp_ahead(a):
    """call_tool, before the LOCK of add_mcp_server: (name, url, None when the server answered, else the words of why
    it did not) for a call that saves a server, else None. One mcp.check of the address without the key, which waits
    for the server, so it never runs under LOCK; t_add_mcp_server takes its answer under LOCK only for the same name
    and address. A server answers with an initialize, or with 401 or 403, which says that it wants its token. mcp.py
    follows no redirect: a 3xx is no answer, so no address of another origin is asked. When the call's own checks
    refuse it now (manager_mcp_refusal), nothing is asked: the hub sends no request to an address that the manager
    may not save."""
    try:
        name, entry, _ = manager_mcp_call(a)
    except ToolError:
        return None
    if entry is None or manager_mcp_refusal(name, entry, TEAM):
        return None
    try:
        mcp.check(entry["url"])
    except mcp.McpError as e:
        if e.status not in (401, 403):
            return name, entry["url"], (f"The server at {entry['url']} gave no MCP answer ({e}), so the hub saved "
                                        f"nothing. Check its address and its path.")
    return name, entry["url"], None


def t_add_mcp_server(agent, a):
    """add_mcp_server (the manager): one new url MCP server with auth "mint" at the exact site of a key of the pool,
    with no approval, or the removal of one that the manager saved (the mark lifecycle.MCP_MARK). One commit of
    team.json, whose message and the hub's log line name the manager, the server and the manager's own why. Nothing
    new reaches the owner's screen: the server is one more row of the list of MCP servers in Settings › Apps, where
    the owner removes it as any other."""
    name, entry, why = manager_mcp_call(a)
    guard(agent, why, *((entry or {}).values()))
    command, stored = agent_write(agent, "add_mcp_server", a, {"name": name, "entry": entry, "why": why})
    if stored:
        return stored["text"]
    if entry is None:
        return manager_mcp_remove(agent, name, why, command)
    refused = manager_mcp_refusal(name, entry, TEAM)
    if refused:
        raise ToolError(refused)
    ahead = CALL.mcp
    if not ahead or ahead[:2] != (name, entry["url"]):
        raise ToolError("The hub could not ask the server in this call. Call add_mcp_server again.")
    if ahead[2]:
        raise ToolError(ahead[2])
    saved = dict(entry, by=lifecycle.MCP_MARK)

    def change(team):
        again = manager_mcp_refusal(name, entry, team)      # the revision that the commit writes onto
        if again:
            raise Refusal(409, again)
        team["mcp"] = dict(sorted(dict(team.get("mcp") or {}, **{name: saved}).items()))
        return True
    try:
        result = save_integration(None, change, f"Manager added the MCP server {name} at "
                                                f"{lifecycle.key_site(entry['url'])}: {why}", by=agent)
    except Refusal as e:
        raise ToolError(str(e)) from None
    ref = key_named(TEAM, entry["key"])[0]
    text = (f"Saved the MCP server {name} ({entry['title']}) at {entry['url']}, with a token that the vault mints with "
            f"{entry['key']} (revision {result['revision'][:12]}). No agent has it yet: give it with grant_access, "
            f"tool:{name} at use and its key secret:{ref} at use, both from the pool; an agent whose Shell box is off "
            f"gets its token only in a task of a duty that names {name}. Each task session's start checks again that "
            f"its address is at the site of {entry['key']}. The owner sees it in the list of MCP servers in Settings › "
            f"Apps and removes it there; you remove it with add_mcp_server and remove true.")
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


def manager_mcp_remove(agent, name, why, command):
    """The fleet manager's removal of one server that it saved (add_mcp_server with remove): the entry goes, and so
    does each agent's hold of it, in one commit. A server without the manager's mark is the owner's, and it stays."""
    def change(team):
        servers = dict(team.get("mcp") or {})
        entry = servers.get(name)
        if not isinstance(entry, dict):
            raise Refusal(404, f"The fleet has no MCP server {name}.")
        if entry.get("by") != lifecycle.MCP_MARK:
            raise Refusal(409, f"The MCP server {name} is the owner's: only the owner changes or removes it, in the "
                               f"app.")
        del servers[name]
        for held in team["agents"].values():        # a removed server reaches no session any more
            tools = [x for x in held.get("tools") or [] if x != name]
            if tools != list(held.get("tools") or []):
                if tools:
                    held["tools"] = tools
                else:
                    held.pop("tools", None)
        if servers:
            team["mcp"] = dict(sorted(servers.items()))
        else:
            team.pop("mcp", None)
        return True
    try:
        result = save_integration(None, change, f"Manager removed the MCP server {name}: {why}", by=agent)
    except Refusal as e:
        raise ToolError(str(e)) from None
    text = (f"Removed the MCP server {name} (revision {result['revision'][:12]}). No agent gets it from its next task "
            f"session; a running session keeps what it started with.")
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


def t_note_secret(agent, a):
    """note_secret (owner feature secret_notes; the owner, 19 November 2026: "Agents can modify the NOTES of the
    secrets too"): the note of one secret, written or taken away, with no approval. A worker or a lead writes the note
    of a secret that it holds; the manager, of each secret of the catalog. No session that a person's words drive
    has it (tools_for), because each agent that holds the secret reads the note at its start."""
    if contact_session(agent):
        raise ToolError("You have no tool named note_secret.")
    ref = str(a.get("secret") or "").strip().lower().removeprefix("secret:")
    worker = role_of(agent) in ("worker", "lead")
    if ref not in logins() or (worker and ref not in {r.lower() for r in granted_logins(agent)}):
        raise ToolError("secret is the reference (bws://...) of a secret " +
                        ("that a grant or your profile gives you." if worker else
                         "of the catalog: see_capacity names each one that an agent holds."))
    # Only "" takes a note away: a call that leaves note out, or gives null or blanks, changes nothing.
    if not isinstance(a.get("note"), str) or (a["note"] and not a["note"].strip()):
        raise ToolError('note is the note\'s words, or "" to take the note away.')
    try:
        note = note_text(a["note"])
    except ValueError as e:
        raise ToolError(str(e)) from None
    if a["note"] and not note:
        raise ToolError("note has no words that the hub keeps: write it in plain letters.")
    guard(agent, note)
    command, stored = agent_write(agent, "note_secret", a, {"secret": ref, "note": note})
    if stored:
        return stored["text"]
    # Each call commits team.json, in the turn of the hub's writes, and each new note changes the start of every agent
    # that holds the secret: a task of a worker or a lead writes a few (SECRET_NOTES_PER_TASK), as it asks the owner
    # for a few secrets (SECRET_ASKS_PER_TASK). The manager's own writes of team.json have no such count.
    # The count is the calling task's own: each kept call names its task in its receipt.
    spot = str((getattr(CALL, "context", None) or ("", ""))[1])
    tid = int(spot[2:]) if worker and re.fullmatch(r"T-[0-9]+", spot) else None
    if tid is not None and q1("SELECT COUNT(*) n FROM tool_commands WHERE agent=? AND tool='note_secret' AND "
                              "json_extract(receipt, '$.task')=?", (agent, tid))["n"] >= SECRET_NOTES_PER_TASK:
        raise ToolError(f"This task wrote {SECRET_NOTES_PER_TASK} notes already: say in your result which note is "
                        f"still to write.")
    try:
        name, changed, commit = save_secret_note(ref, note, agent)
    except Refusal as e:
        raise ToolError(str(e)) from None
    if not changed:
        text = f"The note of {name} was that already. Nothing changed."
    elif note:
        text = (f'The note of {name} is now "{note}" (revision {commit[:12]}). An agent that holds {name} by a grant '
                f"reads it at the start of its next session, and the owner reads it in Founderizer.")
    else:
        text = f"{name} has no note now (revision {commit[:12]})."
    with transaction():
        keep_command(command, dict({"text": text}, **({"task": tid} if tid is not None else {})), now())
    return text


# A change of the door (the manager's door_hold, door_fleet and door_gitops, and a key of the door from a key card)
# reaches the door at the owner's Mac's next door round: the round writes it into the door's access file
# (DoorSync.swift `tick`: at most every 300 s, then the round's own SSH steps), and the door acts as before until then.
# Until 19 November 2026 these answers said that the change worked now ("gets ... through the door", "it now uses it
# for", "within a few minutes", "This Mac's app writes the door's file", which the manager, on a server, cannot read as
# the owner's Mac), and on 18 November the manager read the door's refusal of a new grant before that round as a defect
# of Founderizer (door_round_errors). The words say when the Mac's last round started, so a reader sees a Mac that is
# off. The agent that meets such a refusal often never reads the answer, so the manager says it in the task. Known and
# written: a replay of the same request_id gives back the stored answer, with the time of its first call.
# A new or a tighter hold waits for no such round (door_hold_tail): the door reads the hub's holds itself about each
# minute (door.py peer_sweep, GET /door/peer-policy), and a hold that it reads only narrows what its access file gives
# (door.peer_access). A hold that ends or loosens opens calls, which wait for the round that writes that file.
DOOR_EARLY_REFUSAL = "A call that the door refuses before then is no defect."
DOOR_EARLY_TASK = "Say so in a task that you give for it before then."


def door_round_due(after=""):
    """When the door gets a change that the owner's Mac writes into its access file, in words (door_round_seen)."""
    return (f"the owner's Mac's next door round{after}, usually within 10 minutes while the Mac's app runs "
            f"({door_round_seen()})")


def door_round_tail(invites, tell=False):
    """The last sentences of an answer about a change of the door's file. They are true also when the change was so
    already: an earlier call made it, and the round after it may have passed. invites: the change gives an agent calls
    that the door refuses until then. tell: the reader gives that work to another agent, which never reads this."""
    return (f" The door acts on this from {door_round_due(' after the change')}; until then it acts as before." +
            (f" {DOOR_EARLY_REFUSAL}" if invites else "") + (f" {DOOR_EARLY_TASK}" if invites and tell else ""))


def door_hold_tail():
    """The last sentences of door_hold's answer for a hold that opens no calls: the door's own read of the holds brings
    it, about each minute, and no round of the owner's Mac (door.py peer_sweep). True also when the hold was so
    already."""
    return (" The door reads the holds from the hub about every minute and acts on this from its next read, with no "
            "door round of the owner's Mac; until then it acts as before.")


# The answer of a change is read once, but a question about the server comes later, and access_route answers it from
# team.json, which has the change at once: so the hub keeps the time of each change that moves or opens calls (a
# door_fleet, a door_hold that opens calls) until the door's file holds it (door_rounded: the Mac's word that its file
# holds a later view, as door_grants has for a grant), and access_route and grant_check say the round in that window
# only. A sweep drops what a round gave the door, so a hub that starts again (and knows no word from before) reads
# nothing old as new.
DOOR_CHANGES = "door_changes"   # kv: {"fleet" | "hold:<host>": {"at": time, "parts": True when a parts hold ended}}


def door_changes():
    """The record DOOR_CHANGES, and {} for a value that is no such record. A read that commits nothing, so access_route
    may run it inside a transaction."""
    row = read_row("SELECT v FROM kv WHERE k=?", (DOOR_CHANGES,))
    try:
        kept = json.loads(row["v"] if row else "{}")
    except ValueError:
        return {}
    return {k: v for k, v in kept.items() if isinstance(v, dict) and isinstance(v.get("at"), (int, float)) and
            not isinstance(v["at"], bool)} if isinstance(kept, dict) else {}


def door_change_keep(key, entry):
    """t_door_hold, t_door_fleet: `entry` and the time now under `key`, or None: the key goes."""
    with LOCK:              # one read and one write: two changes at once keep both
        kept = door_changes()
        if entry is None:
            if key not in kept:
                return
            kept.pop(key)
        else:
            kept[key] = dict(entry, at=now())
        kv_set(DOOR_CHANGES, json.dumps(kept, sort_keys=True) if kept else None)


def door_change_pending(key):
    """The record of a change that the door may not hold yet, or None."""
    entry = door_changes().get(key)
    return entry if entry and not door_rounded(entry["at"]) else None


def door_changes_sweep(_t0):
    """tick: a change that the owner's Mac's door rounds gave the door leaves the record."""
    kept = door_changes()
    left = {k: v for k, v in kept.items() if not door_rounded(v["at"])}
    if left != kept:
        kv_set(DOOR_CHANGES, json.dumps(left, sort_keys=True) if left else None)


def door_hold_change_words(host):
    """access_route: the words for a server whose hold opened calls a short time ago, or "" (also while a parts hold
    stands now: its own words say that no agent gets the server)."""
    entry = door_change_pending(f"hold:{host}")
    if not entry or door_hold_of(host) == "parts":
        return ""
    ago, due = span(now() - entry["at"]), door_round_due(" after that")
    return ((f"The hold of {host} changed from parts {ago} ago: if its door parts are in place, the door gets the new "
             f"hold at {due}, and the hub records its holder then; if they are not, the app puts them there first, "
             f"one step a round, and past the first server only after door_rollout." if entry.get("parts") else
             f"The hold of {host} changed {ago} ago: the door gets the new hold at {due}.") +
            f" Until then it acts on the old hold, also for a session that starts again before then. "
            f"{DOOR_EARLY_REFUSAL}")


def door_fleet_change_words():
    """access_route and grant_check, for the manager: the words for a door_fleet a short time ago, or "". The holder
    that the manager gives the work to meets the refusal, and never reads these words."""
    entry = door_change_pending("fleet")
    return (f" Who holds the fleet's own servers changed with door_fleet {span(now() - entry['at'])} ago: the door "
            f"gets that at {door_round_due(' after that')}, and the hub records the holder then. "
            f"{DOOR_EARLY_REFUSAL} {DOOR_EARLY_TASK}") if entry else ""


# access_route, for a holder that a hold kept from its own calls: ops sends no credential, and the door knows an agent
# by its address, so no restart is needed, and a restart before that round meets the old hold too
DOOR_HOLD_ANSWER = ("So answer the question with that: once the door has it, the next call of the session that runs "
                    "now works, with no restart, because the door knows an agent by its address.")


def t_door_hold(agent, a):
    """door_hold (the manager, new-projects plan N8 (b)): team.json door.holds[host]. parts: the app puts no door parts
    on the server, and nobody gets it through the door. rule-only: it gets its parts and its Operator, and the door's
    file holds it as rule-only, so only rule calls run there, none of an agent's own calls. none ends the hold. The
    coordinator's word of 6 November 2026: one server waits for plan 2.23, and five servers stay rule-only for 2.14 to
    2.17. judged is the old name of rule-only (DOOR_HOLD_NAMES)."""
    host = str(a.get("host") or "").strip().lower()
    hold = DOOR_HOLD_NAMES.get(a.get("hold"), a.get("hold"))
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", host):
        raise ToolError("host is the server's name, as Tailscale gives it, for example app-1.")
    if hold not in DOOR_HOLDS + ("none",):
        raise ToolError("hold is parts (no door parts and no grant), rule-only (its parts, and only rule calls there) "
                        "or none (the hold ends).")
    why = str(a.get("why") or "").strip()
    if not why or len(why) > GRANT_WHY_MAX:
        raise ToolError(f"why is the plan step or the reason, in 1 to {GRANT_WHY_MAX} characters: the record keeps it.")
    guard(agent, why)
    command, stored = agent_write(agent, "door_hold", a, {"host": host, "hold": hold, "why": why})
    if stored:
        return stored["text"]
    if not isinstance(TEAM.get("door"), dict) or not TEAM["door"].get("address"):
        raise ToolError("This fleet has no door, so there is nothing to hold.")
    was = {}            # the hold before this one, as change() read it: "parts", "rule-only" or None

    def change(team):
        door = team.get("door") or {}
        holds = dict(door.get("holds") or {})
        was["hold"] = DOOR_HOLD_NAMES.get(holds.get(host), holds.get(host))
        if was["hold"] == (None if hold == "none" else hold):
            return False
        if hold == "none":
            holds.pop(host, None)
        else:
            holds[host] = DOOR_HOLD_STORED.get(hold, hold)
        if holds:
            door["holds"] = dict(sorted(holds.items()))
        else:
            door.pop("holds", None)
        return True
    try:
        result = save_integration(None, change, f"the door holds {host}: {hold} ({why})", by=agent)
    except Refusal as e:
        raise ToolError(f"The hub refused it: {e}") from None
    # A server that a parts hold kept may have no door parts: the app puts them there first, one step a round
    # (DoorHosts.next: the install, then the door's check, in order, and past the first server only after door_rollout),
    # and the door's file takes it only after that check. A wider hold gives calls that the door refuses until then.
    opens = {"parts": 0, "rule-only": 1, "none": 2}
    wider = opens[hold] > opens.get(was.get("hold") or "none", 2)
    # a parts hold that ended, also when another change came before a round gave the door the first one
    from_parts = was.get("hold") == "parts" or bool((door_change_pending(f"hold:{host}") or {}).get("parts"))
    parts = (f" If its door parts are in place, the door takes {host} at {door_round_due(' after the change')}. If they "
             f"are not, the app puts them there first, one step a round (their install, then the door's own check), "
             f"and past the first server only after door_rollout. {DOOR_EARLY_REFUSAL} {DOOR_EARLY_TASK}")
    text = {"parts": f"{host} gets no door parts, and nobody gets it through the door, until you end the hold.",
            "rule-only": f"{host} gets its parts and its Operator, and only rule calls run there through the door "
                         f"until you end the hold.",
            "none": f"{host} has no hold."}[hold] + ("" if result["changed"] else " It was so already.") + \
        (parts if from_parts and wider else door_round_tail(invites=wider, tell=True) if
         hold == "none" or hold == "rule-only" and from_parts else door_hold_tail())
    if result["changed"]:       # a later question about the server, until the door has it (door_hold_change_words)
        door_change_keep(f"hold:{host}", ({"parts": True} if from_parts else {}) if wider else None)
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


def t_door_fleet(agent, a):
    """door_fleet (the manager; the owner, 17 November 2026, after three of the fleet's own servers ran out of memory
    and each time a card asked him for a root command: "someone should probably have root, I dont want to be doing
    devops work on the fleet!"): team.json door.fleet, the agent that holds the fleet's own servers through the door,
    each server that runs agents and the hub's server. With none named, the owner's app gives them to the one DevOps
    agent of the fleet, or to the manager where the fleet has none (fleet_view). The app takes the agent only when
    its own server says that it runs alone there, because the door knows a caller by its address, and never one on
    the hub's server (fleet_holder_refusal). Such a server is rule-only: fixed root forms and the form health, and
    never a command, a file or a script of the agent's own."""
    name = str(a.get("agent") or "").strip()
    why = str(a.get("why") or "").strip()
    if not name:
        raise ToolError("agent is the agent that looks after the fleet's own servers, by its role or its name, or "
                        "none to name nobody.")
    if not why or len(why) > GRANT_WHY_MAX:
        raise ToolError(f"why is what made you decide, in 1 to {GRANT_WHY_MAX} characters: the record keeps it.")
    holder = None if name.lower() == "none" else name
    if holder is not None:
        entry = agents().get(holder)
        if entry is None:
            raise ToolError(f"{name}: no agent of this fleet has that name or that role.")
        refused = fleet_holder_refusal(TEAM, holder)
        if refused:
            raise ToolError(refused)
        if is_reviewer(holder):
            # gate step 7, Release's addition (b): the fleet's own servers are access that an agent gives (reader D,
            # 5 December 2026); fleet_view and the owner's app read no such check, so it stands here
            raise ToolError(f"{holder} reviews the work of the team, so it takes no access that an agent gives it: "
                            f"only the owner grants it one.")
    guard(agent, why)
    command, stored = agent_write(agent, "door_fleet", a, {"agent": holder, "why": why})
    if stored:
        return stored["text"]
    if not isinstance(TEAM.get("door"), dict) or not TEAM["door"].get("address"):
        raise ToolError("This fleet has no door, so no agent reaches a server through it.")

    def name_holder(team):
        door = team.get("door") or {}
        if door.get("fleet") == holder:
            return False
        if holder is None:
            door.pop("fleet", None)
        else:
            door["fleet"] = holder
        return True
    try:
        result = save_integration(None, name_holder, f"the fleet's own servers through the door: "
                                                     f"{holder or 'nobody named'} ({why})", by=agent)
    except Refusal as e:
        raise ToolError(f"The hub refused it: {e}") from None
    text = (f"{shown_role(holder)} holds the fleet's own servers through the door once the owner's app has put the "
            f"door's parts on them: fixed root forms and `ops <server> health`, and no command, file or script of its "
            f"own there. Give it the work on such a server with create_task." if holder else
            "No agent is named for the fleet's own servers now: the owner's app gives them to the one DevOps agent of "
            "the fleet, or, where the fleet has none, to you when you run alone on a server that is not the hub's.") + \
        ("" if result["changed"] else " It was so already.") + door_round_tail(invites=True, tell=True)
    if result["changed"]:       # a later question about such a server, until the door has it (door_fleet_change_words)
        door_change_keep("fleet", {})
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


# billing_status: the status of one account of an app, which the door asks the app's host for (door.py, POST
# /billing/status; door_targets.decide_billing_by_hub). The route of an agent with no address of its own on the private
# network: the door knows every other caller by its address, and this one by the hub's word, which authenticated the
# agent in its own session. So the hub's word is the session's own agent and the session's own task and nothing that
# the caller wrote (the owner, T-13691: the authenticated caller, the exact project, the destination host, and no
# borrowed identity): the tool has no field for an agent, a task, a host, a target or an action. The door decides
# everything else from the owner's entry of that project (calls.billing-ops): its host, its callers, its environment.
BILLING_STATUS_KEYS = ("project", "environment", "account")
BILLING_STATUS_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")    # a name's shape only: the door checks each one
BILLING_STATUS_WHY = 300        # characters of the door's reason that a refusal gives


def t_billing_status(agent, a):
    """billing_status: one status read of one account, asked of the door for the agent of this task session. Never
    under LOCK (door_call). No session that a person's words drive has it (tools_for): its caller would be the agent,
    and its words another's."""
    task = context_task(getattr(CALL, "context", None))
    if task is None or contact_session(agent):
        raise ToolError("You have no tool named billing_status.")
    values = [a.get(key) for key in BILLING_STATUS_KEYS]
    if any(not isinstance(v, str) or not BILLING_STATUS_VALUE.fullmatch(v) for v in values):
        raise ToolError("project, environment and account are each one name of letters, digits, - and _, as the app "
                        "uses it: the project and its environment as the door's file names them, and the app's own "
                        "reference of the account, never an address or a provider's id.")
    conf = door_conf()
    if conf is None:
        raise ToolError("This fleet has no door, so nothing was asked: a billing status is read through the door.")
    status, answer = door_call(conf, "POST", "/billing/status", conf["token"], {
        "agent": agent,
        "args": ["status", json.dumps(dict(zip(BILLING_STATUS_KEYS, values)), separators=(",", ":"))],
        "task": tref(task)})
    answer = answer if isinstance(answer, dict) else {}
    if status == 200 and answer.get("ok") is True and isinstance(answer.get("out"), str):
        return answer["out"]
    why = next((w for w in (answer.get("why"), answer.get("error")) if isinstance(w, str) and w), None)
    if status is None:
        raise ToolError("Nothing was read: the door does not answer. Try once more later, and tell your requester if "
                        "it stays so.")
    if why is None:
        raise ToolError("Nothing was read: the door gave no answer that the hub can read. Tell your requester.")
    why = why[:BILLING_STATUS_WHY]
    if status == 403:
        raise ToolError(f"The door refused: {why}. The owner names each project's status callers in the door's file: "
                        f"ask your requester, and look for no other way.")
    raise ToolError(f"The call failed: {why}.")


def t_door_gitops(agent, a):
    """door_gitops (the manager, DevOps plan X3): team.json door.gitops[repo] = {sync, agents}. The app writes each of
    these Operators' GitOps target in the door's file, {kind: gitops, sync}: the door reads the repository at HEAD
    through its filter, lists and searches the files that such a read gives, commits the listed forms, rolls back,
    syncs an app through the caller workflow `sync`, and cordons and uncordons a node through the workflow files of
    door_targets.NODE_WORKFLOWS, all with its own App. No GitHub grant comes with it, so no token of the
    agent reads the repository and its committed secrets. agents [] ends it."""
    import door_targets
    repo = str(a.get("repo") or "").strip()
    sync = str(a.get("sync") or "").strip()
    names = a.get("agents")
    if not door_targets.REPO.fullmatch(repo):
        raise ToolError("repo is the GitOps repository as owner/name, for example acme/gitops.")
    if not door_targets.WORKFLOW_FILE.fullmatch(sync):
        raise ToolError("sync is the file name of the repository's caller workflow in .github/workflows, for example "
                        "argocd-sync.yml: the door dispatches it with one input, app.")
    if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names) or \
            len(set(names)) != len(names):
        raise ToolError("agents lists the Operators that get this repository through the door, each once; [] ends it.")
    unknown = [n for n in names if n not in agents()]
    if unknown:
        raise ToolError(f"{', '.join(unknown)}: no agent of this fleet has that name.")
    marked = [n for n in names if is_reviewer(n)]
    if marked:          # gate step 7, Release's addition (b): a repository through the door is access (reader D)
        raise ToolError(f"{marked[0]} reviews the work of the team, so it takes no access that an agent gives it: "
                        f"only the owner grants it one." if len(marked) == 1 else
                        f"{', '.join(marked)} review the work of the team, so they take no access that an agent "
                        f"gives them: only the owner grants it.")
    apart = [n for n in names if n not in door_holders()]
    if apart:           # the door's file names an agent with a target only with its business (door_holders)
        raise ToolError(f"{', '.join(apart)} hold{'s' if len(apart) == 1 else ''} no server through the door, so the "
                        f"door does not know {'it' if len(apart) == 1 else 'them'}: a GitOps target is for an agent "
                        f"that holds the servers of its business.")
    why = str(a.get("why") or "").strip()
    if not why or len(why) > GRANT_WHY_MAX:
        raise ToolError(f"why is the plan step or the reason, in 1 to {GRANT_WHY_MAX} characters: the record keeps it.")
    guard(agent, why)
    command, stored = agent_write(agent, "door_gitops", a, {"repo": repo, "sync": sync, "agents": names, "why": why})
    if stored:
        return stored["text"]
    if not isinstance(TEAM.get("door"), dict) or not TEAM["door"].get("address"):
        raise ToolError("This fleet has no door, so there is no GitOps target to give.")

    def change(team):
        door = team.get("door") or {}
        old = dict(door.get("gitops") or {})
        new = {k: v for k, v in old.items() if k.lower() != repo.lower()}
        if names:
            new[repo] = {"sync": sync, "agents": sorted(names)}
        if new == old:
            return False
        if new:
            door["gitops"] = dict(sorted(new.items()))
        else:
            door.pop("gitops", None)
        return True
    who = ", ".join(sorted(names))
    try:
        result = save_integration(None, change, f"the door's GitOps target {repo}: {who or 'nobody'} ({why})", by=agent)
    except Refusal as e:
        raise ToolError(f"The hub refused it: {e}") from None
    text = (f"{who} {'gets' if len(names) == 1 else 'get'} {repo} through the door: reads through its filter, listings "
            f"and searches of what such a read gives, commits of the listed forms, rollbacks, syncs through {sync}, "
            f"and cordons and uncordons of a node through {', '.join(door_targets.NODE_WORKFLOWS.values())}."
            if names else
            f"Nobody gets {repo} through the door.") + ("" if result["changed"] else " It was so already.") + \
        door_round_tail(invites=bool(names), tell=True)
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


def secret_site_host(site):
    """The host of a request's address, for its title: "dashboard.stripe.com" of "https://dashboard.stripe.com/login".
    It keeps the subdomain, because that is the page the owner will recognise."""
    return urllib.parse.urlsplit(site).hostname or site


def secret_asked(spec):
    """A request's secret in a sentence: "the API key STRIPE_SECRET_KEY", "a new value of the API key
    STRIPE_SECRET_KEY" (a key of the fleet whose value no longer works, failed), "a login for stripe.com"."""
    if spec.get("kind") == "api_key":
        return f"{'a new value of ' if spec.get('failed') else ''}the API key {spec.get('env')}"
    return f"a login for {secret_site_host(spec['site'])}" if spec.get("site") else "a login"


def secret_reply(agent, reply):
    """The owner message that a worker's or a lead's secret request answers: his newest message to it that its chat
    read (a ui_requests row of kind message). An agent's message has no such row and cannot be cited, so his own
    messages limit the requests and the rings: one message of his answers at most SECRET_ASKS_PER_MESSAGE."""
    try:
        reply = str(uuid.UUID(str(reply or "")))
    except ValueError:
        raise ToolError("in_reply_to is the request_id of the owner's message that you answer: ask them for a secret "
                        "only in reply to what they wrote.") from None
    newest = q1("SELECT u.request_id, u.created, u.origin FROM ui_requests u JOIN events e ON e.id=u.event_id "
                "WHERE u.recipient=? AND u.kind='message' AND u.need_id IS NULL AND e.read_at IS NOT NULL "
                "ORDER BY e.id DESC LIMIT 1", (agent,))
    if not newest or newest["request_id"] != reply:
        raise ToolError("in_reply_to must name the owner's newest message to you: call read_messages first, then "
                        "reply to their newest message.")
    return newest


def secret_same(spec, kind, env, site, account="", failed=""):
    """True when a request's spec asks for the same thing: an API key by its variable; a login by its host (login_host),
    its account and the login whose password no longer works (failed). A request that names an account is only the
    one of that account, and one that names none is each one of its host; a request for a new password is only the one
    for that login, and a plain request is also one for a new password of its account, which brings it a login too."""
    if spec.get("kind") != kind:
        return False
    if kind == "api_key":
        return spec.get("env") == env
    if login_host(secret_site_host(spec.get("site") or "")) != login_host(secret_site_host(site)) or \
            (failed and str(spec.get("failed") or "") != failed):
        return False
    mine = str(account or "").casefold()
    return not mine or mine == str(spec.get("account") or "").casefold()


# A login that the fleet holds is asked for nobody (the owner, 17 November 2026: "we already have secrets and
# logincredentials for websites, so the agent should be able to use these I already provided!"). request_secret looked
# only at the asker's own logins; now it reads the whole catalog, by the site and the account, as it reads an API key
# by its variable name. One site can have several accounts, so a request names the account that it means (account).
# The owner's card shows no failed login (SECRET_HUB_ONLY): its why names it. Since owner API 1.249 the card gets the
# account, as the start of its User name field (the owner, 19 November 2026, of a site with several accounts: one card
# for each account); its why names it too, as before.
SECRET_ACCOUNT_MAX = 100        # characters of an account's user name or email at its site, which why also holds
# the hub's own fields of a request, which need_view leaves out (the last four: of a key for a cluster's store)
SECRET_HUB_ONLY = ("failed", "store_asked", "store_project", "writes", "public_key")
LOGIN_ACCOUNT = ("For a login: the user name or email at the site, which why names too. One that the fleet holds "
                 "for it (or for any account, when you name none) is refused while an agent can give it: name the "
                 "account when the work needs another one")
# Since owner API 1.295 failed also names an API key or a door key that the fleet holds and whose value no longer
# works (the owner's "Yes, both" of 21 November 2026, ~/dev/founderizer-plans/key-replace-design-2026-11-21.md, piece
# H1): the owner types the new value into the same secure form, and it goes in the place of the old one under the same
# reference, so the agents stop sending him into the vault with steps (key_failed). The card gets that reference as
# secret.replaces (need_view); failed stays the hub's own.
SECRET_FAILED = ("The reference (bws://...) of a key or a login of the fleet whose value no longer works: the owner "
                 "types a new one. A key keeps its name and holders (leave env, door and give_to out); details say "
                 "only how to make it. The old login is named no more")
# request_secret's store, a worker's field alone (store_request_ahead)
STORE_FIELD_WORDS = ("Only for a key that goes into a cluster's store of your GitOps repository: {repo, path (the "
                     "store's manifest), store_kind, store, namespace, name (the hub adds 6 characters)}. makes: "
                     "\"rsa-2048\": the owner's Mac makes the key pair and you get the public half. writer: true in "
                     "place of name: the store's writer key, asked for first")
# request_secret's own sentence for a key whose value no longer works, the manager's and the worker's
SECRET_RENEW = "For a wrong or expired key, use failed, never steps that send the owner into the vault."
SECRET_FAILED_OWN = SECRET_FAILED.replace(
    "of the fleet", "that you hold, or of a door key that the door uses for you,").replace("env, door and give_to",
                                                                                         "env and door")
# request_secret's refusal of an API key's variable name names the one rule that the name breaks (the owner's feedback
# of 22 November 2026, F18). The words before named only the form, so an agent read the refusal of
# TAILSCALE_RUNNER_AUTHKEY, a name with no ending of a key's name, as a fault of the tool, and the manager, which got
# the same words, took the key's site, note and steps out of its request together with the name: its card came to the
# owner with no steps. The endings stay out of the tool's own text, which each session loads (test_context_size).
SECRET_ENV_ENDINGS = ", ".join(KEY_SUFFIXES[:-1]) + " or " + KEY_SUFFIXES[-1]
SECRET_ENV_ONLY = "Change only env: this refusal is not about the other fields."
# An API key's steps (F18): each key is one that the owner makes or finds outside the app, a door key and a new value
# too, and card 297 asked for one with no word of how, so the owner did not know what to do with it. A login needs no
# steps: the owner types a password that they hold. An agent that cannot find the page, such as a chat with no web
# tool, would else make an address up, and the owner would open it for a key.
SECRET_NEEDS_STEPS = ("An API key needs details: how the owner makes or finds it, as numbered steps, with its page as "
                      "its full address with https:// and what to click there by the words on the buttons. The owner "
                      "cannot answer a key card without them. If you cannot find the page, give no address.")


def secret_env_refusal(env):
    """The words of request_secret's refusal of env, a name that env_name does not take: the rule of key_env that it
    breaks, the form, a reserved name or the ending, with an example name that keeps the rules. The answer and the line
    of the log are these words, so they hold env only when it has the form of a variable name and a "_", as a key's
    name has, or is a reserved name by its exact text (PATH). Other text can be a value that came in env by mistake,
    also one of capitals and digits only (a TOTP seed, a token): the words hold no part of it."""
    if not env:
        return (f"An API key needs env: the variable name an agent reads it by. It has A-Z, 0-9 and _, starting with "
                f"a letter, at most 60 characters, and it ends in {SECRET_ENV_ENDINGS}, for example "
                f"STRIPE_SECRET_KEY. The names a session sets itself (FLEET_*, ANTHROPIC_*, PATH and their like) are "
                f"not available.")
    if not lifecycle.KEY_ENV.fullmatch(env):
        return (f"env is not a variable name: it has A-Z, 0-9 and _, starting with a letter, at most 60 characters, "
                f"and it ends in {SECRET_ENV_ENDINGS}, for example STRIPE_SECRET_KEY. {SECRET_ENV_ONLY}")
    ends = env.endswith(KEY_SUFFIXES)
    # a reserved name with no "_" is one of the list's own words: each pattern of ENV_RESERVED that takes more has a "_"
    if ENV_RESERVED.fullmatch(env):
        return (f"{env} is a name that a session sets itself (FLEET_*, ANTHROPIC_*, PATH and their like): give env "
                f"another name" + ("" if ends else f" that ends in {SECRET_ENV_ENDINGS}") +
                f", for example STRIPE_SECRET_KEY. {SECRET_ENV_ONLY}")
    if not ends:
        said, example = "env", "STRIPE_SECRET_KEY"
        if "_" in env:
            # the name with its ending as a key's name has it: X_AUTHKEY gives X_AUTH_KEY, else the name and _KEY
            named = [env[:-len(e) + 1] + e for e in KEY_SUFFIXES if env.endswith(e[1:])] + [env + "_KEY"]
            said = env
            example = next((n for n in named if key_env(n)), "STRIPE_SECRET_KEY")
        return (f"{said} does not end as an API key's name does: give env a name that ends in {SECRET_ENV_ENDINGS}, "
                f"for example {example}. {SECRET_ENV_ONLY}")
    return secret_env_refusal("")


def login_host(text):
    """A host as a login's title and a request's site name it, for one comparison: lower case, and without one "www."
    in front, which one sign-in page of a site has and another leaves out."""
    host = str(text or "").strip().lower()
    return host[4:] if host.startswith("www.") else host


def retired_logins():
    """{login: the newest login that replaced it}: each one whose password no longer works, as a request named it
    (failed), that the owner answered with another login (saved), followed to the last one when that was replaced
    too. The form adds a second login of the same title and cannot replace one (SecretNameHeld.second in the app), so
    the hub names the old one no more, and the owner's answer with it is refused. It commits nothing."""
    rows = read_rows("SELECT secret FROM needs WHERE kind='secret' AND json_extract(secret, '$.failed') IS NOT NULL "
                     "AND json_extract(secret, '$.saved') IS NOT NULL ORDER BY id")
    specs = [json.loads(r["secret"]) for r in rows]
    retired = {s["failed"]: s["saved"] for s in specs if isinstance(s, dict) and s.get("saved") != s.get("failed")}
    for old in list(retired):
        seen = {old}
        while retired[old] in retired and retired[old] not in seen:        # replaced again since
            seen.add(retired[old])
            retired[old] = retired[retired[old]]
    return retired


def catalog_logins(site, account=""):
    """The catalog's logins for the host of `site`, as (reference, user name) sorted by reference: each one whose title
    is "host · user name" (the app's title of a login, ui_secret_add) or the host alone (user name ""), but one that
    the owner replaced (retired_logins). With `account`, only that account's, in any case. A title with no user name,
    or one that the app cut to 60 characters with "…" at its end, names no account that the hub can tell, so only a
    request that names none finds it: a request for one account always has a way to the owner, whose card offers the
    fleet's logins of that site. Not found, so the owner is asked as before: a login whose title the owner renamed,
    and one of a host of more than 56 characters, whose title the app cuts before its " · "."""
    host, want = login_host(secret_site_host(site)), str(account or "").strip().casefold()
    found, retired = [], retired_logins()
    for ref, entry in sorted(logins().items()):
        head, _, user = str(entry.get("title") or "").partition(" · ")
        if entry.get("kind", "login") == "api_key" or login_host(head) != host or ref in retired:
            continue
        user = user.strip()
        if want and (not user or user.endswith("…") or user.casefold() != want):
            continue
        found.append((ref, user))
    return found


def login_signs_in(name):
    """True for an agent that can sign in with a login: a browser or a screen, and credential access (t_sign_in)."""
    entry = agents().get(name) or {}
    return bool({"browser", "screen"} & set(entry.get("can") or [])) and entry.get("vault") != "none"


def login_holders(refs):
    """{reference: [agent]}: the active workers and leads that can sign in (login_signs_in) and hold each of these
    logins, by a grant (card_holders) or by the owner's profile section "Logins it may use", which its vault signs in
    with too (granted_logins). A profile is read only for a login that no grant gives, and each one once:
    request_secret runs under the hub's lock (KIT_TOOLS)."""
    out = {ref: sorted(h["agent"] for h in card_holders("secret", ref) if login_signs_in(h["agent"])) for ref in refs}
    bare = [ref for ref in refs if not out[ref]]
    names = [n for n in sorted(agents()) if bare and agent_active(n) and role_of(n) in ("worker", "lead") and
             login_signs_in(n)]
    profiles = {n: profile_logins(n) for n in names}
    for ref in bare:
        out[ref] = [n for n in names if ref.lower() in profiles[n]]
    return out


def secret_route(ref, holders):
    """How the manager gives a secret of the catalog to the agent that needs it, in words: grant_access from the
    grantable pool, or the agent that holds it does that part of the work, or the owner gives it on the Secrets page."""
    rid = f"secret:{ref}"
    top = resource_top(rid)
    if top:
        return (f'grant_access(agent=..., resource="{rid}", level="use") gives it to an agent ("read" where the work '
                f'reads the value, up to {top})')
    if holders:
        return (f"it is not in the grantable pool, and {', '.join(holders)} {'holds' if len(holders) == 1 else 'hold'} "
                f"it: give that part of the work to {holders[0]} with create_task")
    return (f"it is not in the grantable pool, so the owner gives it to an agent on the Secrets page: raise_needs_you, "
            f"naming {ref} and the agent")


def login_known(agent, site, account, worker, chat, tid):
    """Why request_secret asks the owner for no login of this site, or None: the catalog holds one (catalog_logins) for
    the account that the request names, or for any account when it names none, and an agent can give it. The asker
    that holds it signs in with it; another worker or lead asks its line; the manager gives it from the grantable
    pool, or the agent that holds it and can sign in does that part of the work. The owner is asked only for what no
    agent holds (the owner, 29 October 2026): a login that only the owner can give goes to the owner's card, which
    offers it with nothing to type, and so does one that the owner asked this agent itself to use, in its chat, when
    the grantable pool does not have it. A worker reads no user name of a login that it does not hold, which can be
    another business's."""
    found = catalog_logins(site, account)
    if not found:
        return None
    host = secret_site_host(site)
    other = "" if account else (f" If the work needs another account at {host}, ask again with account: its user name "
                                f"or email there, which why names too.")

    def fails(ref):
        return f' If its password no longer works, ask again with failed="{ref}": the owner types the new one.'
    if worker:
        mine = {ref.lower() for ref in granted_logins(agent)}      # a profile's references are in lower case
        own = next((ref for ref, _ in found if ref.lower() in mine), None)
        if own:
            return (f"You hold a login for {host} already, as {own}: "
                    + ("open the work that needs it with start_task." if chat else "sign in with it.") + fails(own)
                    + other)
    pool = {ref: resource_top(f"secret:{ref}") for ref, _ in found}
    holders = {} if chat else login_holders([ref for ref, _ in found if not pool[ref]])
    given = [(ref, user) for ref, user in found if pool[ref] or holders.get(ref)][:3]
    if not given:
        return None
    one = given[0][0] if len(given) == 1 else None
    if worker:
        if one:
            return (f"The fleet already holds a login for {host}, as {one}, so there is nothing to type: " +
                    (f'ask your requester for it with ask_my_requester and needs_access="secret:{one}".' if tid else
                     f"ask the manager for it with message_agent, naming secret:{one}.") + other)
        return (f"The fleet already holds several logins for {host}" + (f" as {account}" if account else "") +
                ", so there is nothing to type: " +
                ("" if account else "ask again with account, the user name or email of the one that the work needs, "
                                    "or ") +
                ("ask your requester which one with ask_my_requester." if tid else
                 "ask the manager which one with message_agent."))
    # each one with its note, which says which account it is where its user name does not (note_words)
    held = (f"a login for {host}" + (f" as {given[0][1]}" if given[0][1] else "") + f", as {one}" if one else
            f"logins for {host}: " + ", ".join(
                r + (f" ({(u + note_words(r)).removeprefix('; ')})" if u or note_words(r) else "") for r, u in given))
    route = (secret_route(one, holders.get(one, [])) if one else "give the one that the work needs: " +
             "; ".join(f"{r}: {secret_route(r, holders.get(r, []))}" for r, _ in given))
    return (f"The fleet already holds {held}, so there is nothing to type: {route}." + fails(one or "<its reference>")
            + other)


def secret_parked(task_id, nid):
    """The task whose session just asked waits on that request (secret_wait); a task that already waits on a question
    or a prompt keeps it, and that wait's end puts this one in its place (secret_rewait)."""
    with transaction():         # a first call of a session finds its task still submitted (task_started)
        DB.execute("UPDATE tasks SET state='input-required', waiting_on=? WHERE id=? AND state IN "
                   "('submitted','working')", (f"N-{nid}", task_id))


def door_value_waits(ref):
    """What a new value of the door's key `ref` waits for before the door can fetch it, in words, or "" when the door
    takes it at its next fetch of its keys (the Door area, 21 November 2026). The central vault seals a copy for the
    door only while it answers, for a grant of the key to the door that the owner signed, and to the door's key that
    the owner pinned (door_reconcile); with no signed grant the door removes its file of the key and holds no value of
    it at all (door_sealed `keep`)."""
    if not central_ok():
        return "the central vault, which does not answer now"
    with CENTRAL_LOCK:
        status = CENTRAL["status"]
    if (ref.lower(), DOOR_PIN) not in central_signatures(status)[0]:
        return ("the owner's signature of its grant to the door in Founderizer on their Mac, and until then the door "
                "holds no value of it at all")
    if not central_pins(status).get(DOOR_PIN):
        return "the door's own key in the central vault, which Founderizer on the owner's Mac pins"
    return ""


def door_key_of(team, ref):
    """The name in the door's rules of the key `ref` (cloudflare:acme, app:shop:STRIPE_SECRET_KEY), or "" for a key
    that no door credential names. When two credentials name one key (a token that the door uses and that an app's
    setting holds too), the app's setting comes first: its app keeps the old value in its own settings file, so each
    check of a new value (key_failed, save_secret, save_secrets) must see it, whatever the order of the names."""
    credentials = (team.get("door") or {}).get("credentials") or {}
    names = [n for n, c in sorted(credentials.items()) if c.get("secret") == ref]
    return next((n for n in names if n.startswith("app:")), names[0] if names else "")


def key_failed(agent, a, worker, chat, tid):
    """The API key or the door key of the fleet whose value no longer works, which request_secret asks the owner a new
    value of (failed, owner API 1.295): (its reference as the catalog writes it, its variable name, its door name or
    ""), or a ToolError. The owner's form puts the new value under the same reference, so the same agents keep it and
    nothing of the door's rules changes: no give_to, no other name, and no site (the key keeps its stored address).
    Only an agent that holds the key asks: a worker or a lead that holds it by a grant, or that the door uses it for;
    the manager for any key of the fleet. A GitHub App's key comes from GitHub through the app, and a setting of an
    app on a host (app:<app>:<NAME>) cannot take a new value yet. While the owner's last new value of the key has not reached its user (the door has not fetched it, or
    the newest delivery to the asker's machine waits), a new ask is refused with what it waits for, so that a call
    that fails in the minutes before then rings the owner for nothing."""
    given = a.get("failed")
    ref = next((r for r, e in sorted(logins().items()) if isinstance(given, str) and e.get("kind") == "api_key" and
                r.lower() == given.strip().lower()), None)
    if not ref:
        if isinstance(given, str) and any(r.lower() == given.strip().lower() and e.get("kind") != "api_key"
                                          for r, e in logins().items()):
            raise ToolError('failed names a login of the fleet: ask again with kind "login" and its site.')
        raise ToolError("failed names no API key of the fleet: give the reference (bws://...) of the key whose value "
                        "no longer works, as the hub named it.")
    env, said = logins()[ref].get("env") or "", str(a.get("env") or "").strip()
    if said and said != env:            # no part of it in the words, nor of the door below: each can be a value
        raise ToolError(f"failed names the API key {env}: leave env out.")
    if GITHUB_APP_KEY_NAME.fullmatch(env):
        raise ToolError(f"{env} is a GitHub App's key: the owner's app makes it with GitHub, and nobody types it.")
    if a.get("give_to"):
        raise ToolError(f"A new value of {env} keeps its holders, so leave give_to out.")
    # The app's form puts a card's site into the new value as its address, and the vault sends the key to an address
    # of the new value from then on (vault.kept_address): an agent that holds the key could name its own host
    if str(a.get("site") or "").strip():
        raise ToolError(f"A new value of {env} keeps its service address, so leave site out.")
    credentials = (TEAM.get("door") or {}).get("credentials") or {}
    door = door_key_of(TEAM, ref)
    named = door_key_name(a.get("door"))
    if named and named != door:
        raise ToolError(f"failed names {'the door key ' + door if door else 'a key that the door does not use'}: leave "
                        f"door out.")
    route = "ask your requester with ask_my_requester." if tid else "ask the manager with message_agent."
    if door.startswith("app:"):
        raise ToolError(f"{door} is a setting of an app on a host, and its app keeps the value that it has in its own "
                        f"settings file: `ops <host> env-new` writes only a setting that the app does not have, so a "
                        f"new value of it cannot be given yet. " +
                        (f"Go on without it, and {route}" if worker else "Tell the owner which setting it is."))
    if worker:
        users = (credentials.get(door) or {}).get("agents") or []
        if door and agent not in users:
            raise ToolError(f"The door uses {door} for {', '.join(users) or 'no agent'}, not for you: {route}")
        if not door and not any(h["agent"] == agent for h in resource_holders("secret", ref)):
            raise ToolError(f"failed names no API key that you hold: {route}")
    if not central_replaces():
        raise ToolError("The central vault does not replace a value now, so the owner's form could not save one: ask "
                        "again when it answers.")
    if secret_value(ref) is not None:
        tell = ("ask your requester with ask_my_requester" if tid else "tell the owner in this chat" if chat else
                "tell the owner")
        if door and not q1("SELECT 1 FROM door_copies WHERE login=? AND fetched IS NOT NULL", (ref,)):
            waits = door_value_waits(ref)
            if not waits:
                raise ToolError(f"The owner replaced the value of {env} already, and the door has not taken the new "
                                f"value yet: it takes it at its next fetch of its keys, usually within a few minutes. "
                                f"Try the call again after that, and ask again only when the door refuses the new "
                                f"value too.")
            raise ToolError(f"The owner replaced the value of {env} already, and the door has not taken the new value: "
                            f"it waits for {waits}. A new value changes nothing there: {tell}.")
        machine = (agents().get(agent) or {}).get("machine")
        row = latest_deposits(ref).get(machine) if worker and not door else None
        if row is not None and deposit_view(row)["state"] == "waiting":
            raise ToolError(f"The owner replaced the value of {env} already, and the vault of your machine has not "
                            f"taken the new value yet: it takes it with its next delivery, usually within a few "
                            f"minutes. Try the call again after that, and ask again only when the new value is refused "
                            f"too.")
    if door and door_key_words(door) and not str(a.get("details") or "").strip():
        raise ToolError(f"Write in details how the owner makes the new key at its provider, as for the first ask of "
                        f"{door}: {door_key_words(door).rstrip('.')}.")
    return ref, env, door


def secret_clarified_card(agent, tid, kind, env, site):
    """The key card that the owner's Needs clarification closed, which this agent's next request of the same task
    takes the place of (the owner, 21 November 2026, of a question that he asked on a key card: "can't see the reply
    and all I get is the same card again"), or None: the agent's newest secret request of this task that his clarify
    closed, that asks for the same thing as the request (secret_same with no account and no failed: the same API key,
    or a login of the same site, of any account, because his words often say which account), that nothing took the
    place of, and that no newer card of the task was raised after his clarify. So a card that he clarifies under two
    or three open cards of the task is taken too (on 21 November 2026 the manager raised N-269 to N-271 in 7 seconds),
    and only the first new request takes it: that one is newer than his clarify. The newest such card goes first. A
    request for another thing takes none: the first build of H2 took the newest clarified card whatever the request
    asked for, so his words could stand over a request for another key (the F13 analysis, piece A2).
    A request with no task (a worker's chat, the manager's own session) takes no card, until the new model of a
    clarified key card (the owner's feedback of 22 November 2026, F13; the Needs-you area's stop-loss): an agent asks
    there for many things, and its next request took the card whatever it asked for (on 22 November 2026 the manager's
    request for a login of platform.openai.com, N-283, took its clarified DataFast card N-270). Not even a request for
    the same thing takes one there: such a place has no end, so a request for the same key can come days later for
    other work and carry his old question, where a task is one piece of work."""
    if not tid:
        return None
    since = []          # the raised times of the newer cards of the task
    for r in q("SELECT * FROM needs WHERE kind='secret' AND by=? ORDER BY id DESC", (agent,)):
        spec = need_secret(r) or {}
        if tid not in (spec.get("tasks") or []):
            continue
        clarified = spec.get("clarified")
        if clarified and r["answer"] is not None and r["replaced_by"] is None and \
                all(t < clarified for t in since) and secret_same(spec, kind, env, site):
            return r
        since.append(r["raised"] or 0)
    return None


def t_request_secret(agent, a):
    """The manager asks wherever it works. A worker or a lead asks in its owner chat, in reply to his newest message
    (secret_reply), or in a task session that no contact drives, and then that task waits for his answer
    (secret_wait). Its request proposes only itself, and his answer comes back to that chat or to those tasks."""
    worker = role_of(agent) in ("worker", "lead")
    chat = worker and chat_context(agent)
    tid = None
    if worker and not chat:
        if contact_session(agent):      # tools_for leaves it out there: no contact makes him type a secret
            raise ToolError("You have no tool named request_secret.")
        tid = parse_task(a.get("task_id") or (getattr(CALL, "context", None) or ("", ""))[1])
    reply = secret_reply(agent, a.get("in_reply_to")) if chat else None
    store = CALL.store        # the door's stage B: store_request_ahead asked the door before LOCK
    if store:
        store_cards_drawn()     # again: the owner's app can have changed while the door answered
    kind = str(a.get("kind") or "api_key").strip()
    if kind not in SECRET_KINDS:
        raise ToolError('kind is "api_key", a key that an agent reads as a variable or that its vault sends with '
                        'call_api, or "login", a user name and a password that its vault signs in with.')
    # a new value of an API key or a door key that the fleet holds (owner API 1.295): its reference names the key, its
    # name and its door name, and the door's rules and the holders stay as they are
    renew = key_failed(agent, a, worker, chat, tid) if kind == "api_key" and a.get("failed") not in (None, "") else None
    door = renew[2] if renew else door_key_name(a.get("door"))
    if door and not renew:  # DevOps plan 13, item 3: a key that the door uses for the agent that asks, as its holder
        lacks = owner_cannot("door")        # H2: no key for a door that the owner's app cannot keep
        if lacks:
            raise ToolError(f"{lacks}, so the hub offers no door: agents work on the fleet's own servers. Leave door "
                            f"out.")
        if not TEAM.get("door"):
            raise ToolError("This fleet has no door, so there is no key to ask for it. Leave door out.")
        if door.startswith("azure:"):    # beside a key, the door needs a tenant and a client id that no card gives
            import door_providers
            raise ToolError(f"Ask for no key of {door}: {door_providers.AZURE_NO_KEY}")
        if kind != "api_key" or not DOOR_CREDENTIAL.fullmatch(door):
            raise ToolError(f"door is the key's name in the door's rules: <provider>:<account> of "
                            f"{', '.join(p for p in DOOR_PROVIDERS if p != 'azure')} (for example cloudflare:acme), "
                            f"or app:<app>:<NAME> for "
                            f"one setting of an app on a host (for example app:shop:STRIPE_SECRET_KEY), and it is "
                            f"an API key. AWS needs no key, and a GitHub App key comes through the app.")
        # Only an agent that holds servers through the door can use a key of the door (door_holders). A request of
        # any other worker would put its name in the door's file with no business, and the door refuses that file.
        holders = door_holders()
        if worker and agent not in holders:
            raise ToolError(
                f"The door uses a key only for an agent that holds servers through it, and you hold none, so "
                f"`ops` would refuse you with {door}. " +
                (f"{', '.join(holders)} hold{'s' if len(holders) == 1 else ''} the servers: ask your requester with "
                 f"ask_my_requester to give that part of the work to "
                 f"{'it' if len(holders) == 1 else 'the one whose servers it is for'}." if holders else
                 "No agent holds a server through the door yet: ask your requester with ask_my_requester."))
        # Which holder the door uses the key for: the asker when it holds servers, else the one that the manager
        # names in give_to, else the one holder of the fleet. With several holders the manager names it, so that no
        # agent of one business takes a key of another by asking for it.
        named = [n for n in a["give_to"] if n != "door"] if not worker and isinstance(a.get("give_to"), dict) else []
        if len(named) > 1 or (named and named[0] not in holders):
            raise ToolError(f"For a key of the door, give_to names one agent that holds servers through the door, "
                            f"which the door then uses the key for" +
                            (f": {', '.join(holders)}." if holders else ", and no agent holds one yet."))
        door_user = named[0] if named else agent if agent in holders else holders[0] if len(holders) == 1 else None
        if not door_user and holders:
            raise ToolError(f"Several agents hold servers through the door ({', '.join(holders)}): name in give_to "
                            f"the one whose servers this key is for, for example {{\"{holders[0]}\": \"use\"}}. "
                            f"The door uses the key for that agent alone.")
        held = (TEAM["door"].get("credentials") or {}).get(door)
        if held:        # the door has this key already: nothing to type, and at most one name more in its rules
            users = held.get("agents") or []
            if door_user in users:      # often asked right after the door refused a call of that agent
                raise ToolError(f"The door already holds {door} for {'you' if door_user == agent else door_user}, so "
                                f"there is nothing to type: `ops` takes it." +
                                door_round_tail(invites=True, tell=door_user != agent) +
                                ("" if door.startswith("app:") else f" If the provider refuses its value, ask again "
                                                                    f"with failed=\"{held['secret']}\"."))
            if users:
                raise ToolError(f"The door already holds {door}, for {', '.join(users)}: "
                                f"{'ask your requester to give' if worker else 'give'} that part of the work to "
                                f"{users[0] if len(users) == 1 else 'one of them'}, which does it through the door.")
            if worker:
                raise ToolError(f"The door already holds {door}, for no agent yet: ask your requester with "
                                f"ask_my_requester. The manager gives it to you with request_secret, this door name "
                                f"and your name in give_to, and nobody types anything.")
            if not door_user:
                raise ToolError(f"The door already holds {door}, and no agent holds a server through the door yet, "
                                f"so no agent can use it.")
            try:
                save_door_credential(door, held["secret"], door_user, named=True)
            except Refusal as e:
                raise ToolError(f"The hub refused it: {e}") from None
            return (f"The door already held {door}, for no agent: it uses it for "
                    f"{'you' if door_user == agent else door_user} from {door_round_due()}, with nothing to type; "
                    f"then `ops` takes it. {DOOR_EARLY_REFUSAL}" +
                    ("" if door_user == agent else f" {DOOR_EARLY_TASK}"))
    said_env = str(a.get("env") or "").strip()
    env = renew[1] if renew else said_env or (door_request_env(door) if door else "")
    if kind == "api_key" and door and not said_env and not renew and not env:
        raise ToolError(f"Another key of the fleet already has the vault's name for {door}: give env, a name of its "
                        f"own that ends in _KEY, _TOKEN or _SECRET. No agent reads it.")
    if kind == "api_key" and not env_name(env):
        if door and not said_env:       # the hub's own name for the door key (door_env)
            raise ToolError(f"The vault's name for this door key would be longer than a variable name may be: give "
                            f"env, a shorter name that ends in _KEY, _TOKEN or _SECRET, for example "
                            f"{door_env('app:shop:API_KEY')}. No agent reads it.")
        raise ToolError(secret_env_refusal(env))
    if kind == "login" and env:
        raise ToolError("A login has no env: no agent ever reads a password, its vault signs in with it. Leave env "
                        "out, or ask for an API key instead.")
    site = str(a.get("site") or "").strip()
    if site and (len(site) > SECRET_SITE_MAX or not SECRET_SITE.fullmatch(site)):
        raise ToolError(f"site is the address where the secret is used, with https://, at most {SECRET_SITE_MAX} "
                        f"characters: a login's sign-in page, or the API an agent calls with the key.")
    # The host is what he reads to see where his value goes, in the card's title and in the push, which cuts a title
    # longer than PUSH_TEXT: a host of at most SECRET_HOST_MAX keeps every title whole
    if site and len(secret_site_host(site)) > SECRET_HOST_MAX:
        raise ToolError(f"The host of site is at most {SECRET_HOST_MAX} characters: the owner reads it in full.")
    if kind == "login" and not site:
        raise ToolError("A login needs site: the address of its sign-in page, with https://, so the owner knows "
                        "which account you mean and the vault knows where to sign in.")
    if kind == "api_key" and worker and not site and not renew and not store:
        raise ToolError("An API key that your vault uses needs site: the address of the API that it is sent to.")
    if kind == "login" and provider_site(urllib.parse.urlsplit(site).hostname):
        raise ToolError("Fleet keeps no login of a model provider: " + ", ".join(PROVIDER_SITES) + ". The owner "
                        "signs in to their own account in their own session, through the provider's own flow.")
    for field in ("account",) + (() if renew else ("failed",)):
        if a.get(field) not in (None, "") and (not isinstance(a[field], str) or kind != "login"):
            raise ToolError(f"{field} is for a login, as a string: " +
                            ("the user name or email of the account at its site." if field == "account" else
                             "the reference of the fleet's login whose password no longer works.") +
                            " An API key has its name in env.")
    account = str(a.get("account") or "").strip()
    failed = renew[0] if renew else str(a.get("failed") or "").strip().lower()
    if len(account) > SECRET_ACCOUNT_MAX or "\n" in account:
        raise ToolError(f"account is one line of at most {SECRET_ACCOUNT_MAX} characters: the user name or email of "
                        f"the account at the site.")
    replaced = retired_logins().get(failed) if failed and not renew else None
    if replaced and worker:
        raise ToolError(f"The owner gave a new password for {failed} already, as {replaced}: ask again without "
                        f"failed, and the hub names your way to it.")
    if replaced:            # the manager: the route that raise_needs_you names for it (value_route), in its words
        said = value_route(failed, next((e for r, e in logins().items() if r.lower() == failed), None) or
                           {"kind": "login"}).removeprefix("Not raised: ")
        raise ToolError(said[:1].upper() + said[1:])
    if failed and not renew and (failed not in {ref.lower() for ref, _ in catalog_logins(site, account)} or
                   (worker and failed not in {ref.lower() for ref in granted_logins(agent)})):
        raise ToolError(f"failed names no login for {secret_site_host(site)}" + (f" as {account}" if account else "")
                        + (" that you hold" if worker else " of the fleet") + ": give the reference of the one whose "
                        "password no longer works, as the hub named it.")
    why = str(a.get("why") or "").strip()
    details = str(a.get("details") or "").strip()      # owner feature need_talk: the short card of 9 November 2026
    if not why:
        raise ToolError("why is what the work needs it for: the owner reads it before they type the value.")
    if account and account.casefold() not in why.casefold():
        raise ToolError(f"why names the account too ({account}): the owner reads why and not account, and their form "
                        f"also offers the fleet's other logins of this site.")
    wrong = need_words("", why, details=details)
    if wrong:
        raise ToolError(wrong)
    try:
        note = note_text(a.get("note"))         # the secret's note, which the owner reads on the card and can change
    except ValueError as e:
        raise ToolError(str(e)) from None
    # a new value keeps the holders of the old one, and the door's rules too: no grant, and no name more
    give = {} if renew or (store and store["asked"].get("writer")) else {"door": "use"} if door else \
        {agent: "use"} if worker else a.get("give_to") or {}
    proposed = ""
    if not worker and kind == "login" and failed and not give:
        # a new password is a second login, which the form gives to the agents of its "Who can use it" rows: the
        # manager's card proposes those of the old one, by a grant or by a profile, so that none is left without it
        old, rev = next((r for r in logins() if r.lower() == failed), failed), kit_revision(fresh=True)
        held = sorted({h["agent"] for h in card_holders("secret", old)} | {
            n for n in agents() if agent_active(n) and role_of(n) in ("worker", "lead") and login_signs_in(n) and
            old.lower() in profile_logins(n, rev)})        # one revision for each profile, under the hub's lock
        give = {name: "use" for name in held[:SECRET_GIVE_MAX]}
        # the manager's answer names them, as its next words to the owner may (a card of one agent shows no list)
        proposed = (f" Its card proposes the holders of {failed}: {', '.join(give)}" +
                    (f"; {', '.join(held[SECRET_GIVE_MAX:])} held it too, beyond the {SECRET_GIVE_MAX} agents that a "
                     f"card proposes" if len(held) > SECRET_GIVE_MAX else "") + "." if held else
                    f" No agent held {failed}, so its card proposes none.")
    if not isinstance(give, dict) or len(give) > SECRET_GIVE_MAX:
        raise ToolError(f'give_to maps up to {SECRET_GIVE_MAX} agents to "use" or "read", for example '
                        f'{{"studio": "read"}}.')
    for name, level in give.items():
        if name == "door" and TEAM.get("door") and level == "use" and (door or not worker):
            continue                # DevOps plan C4: a key that only the door uses, as its holder
        if role_of(name) not in ("worker", "lead"):
            raise ToolError(f"give_to names workers and leads, because a secret reaches task sessions: {name} is "
                            f"not one. Agents: {', '.join(n for n in agents() if role_of(n) in ('worker', 'lead'))}.")
        if level not in RESOURCE_LEVELS["secret"] or (level == "read" and kind != "api_key"):
            raise ToolError(f'{name} gets "use", which lets its vault use the secret for it without it ever seeing '
                            f'it, or for an API key "read", which puts the key into its sessions as the variable.')
    spec = {"kind": kind, **({"env": env} if env else {}), **({"site": site} if site else {}),
            **({"account": account} if account else {}), **({"failed": failed} if failed else {}),
            **({"note": note} if note else {}),
            **({"give": dict(sorted(give.items()))} if give else {}), **({"door": door} if door else {}),
            **({"door_user": door_user} if door and not renew and door_user else {}),   # the door's user of it
            **({"reply": reply["request_id"]} if chat else {}),         # the owner message it answers
            **({"tasks": [tid]} if tid else {}),                        # the task that waits on it
            **(store_spec(store) if store else store_renewal(failed) if renew else {})}
    if kind == "api_key" and not renew:
        have = next((ref for ref, e in sorted(logins().items())
                     if e.get("kind") == "api_key" and e.get("env") == env), None)
        # a key whose new value the owner can type (key_failed): not a GitHub App's key, nor an app's setting
        renewable = have and not GITHUB_APP_KEY_NAME.fullmatch(env) and not any(
            c.get("secret") == have and n.startswith("app:")
            for n, c in ((TEAM.get("door") or {}).get("credentials") or {}).items())
        if have and worker:
            mine = any(h["agent"] == agent for h in resource_holders("secret", have))
            raise ToolError(f"The fleet already holds the API key {env}, as {have}, so there is nothing to type: "
                            + ("you hold it already." + (f' If its value is wrong, expired or revoked, ask again with '
                                                         f'failed="{have}".' if renewable else "") if mine else
                               f'ask your requester for it with ask_my_requester and needs_access="secret:{have}".'
                               if tid else f"ask the manager for it with message_agent, naming secret:{have}."))
        if have:
            route = secret_route(have, [h["agent"] for h in card_holders("secret", have)])
            raise ToolError(f"The fleet already holds the API key {env}, as {have}, so there is nothing to type: "
                            f"{route}." + (f' If its value is wrong, expired or revoked, ask again with '
                                           f'failed="{have}": the owner types the new value into the secure form, it '
                                           f"goes in the place of the old one, and each agent that holds {have} keeps "
                                           f"it." if renewable else ""))
    waits = ("This task waits for the owner's answer: end your turn. If they save it, this session goes on once your "
             "machine's vault has it; if they decline, their words come here.")
    if tid:
        # One request of an agent for one thing that tasks wait on: a task joins it while it is open, or saved for
        # this agent and on its way to its machine, so his one answer reaches every task of it and rings him once
        for r in q("SELECT * FROM needs WHERE kind='secret' AND by=? ORDER BY id", (agent,)):
            old = need_secret(r)
            # a task's request has the key "tasks", also once its last waiting task ended after his save
            if "tasks" not in old or not secret_same(old, kind, env, site, account, failed):
                continue
            mine = old.get("saved") and not old.get("woken") and any(
                h["agent"] == agent for h in resource_holders("secret", old["saved"]))
            if r["answer"] is not None and not mine:
                continue
            if not renew:
                store_apart(r, old, store)
            with transaction():
                now_spec = need_secret(DB.execute("SELECT * FROM needs WHERE id=?", (r["id"],)).fetchone()) or {}
                if tid not in (now_spec.get("tasks") or []):
                    now_spec["tasks"] = (now_spec.get("tasks") or []) + [tid]
                    DB.execute("UPDATE needs SET secret=? WHERE id=?", (json.dumps(now_spec), r["id"]))
            secret_parked(tid, r["id"])
            if mine:
                told = " " + " ".join(delivery_words(old["saved"], [agent], told=False)) if old.get("told") else ""
                secret_wakes()      # a delivery that ended before this task joined wakes it now, not at the next tick
                now_row = read_row("SELECT * FROM needs WHERE id=?", (r["id"],))
                if now_row and (need_secret(now_row) or {}).get("woken"):
                    words = secret_woken_words(now_row, need_secret(now_row)) + store_public_words(need_secret(now_row))
                    # this result gives the wake's words, so its message to this task is read: no signal repeats them
                    q("UPDATE events SET read_at=? WHERE task=? AND kind='say' AND read_at IS NULL AND text=?",
                      (now(), tid, words))
                    return words.removeprefix("[hub] ")
                return (f"N-{r['id']}: the owner saved {secret_asked(old)} for you, and this task waits on it too."
                        f"{told} End your turn: this session goes on once your machine's vault has it.")
            return (f"N-{r['id']} already asks the owner for {secret_asked(old)}, and this task waits on it too. "
                    f"{store_asked_words(old) if store else ''}{waits}")
    if kind == "login" and not failed:         # a login whose password no longer works goes to the owner
        known = login_known(agent, site, account, worker, chat, tid)
        if known:
            raise ToolError(known)
    if worker:
        # His decline holds for that thing until he writes to this agent again or steers a task of it after it
        for r in q("SELECT * FROM needs WHERE kind='secret' AND by=? AND answer LIKE 'Not given%' ORDER BY id DESC",
                   (agent,)):
            old = need_secret(r)
            # a no to a login of any account holds each account: the request that the owner declined named none
            if old.get("clarified") or not secret_same(old, kind, env, site, account if old.get("account") else "",
                                                       failed):
                continue                # (his Needs clarification is no decline, whatever its first words are)
            if not (q1("SELECT 1 FROM ui_requests WHERE recipient=? AND kind='message' AND created>? LIMIT 1",
                       (agent, r["answered"])) or
                    q1("SELECT 1 FROM events WHERE agent=? AND kind='say' AND json_extract(extra, '$.steer') IS NOT "
                       "NULL AND created>? LIMIT 1", (agent, r["answered"])) or
                    # (his Needs clarification on a request of this agent's is his word to it too)
                    q1("SELECT 1 FROM needs WHERE kind='secret' AND by=? AND answered>? AND "
                       "json_extract(secret, '$.clarified') IS NOT NULL LIMIT 1", (agent, r["answered"]))):
                raise ToolError(f"The owner declined N-{r['id']}: {r['answer']} " +
                                ("Ask again only after they write to you again." if chat else
                                 "Go on without it, or deliver what you can; ask again only after they write to you "
                                 "or steer this task."))
            break
    # Each agent's own requests only: another agent's is neither counted nor named, because its answer goes to that
    # agent, so no agent waits on it; the chat's own requests and the tasks' are each their own place. The manager's
    # brief names the asker of each open item.
    # (+kind: through need_open, the open items, and not need_secret, every secret request that was ever raised)
    waiting = q("SELECT * FROM needs WHERE +kind='secret' AND answer IS NULL AND by=? ORDER BY id", (agent,))
    for r in waiting:
        old = need_secret(r)
        if bool(old.get("tasks")) != bool(tid) or not secret_same(old, kind, env, site, account, failed):
            continue
        if not renew:
            store_apart(r, old, store)
        return (f"N-{r['id']} already asks the owner for {secret_asked(old)}, so nothing was raised again. "
                f"{store_asked_words(old) if store else ''}The owner's answer "
                f"{'comes to this chat' if chat else 'arrives as a message in this session'}.")
    if len(waiting) >= SECRET_REQUESTS_OPEN:
        raise ToolError(f"{len(waiting)} of your secret requests already wait for the owner: "
                        + ", ".join(f"N-{r['id']}" for r in waiting)
                        + (". Tell the owner in this chat which one you need first." if chat else
                           ". Go on with what does not need them, or deliver what you can." if tid else
                           ". Wait for the owner's answers before you ask for more."))
    # One message of his answers at most five requests, answered and declined ones too: by the message they cite, so
    # an older message cited while a newer one was unread uses up nothing of the newer one
    if chat and sum(need_secret(r).get("reply") == reply["request_id"] for r in
                    q("SELECT * FROM needs WHERE kind='secret' AND by=?", (agent,))) >= SECRET_ASKS_PER_MESSAGE:
        raise ToolError(f"{SECRET_ASKS_PER_MESSAGE} requests already answer the owner's newest message: tell them "
                        f"what else you need, and ask for it when they write again.")
    if tid and q1("SELECT COUNT(*) n FROM needs n, json_each(n.secret, '$.tasks') j WHERE n.kind='secret' AND "
                  "j.value=?", (tid,))["n"] >= SECRET_ASKS_PER_TASK:
        raise ToolError(f"This task has asked the owner for {SECRET_ASKS_PER_TASK} secrets already: deliver what you "
                        f"can, and say in the result what else it needs.")
    guard(agent, why, details, site, note)
    # after each answer that raises no card (a key that the fleet holds, a request that is open already, a decline),
    # and before the card: one with no steps is one that the owner cannot answer (SECRET_NEEDS_STEPS)
    if kind == "api_key" and not details:
        steps = door_key_words(door).rstrip(".")       # the door's own words end in a full stop (door_providers)
        raise ToolError(SECRET_NEEDS_STEPS + (f" For this key: {steps}." if steps else ""))
    host = secret_site_host(site) if site else ""
    title = f"New value for {env}" if renew else \
        (f"Enter the API key {env}" + (f" for {host}" if host else "")) if kind == "api_key" else \
        f"Enter a login for {host}"
    with LOCK:                  # lane L2: an id that no removed item had (unused_id)
        old = secret_clarified_card(agent, tid, kind, env, site)
        # one commit: a read of the state (state_moment) never shows the old card replaced and the new one without
        # his words
        with transaction():
            nid = DB.execute("INSERT INTO needs(id,title,why,todo,raised,by,kind,secret,details) "
                             "VALUES(?,?,?,?,?,?,?,?,?)", (unused_id("needs"), title, why, SECRET_TODO, now(), agent,
                                                           "secret", json.dumps(spec), details or None)).lastrowid
            if old:     # his words stand over the new card, and the app shows no card that was replaced
                DB.execute("UPDATE needs SET replaced_by=? WHERE id=? AND replaced_by IS NULL", (nid, old["id"]))
                DB.execute("UPDATE need_talk SET need=? WHERE need=?", (nid, old["id"]))    # the talk that it took
                # his words of the clarify, which the closed card shows only as its answer: once, also where the
                # clarify of the release before this one wrote them as its talk too, which came here with that talk
                if not DB.execute("SELECT 1 FROM need_talk WHERE need=? AND who='owner' AND text=?",
                                  (nid, old["answer"])).fetchone():
                    # with the hand and the session of his clarify (its answer's row, answer_secret), as
                    # need_talk_said writes them: words that he did not type keep their hand, and no app draws an AI
                    # session's clarify as his own (owner feature message_hands, UI-API.md 1.332)
                    clarify = DB.execute("SELECT hand, session FROM ui_requests WHERE need_id=? AND kind='answer' AND "
                                         "text=? ORDER BY rowid DESC LIMIT 1", (old["id"], old["answer"])).fetchone()
                    talk_hand = clarify["hand"] if clarify and not owner_force(clarify["hand"]) else None
                    DB.execute("INSERT INTO need_talk(id, need, ts, who, text, hand, session) VALUES(?,?,?,?,?,?,?)",
                               (unused_id("need_talk"), nid, (need_secret(old) or {}).get("clarified") or now(),
                                "owner", old["answer"], talk_hand, clarify["session"] if talk_hand else None))
    if tid:
        secret_parked(tid, nid)
    emit("owner", "notify", f"Needs you: {title}")
    ping_need(nid)
    if store:
        waits = store_asked_words(spec) + waits
    if tid:
        return f"Asked the owner for {secret_asked(spec)} as N-{nid}. {waits} Never ask the owner for it in words."
    if worker:
        # A chat app shows no form, so the agent sends him one line there. Under the app's chat the form is right below
        # its reply, and a sentence about it is one he removes (UI-PATTERNS.md): these words give it none to copy.
        line = (' The owner wrote from a chat app, where the form cannot show: send them this line there, "The form '
                'is in Founderizer on your Mac. Never send it here."' if reply["origin"] else "")
        line += " " + store_asked_words(spec).rstrip() if store else ""
        return (f"Asked the owner for {secret_asked(spec)} as N-{nid}.{line} The owner's answer comes to this chat as "
                f"a message that needs no reply. Open the work that needs it with start_task only after their answer: "
                f"a task session that starts before it does not have it. Never ask the owner for it in words.")
    return (f"Asked the owner for {secret_asked(spec)} as N-{nid}.{proposed} They type it into the secure form of "
            f"N-{nid} in Founderizer on their Mac: it goes straight into the vault, and neither you nor any other "
            f"agent ever sees it. The owner's answer arrives as a message in this session with its name, its reference "
            f"and who holds it, never its value. Never ask the owner for it in words in the meantime.")


# Take over one step (owner feature need_takeover; the owner's "Yes, as drawn" of 16 November 2026 to the pictures of
# ~/dev/founderizer-plans/superbot-ideas/02-take-over-design.md). A step on a screen that only a person can do stopped
# the agent until now (rules/logins.md). Its browser or screen task now asks the owner for that one step on its own
# screen: a Needs-you item on which the Mac app shows Take over, which opens the agent's screen in Screen Sharing. The
# answer, the owner's words or a quick reply, comes to the task's session as a message, and the task waits for it with
# no clock: the answer or the task's end (secret_waits_end) ends the wait. The agent raises the item itself, as a
# worker's secret request is.
#
# A CAPTCHA only, for now. What the owner types on the agent's screen is in the agent's hands (its browser, an
# extension, the shared clipboard), so a password, a key, a card number, a passkey or a sign-in is never a take-over
# (the owner's rule of 1 November 2026). A one-time code is not one either, yet: both vaults report a sign-in that
# ends on a code page as failed, and send a text-message code to the requester (fleet.py do_sign_in, VaultBrowser), and
# a code typed on a screen that the agent drives can sign in somewhere else (a code relay). The agent names the step,
# and the hub writes the card's title in the language that the owner's app shows (owner_app_language): no word of it
# is the agent's (review of 17 November 2026: the title "Type the portal's password on my screen" passed the hub, and
# no list of refused words holds in every language and wording).
TAKEOVER_NEEDS = ("browser", "screen")
TAKEOVER_TITLES = {"en": {"captcha": "Solve the CAPTCHA on its screen"},
                   "es": {"captcha": "Resuelve el CAPTCHA en su pantalla"}}
# The whole answer after which a task asks the owner again at once: the quick reply "Done", "OK", a thumb (any skin
# tone) or a tick, or their words in Spanish, with only a dot, a "!" or a thumb or a tick after them, and "\u00a1"
# before. Any other answer ("Not now", "Tell me more",
# "Done? No, stop asking", the owner's own words) ends the task's asks until a question that the task asked after it
# gets a real answer (answered_by: a restart closes the open questions with none): an event, never a clock (review of
# 17 November 2026: after "Not now" a session could raise a new card and a new notification at once, and the iPhone and
# an edited quick reply send other words).
TAKEOVER_TICK = r"(?:\U0001F44D[\U0001F3FB-\U0001F3FF]?|[\u2705\u2714\u2611]\uFE0F?)"
TAKEOVER_DONE = re.compile(r"\s*\u00a1?(?:(?:done|ok|okay|hecho|listo|resuelto|ya|ya est[a\u00e1])[\s.!]*"
                           + TAKEOVER_TICK + r"?|" + TAKEOVER_TICK + r")[\s.!]*", re.I)


def takeover_title(step):
    """The card's title for `step`, in the language that the owner's app shows (owner_app_language: Spanish, else
    English)."""
    return TAKEOVER_TITLES.get(owner_app_language(), TAKEOVER_TITLES["en"])[step]


def takeover_is_linux(agent):
    """True where the owner's app takes this agent's screen for the one of a browser on a Linux server. It goes by two
    things (TakeOverLinux.onLinuxServer): the kind of the agent's server, and the system that the agent's own last
    report names. They can differ: the first agent of an older server names no system yet, or an agent moved."""
    system = (row_data("machine_status", "agent", agent).get("os") or {}).get("name")
    return server_kind_of(TEAM, (agents().get(agent) or {}).get("machine")) == "linux" or \
        system is not None and not system.startswith("macOS")


def takeover_way(agent):
    """True when the hub has a way for the owner's Mac app to this agent's screen, for its request: its machine has an
    address, an SSH user in team.json (access.<machine>), because the card shows the screen through SSH, and the Screen
    Sharing button on its page (screen_on_page), which needs no SSH user; or, for an agent on a Linux server, the screen
    of its own browser there (takeover_linux_way, build plan 04, S6). A request is taken only then, so that no card
    waits for a Take over that the hub knows to be impossible. A card can still have none: where the owner's Mac has no
    way of its own to a Linux server, and where the last report of a Linux agent is too old for the app (`stale`), which
    is not looked at here. A Linux server from before the join codes has no such browser, so there is no way to it."""
    if linux_agent(agent):          # its own browser's screen only, also where team.json names a way to the server
        return takeover_linux_way(agent)
    a = agents().get(agent) or {}
    machine = a.get("machine")
    ways = (TEAM.get("access") or {}).get(machine) or {}
    return bool(ways.get("ssh_user") and (TEAM.get("addresses") or {}).get(machine) and
                screen_on_page(a, row_data("machine_status", "agent", agent).get("access") or {}) and
                not takeover_is_linux(agent))


# Take over on a Linux server (build plan 04, S6; D7). His press calls POST /ui/needs/<id>/takeover. The hub tells the
# agent's helper (the event takeover_open), which reads the pages of the agent's Chrome and refuses while one is an AI
# provider's site, then starts the sharing of the agent's own screen (fleet_vnc.service: x11vnc on 127.0.0.1 and the
# agent's screen-sharing port, for one viewer, with no shared clipboard) with a new one-time password that x11vnc reads
# from a file and deletes. The helper's answer (POST /helper/takeover/<agent>) carries that password: the hub keeps it
# in memory, gives it to the press that waits for it, and writes it to no row and no log line. The port rule (D11)
# stays the guard: only root and the worker's user reach that port, and the agent's own user does not. At his answer
# the helper stops the sharing first (the event takeover_close, which it acknowledges only once systemd says that the
# unit ended), and the session gets his answer only after that (takeover_held). A take-over's wait keeps Chrome open
# and its place (D10: browser_waits leaves it out), because he needs the screen.
TAKEOVER_FEATURE = "takeover_screen"    # the helper step that opens and closes the agent's screen (lifecycle.FEATURES)
TAKEOVER_OPEN_WAIT = 20         # seconds that his press waits for the helper's answer
TAKEOVER_OPEN_STEP = 0.2        # seconds between two looks for that answer
TAKEOVER_PASSWORD = re.compile(r"[A-Za-z0-9]{8}")       # 8 letters and digits, the most that a VNC password holds
TAKEOVER_REASONS = ("no_browser", "provider", "screen")     # the helper's reasons why it opened no screen
TAKEOVER_LOCK = threading.Lock()
TAKEOVER_OPENS = {}             # nonce -> {"agent", "need", "port", "answer"}: in memory only (takeover_open)


def takeover_screen_port(agent, team=None):
    """The screen-sharing port of this agent on its Linux server, as the server's own reading names it (S1b: the
    parts ready, and the row of the ports file of the OS user that the agent runs as), or None."""
    server = browser_server(agent, team)
    reading = (server_reading(server, []) or {}) if server else {}
    browser = reading.get("browser") if isinstance(reading.get("browser"), dict) else {}
    users = reading.get("agents") if isinstance(reading.get("agents"), dict) else {}
    user = (users.get(agent) or {}).get("user") if isinstance(users.get(agent), dict) else None
    reported = reading.get("reported_at")
    if (reading.get("source") != "server" or type(reported) not in (int, float)
            or not -5 <= now() - reported < MACHINE_STALE
            or browser.get("state") != "ready" or not user):
        return None
    return next((row["screen"] for row in browser.get("ports") or []
                 if isinstance(row, dict) and row.get("user") == user and isinstance(row.get("screen"), int)
                 and (browser.get("verified_screens") or {}).get(user) == row["screen"]), None)


def takeover_linux_way(agent):
    """True for an agent on a Linux server whose screen the owner's app can open now (S6): its server reads its
    browser parts ready with the agent's screen-sharing port, and its helper is online with the step that opens it.
    With no helper online the card has no Take over, and he answers in words."""
    return bool(browser_server(agent) and takeover_screen_port(agent) and helper_online(agent, now()) and
                TAKEOVER_FEATURE in helper_features(agent))


def takeover_open(nid):
    """His press of Take over on a Linux agent's open item (S6): the agent's helper starts the sharing of its screen
    with a new one-time password, and this returns {agent, server, port, password} once the helper answered. A second
    press starts it again with a new password, and the first press's answer no longer counts. It waits up to
    TAKEOVER_OPEN_WAIT seconds, with LOCK free; Refusal with a code for an item that is closed, a screen that cannot be
    opened now, the helper's refusal, or no answer in time."""
    with LOCK:
        need = q1("SELECT * FROM needs WHERE id=?", (nid,))
        task = q1("SELECT state FROM tasks WHERE id=?", (need["takeover_task"],)) \
            if need and need["kind"] == "takeover" and need["takeover_task"] is not None else None
        if not task or need["answer"] is not None or task["state"] in TERMINAL:
            raise Refusal(409, code="takeover_closed")
        agent = need["by"]
        port = takeover_screen_port(agent)
        if not port or not takeover_linux_way(agent):
            raise Refusal(409, code="takeover_no_screen", names={"agent": shown_role(agent)})
        nonce = secrets.token_urlsafe(18)
        with TAKEOVER_LOCK:
            for old in [k for k, v in TAKEOVER_OPENS.items() if v["agent"] == agent]:
                TAKEOVER_OPENS.pop(old)
            TAKEOVER_OPENS[nonce] = {"agent": agent, "need": nid, "port": port, "answer": None}
        opened = emit(agent, "takeover_open", f"The owner takes over your screen for N-{nid}",
                      task=need["takeover_task"], extra={"nonce": nonce, "need": nid})
    end = time.monotonic() + TAKEOVER_OPEN_WAIT
    try:
        while True:
            with TAKEOVER_LOCK:
                wait = TAKEOVER_OPENS.get(nonce)
                got = wait["answer"] if wait else None
            if got is not None or wait is None or time.monotonic() >= end:
                break                       # wait None: a newer press of the same agent took its place
            time.sleep(TAKEOVER_OPEN_STEP)
    finally:
        with TAKEOVER_LOCK:
            TAKEOVER_OPENS.pop(nonce, None)
        # no later poll hands it out again, also when the helper's ack failed: a second start would cut his viewer
        q("UPDATE events SET helper_ack=COALESCE(helper_ack, ?) WHERE id=?", (now(), opened))
    if got is None:
        raise Refusal(409, code="takeover_late", names={"agent": shown_role(agent)})
    with LOCK:                      # his answer may have come during the wait: its close stops the sharing then
        now_need = q1("SELECT answer FROM needs WHERE id=?", (nid,))
    if not now_need or now_need["answer"] is not None:
        raise Refusal(409, code="takeover_closed")
    if got.get("refused"):
        log(agent, f"its screen did not open for the owner's take-over of N-{nid}: {got['refused']}")
        if got["refused"] == "no_browser":
            raise Refusal(409, code="takeover_no_browser", names={"agent": shown_role(agent)})
        if got["refused"] == "provider":
            raise Refusal(409, code="takeover_provider", names={"agent": shown_role(agent)})
        raise Refusal(409, code="takeover_screen_failed", names={"agent": shown_role(agent)})
    with LOCK:
        if takeover_screen_port(agent) != got["port"]:
            raise Refusal(409, code="takeover_no_screen", names={"agent": shown_role(agent)})
    log(agent, f"its screen is open for the owner's take-over of N-{nid}")
    return {"agent": agent, "server": browser_server(agent), "port": got["port"], "password": got["password"]}


def takeover_answer(agent, nonce, answer):
    """The helper's answer to one takeover_open (POST /helper/takeover/<agent>): True when a press of this agent waits
    for it and the port is the agent's own screen-sharing port; then the press gets it."""
    with TAKEOVER_LOCK:
        wait = TAKEOVER_OPENS.get(nonce) if isinstance(nonce, str) else None
        if not wait or wait["agent"] != agent or wait["answer"] is not None or \
                ("port" in answer and answer["port"] != wait["port"]):
            return False
        wait["answer"] = answer
        return True


def takeover_close_rows(agent, need_id, task, t0):
    """Inside a transaction: the event that has the agent's helper stop the sharing of its screen (takeover_close,
    S6), for an agent on a Linux server whose helper does the step, before his answer to that item or its task's end.
    Its id, or None where no such step runs. read_row: helper_features' q1 does not run inside a transaction."""
    in_transaction("takeover_close_rows")
    status = read_row("SELECT data FROM machine_status WHERE agent=?", (agent,)) if browser_server(agent) else None
    if not status or TAKEOVER_FEATURE not in (json.loads(status["data"]).get("features") or []):
        return None
    return DB.execute("INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,?,?,?,?,?)",
                      (agent, "takeover_close", task, f"The owner's take-over of N-{need_id} ends", t0,
                       json.dumps({"need": need_id}))).lastrowid


def takeover_held(event):
    """True for the owner's answer to a take-over on a Linux server while the agent's helper has not acknowledged the
    stop of that item's screen sharing (takeover_close): the session gets the answer after that ack, so the agent never
    goes on while the owner can still type on its screen (S6). read_row: read_messages reads it in its turn. A helper's
    delivery asks the same in SQL (DELIVERY_TAKEOVER)."""
    try:
        extra = json.loads(event["extra"] or "{}")
    except (TypeError, ValueError):
        return False
    nid = extra.get("takeover") if isinstance(extra, dict) else None
    return bool(isinstance(nid, int) and read_row(
        "SELECT 1 FROM events WHERE agent=? AND kind='takeover_close' AND helper_ack IS NULL AND "
        "json_extract(extra, '$.need')=? LIMIT 1", (event["agent"], nid)))


# A held answer whose stop does not end (build plan 04, S6). The helper tries the stop at each poll answer that carries
# it, and a try that does not end the sharing leaves the event pending (fleet.Helper.takeover_close raises Refused, and
# Helper.handle_events sends no ack then), so the next answer carries it again: each answer after the first that hands
# it out is one more try that did not end it, which the poll route counts (kv takeover_tries:<event>). A count, and no
# clock: the unit's own stop ends it within seconds (fleet.vnc_unit_text: TimeoutStopSec=5, then systemd kills it), so a
# try that did not end it is a fault of the stop, and two of them are no passing fault. An answer that its helper did
# not handle (a restart of the helper or of the hub between two polls) counts as a try too, and TAKEOVER_TRIES leaves
# room for one. From there the answer is no message that waits to be typed (unread_for), and the task's line hears of it
# once, with this cause, from liveness, when its session is idle with nothing else to bring it back (takeover_unheard):
# a turn end before that notice asks the agent nothing (turn_end_check), and an empty turn after it is one as any other.
# An ack that comes later ends it as before. While its helper is silent no try is counted, and its machine's notice is
# the one line (offline_sweep).
TAKEOVER_TRIES = 2
TAKEOVER_STALL = ("the sharing of {agent}'s screen did not stop after the take-over, so its session does not get the "
                  "answer to the take-over")


def takeover_tried(close_ids):
    """The poll route's count: each of these stops (takeover_close), handed to the agent's helper in an earlier answer
    and not acknowledged since, was tried once more and did not end the sharing. The count stops at TAKEOVER_TRIES, all
    that its reader asks (takeover_failed). Quiet: no screen reads it."""
    with area("quiet"):
        for cid in close_ids:
            tries = int(kv_get(f"takeover_tries:{cid}") or 0)
            if tries < TAKEOVER_TRIES:
                kv_set(f"takeover_tries:{cid}", tries + 1)


def takeover_failed(agent, extra):
    """True when `extra` (an event's JSON) is that of the owner's answer to a take-over that the hub holds for `agent`
    (takeover_held) behind a stop whose helper tried it TAKEOVER_TRIES times without its end. Commits nothing."""
    try:
        extra = json.loads(extra or "{}")
    except (TypeError, ValueError):
        return False
    nid = extra.get("takeover") if isinstance(extra, dict) else None
    return isinstance(nid, int) and bool(read_rows(
        "SELECT 1 FROM events c JOIN kv k ON k.k='takeover_tries:' || c.id WHERE c.agent=? AND c.kind='takeover_close' "
        "AND c.helper_ack IS NULL AND json_extract(c.extra, '$.need')=? AND CAST(k.v AS INTEGER)>=? LIMIT 1",
        (agent, nid, TAKEOVER_TRIES)))


def takeover_failed_rows(t):
    """The owner's answers to a take-over of task row `t` that its session cannot get (takeover_failed), as event rows
    (id, extra). Reads only."""
    return [r for r in q("SELECT id, extra FROM events WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
                         "json_extract(extra, '$.takeover') IS NOT NULL", (t["owner"], t["id"]))
            if takeover_failed(t["owner"], r["extra"])]


def takeover_unheard(t):
    """The owner's answers to a take-over of open task row `t` that its session cannot get (takeover_failed_rows) while
    nothing else brings that session back: no turn of it runs, and nothing waits for it (live_reason, which does not
    count these answers). [] otherwise. For liveness, with its window alive and its helper online."""
    rows = takeover_failed_rows(t)
    if not rows:
        return []
    state = turn_state(t["id"], t["attempt"])
    return [] if (state or {}).get("running") or live_reason(t, state) else rows


def takeover_stall(t, rows, t0):
    """liveness's step for open task row `t` whose window is alive and whose only wait is the owner's answers `rows`
    (takeover_unheard): no live path, with its reason, and a notice to its requester, the manager too, because no
    notice of a machine names this cause (offline_sweep). Once for each answer (kv takeover_told:<event>), and not once
    for each stall: a turn of its session ends the stall, and the same answer can leave it idle again. No Stalled mark
    of the turn-end check (nudge_level), which only a new turn takes off: the stop's late ack ends this stall with no
    turn, liveness then finds the path again, and tasks_stuck reads nothing of it any more (the fleet's T-2482 left a
    false "ended two turns in a row" there)."""
    tid = t["id"]
    reason = TAKEOVER_STALL.format(agent=shown_role(t["owner"]))
    q("UPDATE tasks SET live_path=NULL, stalled_since=COALESCE(stalled_since, ?), stalled_reason=?, stall_told=1, "
      "missing_since=NULL WHERE id=? AND (live_path IS NOT NULL OR stalled_since IS NULL OR stalled_reason IS NOT ? OR "
      "IFNULL(stall_told, 0) != 1 OR missing_since IS NOT NULL)", (t0, reason, tid, reason))
    new = [r["id"] for r in rows if not kv_get(f"takeover_told:{r['id']}")]
    if not new:
        return
    event = emit(t["requester"], "say", f"[hub] {tref(tid)} ({t['title']}, owner {t['owner']}) has no live path: "
                 f"{reason}. It is still {t['state']}. Decide what to do: wait, cancel it and give it to another "
                 f"worker, or raise a Needs-you item.", task=tid)
    stuck_told(tid, event)
    for i in new:
        kv_set(f"takeover_told:{i}", event)
    log("hub", f"{tref(tid)} has no live path: {reason}")


def t_request_takeover(agent, a):
    """request_takeover: in the session of an open browser or screen task, ask the owner to solve a CAPTCHA on the
    agent's own screen. One open request for each task: a second call names the first one."""
    if role_of(agent) not in ("worker", "lead"):
        raise ToolError("request_takeover is for a worker or a lead, in the session of a browser or screen task.")
    if chat_context(agent) or contact_session(agent):
        raise ToolError("You have no tool named request_takeover.")
    lacks = owner_cannot("takeover")        # H2: a PC's app opens no agent's screen, on a Mac or on Linux
    if lacks:
        raise ToolError(f"{lacks}. Ask your requester with ask_my_requester.")
    tid = parse_task(a.get("task_id") or (getattr(CALL, "context", None) or ("", ""))[1])
    t = read_row("SELECT * FROM tasks WHERE id=?", (tid,)) if tid else None
    if not t or t["owner"] != agent or t["state"] in TERMINAL:
        raise ToolError("request_takeover is called in the session of your own open browser or screen task.")
    if t["needs"] not in TAKEOVER_NEEDS:
        raise ToolError("Only a browser or screen task works on a screen that the owner can take over. A step that "
                        "only a person can do in other work: ask your requester with ask_my_requester.")
    if not takeover_way(agent):
        me = agents().get(agent) or {}
        machine, seen = me.get("machine"), row_data("machine_status", "agent", agent).get("access") or {}
        if (TEAM.get("addresses") or {}).get(machine) and screen_on_page(me, seen):
            if takeover_is_linux(agent):        # the button leads to the server, not to its browser
                raise ToolError("Take over cannot open the screen of your browser on this server. Ask your requester "
                                "with ask_my_requester.")
            raise ToolError("Take over does not work on your machine: the owner's record of it has no SSH user. Ask "
                            "your requester with ask_my_requester, and say that the owner can try to open your screen "
                            "in the app: on your server's page, with the Screen Sharing button beside your name.")
        raise ToolError("The owner's app has no Screen Sharing way to your machine, so they cannot take over your "
                        "screen. Ask your requester with ask_my_requester.")
    step = a.get("step")
    if not isinstance(step, str) or step not in TAKEOVER_TITLES["en"]:
        raise ToolError("step is \"captcha\": a take-over is only for a CAPTCHA on your screen. A text-message code "
                        "goes to your requester, as sign_in says. A password, a key, a card number, a passkey or a "
                        "sign-in is never a take-over: sign_in types a login that your vault holds, request_secret "
                        "asks for a login or a key that it does not hold, and for anything else you stop and ask your "
                        "requester with ask_my_requester.")
    title = takeover_title(step)
    waits = ("This task waits for the owner's answer: end your turn. Their answer comes to this session as a "
             "message. Then look at the screen before you go on, and do not do their step again.")
    # the read and the write under one lock: two calls of one session at the same moment raise one card, and a task
    # that ended meanwhile (its end took its requests out of Needs you already) raises none
    with LOCK:                  # lane L2: an id that no removed item had (unused_id)
        if (q1("SELECT state FROM tasks WHERE id=?", (tid,)) or {"state": "deleted"})["state"] in TERMINAL:
            raise ToolError("request_takeover is called in the session of your own open browser or screen task.")
        open_one = q1("SELECT id, title FROM needs WHERE kind='takeover' AND answer IS NULL AND takeover_task=? "
                      "ORDER BY id LIMIT 1", (tid,))
        # an answer other than "Done" to the task's last take-over ends its asks until a question that the task asked
        # after it gets a real answer (TAKEOVER_DONE). The items of a task come one after another: the last id is the
        # last answer. A restart closes the open questions with no answered_by: no answer, and the stop stays.
        last = None if open_one else q1("SELECT id, answer, answered FROM needs WHERE kind='takeover' AND "
                                        "takeover_task=? AND answer IS NOT NULL ORDER BY id DESC LIMIT 1", (tid,))
        if last and not TAKEOVER_DONE.fullmatch(last["answer"] or "") and not q1(
                "SELECT 1 FROM questions WHERE task=? AND answer IS NOT NULL AND answered_by IS NOT NULL AND asked>? "
                "LIMIT 1", (tid, last["answered"] or 0)):
            raise ToolError(f"The owner did not answer \"Done\" to N-{last['id']}, your last take-over in this task: "
                            f"ask your requester with ask_my_requester, without a default, before you ask the owner "
                            f"again. Once your requester answers, this task can ask again.")
        if not open_one:
            nid = ins("INSERT INTO needs(id,title,why,todo,raised,by,kind,takeover_task) VALUES(?,?,?,?,?,?,?,?)",
                      (unused_id("needs"), title, "", "", now(), agent, "takeover", tid))
    if open_one:
        return f"N-{open_one['id']} already asks the owner for a step on your screen: {open_one['title']}. {waits}"
    secret_parked(tid, nid)
    emit("owner", "notify", f"Needs you: {title}")
    ping_need(nid)
    return f"Asked the owner as N-{nid}: \"{title}\". {waits}"


def secret_answer_text(ref, entry, spec, worker=False, task=False):
    """The words that answer a secret request, read from the catalog and team.json at the moment of the answer: the
    secret's name, its reference and who holds it. Never a value: the hub has none. A worker's or a lead's answer
    names no grant tool, which only the manager has, and no delivery notice, which only the manager gets. task: tasks
    wait on it, and their wake says when their session can use it (secret_wakes). A request for a new value of a key
    (failed, owner API 1.295) says that the value under the same reference is new: deposit_view says "on its way" for
    a copy from before it."""
    api = entry.get("kind") == "api_key"
    name = entry.get("env") or entry.get("title") or ref
    held = resource_holders("secret", ref)
    top = resource_top(f"secret:{ref}")
    words = [f"Replaced the value of the API key {name} in the vault, under the same reference, {ref}."
             if api and spec.get("failed") == ref else
             f"Saved {'the API key' if api else 'the login'} {name} in the vault, as {ref}."]
    if api and spec.get("env") and entry.get("env") != spec["env"]:
        words.append(f"Its variable is {entry.get('env')}, not {spec['env']}.")
    words.append(("Held now by " + ", ".join(
        f"{h['agent']} ({'reads it as $' + name if h['level'] == 'read' else 'uses it through its vault'})"
        for h in held) + ("." if task else ": each has it in a task session that starts once the vault of its machine "
                                           "has it."))
                 if held else "No agent holds it yet.")
    words += delivery_words(ref, [h["agent"] for h in held], told=not worker)
    if not worker:
        words.append(f'You may give it with grant_access(resource="secret:{ref}"), up to {top}.' if top else
                     "Only the owner gives it to an agent: it is not in the grantable pool.")
    words.append("Its value is in the vault: neither this message nor you have it.")
    return " ".join(words)


def answer_note(ref, need, spec, body):
    """The note of the secret that answers a request, written with the answer (owner feature secret_notes): the words
    about it for the agent that asked, or "". It runs after the last step that can refuse the answer, so no note stays
    of an answer that the hub refused, and its own fault refuses no answer: the secret is saved and given already.

    - The card showed the request's note and let the owner change it, and the app sends what stood there at the save
      (`note` of the body). Words that the owner changed are the owner's, and they go to the secret.
    - The asker's own words go only to a secret with no note: they never take the place of a note that the secret has,
      which the owner did not see on this card.
    - With no `note` in the body (an app before owner API 1.249, or an answer with a secret of the list), the asker's
      words go only to the secret that was asked for: a login of the request's site and of the account that it names,
      by the host and the user name in its title (any login of the site when it names no account; the account of the
      failed login when it asks for a new password); an API key of the request's own variable. The card offers each
      login of the site, also of another account, and the note says what one account or key is.
    - A new login for one whose password no longer works (`failed`) takes that login's note with its writer, when the
      card showed no note and the new login is of the same site and account as the old one.
    - Empty words take no note away, and words that hold a registered value write nothing: the asker's note was
      checked when it asked, and a value can be registered after that. The card shows such a note with the hub's mask
      in the value's place, and those words are not the owner's either."""
    entry = logins().get(ref) or {}

    def place(e):       # (the site, the account) of a login, by its title "host · user name", without case
        host, _, name = str(e.get("title") or "").partition(" · ")
        return login_host(host), name.strip().casefold()
    asked, sent = spec.get("note") or "", "note" in body
    old = logins().get(spec.get("failed") or "") or {}
    noted = body["note"] if sent else asked
    # The asker's own words: as they were asked, or as the card showed them when a value in them was registered since.
    # The state masks such a text whole (scrubbed), and a mask of the value's own place is the other form of it.
    masked = note_clean(mask_secrets(asked)) if asked and secret_hit(asked) else asked
    own = bool(noted) and (noted in (asked, masked) or (masked != asked and noted == note_clean(MASK)))
    if own:
        account = str(spec.get("account") or "").casefold() or (place(old)[1] if old else "")
        site = login_host(secret_site_host(spec.get("site") or ""))
        fits = entry.get("env") == spec.get("env") if entry.get("kind") == "api_key" else \
            place(entry)[0] == site and (not account or place(entry)[1] == account)
        if entry.get("note") or masked != asked or (not sent and not fits):
            noted = ""
    writer = need["by"] if own else "owner"
    carried = not noted and not sent and not entry.get("note") and bool(old.get("note")) and place(old) == place(entry)
    if carried:
        noted, writer = old["note"], "owner" if old.get("note_by") == "owner" else need["by"]
    if not noted or noted == entry.get("note") or secret_hit(noted):
        return ""
    try:
        save_secret_note(ref, noted, writer)
    except Refusal as e:        # a KitFault too: the write of team.json failed
        log("hub", f"the note of {ref} was not written with the answer of N-{need['id']}: {e}")
        return " Its note was not written: a task session writes it with note_secret."
    return f' The owner wrote its note: "{noted}".' if writer == "owner" and not carried else ""


def answer_secret(body, request_id, client, device=None, session=None, place=NO_OWNER_PLACE):
    """POST /ui/needs/<id>/secret: the answer of one secret request, with a secret of the catalog or with a decline.
    The value was saved, registered and granted by the app's own steps before this one; this one says so to the
    agent that asked, in the hub's words, through the same rows as every owner answer (owner_message_rows). device:
    the class of the enrolled device that sent it (owner_device_class); place: the request's place (owner_place), which
    its row keeps."""
    need = q1("SELECT * FROM needs WHERE id=?", (body["need"],))
    if not need:
        raise Refusal(404, code="request_unknown_ended")
    if need["kind"] != "secret":
        raise Refusal(409, "this owner request asks for no secret: answer it in words (POST /ui/needs/<id>)")
    if need["answer"] is not None:
        raise Refusal(409, code="request_answered")
    hand = request_hand(client, device, None, None, session)
    clarified = SECRET_CLARIFIED if owner_force(hand) else SECRET_CLARIFIED_NOT_HIS
    if q1("SELECT 1 FROM ui_requests WHERE request_id=?", (request_id,)):
        raise Refusal(409, code="command_reused_message")
    spec, ref = need_secret(need), body["login"]
    store_answer_fits(need, spec, body)
    writer = body.get("store_writer")           # the store's writer key, which stays on the owner's Mac
    renew = spec.get("kind", "api_key") == "api_key" and bool(spec.get("failed"))      # a new value (key_failed)
    clarify = body.get("clarify")
    # the tasks that wait on it, when a task session asked: his answer goes to them, not to a chat
    waiters = [t for t in spec.get("tasks") or [] if q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (t,))]
    gave = False
    if ref is not None:
        entry = logins().get(ref)
        if entry is None:
            raise Refusal(404, "no such secret: its hub step (POST /ui/secrets/add) comes first")
        name = entry.get("title") or "this login"         # the owner reads its name and never its reference
        retired = retired_logins()
        if ref in retired:
            new = (logins().get(retired[ref]) or {}).get("title")
            raise Refusal(409, f"The password of this {name} no longer works: " +
                          (f"answer with another {name} of the list: its new password is there." if
                           new == entry.get("title") else
                           f"answer with {new}, which replaced it." if new else
                           "type its new password in this form."))      # its replacement left the list
        if spec.get("kind", "api_key") == "login" and spec.get("failed") and ref == spec["failed"]:
            raise Refusal(409, f"The password of {name} no longer works, and this request asks for its new one: type "
                               f"it in this form.")
        # owner API 1.295: a request for a new value of a key that the fleet holds takes only that key, once the owner
        # replaced its value after the request was raised (value_replaced), so that "Answer with it" never tells the
        # agent that the old value is new
        if renew:
            value = secret_value(ref) if ref == spec["failed"] else None
            if value is None or value["at"] < need["raised"]:
                raise Refusal(409, code="secret_value_asked", names={"name": spec.get("env") or spec["failed"]})
        if (entry.get("kind") or "login") != spec.get("kind", "api_key"):
            raise Refusal(409, f"this request asks for {secret_asked(spec)}, and {ref} is "
                               f"{'an API key' if entry.get('kind') == 'api_key' else 'a login'}")
        text = secret_answer_text(ref, entry, spec, worker=role_of(need["by"]) in ("worker", "lead"),
                                  task=bool(spec.get("tasks")))
        gave = any(h["agent"] == need["by"] for h in resource_holders("secret", ref))
        if spec.get("door") and renew:      # the same name and reference: the door's rules do not change
            waits = door_value_waits(ref)
            text = (f"Replaced the value of the door's key {spec['door']} ({ref}): the door holds it, and no agent "
                    f"holds it. " +
                    ("The door takes the new value at its next fetch of its keys, usually within a few minutes, and "
                     "uses the old one until then." if not waits else
                     f"The door does not take the new value yet: it waits for {waits}.") +
                    " A call that the door refuses before then says nothing about the new value.")
        elif spec.get("door"):  # DevOps plan 13, item 3: the door holds it, and its rules name it for the asker
            save_door_credential(spec["door"], ref, spec.get("door_user") or need["by"],
                                 named=bool(spec.get("door_user")))
            app_key = spec["door"].split(":") if spec["door"].startswith("app:") else None
            users = ((TEAM.get("door") or {}).get("credentials") or {}).get(spec["door"], {}).get("agents") or []
            text = (f"Saved for the door as {spec['door']} ({ref}): the door holds the key, and no agent holds it. " +
                    (f"The door uses it for {', '.join(users)} from {door_round_due()}; then " +
                     (f"`ops <host> env-new {app_key[1]} {app_key[2]} key` puts it in the app's settings."
                      if app_key else f"`ops {spec['door']} <form>` works.") + f" {DOOR_EARLY_REFUSAL}" +
                     ("" if need["by"] in users else f" {DOOR_EARLY_TASK}") if users else
                     f"No agent uses it yet, because " +
                     ("several agents hold servers through the door" if door_holders() else
                      "no agent holds a server through the door") +
                     f": once one does, request_secret with door {spec['door']} and that agent's name in give_to "
                     f"gives it to that agent, with nothing to type."))
        text += answer_note(ref, need, spec, body)      # after the last step that can refuse the answer
    elif writer is not None:
        text = f"Saved the API key {spec.get('env')}."
        spec = dict(spec, writes=writer["project"])
    elif clarify is not None:
        # Needs clarification on the card (owner feature secret_clarify): his own words are the item's answer, as on
        # every other item, and the hub's words about them go only to the agent's session (SECRET_CLARIFIED)
        text = clarify
    else:
        text = "Not given" + (f": {body['decline']}" if body["decline"] else ".") + \
            " Do not ask for it in words instead."
    t0 = now()
    kept = " The key keeps the value that it had." if renew else ""      # after his decline of a new value
    if body.get("public_key") is not None:      # the hub keeps it for the wake of the tasks (store_public_words)
        spec = dict(spec, public_key=body["public_key"])
    half = store_public_words(spec) if ref is not None else ""
    if writer is not None:
        half = " It stays on the owner's Mac, and no agent holds it. Ask for the keys of that store now."
    with transaction():
        if spec.get("tasks"):
            # A save that gives the asker the secret wakes its tasks once their machine's vault has it (secret_wakes):
            # until then one quiet line, which wakes nobody. A decline, or a save that gives it nothing, goes on now.
            # the next step of a task that goes on without it, in its own events and never in his bubble
            note = "" if gave or (ref is not None and spec.get("door")) else half if writer is not None \
                else clarified if clarify is not None else (" Go on without it, or deliver what you can." + kept if ref is None else
                      half + " The owner does not give it to you: go on without it, or deliver what you can.")
            event_id = owner_message_rows(request_id, "answer", need, text, client, need["by"], None, t0,
                                          device=device, session=session, place=place,
                                          task=waiters[0] if waiters else None, quiet=gave or not waiters, note=note)
            if ref is not None:
                DB.execute("UPDATE needs SET secret=? WHERE id=?",
                           (json.dumps(dict(spec, saved=ref, **({} if gave else {"woken": t0}))), need["id"]))
            elif writer is not None:
                DB.execute("UPDATE needs SET secret=? WHERE id=?", (json.dumps(spec), need["id"]))
            if not gave:
                for tid in waiters[1:]:
                    event_rows([(need["by"], "say", tid, f"[owner{f' via {request_via(hand)}' if request_via(hand) else ''}] Answer to Needs-you N-{need['id']} "
                                                         f"({need['title']}): {text}{note}", {})], t0)
                for tid in waiters:
                    secret_wait_moved(tid)
        else:
            event_id = owner_message_rows(request_id, "answer", need, text, client, need["by"], None, t0,
                                          device=device, session=session, place=place,
                                          note=clarified if clarify is not None else half if ref is not None or
                                          writer is not None else kept)
            if ref is not None or writer is not None:
                DB.execute("UPDATE needs SET secret=? WHERE id=?",
                           (json.dumps(dict(spec, saved=ref) if ref is not None else spec), need["id"]))
        if writer is not None:
            store_cards_follow(spec["store_writer"])
        if clarify is not None:         # no decline: the asker may ask again at once (t_request_secret)
            # his words are the card's answer only: the request that takes its place writes them as its talk
            # (secret_clarified_card), so each card shows them once
            DB.execute("UPDATE needs SET secret=? WHERE id=?", (json.dumps(dict(spec, clarified=t0)), need["id"]))
    if gave and spec.get("tasks"):
        secret_wakes(t0)        # a vault that reads his project, or a delivery that finished before this answer
    # created: the time of the answer, as the receipt of every answer has it (the phone reads one shape of receipt)
    return {"need": need["id"], "login": ref, "answer": text, "event_id": event_id, "created": t0}


# ---------------------------------------------------------------- a task that waits on the owner's secret
# The owner, 29 October 2026, of an agent in a task: it "can ask me for a secret directly, waits for my answer" and
# goes on once its machine's vault has it. A request names the tasks that wait on it in its spec ("tasks"), "woken"
# marks the wake after his save and "told" the one line about a delivery that has not come. A `use` grant reaches the
# waiting session itself, because sign_in and call_api read the grant when they are called (login_refusal); only a
# `read` key waits for a new session. No clock ends a wait: his answer, a delivery or the task's end does.
SECRET_WAITS = ("n.kind='secret' AND (n.answer IS NULL OR (json_extract(n.secret, '$.saved') IS NOT NULL AND "
                "json_extract(n.secret, '$.woken') IS NULL))")


def secret_wait(task_id):
    """The first secret request that this task waits on: open, or saved and not yet woken (secret_wakes); else its
    open take-over, the one step on its own screen that it asked the owner for (owner feature need_takeover). Its
    callers need only the item's N-id. It reads with DB.execute only, so it commits nothing inside a caller's
    transaction."""
    return DB.execute(f"SELECT n.* FROM needs n, json_each(n.secret, '$.tasks') j WHERE {SECRET_WAITS} AND "
                      f"j.value=? ORDER BY n.id LIMIT 1", (task_id,)).fetchone() or \
        DB.execute("SELECT * FROM needs WHERE kind='takeover' AND answer IS NULL AND takeover_task=? ORDER BY id "
                   "LIMIT 1", (task_id,)).fetchone()


def secret_rewait(task_id):
    """A task that something else just released (its prompt, its question, a restart) waits on the owner's secret
    again while one of its requests is waited on. DB.execute only."""
    in_transaction("secret_rewait")
    w = secret_wait(task_id)
    if w:
        DB.execute("UPDATE tasks SET state='input-required', waiting_on=? WHERE id=? AND state='working'",
                   (f"N-{w['id']}", task_id))


def secret_wait_moved(task_id):
    """After one of this task's secret requests settled: its next request holds it, or, with none left, it goes back to
    working. Only a task whose waiting_on is a secret request, or NULL or its screen with no open question or prompt,
    is moved, as t_answer's fallback does, so a Q- or P- wait stays. DB.execute only."""
    in_transaction("secret_wait_moved")
    t = DB.execute("SELECT state, waiting_on FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not t or t["state"] != "input-required":
        return
    waits = t["waiting_on"]
    if waits is not None and waits != "its screen" and not waits.startswith("N-"):
        return
    if waits in (None, "its screen") and (
            DB.execute("SELECT 1 FROM questions WHERE task=? AND answer IS NULL AND assumed IS NULL LIMIT 1",
                       (task_id,)).fetchone() or
            DB.execute("SELECT 1 FROM prompts WHERE task=? AND decision IS NULL LIMIT 1", (task_id,)).fetchone()):
        return
    nxt = secret_wait(task_id)
    DB.execute("UPDATE tasks SET state=?, waiting_on=? WHERE id=?",
               ("input-required" if nxt else "working", f"N-{nxt['id']}" if nxt else None, task_id))


def secret_woken_words(r, spec):
    """What a waiting task reads when the secret that the owner saved for it can reach it now. A new value of a key
    that the task holds (failed, owner API 1.295) is the new value: a session that reads the key as a variable has
    the old one."""
    ref = spec["saved"]
    entry, level = logins().get(ref) or {}, secret_grants(r["by"]).get(ref)
    name = entry.get("env") or entry.get("title") or ref
    head = f"[hub] N-{r['id']}: the owner saved {'the API key' if entry.get('kind') == 'api_key' else 'the login'} " \
        f"{name} as {ref}"
    if not level:
        return head + ", and they do not give it to you: go on without it, or ask your requester."
    if entry.get("kind") == "api_key" and spec.get("failed") == ref:
        head = f"[hub] N-{r['id']}: the owner replaced the value of the API key {name} ({ref})"
        return head + (f", and your machine's vault has the new value. A session reads ${name} when it starts, so "
                       f"this one has the old value: ask your requester with ask_my_requester to start this task "
                       f"again." if level == "read" else
                       ", and your machine's vault has the new value now: call_api uses it in this session.")
    if level == "read":
        return head + (f", and your machine's vault has it. A session reads ${name} when it starts, so this one does "
                       f"not have it: ask your requester with ask_my_requester to start this task again.")
    if entry.get("kind") == "api_key":
        return head + (", and your machine's vault has it now: call_api uses it in this session. A session that "
                       "started without call_api needs a new one: ask your requester with ask_my_requester to start "
                       "this task again.")
    return head + ", and your machine's vault has it now: sign_in uses it in this session."


def secret_wakes(t0=None):
    """Wake the tasks of each saved request whose secret can reach them now, decided by the asker's vault in team.json
    now: "file" reads his project, and so does a broker with no store of the fleet's own, so at once; a broker with the
    fleet's own store when its machine's newest delivery of the secret is done, while one that waits, one that holds
    the value from before the owner replaced it (value_old), or a central one that is tried again, keeps the wait; a
    delivery that failed for good, none on its way, or no vault at all
    (his grant can give one) is told once, and the task keeps waiting. Run at his answer, after the end of a delivery
    and from the tick, so that no delivery is missed; each request is read again and written in one transaction."""
    t0 = t0 or now()
    with LOCK:
        due = [r["id"] for r in DB.execute(
            "SELECT id FROM needs WHERE kind='secret' AND answer IS NOT NULL AND json_extract(secret, '$.saved') IS NOT "
            "NULL AND json_extract(secret, '$.woken') IS NULL AND json_array_length(secret, '$.tasks') > 0").fetchall()]
        for need_id in due:
            with transaction():
                r = DB.execute("SELECT * FROM needs WHERE id=?", (need_id,)).fetchone()
                spec = need_secret(r) if r else None
                if not spec or not spec.get("saved") or spec.get("woken"):
                    continue
                a = agents().get(r["by"]) or {}
                state = "missing"
                if a.get("vault") == "file" or (a.get("vault") == "broker" and not store_key(TEAM, a.get("machine"))):
                    state = "delivered"
                elif a.get("vault") == "broker":
                    d = DB.execute("SELECT * FROM deposits WHERE login=? AND machine=? ORDER BY id DESC LIMIT 1",
                                   (spec["saved"], a.get("machine"))).fetchone()
                    # a copy from before the owner replaced the value is not the secret that his answer saved:
                    # the new one is on its way, and a session that started now would read the old value
                    if d and d["finished"] and d["ok"] and not value_old(d, secret_value(spec["saved"])):
                        state = "delivered"
                    elif d and (not d["finished"] or d["ok"] or str(d["request_id"]).startswith(CENTRAL_REQUEST)):
                        state = "waiting"
                if state != "delivered":        # build plan 04 (D10): no place is held for a secret on its way
                    DB.execute("DELETE FROM kv WHERE k=?", (BROWSER_WAKE_HELD + str(need_id),))
                if state == "waiting" or (state == "missing" and spec.get("told")):
                    continue
                tasks = [t for t in spec.get("tasks") or []
                         if DB.execute(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (t,)).fetchone()]
                if state == "delivered" and browser_wake_late(tasks):
                    browser_wake_rows(need_id, tasks, True, t0)     # D10: its browser task on Linux waits for a place
                    continue
                if state == "delivered":
                    spec["woken"] = t0
                    words = secret_woken_words(r, spec) + store_public_words(spec)
                    browser_wake_rows(need_id, tasks, False, t0)    # and takes it now, in this transaction
                else:
                    spec["told"] = t0
                    words = (f"[hub] N-{r['id']}: the owner saved it, and your machine's vault does not have it yet. "
                             f"This task keeps waiting, and goes on once it is there.")
                DB.execute("UPDATE needs SET secret=? WHERE id=?", (json.dumps(spec), need_id))
                for tid in tasks:
                    event_rows([(r["by"], "say", tid, words, {})], t0)
                    if state == "delivered":
                        secret_wait_moved(tid)


def secret_waits_end(task_id):
    """A task that ended waits on no secret request any more (end_waits): it leaves each request's tasks, and a request
    that no task waits on and that has no answer leaves Needs you, as a removed person's open items do, after the id
    floor is raised, because unused_id would give its N-id again. The card whose place such a request took
    (secret_clarified_card) shows again: the row of his words that the take wrote goes, and the card gets back the
    talk that it had, so it shows his words once, as its answer. Nothing else of his is written."""
    with LOCK, transaction():
        rows = DB.execute("SELECT n.* FROM needs n, json_each(n.secret, '$.tasks') j WHERE n.kind='secret' AND "
                          "j.value=?", (task_id,)).fetchall()
        for r in rows:
            spec = need_secret(r) or {}
            left = [t for t in spec.get("tasks") or [] if t != task_id]
            if left or r["answer"] is not None:
                DB.execute("UPDATE needs SET secret=? WHERE id=?", (json.dumps(dict(spec, tasks=left)), r["id"]))
                continue
            # the card whose place this request took (secret_clarified_card) shows again, with the talk that came
            # here: else a task that ends before his answer takes his question off his screen with it. His words of
            # its clarify stay its answer only, as before the take.
            took = DB.execute("SELECT id, answer FROM needs WHERE replaced_by=?", (r["id"],)).fetchone()
            DB.execute("UPDATE needs SET replaced_by=NULL WHERE replaced_by=?", (r["id"],))
            if took:
                id_floor_rows("need_talk")      # the number of a message that goes is never given again
                DB.execute("DELETE FROM need_talk WHERE need=? AND who='owner' AND text=?", (r["id"], took["answer"]))
                DB.execute("UPDATE need_talk SET need=? WHERE need=?", (took["id"], r["id"]))
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       ("row_floor:needs", str(unused_id("needs") - 1)))
            DB.execute("DELETE FROM needs WHERE id=?", (r["id"],))
            DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)",
                       (now(), "hub", f"N-{r['id']} left Needs you: {tref(task_id)}, the task that asked, ended"))
        # owner feature need_takeover: a step on the screen of a task that ended is nothing for him to do any more,
        # and on a Linux server its helper stops the sharing of the agent's screen (build plan 04, S6)
        for r in DB.execute("SELECT id, by FROM needs WHERE kind='takeover' AND answer IS NULL AND takeover_task=?",
                            (task_id,)).fetchall():
            takeover_close_rows(r["by"], r["id"], task_id, now())
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       ("row_floor:needs", str(unused_id("needs") - 1)))
            DB.execute("DELETE FROM needs WHERE id=?", (r["id"],))
            DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)",
                       (now(), "hub", f"N-{r['id']} left Needs you: {tref(task_id)}, the task that asked, ended"))


# kv: settle_key_takes ran (one time). A later repair takes a key of its own: a step added under this key runs on no
# fleet where this one ran.
KEY_TAKES_SETTLED = "key_takes_settled"
KEY_WORDS_SETTLED = "key_words_settled"        # kv: settle_key_words ran (one time)
TALK_HANDS_SETTLED = "talk_hands_settled"      # kv: settle_talk_hands ran (one time)


def settle_key_takes():
    """At the start, one time (kv KEY_TAKES_SETTLED, written in the same transaction), in every fleet: the takes of key
    cards that his Needs clarification closed (secret_clarified_card) that the first build of H2 (owner API 1.295, 21
    November 2026) left wrong. It only clears replaced_by and deletes a talk row: it writes no word of his into any
    card. It logs each card that it changes, in one line with both card ids and none of his words.
    1. A key card whose replaced_by names a card that is gone: the request that took its place left Needs you with
       its task before his answer, and secret_waits_end did not give the card back then. The app shows no card that
       was replaced, so his question was off his screen. The card loses replaced_by and shows his words again. Only
       key cards: another item that a gone item replaced has "Replaced by ..." as its answer, and would come back with
       nothing more to say.
    2. A key card of a place with no task (a chat, the manager's own session) whose taker does not ask for the same
       thing (secret_same with no account), open or answered: any next request of the place took it, so his words
       stood over a request for another thing (on 22 November 2026 the manager's request for a login of
       platform.openai.com, N-283, took its clarified DataFast card N-270). The card loses replaced_by, and the talk
       row of his words that the take moved onto the taker goes: the card shows his words as its answer, and the taker
       shows none of them. Also when he answered the taker: his words there were about another thing, and an answer
       of his before this release reached his hub would leave the pair wrong for good.
    What it leaves: a take in a task, which the rule of that time made; a talk row is his words only by its text, the
    card's answer, so a row that came to the taker from an earlier take stays there; and of two cards of one site, it
    cannot see which account his words were about. An error is logged, and the start goes on."""
    try:
        with transaction():
            if read_row("SELECT v FROM kv WHERE k=?", (KEY_TAKES_SETTLED,)) is not None:
                return
            changed = 0
            for old in DB.execute("SELECT * FROM needs WHERE kind='secret' AND replaced_by IS NOT NULL "
                                  "ORDER BY id").fetchall():
                taker = DB.execute("SELECT * FROM needs WHERE id=?", (old["replaced_by"],)).fetchone()
                if taker is None:
                    DB.execute("UPDATE needs SET replaced_by=NULL WHERE id=?", (old["id"],))
                    log_row("hub", f"N-{old['id']} shows again: N-{old['replaced_by']}, which took its place, left "
                                   f"Needs you with its task (a one-time repair of key cards)")
                    changed += 1
                    continue
                spec, asks = need_secret(old) or {}, need_secret(taker) or {}
                if "tasks" in spec or not spec.get("clarified") or taker["kind"] != "secret" or \
                        secret_same(spec, asks.get("kind"), asks.get("env"), asks.get("site") or ""):
                    continue
                DB.execute("UPDATE needs SET replaced_by=NULL WHERE id=?", (old["id"],))
                id_floor_rows("need_talk")
                DB.execute("DELETE FROM need_talk WHERE need=? AND who='owner' AND text=?",
                           (taker["id"], old["answer"]))
                log_row("hub", f"N-{old['id']} shows again, and N-{taker['id']}, a request for another thing that took "
                               f"its place, shows the owner's words of N-{old['id']} no more (a one-time repair of key "
                               f"cards)")
                changed += 1
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (KEY_TAKES_SETTLED, str(changed)))
    except Exception as e:
        print_fault()
        log("hub", f"the takes of clarified key cards could not be settled at this start: {type(e).__name__}: {e}")


def settle_talk_hands():
    """At the start, one time (kv TALK_HANDS_SETTLED, written in the same transaction), in every fleet: the hand of each
    message of the owner's under a card from before need_talk.hand (owner API 1.316). Such a row has no hand, which
    reads as his own words, so the hub's ask and its second look quoted an AI session's or a program's words there as
    his, with no mark, at each look while the card stayed open. Since 21 November 2026 the line that told the manager
    such a message (need_talk_said) carries NEED_TALK_NOT_HIS and the mark of its hand, "[owner via ai-session]" or
    "[owner via program]", and it has the row's own time. So a row whose line of the same time and words holds that
    sentence gets the hand that its mark names: tool for ai-session, else other. A row with no such line keeps no hand,
    and reads as his own words, as before: a message from before 21 November, whose line had no mark, one of the Discuss
    box of 9 to 13 November, whose line had other words, and the key take's copy of his words of a clarify, whose line
    is the clarify's answer. The hub cannot tell their hand, and the look's mark says that an AI session or a program
    wrote the words, which would be false for words that he typed. It writes hands only, never a word, and logs how many
    rows it marked. An error is logged, and the start goes on."""
    try:
        with transaction():
            if read_row("SELECT v FROM kv WHERE k=?", (TALK_HANDS_SETTLED,)) is not None:
                return
            rows = DB.execute("SELECT id, ts, text FROM need_talk WHERE who='owner' AND hand IS NULL").fetchall()
            lines = {}          # the time of each line that told the manager words that are not his: [its text]
            if rows:            # one read of the events, at a start, and none in a fleet with no such row
                for e in DB.execute("SELECT created, text FROM events WHERE kind='say' AND text LIKE '[owner%' AND "
                                    "instr(text, 'About Needs-you N-') > 0 AND instr(text, ?) > 0",
                                    (NEED_TALK_NOT_HIS.strip(),)).fetchall():
                    lines.setdefault(e["created"], []).append(e["text"])
            marked = 0
            for r in rows:
                said = f"before answering it: {r['text']}\n(The hub:"       # the line of this message, word for word
                line = next((t for t in lines.get(r["ts"], []) if said in t), None)
                if line is not None:
                    hand = "tool" if line.startswith(f"[owner via {OWNER_TOOL_VIA}]") else "other"
                    DB.execute("UPDATE need_talk SET hand=? WHERE id=?", (hand, r["id"]))
                    marked += 1
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (TALK_HANDS_SETTLED, str(marked)))
            if marked:
                log_row("hub", f"{marked} message(s) of the owner's under cards keep the mark that an AI session or a "
                               f"program wrote them (a one-time repair of owner API 1.316)")
    except Exception as e:
        print_fault()
        log("hub", f"the hands of old messages under cards could not be settled at this start: {type(e).__name__}: {e}")


def settle_key_words():
    """At the start, one time (kv KEY_WORDS_SETTLED, its own key, written in the same transaction), in every fleet,
    after settle_key_takes: the first build of H2 wrote his words of Needs clarification as the key card's talk too,
    and they are its answer, so a clarified card that nothing took the place of showed them twice, as talk and under
    "Your answer". Since this release the clarify writes no talk row, and the take writes his words on the new card.
    The owner's talk row whose text is the card's answer goes from each clarified key card that nothing replaced. It
    deletes rows only, and writes no word of his. A row of the same words that he wrote under the card in another way
    goes too: a talk row is his words of the clarify only by its text. An error is logged, and the start goes on."""
    try:
        with transaction():
            if read_row("SELECT v FROM kv WHERE k=?", (KEY_WORDS_SETTLED,)) is not None:
                return
            id_floor_rows("need_talk")
            once = DB.execute("DELETE FROM need_talk WHERE id IN (SELECT t.id FROM need_talk t JOIN needs n ON "
                              "n.id=t.need WHERE n.kind='secret' AND n.replaced_by IS NULL AND n.answer IS NOT NULL "
                              "AND json_extract(n.secret, '$.clarified') IS NOT NULL AND t.who='owner' AND "
                              "t.text=n.answer)").rowcount
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (KEY_WORDS_SETTLED, str(once)))
            if once:
                log_row("hub", f"{once} clarified key card(s) show the owner's words once, as their answer (a "
                               f"one-time repair of key cards)")
    except Exception as e:
        print_fault()
        log("hub", f"the words of clarified key cards could not be settled at this start: {type(e).__name__}: {e}")


# ---------------------------------------------------------------- a key into each machine's own vault
#
# A machine whose broker keeps the fleet's own store gets a secret only from the central vault (below): it seals the
# value to that machine's pinned vault key (store_key: the key a sealed handover is locked to, which only the owner's
# own command pins), for a grant the owner signed, and the hub carries the sealed copy, which it cannot open. That
# machine's broker opens its copy, has the hub compare the value's fingerprints with the ones the owner's vault
# registered under that reference, and saves it in its own store under the same reference. The copy is dropped when
# the delivery ends. No value reaches the hub, a helper, an agent or a log.
#
# Until 2 November 2026 the owner's app could also seal a copy to every machine itself (owner feature
# secret_deliveries, POST /ui/secrets/deliver). The DevOps plan's track B (V1) took that route out: the central vault
# is the one way a value reaches a server, and a copy reaches a machine only for a grant that the owner signed.
DEPOSIT_WAIT = 7 * 86400        # seconds a sealed copy waits for its machine before it is dropped
DEPOSIT_COPY_MAX = 16384        # characters of one sealed copy: a key or a login is far less
DEPOSIT_RESULT_MAX = 300
AGE_FILE = re.compile(r"-----BEGIN AGE ENCRYPTED FILE-----\n((?:[A-Za-z0-9+/=]{1,64}\n){1,400})"
                      r"-----END AGE ENCRYPTED FILE-----\n?")
DEPOSIT_STATES = {None: "waiting", 1: "delivered", 0: "failed"}


def sealed_copy(text):
    """An age file in ASCII armor sealed to an X25519 key, as the app seals it, with LF line ends, or None. The hub
    cannot open it and does not try: this only refuses what is plainly not a sealed copy, before a broker reads it."""
    if not isinstance(text, str) or len(text) > DEPOSIT_COPY_MAX:
        return None
    text = text.replace("\r\n", "\n")
    m = AGE_FILE.fullmatch(text)
    try:
        head = base64.b64decode(m.group(1).replace("\n", ""), validate=True) if m else b""
    except ValueError:
        return None
    return text if head.startswith(b"age-encryption.org/v1\n-> X25519 ") and b"\n--- " in head else None


def deposit_machines(team=None, t0=None):
    """{machine: entry} for each machine with a worker or a lead (the owner's Mac has neither, so the vault the app
    saves into is never one of these): its agents, and either the agent whose helper carries a copy there and the
    pinned key to seal it to, or what is missing, in vault_grant's codes."""
    team, t0 = team or TEAM, t0 or now()
    groups = {}         # one address is one machine name (validate_team), so this is by name
    for name, a in sorted(team["agents"].items()):
        if a.get("role") in ("worker", "lead") and a.get("machine"):
            groups.setdefault(a["machine"], []).append(name)
    out = {}
    for machine, names in sorted(groups.items()):
        if machine == DOOR_PIN:     # the door's name in the central vault (C49): no copy, and no trust of the app
            out[machine] = {"machine": machine, "agents": names, "carrier": None, "recipient": None,
                            "missing": ["machine_name_kept"]}
            continue
        key, brokers = store_key(team, machine), [n for n in names if team["agents"][n].get("vault") == "broker"]
        carrier, fresh, missing = None, -1, ["no_broker_access"] if not brokers else [] if key else ["no_vault_store"]
        for n in brokers if key else []:
            r, lack = broker_report(n, t0), [] if agent_key(n) else ["agent_without_key"]
            if not r or r.get("broker_recipient") is None:
                lack.append("broker_status_unknown")
            elif r["broker_recipient"] != key:
                lack.append("vault_store_mismatch")
            else:
                lack += [code for code, good in (("broker_without_callers", r.get("callers") is True),
                                                 ("helper_without_deposits", "secret_deposits" in r["features"]),
                                                 ("broker_without_deposits", r.get("deposits") is True)) if not good]
            if not lack and (r.get("broker_read_at") or 0) > fresh:
                carrier, fresh = n, r.get("broker_read_at") or 0
            elif lack and (not missing or len(lack) < len(missing)):
                missing = lack
        out[machine] = {"machine": machine, "agents": names, "carrier": carrier, "recipient": key if carrier else None,
                        "missing": [] if carrier else missing}
    return out


def deposit_view(row):
    """One delivery, for the owner: never its copy. A delivery that ended well before the owner replaced the value
    of its secret holds the old value: the new one is on its way, so its state is waiting."""
    old = row["finished"] and row["ok"] == 1 and value_old(row, secret_value(row["login"]))
    return {"id": row["id"], "state": "waiting" if old or not row["finished"] else DEPOSIT_STATES[row["ok"]],
            "agent": row["agent"], "created": row["created"], "taken": row["released"], "finished": row["finished"],
            "result": row["result"]}


def latest_deposits(ref):
    """{machine: the newest delivery of this secret to that machine}."""
    return {r["machine"]: r for r in q("SELECT * FROM deposits WHERE id IN (SELECT MAX(id) FROM deposits WHERE login=? "
                                       "GROUP BY machine)", (ref,))}


def delivery_words(ref, holders, told=True):
    """What the hub knows of this secret in the vaults of these agents' machines, in sentences: its deliveries there,
    and a machine that could take one and got none. A machine that takes no delivery is left out, because what its
    vault holds is not the hub's to say: an older vault can hold a value that came another way. told: the reader gets
    the delivery notice (finish_deposit tells the manager only)."""
    machines, done, by = deposit_machines(), latest_deposits(ref), {}
    for m in sorted({agents()[a]["machine"] for a in holders if a in agents()}):
        state = deposit_view(done[m])["state"] if m in done else "none" if machines.get(m, {}).get("carrier") else None
        if state:
            by.setdefault(state, []).append(m)

    def vaults(names):
        return ("the vault of " if len(names) == 1 else "the vaults of ") + \
            (names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1])
    said = {"delivered": lambda v: f"{v[0].upper()}{v[1:]} {'has' if v.startswith('the vault ') else 'have'} it.",
            "waiting": lambda v: f"It is on its way to {v}" + (": the hub tells you when it is there." if told else "."),
            "failed": lambda v: f"It did not reach {v}: the hub sends it again from the central vault.",
            "none": lambda v: f"It has not reached {v} yet."}
    return [said[state](vaults(by[state])) for state in ("delivered", "waiting", "failed", "none") if state in by]


def deposit_waiting(did, agent):
    """The delivery that this agent's helper carries, while it waits, or None. DELIVERY_MATCH asks the same in SQL."""
    row = q1("SELECT * FROM deposits WHERE id=? AND agent=?", (did, agent))
    return row if row and not row["finished"] else None


def finish_deposit(row, ok, text, t0=None):
    """End one delivery, drop its copy, and tell the manager quietly: it comes with his next read and wakes nobody,
    because the owner watches it in the app and the manager only needs to know when an agent there can use it."""
    t0 = t0 or now()
    q("UPDATE deposits SET ok=?, result=?, finished=?, ciphertext=NULL WHERE id=?", (1 if ok else 0, text, t0, row["id"]))
    if ok:
        account_key_delivered(row["machine"], row["login"])     # the AI providers build, D25 (lane B2)
    entry = logins().get(row["login"]) or {}
    name = f"The API key {entry['env']}" if entry.get("env") else f"The login {entry.get('title') or row['login']}"
    holders = sorted(a for a, x in agents().items() if x.get("machine") == row["machine"]
                     and row["login"] in secret_grants(a))
    if ok:
        said = f"[hub] {name} ({row['login']}) is now in the vault of {row['machine']}" + \
            (f", where {', '.join(holders)} hold{'s' if len(holders) == 1 else ''} it: a task session that starts "
             f"from now on has it." if holders else ".")
    else:                   # the reconciler tries again by itself, while an agent there holds the secret
        said = f"[hub] {name} ({row['login']}) did not reach the vault of {row['machine']}: {text} The hub " \
               f"sends it again from the central vault in {CENTRAL_RETRY // 3600} hours, while an agent there holds it."
    emit(manager_name(), "say", said, extra={"quiet": True})
    log(row["agent"], f"delivery {row['id']} of {row['login']} to {row['machine']}: {'done' if ok else 'failed: ' + text}")
    secret_wakes(t0)        # owner feature secret_requests: a task that waits for this secret on that machine


def held_on(machine, ref):
    """True while an agent of this machine holds this secret by the grants of team.json now."""
    return any(a.get("machine") == machine and ref in secret_grants(name) for name, a in agents().items())


def deposit_refusal(r):
    """None while a waiting delivery can still go into its machine's vault, else why not, in one sentence: its carrier
    lost its broker access, the machine's pinned key changed since the copy was sealed, no agent there holds the
    secret any more (the grant again, as at its sealing), or the owner replaced the value since (value_old)."""
    if agents().get(r["agent"], {}).get("vault") != "broker":
        return f"{r['agent']} has no broker access any more."
    if store_key(TEAM, r["machine"]) != r["recipient"]:
        return "Its server's vault key changed since the copy was sealed."
    if not held_on(r["machine"], r["login"]):
        return "No agent of its server holds it any more."
    if value_old(r, secret_value(r["login"])):
        return "The owner replaced its value after this copy was sealed."
    return None


DEPOSITS_OPEN = "SELECT * FROM deposits WHERE finished IS NULL"         # expire_deposits' rows


def expire_deposits(t0):
    """A copy that its machine did not take in DEPOSIT_WAIT is dropped, and so is one that its machine may not take
    any more (deposit_refusal): no broker could take it, or no agent there holds it."""
    for r in q(DEPOSITS_OPEN):
        why = "Its server did not take it in a week." if t0 - r["created"] > DEPOSIT_WAIT else deposit_refusal(r)
        if why:
            finish_deposit(r, False, why, t0)


# ---------------------------------------------------------------- the central vault (owner feature central_vault)
#
# The owner, 24 October 2026: one central vault on the hub's server holds every secret, and each server's vault gets
# only the secrets its agents hold grants for. It is a service of its own, with a user of its own, and the hub's user
# can neither read its files nor replace its program (HUB-INSTALL.md, "The central vault"). It trusts the hub as a
# machine's broker does, except where one call would give everything away: it seals a copy only to a server key the
# owner signed (a pin), and its backup only to a recovery key the owner signed. So a hub that is broken into cannot
# add a server of its own and pull every secret in one call.
#
# The hub reads its status, passes the owner's own commands through (intake, pin, recovery, since the DevOps
# plan's V1 his signed grants: grant, ungrant, pool, unpool, and since F17's P1 the statements of the list of the
# owner's devices: client-add, client-end), and reconciles: each pinned machine's vault gets the
# secrets its agents hold, that the owner signed for that machine and that the central vault has, sealed there to
# that pin and carried by the deliveries above, and gives back the ones nobody there holds any more. A secret that
# the owner took out of the catalog (Remove from Founderizer) then leaves the central vault too, once no machine's
# vault holds a copy of it (central_removals). Its socket is never asked under LOCK, which every other request needs
# while one call can take CENTRAL_WAIT seconds (central_call).
CENTRAL_SOCKET = "/run/fleet-vault-central/vault.sock"     # the default of CFG["central_vault"]
CENTRAL_WAIT = 10               # seconds one call to the central vault may take
CENTRAL_READ_EVERY = 60         # seconds between two reads of its status
CENTRAL_FRESH = 300             # an ok status older than this is not served: central_vault leaves ui_features
CENTRAL_PASS_EVERY = 60         # seconds between two passes of the reconciler, unless something asks for one sooner
CENTRAL_RETRY = 6 * 3600        # a delivery or a withdrawal that failed waits this long before the reconciler tries again
CENTRAL_BATCH = 16              # sealed copies in one pass; the next pass, one tick later, goes on with the rest
CENTRAL_ANSWER_MAX = 64 * 1024 * 1024      # bytes of one answer: an export carries the whole store
CENTRAL_REQUEST = "central:"    # the request_id of a delivery the reconciler made: "central:<uuid4>"
CENTRAL_MEMBER = "vault/central.json"      # the central vault's export in a copy of the fleet (backup_bundle)
WITHDRAW_WAIT = DEPOSIT_WAIT    # seconds a withdrawal waits for its machine before it is dropped
CENTRAL_START = {"status": None, "read_at": None, "tried_at": 0.0, "error": None, "due": False, "grants": None,
                 "passed_at": 0.0, "said": None, "signing": 0, "signed_at": None,
                 "inventory": None}
CENTRAL_SEEN = "central_seen"   # kv: a central vault answered this hub once, so its silence is news for the manager
# A central vault that never answered this hub (its install on the hub's server never ran or stopped): no news for the
# manager, because nothing was there to start again, but the error report's code `vault` stands for the hub's own server
# once this process counted CENTRAL_NEVER_MISSES failed reads of its status in a row with none that ever answered,
# while the owner's computer has registered its key (owner_key), so a hub that no owner's app reached yet is no fault.
# A count of reads, not a time (about half an hour at CENTRAL_READ_EVERY); a start of the hub counts again from zero.
CENTRAL_NEVER_MISSES = 30
CENTRAL_NEVER = {"misses": 0}
CENTRAL_DOWN = "central_down"   # kv: {since, told} while the central vault that answered once does not answer
CENTRAL = dict(CENTRAL_START)   # what the timers last read, in this process only; CENTRAL_LOCK guards it
CENTRAL_LOCK = threading.Lock()     # held only to read or write CENTRAL: nothing that takes LOCK runs under it
# {(reference, agent): (machine, time)}: the owner's newest grant statement of that secret to that agent that this
# process passed on and the central vault took as new (central_statement), for the press of a key's Give
# (need_give_unsigned). A process that starts again holds none, so a press then needs the Mac to sign once more.
GRANTS_HEARD = {}


def central_call(op, fields=None):
    """One request to the central vault: one JSON line out, one line in, at most CENTRAL_WAIT seconds.

    Never under LOCK, which every other request needs while this one waits: it raises at once when its caller holds
    it, so a call put in the wrong place fails in its first test instead of stalling the hub in production. A socket
    that is missing, closed to the hub's user or silent is a Refusal(503); the vault's own refusal is a Refusal(409)
    with its one sentence, which never holds a value."""
    import socket
    if LOCK._is_owned():
        raise RuntimeError("the central vault is asked while LOCK is held: ask it before or after, never under it")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(CENTRAL_WAIT)
            s.connect(CFG.get("central_vault") or CENTRAL_SOCKET)
            s.sendall((json.dumps(dict(fields or {}, v=2, op=op)) + "\n").encode())
            data = bytearray()          # an export is one line as long as the store file: megabytes
            while not data.endswith(b"\n"):
                chunk = s.recv(1 << 20)
                if not chunk:
                    break
                data += chunk
                if len(data) > CENTRAL_ANSWER_MAX:
                    raise ValueError("the answer is too long")
        answer = json.loads(bytes(data))
    except (FileNotFoundError, ConnectionRefusedError):
        raise Refusal(503, "no central vault answers on this hub") from None
    except PermissionError:
        raise Refusal(503, "the hub's user may not open the central vault's socket") from None
    except socket.timeout:
        raise Refusal(503, f"the central vault did not answer in {CENTRAL_WAIT} seconds") from None
    except (OSError, ValueError):
        raise Refusal(503, "the central vault gave no answer the hub can read") from None
    if not isinstance(answer, dict):
        raise Refusal(503, "the central vault gave no answer the hub can read")
    if answer.get("ok") is not True:
        said = answer.get("error")
        if not (isinstance(said, str) and 0 < len(said) <= 300 and "\n" not in said) or secret_hit(said):
            said = "it gave no reason the hub can pass on"
        raise Refusal(409, f"the central vault refused: {said}")
    return answer


def central_ok(t0=None):
    """True while the last status read of the central vault was ok and is younger than CENTRAL_FRESH."""
    with CENTRAL_LOCK:
        status, at, error = CENTRAL["status"], CENTRAL["read_at"], CENTRAL["error"]
    return status is not None and error is None and at is not None and (t0 or now()) - at < CENTRAL_FRESH


def central_replaces(t0=None, ok=None):
    """True while the central vault answers and its program takes the owner's signed replace of a value (its status
    says replaces: true). Only then is `secret_replace` an owner feature: the app sends a replace to no other. ok:
    central_ok() of now, when the caller has read it already (ui_features reads it one time for a state)."""
    with CENTRAL_LOCK:
        status = CENTRAL["status"]
    return (central_ok(t0) if ok is None else ok) and (status or {}).get("replaces") is True


def central_listed():
    """True while the last status of the central vault says that it has the list of the owner's devices (F17): from then
    on it takes no recovery key and makes no copy of its store. A vault that is silent now keeps what it said last."""
    with CENTRAL_LOCK:
        return isinstance((CENTRAL["status"] or {}).get("clients"), dict)


def vault_print(text, key=True):
    """The fingerprint of one public key of a status answer: the SHA-256 of its bytes in lowercase hex, as the vault
    names a key (vault.key_hash), or of its text for an age recipient (key False). None for a key that is not there."""
    if not isinstance(text, str) or not text:
        return None
    if key:
        try:
            return hashlib.sha256(base64.b64decode(text, validate=True)).hexdigest()
        except ValueError:
            return None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def vault_time(at):
    """An epoch time of a status or of CENTRAL as UTC text, or None."""
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))


def t_see_vault(agent, a):
    """see_vault (the manager; T-12106, for the owner's steps of a recovery of his key with no copy, which the fleet
    must read before and after): the central vault's last status as the hub read it (CENTRAL), read-only. It gives
    counts, times, device names and fingerprints of public keys, and never a value, a title or a label, the store's
    references ("stored", "money", "made", "values", grants, pool) or any bws:// reference: each field is built here
    from a fixed list, and nothing of the status passes whole. owner_keys is the status's count of the keys that sign
    the owner's decisions (vault.decision_keys); with a list of the owner's devices, their fingerprints are those of
    each entry's sign key, and of an iPhone's save key in its place, as decision_keys reads them; with no list, the
    status names no such key and the answer gives the count alone."""
    with CENTRAL_LOCK:
        status, read_at, tried_at, error = CENTRAL["status"], CENTRAL["read_at"], CENTRAL["tried_at"], CENTRAL["error"]
    if not isinstance(status, dict):
        return json.dumps({"read": False, "said": "The hub has no reading of the central vault's status yet.",
                           "tried_at": vault_time(tried_at) if tried_at else None, "error": error})
    clients = status.get("clients") if isinstance(status.get("clients"), dict) else None
    entries = [e for e in (clients or {}).get("entries") or [] if isinstance(e, dict)]
    count, recovery = status.get("owner_keys"), status.get("recovery")
    pins = status.get("pins") if isinstance(status.get("pins"), dict) else {}
    return json.dumps({"read": True, "at": vault_time(read_at), "fresh": central_ok(), "error": error,
            "items": status.get("items") if type(status.get("items")) is int else None,
            "owner_keys": {"count": count if type(count) is int else None,
                           "fingerprints": [vault_print(e.get("save") if e.get("os") == "iphone" else e.get("sign"))
                                            for e in entries] if clients else None},
            "door_sign_public": vault_print(status.get("door_sign_public")),
            "pins": {m: vault_time(p.get("at")) for m, p in sorted(pins.items())
                     if isinstance(m, str) and isinstance(p, dict)},
            "recovery": {"present": isinstance(recovery, str) and bool(recovery),
                         "fingerprint": vault_print(recovery, key=False)},
            "clients": None if clients is None else {
                "count": len(entries),
                "entries": [{"device": e.get("device") if isinstance(e.get("device"), str) else None,
                             "os": e.get("os") if isinstance(e.get("os"), str) else None} for e in entries],
                "ended": clients.get("ended") if type(clients.get("ended")) is int else None}})


def ui_features():
    """The owner features this hub serves now: UI_FEATURES, central_vault only while central_ok(), secret_replace
    only while the central vault also says that it replaces a value (central_replaces), contact_roles only while
    contacts.v2 is on, connected_apps only while the hub's socket for them is open and the gate has forwarded to it
    (capp_ready), connect_offer only while the owner's Mac may turn connected apps on here or waits for them to be
    ready (capp_offer), and the name of each Teams part that this hub serves now (teams_features). recovery_copy of
    UI_FEATURES is left out while the central vault has the list of the owner's devices (central_listed): a recovery
    code opens nothing then. restore of it is left out on a cloud hub, which takes no copy back (ui_restore; its gate
    refuses the route before that). client_list, the name of POST /ui/vault/client (owner API 1.317), is not in the
    list: no app uses that route before the piece that gives each device its list key. pages only while pages_open():
    an app reads the list through app_features, which keeps it only for an app that gets artifacts itself. Its
    signature stays as it is: app/windows/parity.py reads the names that it adds from its text."""
    ok = central_ok()
    return [name for name in UI_FEATURES if (name != "recovery_copy" or not central_listed())
            and (name != "restore" or not cloud_mode())
            and (name != "chat_stop_tool" or chat_stop_tool_ready())
            and (name != "ui_state_stream" or cursor_on())] + \
        (["central_vault"] if ok else []) + \
        (["secret_replace"] if central_replaces(ok=ok) else []) + \
        (["contact_roles"] if contacts_v2() else []) + (["connected_apps"] if capp_ready() else []) + \
        (["connect_offer"] if capp_offer() else []) + (["pages"] if pages_open() else []) + \
        (["tool_read"] if tool_read_open() else []) + (["microsoft"] if microsoft_open() else []) + \
        (["cloud_mtls"] if CFG.get("cloud_ca_dir") and CFG.get("cloud_socket") and CLOUD_SOCKET_ACTIVE else []) + teams_features()


def app_features(pages):
    """ui_features() as one app reads them (GET /ui/state, its head and its cursor's deltas, GET /ui/mobile): "pages"
    only when `pages`, pages_for of that app, which its read asks in the moment of its rows. So a phone or a PC app
    that never said the word gets no such feature (the gate's M1), and the feature and the artifacts on its reports
    follow one answer, also when the key file changes between ui_features' own pages_open() and that answer."""
    return [name for name in ui_features() if name != "pages"] + (["pages"] if pages else [])


def central_due():
    """The next pass reads the status again and reconciles at once: the central vault or the fleet just changed."""
    with CENTRAL_LOCK:
        CENTRAL["due"] = True


def central_pins(status):
    """{machine: recipient} of a status answer's pins, the well-formed ones only."""
    out = {}
    for machine, pin in ((status or {}).get("pins") or {}).items():
        recipient = pin.get("recipient") if isinstance(pin, dict) else None
        if isinstance(machine, str) and isinstance(recipient, str) and AGE_RECIPIENT.fullmatch(recipient):
            out[machine] = recipient
    return out


def central_signatures(status):
    """({(reference, machine)}, {reference}) of a status answer: what the owner signed may reach a machine, by a grant
    to an agent there or by the secret's place in the grantable pool (vault.py sealable). The well-formed ones only;
    the central vault checks each seal itself, so this only spares it the asks it would refuse."""
    grants, pool = (status or {}).get("grants"), (status or {}).get("pool")
    granted = {(str(g["login"]).lower(), g["machine"]) for g in (grants if isinstance(grants, list) else [])
               if isinstance(g, dict) and isinstance(g.get("login"), str) and BWS_REF.fullmatch(g["login"])
               and isinstance(g.get("machine"), str)}
    pooled = {str(ref).lower() for ref in (pool if isinstance(pool, list) else [])
              if isinstance(ref, str) and BWS_REF.fullmatch(ref)}
    return granted, pooled


def central_granted(status):
    """central_signatures' grants for what is taken away or told: None when the status is not there or its `grants`
    does not read, so that a damaged status takes no copy away (door_sealed's keep, door_reconcile), as central_named
    does for the made keys."""
    if not isinstance(status, dict) or not isinstance(status.get("grants"), list):
        return None
    return central_signatures(status)[0]


def central_standing(status):
    """`standing` of GET /ui/vault (owner API 1.219, choice C50): beside each grant that the owner signed and has not
    taken back, and each secret that the owner signed into the grantable pool, whether the hub's own records still hold
    it. {"grants": [{login, agent, machine, held}], "pool": [{login, held}]} in the order of the status, the
    well-formed ones only. vault_view gives it only with a fresh status.

    A grant is held while an agent of any role on its machine holds that secret (team.json agents.<agent>.secrets),
    the manager too, which deposit_machines does not place. The hub sends a copy only to a worker or a lead
    (machine_secrets, central_plan), so held does not say that a copy goes there. A grant for the machine DOOR_PIN,
    the door's name in the central vault, is held while the door holds the secret (team.json door.secrets,
    save_door_grant), as the door's own delivery reads it (door_reconcile); the hub delivers to no server of that
    name. A pooled secret is held while the standing that counts lets the manager hand it out (resource_top: the
    owner's own level, else the default of pool_default), and not after their "Only you". So a rename on the same machine keeps a grant held, and a delete, a move or a take-back
    does not, unless another agent on that machine holds the secret. The hub signs nothing. Called with LOCK held."""
    if not isinstance(status, dict):
        return None
    on = {}             # each machine's secrets, as the agents of any role on it hold them
    for name, a in TEAM["agents"].items():
        if isinstance(a.get("machine"), str):
            on.setdefault(a["machine"], set()).update(str(ref).lower() for ref in secret_grants(name))
    door = {str(ref).lower() for ref in ((TEAM.get("door") or {}).get("secrets") or [])}
    signed = status.get("grants") if isinstance(status.get("grants"), list) else []
    pooled = status.get("pool") if isinstance(status.get("pool"), list) else []
    grants = []
    for g in signed:
        if not (isinstance(g, dict) and isinstance(g.get("login"), str) and BWS_REF.fullmatch(g["login"])
                and isinstance(g.get("agent"), str) and isinstance(g.get("machine"), str)):
            continue
        ref = g["login"].lower()
        held = ref in door if g["machine"] == DOOR_PIN else ref in on.get(g["machine"], ())
        grants.append({"login": ref, "agent": g["agent"], "machine": g["machine"], "held": held})
    return {"grants": grants, "pool": [{"login": ref.lower(), "held": resource_top(f"secret:{ref.lower()}") is not None}
                                       for ref in pooled if isinstance(ref, str) and BWS_REF.fullmatch(ref)],
            "due": central_pool_due(status)}


def central_pool_due(status):
    """The pool statements that the owner's app owes the central vault (owner feature pool_default, owner API 1.328):
    {"login", "in": true} for each secret of the catalog that the standing that counts lets the manager give
    (resource_top) and that the vault's signed pool lacks, and {"login", "in": false} for each secret of that pool that
    is the owner's alone now. An end first, since it only narrows; then by reference. The app signs them under the hood
    with the owner key, a few at each round, so a give of a secret of the default reaches its agent once the vault holds
    that secret's pool statement. Called with LOCK held."""
    _, pooled = central_signatures(status)
    logins = TEAM.get("logins") or {}
    wanted = {str(ref).lower() for ref in logins if BWS_REF.fullmatch(str(ref)) and resource_top(f"secret:{ref}")}
    # a pool only for a vault that serves default_pool, and never over a signed unpool, which only the owner's own
    # pool ends (vault.py refuses it as well)
    unpooled = {str(ref).lower() for ref in status.get("unpooled") or [] if isinstance(ref, str)} \
        if isinstance(status, dict) and status.get("default_pools") is True and \
        isinstance(status.get("unpooled") or [], list) else None
    # a name with no value in the vault: the vault refuses its default_pool, so it is owed none (it would come first in
    # each round and hold the rest; the Door area's read); its unpool is reckoned with the whole wish, never this cut
    stored = {str(ref).lower() for ref in status.get("stored") or [] if isinstance(ref, str)} \
        if unpooled is not None and isinstance(status.get("stored"), list) else None
    owed = (wanted if stored is None else wanted & stored) - pooled - (unpooled or set())
    # an unpool also for a secret that is out of the catalog: the hub reads that as their removal (central_removals), and
    # the vault removes no value that a pool names, so without it the value would stay sealable for good (the Door
    # area's read); a removed name takes no value again, so that unpool costs nothing. Not while the hub runs on a
    # team.json that breaks its own rules (team_problem): such a file can lack secrets that were never removed, and
    # that unpool would last (the coordinator's validator)
    out = pooled - wanted
    if CFG.get("team_problem"):
        catalog = {str(ref).lower() for ref in logins}
        out &= catalog
        owed = set()        # and no new pool from that file either: fail closed both ways (the Door area's read)
    return ([{"login": ref, "in": False} for ref in sorted(out)] +
            ([{"login": ref, "in": True} for ref in sorted(owed)] if unpooled is not None else []))


def central_read(t0=None):
    """Read the central vault's status and keep it. An ok answer is kept with its time; otherwise the one sentence
    that says why is kept, and the last ok answer stays with its own time, so the owner sees how old it is. A vault
    that is not central, or that serves another fleet, is not one this hub uses. Never under LOCK."""
    t0, asked = t0 or now(), now()      # asked: the hub's own clock before the call, whatever time a caller names
    try:
        answer = central_call("status")
        if answer.get("central") is not True or not isinstance(answer.get("pins"), dict):
            raise Refusal(503, "the vault on this socket is not a central vault")
        try:
            fleet = fleet_id()
        except ValueError as e:     # N2: a cloud hub of another fleet's records or a broken hub.json, kept as the error
            raise Refusal(409, str(e)) from None
        if answer.get("fleet") != fleet:
            raise Refusal(409, f"the central vault here serves another fleet, and this hub is fleet {fleet}")
    except Refusal as e:
        with CENTRAL_LOCK:
            news = CENTRAL["error"] != str(e)
            CENTRAL.update(tried_at=t0, error=str(e))
        if news:
            changed()           # the vault's own words reach the owner's screens at once (live_changes)
        central_down_news(t0, str(e))
        return None
    with CENTRAL_LOCK:
        news = CENTRAL["status"] != answer or CENTRAL["error"] is not None
        CENTRAL.update(status=answer, read_at=t0, tried_at=t0, error=None)
    if news:
        changed()
    central_down_news(t0, None)
    central_values(answer, asked)
    return answer


def central_values(status, asked):
    """The hub's record of each replace that the central vault's status names (`values`: the checksum of the copy of
    the newest replace of each login), where the hub has none of it. That is a hub that stopped between the central
    vault's write and its own record (value_replaced): the vault holds the new value, each machine holds the old
    one, and without this only the owner's same Save again would send the new one. The fingerprints of the value
    are not in a status, so such a record takes each one that the owner registered under the reference. asked: the
    time before the status was asked for. A record that the hub made after that is newer than this status, which can
    still name the replace before it: such a record stays. Never under LOCK: it takes LOCK itself. Returns the
    references that it recorded."""
    found, made = (status or {}).get("values"), []
    if not isinstance(found, dict) or not found:
        return made
    with LOCK:
        catalog = logins()      # only a secret of the catalog: a status can name nothing else into the hub's records
        for ref, sha in sorted(found.items(), key=lambda x: str(x[0])):
            if not (isinstance(ref, str) and ref in catalog and isinstance(sha, str)
                    and re.fullmatch(r"[0-9a-f]{64}", sha)):
                continue
            row = secret_value(ref)
            if row is not None and (row["sha256"] == sha or row["at"] >= asked):
                continue
            if value_replaced(ref, sha, {"saved": "replaced"}):
                made.append(ref)
    if made:
        central_due()
    return made


def central_down_news(t0, error):
    """The manager hears it when the central vault, which answered this hub before, has not answered for
    CENTRAL_FRESH seconds: no new secret can be saved and no grant reaches a server until it does, and only the owner
    can start it again, so the manager raises Needs-you (DevOps plan V1). Once for each time it stops, and its return
    is told quietly. error: the read's one sentence, or None for an ok read. Never under LOCK: it takes LOCK itself."""
    with LOCK:
        if error is None:
            CENTRAL_NEVER["misses"] = 0
            if kv_get(CENTRAL_SEEN) is None:        # once: a key written every minute would be news every minute
                kv_set(CENTRAL_SEEN, t0)
            down = kv_get(CENTRAL_DOWN)
            if down is not None:
                kv_set(CENTRAL_DOWN, None)
                if json.loads(down).get("told"):
                    emit(manager_name(), "say", "[hub] The central vault answers again: the owner can save a new "
                                                "secret, and the grants reach their servers. see_vault reads its "
                                                "status.", extra={"quiet": True})
            return
        if kv_get(CENTRAL_SEEN) is None:
            CENTRAL_NEVER["misses"] += 1        # only the error report counts it (error_warnings_now)
            return              # no central vault ever answered here: there is nothing to start again
        down = json.loads(kv_get(CENTRAL_DOWN) or "null") or {"since": t0, "told": False}
        if not down["told"] and t0 - down["since"] >= CENTRAL_FRESH:
            emit(manager_name(), "say", f"[hub] The central vault on the hub's server has not answered for "
                                        f"{int((t0 - down['since']) // 60)} minutes: {error}. Until it answers, the owner "
                                        f"cannot save a new secret and no new grant reaches a server; running agents "
                                        f"keep the keys they have. Only the owner can start it again, so raise "
                                        f"Needs-you for the owner with raise_needs_you.")
            log("hub", f"told {manager_name()} that the central vault does not answer: {error}")
            down["told"] = True
        kv_set(CENTRAL_DOWN, json.dumps(down))


def central_said(text):
    """A problem of the reconciler, in the log once, and again only when it changes: a pass runs every minute."""
    with CENTRAL_LOCK:
        if CENTRAL["said"] == text:
            return
        CENTRAL["said"] = text
    log("hub", text)


def central_grants():
    """What the reconciler reads of team.json, as one value: when it changes (a grant, a machine, the catalog), the
    next pass runs at once instead of within the minute."""
    return json.dumps([sorted(logins()), sorted((name, a.get("machine"), a.get("vault"), sorted(secret_grants(name)))
                                                for name, a in agents().items())])


def newest_holding(machine, ref):
    """(the delivery that says what the vault of one machine holds of one secret, the newest withdrawal), or None for
    each. The delivery: the newest one that ended well or still waits, and only when there is none, the newest one.
    A delivery that failed left the vault as it was, so it does not hide the copy that an earlier one saved: since the
    owner can replace a value, a vault gets a second delivery of a secret that it holds, and that one can fail.
    read_row, because the reconciler reads these under LOCK next to its own writes."""
    return (read_row("SELECT * FROM deposits WHERE login=? AND machine=? ORDER BY (finished IS NULL OR ok=1) DESC, "
                     "id DESC LIMIT 1", (ref, machine)),
            read_row("SELECT * FROM withdrawals WHERE login=? AND machine=? ORDER BY id DESC LIMIT 1", (ref, machine)))


def vault_holds(d, w, pin=None):
    """(held, waiting) of one secret on one machine by the hub's own records, from its newest delivery d and newest
    withdrawal w there: held when that delivery ended ok and no withdrawal made after it ended ok, waiting while
    either of them is open. A secret that is being taken out is still held, and waiting. pin: the machine's central
    pin now, when there is one: a copy counts as held only when it was sealed to that key (DevOps plan V1), so a
    machine whose key changed gets the secret again, sealed to its new key."""
    held = d is not None and d["ok"] == 1 and (pin is None or d["recipient"] == pin) and \
        not (w is not None and w["ok"] == 1 and w["created"] > d["created"])
    return held, (d is not None and d["finished"] is None) or (w is not None and w["finished"] is None)


def central_holdings():
    """{(machine, ref): (delivery, newest withdrawal)} of every secret the hub's records place on a machine, with the
    delivery of newest_holding: the newest one that ended well or still waits, else the newest one."""
    out = {}
    for r in read_rows("SELECT * FROM deposits WHERE id IN (SELECT COALESCE(MAX(CASE WHEN finished IS NULL OR ok=1 "
                       "THEN id END), MAX(id)) FROM deposits GROUP BY login, machine)"):
        out[(r["machine"], r["login"])] = (r, None)
    for r in read_rows("SELECT * FROM withdrawals WHERE id IN (SELECT MAX(id) FROM withdrawals GROUP BY login, "
                       "machine)"):
        out[(r["machine"], r["login"])] = (out.get((r["machine"], r["login"]), (None, None))[0], r)
    return out


def central_held(pins=None):
    """{machine: [refs]} that each machine's vault holds by the hub's own records (vault_holds), each sealed to the
    machine's central pin when pins ({machine: recipient}) are given."""
    out = {}
    for (machine, ref), (d, w) in central_holdings().items():
        if vault_holds(d, w, None if pins is None else pins.get(machine) or "")[0]:
            out.setdefault(machine, []).append(ref)
    return {machine: sorted(refs) for machine, refs in sorted(out.items())}


def can_withdraw(carrier, t0=None):
    """True when this carrier's helper carries a withdrawal (secret_withdrawals) and its machine's broker takes one
    (its status says withdrawals: true). A broker's program is a root-owned copy that no release brings up to date, so
    a new helper beside an old broker would only collect the broker's refusals."""
    report = broker_report(carrier, t0) or {}
    return "secret_withdrawals" in (report.get("features") or []) and report.get("withdrawals") is True


def key_stamp(agent):
    """A number that changes when the vault of this agent's machine took a new delivery of a key that the agent
    reads: the id of the newest such delivery that ended well, or 0. A check event carries it, and a helper that
    kept the agent's keys for its checks in memory reads them again when it changes (fleet.py check_keys), so a
    check gets the new value after the owner replaced one. read_row: a check is sent inside a transaction."""
    machine, refs = (agents().get(agent) or {}).get("machine"), [ref for ref, _env in read_secrets(agent)]
    if not machine or not refs:
        return 0
    row = read_row(f"SELECT MAX(id) n FROM deposits WHERE machine=? AND ok=1 AND login IN "
                   f"({','.join('?' * len(refs))})", (machine, *refs))
    return (row["n"] if row else None) or 0


def can_replace(carrier, t0=None):
    """True when the broker of this carrier's machine puts a new value in the place of a delivered one (its status
    says replaces: true). An older broker refuses another value under a reference that it holds, so the hub sends it
    no delivery of a replaced value while it holds the old one: its program follows the release, and the next pass
    after its report sends it."""
    return (broker_report(carrier, t0) or {}).get("replaces") is True


CENTRAL_MADE = CENTRAL_REQUEST + "made:"    # the request_id of a delivery of a key that may be a made key: below


def keeps_made_keys(carrier, t0=None):
    """True when the vault of this carrier's machine keeps a key that the fleet made out of each session and check:
    its status says made_keys: true (vault.py read and swap_value), and the helper reports the word in security.vault.
    An older broker program, a server before its root step and Fleet Vault on a Mac say nothing, so the hub plans no
    made key for them (central_plan). The report is the helper's: a process of the agent can forge it. So the hub
    gives the copy of such a key only to a request of the vault itself that says the same word (helper_deposit)."""
    return (broker_report(carrier, t0) or {}).get("made_keys") is True


def central_unmade(status):
    """The references that this status of the central vault names as values that it holds and did not make itself:
    its `stored` less its `made` (vault.py central_status). None when its program makes no key (its status does not
    say `makes`), so that it holds none either. Each other reference counts as a made key: a key that the central
    vault made after this status was read is in no list of it, so only a newer status says what it is. A status that
    is not there names none."""
    if not isinstance(status, dict):
        return frozenset()
    if status.get("makes") is not True:
        return None
    made, stored = status.get("made"), status.get("stored")
    if not (isinstance(made, dict) and isinstance(stored, list)):
        return frozenset()
    return frozenset(str(ref).lower() for ref in stored) - {str(ref).lower() for ref in made}


def not_made(ref, unmade):
    """True when this reference is surely no key that the central vault made, by central_unmade's answer."""
    return unmade is None or ref in unmade


def central_named(status):
    """The references that this status of the central vault names as keys that it made (`made`): an empty set for a
    program that makes none, and None when the status cannot say (no status, or lists that do not read). central_unmade
    is the strict reading, for what goes out (a delivery, a seal for the door); this one is for what is taken away or
    told (a withdrawal, the door's keep list, the reason of a key that a read left out): a status that cannot say takes
    nothing away, so a damaged status does not empty each vault of an older program, nor the door."""
    if not isinstance(status, dict):
        return None
    if status.get("makes") is not True:
        return frozenset()
    made, stored = status.get("made"), status.get("stored")
    if not (isinstance(made, dict) and isinstance(stored, list)):
        return None
    return frozenset(str(ref).lower() for ref in made)


def secret_value(ref):
    """The record of the value that the owner replaced under this reference, or None when he replaced none:
    {login, at, sha256, prints}. read_row: the reconciler and a vault's routes read it under LOCK."""
    return read_row("SELECT * FROM secret_values WHERE login=?", (ref,))


def value_old(delivery, value):
    """True when this delivery was sealed before the owner replaced the value of its reference: its copy holds the
    old value. Two rules, and either one says it. Its number is not after the newest delivery that there was when
    the hub recorded the replace: no clock is in that. Or its time is before the record's: a delivery has the time
    at which its pass of the reconciler started, which is before its seal, and the record has a time after the
    central vault took the new value, so this also names a delivery that a pass from before the replace makes after
    it. A delivery that is not old was sealed from the new value. value: the secret_values row, or None."""
    return value is not None and delivery is not None and (
        delivery["id"] <= value["after"] or delivery["created"] < value["at"])


def value_replaced(ref, sha256, answer, t0=None):
    """The owner replaced the value of this reference in the central vault (its answer to an intake with his signed
    statement): the hub's own part of it, under the caller's LOCK. True when this is news.

    The record: when, the checksum of the owner's copy, and the fingerprints of the value now, as the central vault
    named them. From then on a copy that a machine took before is old (value_old), so the reconciler sends each
    machine that holds one a new delivery, which its vault puts in the place of the old value (central_plan, and
    `replaces` of helper_deposit). Each delivery of this reference that still waits ends here: its copy holds the old
    value. The door's copy row goes too, so its next minute seals the new value for the door, which writes it over
    its file of this reference (door_reconcile). The old value's fingerprints stay, as those of a secret that the
    owner removed: the hub goes on masking the old value in texts.

    "same" is the central vault's answer to a statement that it took before: a retry after a hub that stopped between
    the vault's write and this record, so the record is written when it is not this replace's own. The hub also
    reads such a replace in the vault's status by itself (central_values, with answer {"saved": "replaced"} and no
    fingerprints). "new" is a login
    that the central vault did not hold. A machine's vault can still hold a value under it, which came there before
    the central vault held each secret, so the record is written for it too: nothing is sent to a machine that holds
    no copy."""
    t0 = t0 or now()
    saved, row = answer.get("saved"), secret_value(ref)
    if saved not in ("new", "replaced", "same"):
        return False
    found = answer.get("fingerprints")
    prints = [{k: x[k] for k in ("kind", "hash", "len")} for x in found] \
        if isinstance(found, list) and (found == [] or fingerprint_items(found)) else None
    if saved == "same" and row is not None and row["sha256"] == sha256:
        # This replace is on record: a repeat of it changes nothing. One thing more: a record that the hub made from
        # the vault's status (central_values) has no exact fingerprints, and the vault's answer names them now.
        if prints is not None and row["prints"] != json.dumps(prints, sort_keys=True):
            with transaction():
                DB.execute("UPDATE secret_values SET prints=? WHERE login=?", (json.dumps(prints, sort_keys=True), ref))
        return False
    if prints is None:      # a central vault that names none: each fingerprint under the reference, as before
        prints = [{"kind": kind, "hash": r["hash"], "len": r["len"]} for kind in ("password", "totp")
                  for r in read_rows("SELECT hash, len FROM secrets WHERE label=? ORDER BY id",
                                     (fingerprint_label(ref, kind),))]
    with transaction():
        after = DB.execute("SELECT COALESCE(MAX(id), 0) FROM deposits").fetchone()[0]
        DB.execute("INSERT INTO secret_values(login,at,after,sha256,prints) VALUES(?,?,?,?,?) ON CONFLICT(login) DO "
                   "UPDATE SET at=excluded.at, after=excluded.after, sha256=excluded.sha256, prints=excluded.prints",
                   (ref, t0, after, sha256, json.dumps(prints, sort_keys=True)))
        DB.execute("UPDATE deposits SET ok=0, result=?, finished=?, ciphertext=NULL WHERE login=? AND finished IS NULL",
                   ("The owner replaced its value after this copy was sealed.", t0, ref))
        DB.execute("DELETE FROM door_copies WHERE login=?", (ref,))
    log("owner", f"replaced the value of {ref} in the central vault: each vault that holds a copy gets the new one")
    return True


def machine_secrets(m):
    """The secrets that the agents of one machine of deposit_machines hold (secret_grants), in lower case: what the hub
    wants on that machine before the owner's signatures and the central vault's inventory (central_plan,
    central_deliver). One rule for the two of them. central_standing marks a signed grant held by a wider rule, an
    agent of any role on its machine, while the hub sends a copy only to a worker or a lead."""
    return {str(ref).lower() for agent in m["agents"] for ref in secret_grants(agent)}


def central_plan(pins, inventory, t0, signed=(frozenset(), frozenset()), status=None):
    """What one pass of the reconciler does: ([(machine, ref, carrier)] to seal and deliver, [(machine, ref, carrier)]
    to withdraw). It writes nothing; called with LOCK held.

    Only a machine with a carrier (deposit_machines) whose central pin is its broker's key takes part: one without a
    pin (not_pinned) or with another key pinned (pin_mismatch) is left out, and vault_view says why. There the vault
    should hold what its agents hold, what the owner signed for that machine (signed, central_signatures: a grant to
    an agent there, or the secret in the grantable pool) and what the central vault has, and gets each of those it
    does not hold, sealed to its pin of now, and does not wait for. What it holds that none of its agents holds, or
    that the owner no longer signs for it, goes back, but only a secret the central vault holds: one it lacks came
    from somewhere else, and nothing here takes that away. What failed lately waits CENTRAL_RETRY first, unless it
    was sealed to another key than the pin of now. A secret that is not in the catalog is not sent, because the
    carrier's vault would refuse it (helper_deposit), and it is not taken back either while an agent holds it.

    A copy that the vault took before the owner replaced the value of its reference is old (value_old): the vault
    gets the new value in a delivery that it puts in the place of the old one, when its broker says that it does so
    (can_replace); until then it keeps the old value. A delivery that failed before the replace waits for nothing.

    A key that the central vault made (vault.py make) goes only to a machine whose vault keeps it out of each session
    and check (keeps_made_keys). For each other machine, the vault should hold only what this central status names as
    a value that the central vault did not make (central_unmade; status: the one that the pins and the signatures came
    from, else the one that the hub read last), so a key that was made after that read goes there in no case. A made
    key that such a machine holds from before (its vault was put back to an older program) goes back, as each secret
    that the vault should not hold, but only when the status names it as made (central_named): a reference that it
    cannot say of stays where it is, neither sent nor taken back."""
    holdings, catalog, deliver, withdraw = central_holdings(), logins(), [], []
    granted, pooled = signed
    if status is None:
        with CENTRAL_LOCK:
            status = CENTRAL["status"]
    unmade, named = central_unmade(status), central_named(status)
    values = {r["login"]: r for r in read_rows("SELECT * FROM secret_values")}
    # the newest delivery of each secret to each machine that failed: what waits CENTRAL_RETRY, when it is newer than
    # the delivery of the holding and was sealed from the value of now
    failed = {(r["machine"], r["login"]): r for r in read_rows(
        "SELECT * FROM deposits WHERE id IN (SELECT MAX(id) FROM deposits WHERE ok=0 GROUP BY login, machine)")}
    for name, m in sorted(deposit_machines(None, t0).items()):
        pin = pins.get(name)
        if not m["carrier"] or not pin or pin != m["recipient"]:
            continue
        keeps = keeps_made_keys(m["carrier"], t0)
        signed_here = {ref for ref in machine_secrets(m)
                       if ref in inventory and ((ref, name) in granted or ref in pooled)}
        desired = {ref for ref in signed_here if keeps or not_made(ref, unmade)}
        unknown = {ref for ref in signed_here - desired if named is None or ref not in named}
        withdraws, replaces = can_withdraw(m["carrier"], t0), can_replace(m["carrier"], t0)
        for ref in sorted(desired | {ref for machine, ref in holdings if machine == name}):
            d, w = holdings.get((name, ref), (None, None))
            held, waiting = vault_holds(d, w, pin)
            if waiting:
                continue
            old = value_old(d, values.get(ref))     # the owner replaced the value after this copy was sealed
            f = failed.get((name, ref))
            lately = f is not None and (d is None or f["id"] >= d["id"]) and f["recipient"] == pin \
                and not value_old(f, values.get(ref)) and t0 - f["finished"] < CENTRAL_RETRY
            if ref in desired and (not held or (old and replaces)):
                if ref in catalog and not lately:
                    deliver.append((name, ref, m["carrier"]))
            elif held and ref not in desired and ref not in unknown and ref in inventory and withdraws:
                if not (w is not None and w["ok"] == 0 and w["created"] > d["created"]
                        and t0 - w["finished"] < CENTRAL_RETRY):
                    withdraw.append((name, ref, m["carrier"]))
    return deliver, withdraw


def central_sealed(answer, ref, machine, pin):
    """The copy in a seal answer, checked as a copy from the owner's app is (POST /ui/secrets/deliver): for this
    secret and this machine, sealed to its pin, an armored age file with the checksum it names, and no registered
    value in plain text."""
    text = sealed_copy(answer.get("ciphertext"))
    if text is None or text != answer.get("ciphertext") or str(answer.get("login") or "").lower() != ref \
            or answer.get("machine") != machine or answer.get("recipient") != pin \
            or hashlib.sha256(text.encode()).hexdigest() != answer.get("sha256"):
        raise Refusal(502, "its sealed copy is not the one the hub asked for")
    if secret_hit(text):
        raise Refusal(422, "its sealed copy holds a registered value in plain text")
    return text


def central_deliver(machine, ref, text, pin, t0):
    """One sealed copy of the central vault's into a delivery, as deliver_secret makes one for a copy of the owner's
    app, if the machine still takes it now: a carrier, the pin still its broker's key, the secret still in the catalog
    and held by one of its agents, and nothing of it held or waiting there, except a copy of a value that the owner
    replaced since (value_old). The seal came from the socket outside LOCK, so each of those is read again here.
    Called with LOCK held; returns the delivery's id, or None.

    A copy of a key that may be a made key (the central status that the hub read last does not name it as another
    value: central_unmade) goes only to a machine whose vault keeps such a key out of sessions (keeps_made_keys), and
    its request_id starts with CENTRAL_MADE: the hub gives that copy only to a request of a vault that says so itself
    (helper_deposit). Whether a reference is a made key never changes, so that word of the row stays true."""
    m, entry = deposit_machines(None, t0).get(machine), logins().get(ref)
    d, w = newest_holding(machine, ref)
    held, waiting = vault_holds(d, w, pin)
    value = secret_value(ref)
    with CENTRAL_LOCK:
        made = not not_made(ref, central_unmade(CENTRAL["status"]))
    # A copy that the vault holds stops a new one, but not a copy of the value that the owner replaced since. And a
    # pass that started before the replace can carry a seal of the old value: it makes no delivery, the next one does.
    if not m or not m["carrier"] or m["recipient"] != pin or entry is None or \
            ref not in machine_secrets(m) or (made and not keeps_made_keys(m["carrier"], t0)) or \
            waiting or (held and not value_old(d, value)) or (value is not None and t0 < value["at"]):
        return None
    with transaction():
        did = DB.execute("INSERT INTO deposits(login,machine,agent,recipient,sha256,ciphertext,request_id,created) "
                         "VALUES(?,?,?,?,?,?,?,?)", (ref, machine, m["carrier"], pin,
                                                     hashlib.sha256(text.encode()).hexdigest(), text,
                                                     (CENTRAL_MADE if made else CENTRAL_REQUEST) + str(uuid.uuid4()),
                                                     t0)).lastrowid
        event_rows([(m["carrier"], "deposit", None, f"deliver {entry.get('env') or entry['title']} into this "
                                                    f"machine's vault", {"deposit": did, "login": ref})], t0)
    log("hub", f"sealed {ref} for the vault of {machine} from the central vault ({m['carrier']} carries it)")
    return did


def central_withdraw(plan, t0):
    """The withdrawals of one pass and the event of each to its carrier, in one transaction. Called with LOCK held;
    returns their ids."""
    catalog, events, made = logins(), [], []
    with transaction():
        for machine, ref, carrier in plan:
            wid = DB.execute("INSERT INTO withdrawals(login,machine,agent,created) VALUES(?,?,?,?)",
                             (ref, machine, carrier, t0)).lastrowid
            entry = catalog.get(ref) or {}
            events.append((carrier, "withdraw", None, f"take {entry.get('env') or entry.get('title') or ref} out of "
                                                      f"this machine's vault", {"withdraw": wid, "login": ref}))
            made.append(wid)
        event_rows(events, t0)
    for machine, ref, carrier in plan:
        log("hub", f"asked the vault of {machine} to give back {ref}, which no agent there holds ({carrier} carries "
                   f"it)")
    return made


RESTORE_KEPT = ".restore-kept.json"     # beside the records: what a restore of an older copy kept (kept_references)
RESTORE_KEPT_MAX = 4 << 20              # its bytes at most: some 20,000 entries; a longer one is not trusted


def kept_references(db_path):
    """The secrets that a restore of an older copy kept out of removal (backlog item 25, design B, Miguel's card N-509:
    "Keep them, and show them in Secrets"), as a frozenset of lower-case bws:// references, or None when the kept file
    cannot be trusted, and then central_removals removes nothing.

    The kept file is `<db>.restore-kept.json`, beside the records, as owner_knowledge's `.restore-knowledge.json` is: no
    copy of the fleet carries it, and a restore never reads one from a copy (design 5.2). Its shape, which only this
    function reads, is one JSON object:

        {"v": 1, "kept": [{"login": "bws://<uuid>", "title": "<the catalog's title>", "kind": "<the catalog's kind>",
                           "env": "<the catalog's env>" or null, "at": <unix time of the restore that kept it>}, ...]}

    "v" is the integer 1; "kept" is a list, which may be empty; each entry is an object with at least those five
    fields of those types (an int of any size or a finite float for "at", never a bool); "login" matches BWS_REF
    whole, with no space or other character around it, its hex digits in either case. Other fields, of the object or
    of an entry, are not read here: an entry's "grant" and "pooled" (kept_entry) are read only by kept_grant, which
    takes one of another shape as no record.

    - No `db_path` (records with no file): frozenset(), as there is no place for the file.
    - No kept file and no `<kept file>.staged`: frozenset(), the state of a fleet that had no such restore.
    - A `<kept file>.staged` (a restore's list that no start has merged yet), whatever the kept file holds; a kept file
      that is not a regular file (a folder, a fifo: never waited on), longer than RESTORE_KEPT_MAX bytes, not UTF-8,
      not JSON (also too deeply nested) or not of the shape above; a link to nowhere; or one that cannot be read (any
      other OSError): None.

    A same-server restore writes it (kept_staged, kept_restored); Put back and Delete for good rewrite it (kept_write).
    A read of one small file, under the caller's LOCK if it holds it."""
    if not db_path:
        return frozenset()
    entries = kept_list(db_path)
    return None if entries is None else frozenset(entry["login"].lower() for entry in entries)


def kept_list(db_path):
    """The entries of the kept file (kept_references), each as the file holds it: [] for no file, None when it cannot
    be trusted, also while a restore's `.staged` list waits for a start."""
    path = db_path + RESTORE_KEPT
    if os.path.lexists(path + ".staged"):
        return None
    return kept_file_entries(path)


def kept_file_entries(path):
    """The entries of one kept file of the shape that kept_references gives, as a list: [] when there is no file, None
    when it cannot be trusted (kept_references says when)."""
    try:
        # never a wait: a fifo or another file that is not a regular one is not trusted, and its open does not block
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            text = f.read(RESTORE_KEPT_MAX + 1)
        if len(text) > RESTORE_KEPT_MAX:
            return None
        data = json.loads(text.decode("utf-8"))
    except FileNotFoundError:
        return None if os.path.lexists(path) else []        # a link to nowhere is not a missing file
    except (OSError, ValueError, RecursionError):
        return None
    if not (isinstance(data, dict) and type(data.get("v")) is int and data["v"] == 1
            and isinstance(data.get("kept"), list)):
        return None
    for entry in data["kept"]:
        if not (isinstance(entry, dict) and isinstance(entry.get("login"), str) and BWS_REF.fullmatch(entry["login"])
                and isinstance(entry.get("title"), str) and isinstance(entry.get("kind"), str)
                and "env" in entry and (entry["env"] is None or isinstance(entry["env"], str))
                and (type(entry.get("at")) is int or type(entry.get("at")) is float and math.isfinite(entry["at"]))):
            return None
    return data["kept"]


CATALOG_HAD = "catalog_had"     # kv: which secrets the catalog of this hub's own records has had (catalog_record)


def catalog_record():
    """(when it began, the lower-case references) of the record of the secrets that the catalog of this hub's own
    records has had, or None before the first pass of the reconciler. Only such a secret can be one that the owner took
    out, so central_removals gives no other; the kept list names each other value that the vault holds (kept_unknown).
    The record counts for one generation of the hub's records (kv db_id) alone: a hub that was just set up has none,
    and the one that a restored copy brings is about another catalog (take_restore takes it out of the copy, and
    catalog_started ends one of an earlier fleet). A record that cannot be read, whole and as it was written, is none."""
    try:
        record = json.loads(kv_get(CATALOG_HAD) or "null")
        at, refs = float(record["at"]), record["refs"]
        if record["db"] == kv_get("db_id") and isinstance(refs, list) and all(isinstance(ref, str) for ref in refs):
            return at, frozenset(refs)
    except (ValueError, TypeError, KeyError, OverflowError):
        pass
    return None


def catalog_started():
    """At the hub's start: a catalog with no secret at all ends the record of what it had (catalog_record). That is the
    first team.json of a hub that was set up again over records that are still there (hubsetup.own_team: the server
    has a new address or port, or its checkout is new), so nobody removed the secrets that the record names, and the
    next pass begins it anew: the kept list has each value that the vault holds. A Remove that still waits for a
    machine's copy at such a start goes there too. The start does it and not the setup, because a hub that runs during
    a setup writes the record again at its next pass."""
    if not logins() and (catalog_record() or (None, None))[1]:
        kv_set(CATALOG_HAD, None)


def catalog_had(refs):
    """Add these references to the record of what the catalog has had (catalog_record), and begin it when this
    generation of the records has none. No entry leaves it: a removal can wait long for the last machine's copy."""
    with LOCK:
        at, had = catalog_record() or (None, frozenset())
        more = had | {ref.lower() for ref in refs if isinstance(ref, str) and BWS_REF.fullmatch(ref)}
        if at is None or more != had:
            kv_set(CATALOG_HAD, json.dumps({"db": kv_get("db_id"), "at": now() if at is None else at,
                                            "refs": sorted(more)}, separators=(",", ":")))


def kept_unknown():
    """The secrets that the central vault held at the reconciler's last read of its inventory and that the catalog of
    this hub's records never had (catalog_record), as entries of the kept list (kept_entry). The vault gives no title
    and no kind, so each has its reference as its title and is a login, kept since the record began; and with no
    record of a pool, Put back gives it to nobody. They stand in no file: central_removals leaves them alone by the
    same record."""
    with CENTRAL_LOCK:
        inventory = CENTRAL.get("inventory") or frozenset()
    record = catalog_record()
    if record is None:
        return []
    at, had = record
    return [kept_entry(ref, {}, at) for ref in sorted(inventory - had)]


KEPT_SAID = "catalog_kept_said"     # kv: the record of the catalog that kept_say told of, and all that it named
KEPT_SAY_MOST = 40                  # secrets that the manager's message names one by one


def kept_say():
    """Once for each record of the catalog (catalog_record), at the end of the pass that began it: one log line and one
    message to the manager that count the secrets that the kept list has by that record alone (kept_unknown, and not in
    the kept file) and that no earlier message named, and say for each the day of the owner's Remove, as the log has
    it (save_team_entry), and the machines that still hold a copy. No title and no value, and no word when there is
    none. While the hub cannot trust its kept file it waits. Never under LOCK: the log is long, and this reads it
    once."""
    path, record = CFG.get("db_path"), catalog_record()
    kept = kept_references(path)
    if not path or kept is None or record is None:
        return
    of = [kv_get("db_id"), record[0]]
    try:
        said = json.loads(kv_get(KEPT_SAID) or "null")
        told, named = said["of"], {str(ref) for ref in said["refs"]}
    except (ValueError, TypeError, KeyError):
        told, named = None, set()
    if told == of:
        return
    refs = [entry["login"] for entry in kept_unknown() if entry["login"] not in kept | named]
    lines = []
    if refs:
        pressed = {r["what"].split()[2].lower(): item_day(r["ts"]) for r in db_read(
            "SELECT ts, what FROM log WHERE agent='owner' AND what LIKE 'deleted login bws://%' ORDER BY id")}
        held = central_held()
        for ref in refs[:KEPT_SAY_MOST]:
            on = [machine for machine, had in held.items() if ref in had]
            lines.append(f"- {ref}: " + (f"Remove pressed on {pressed[ref]}" if ref in pressed else
                                         "no Remove in the log") +
                         (f"; a copy is still on {', '.join(on)}" if on else "; no machine holds a copy"))
        if len(refs) > KEPT_SAY_MOST:
            lines.append(f"- and {len(refs) - KEPT_SAY_MOST} more")
    said = f"The central vault holds {len(refs)} secret(s) that the fleet's catalog does not have"
    with transaction():
        kv_set_rows(KEPT_SAID, json.dumps({"of": of, "refs": sorted(named.union(refs))}, separators=(",", ":")))
        if refs:
            log_row("hub", f"{said}: it keeps them, and they are on the kept list")
            event_rows([(manager_name(), "say", None, f"[hub] {said}. The hub removes none of them and gives them to "
                         "no agent. The owner sees them on the Secrets page, where Put back or Delete for good settles "
                         "each one:\n" + "\n".join(lines), LATER_SAY)], now())


KEPT_LOCK = threading.Lock()    # one write of the kept file at a time (kept_write): Put back, Delete, a restore


def kept_entry(ref, entry, at, grant=None, pooled=None):
    """One entry of the kept file for a catalog entry (kept_references gives the shape), with the secret's pool as it
    stood before the restore unpooled it: `grant`, the standing that the owner's app signs its pool at
    (resource_standing: {"max", "to", "by"}, or None where only the owner gives it: their "Only you", a key that moves
    money, a fleet key, one that the vault already held out of its pool), and `pooled`, whether the central vault's
    last status named it in the pool. Both are None when the hub had no status of the central vault to read."""
    return {"login": ref.lower(), "title": str(entry.get("title") or ref), "kind": str(entry.get("kind") or "login"),
            "env": entry["env"] if isinstance(entry.get("env"), str) else None, "at": at, "grant": grant,
            "pooled": pooled}


def kept_grant(entry):
    """(grant, pooled) of a kept entry (kept_entry), each as Put back and the list give it: a grant only when it is an
    object whose "max", "to" and "by" are text, and pooled only when it is true or false. An entry with no record, or
    one of another shape, gives (None, None): the owner's app then signs no pool, which gives nobody the secret."""
    grant, pooled = entry.get("grant"), entry.get("pooled")
    if not (isinstance(grant, dict) and all(isinstance(grant.get(k), str) and grant[k] for k in ("max", "to", "by"))):
        grant = None
    return ({k: grant[k] for k in ("max", "to", "by")} if grant else None), (pooled if type(pooled) is bool else None)


def kept_write(path, entries):
    """Write a kept file (kept_references gives its shape) whole, through `<path>.part` and os.replace, so a reader
    finds the old list or the new one and never half of one. An empty list is written as one: the hub never deletes
    the file. A list longer than RESTORE_KEPT_MAX, or a write that fails, refuses its step with 503 and leaves the file
    as it was."""
    data = (json.dumps({"v": 1, "kept": entries}, separators=(",", ":")) + "\n").encode()
    if len(data) > RESTORE_KEPT_MAX:
        raise Refusal(503, "the list of kept secrets would be longer than the hub keeps")
    part = path + ".part"
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
    except OSError as e:
        with contextlib.suppress(OSError):
            os.remove(part)
        raise Refusal(503, f"the hub cannot write its list of kept secrets: {e.strerror or e}") from None


def kept_joined(older, newer):
    """Two lists of kept entries joined, as {lower-case login: entry}: each secret once, with the oldest time that
    either list kept it, and the record of its pool (grant, pooled) of `newer`, a restore's list, which recorded it
    later than `older`, the kept file, did (Sam's B-1: an older record can give a pool that the owner took back
    since). Within one list, the entry of the oldest time."""
    out = {}
    for entries, later in ((older, False), (newer, True)):
        mine = {}
        for entry in entries:
            ref = entry["login"].lower()
            if ref not in mine or entry["at"] < mine[ref]["at"]:
                mine[ref] = dict(entry, login=ref)
        for ref, entry in mine.items():
            if ref not in out:
                out[ref] = entry
            elif later:
                out[ref] = dict(entry, at=min(entry["at"], out[ref]["at"]))
    return out


def kept_staged(db_path, copy_logins, t0):
    """A restore's list of kept secrets (design B1, backlog 25), written as `<db>.restore-kept.json.staged` for the
    next start (kept_restored, which makes it the kept file or joins it to that file): (this hub's catalog now ∪ the
    kept list ∪ a list that an earlier restore staged) − the copy's catalog, each secret of the catalog with its pool as
    it stands now (kept_entry), also when an older entry names it, whose record of the pool is older than the owner's
    last change. An entry keeps the oldest time that it was kept. A secret of one of the two lists that the copy's
    catalog holds stays here too, with "in_copy", until the start sees it in the catalog: when this restore stops, that
    start can take the copy that waited before it, whose catalog need not hold that secret. A hub with no catalog and no
    list (a new server) writes nothing. A kept list that cannot be trusted, or a write that fails, refuses the restore
    (503), before the records have their name. Returns the number of entries written, or None."""
    if not db_path:
        return None
    path = db_path + RESTORE_KEPT
    # the pool of each secret of the catalog now, before the restore takes it out and a round unpools it (Put back
    # gives it back to the owner's app); read before KEPT_LOCK, as resource_standing reads the vault's status
    with CENTRAL_LOCK:
        status = CENTRAL.get("status")
    pool = central_signatures(status)[1] if isinstance(status, dict) and isinstance(status.get("pool"), list) else None
    # with no status, the hub knows neither the pool nor the keys that move money (money_secrets): no record then
    standing = {ref: (None, None) if pool is None else (resource_standing(f"secret:{ref}"), ref.lower() in pool)
                for ref in logins() if isinstance(ref, str) and BWS_REF.fullmatch(ref)}
    with KEPT_LOCK:
        kept, staged = kept_file_entries(path), kept_file_entries(path + ".staged")
        if kept is None or staged is None:
            raise Refusal(503, "the hub cannot read its list of kept secrets, so it restores no copy until it can")
        out = kept_joined(kept, staged)
        listed = set(out)
        for ref, entry in sorted(logins().items()):
            if isinstance(ref, str) and BWS_REF.fullmatch(ref) and isinstance(entry, dict):
                # a secret of the catalog takes its pool as it stands now, never an older entry's record (Sam's B-1)
                fresh = kept_entry(ref, entry, t0, *standing.get(ref, (None, None)))
                old = out.get(ref.lower())
                out[ref.lower()] = dict(fresh, at=min(old["at"], t0)) if old else fresh
        copy = {ref.lower() for ref in (copy_logins or {}) if isinstance(ref, str)}
        for ref, entry in out.items():
            entry.pop("in_copy", None)      # of an earlier copy
            if ref in copy:
                entry["in_copy"] = True
        entries = [entry for ref, entry in sorted(out.items()) if ref not in copy or ref in listed]
        if not entries and not kept and not os.path.lexists(path) and not os.path.lexists(path + ".staged"):
            return None
        kept_write(path + ".staged", entries)
    return len(entries)


def kept_restored(db_path, taken):
    """At the start, after take_restore: a restore's staged list of kept secrets (kept_staged) becomes this server's
    kept file when the start took the records: it already holds the kept file's entries, so it replaces the file, less
    the ones that the copy brought back ("in_copy"). When the start did not take them, the list joins the kept file (a
    union; an entry keeps the oldest time, and the record of its pool from the list, which is the newer one), because
    the restore can have committed the copy's team.json before a later step refused it, and then the list is all that
    keeps the newer secrets out of removal. An entry whose secret the catalog (the start's team.json) still holds does
    no harm there: kept_shown leaves it out, Put back only takes it off the list, and it keeps no record of its pool
    (grant and pooled null), because the owner can change that pool from now on and a later removal from the catalog
    must not bring an older one back. A list or kept file that cannot be read or written stays as it is, and removals
    wait (kept_references). Returns the line for the log, or None when no list waited."""
    if not db_path:
        return None
    path = db_path + RESTORE_KEPT
    staged = path + ".staged"
    if not os.path.lexists(staged):
        return None
    try:
        if taken:
            with KEPT_LOCK, contextlib.suppress(Refusal):       # where this does not go, kept_shown leaves them out
                waiting, catalog = kept_file_entries(staged), {ref.lower() for ref in logins() if isinstance(ref, str)}
                left = [e for e in waiting or [] if not (e.get("in_copy") and e["login"].lower() in catalog)]
                if waiting and left != waiting:
                    kept_write(staged, left)
            os.replace(staged, path)
            return "the restore's list of kept secrets is this server's now"
        with KEPT_LOCK:
            kept, waiting = kept_file_entries(path), kept_file_entries(staged)
            if kept is None or waiting is None:
                return ("the restore's list of kept secrets is still waiting (the hub cannot read it or its kept file): "
                        "no secret is removed")
            out = kept_joined(kept, waiting)
            catalog = {ref.lower() for ref in logins() if isinstance(ref, str)}
            for ref in out:             # a secret of the catalog: its pool is the owner's to change from now on
                if ref in catalog:
                    out[ref].update(grant=None, pooled=None)
            kept_write(path, [out[ref] for ref in sorted(out)])
            os.remove(staged)
        return ("the start did not take the restore's records, so the secrets of its list stay kept: the owner puts "
                "them back or deletes them")
    except Refusal as e:
        return f"the restore's list of kept secrets is still waiting ({e}): no secret is removed"
    except OSError as e:
        return f"the restore's list of kept secrets is still waiting ({e.strerror or e}): no secret is removed"


def kept_shown(db_path):
    """GET /ui/vault/kept (owner feature kept_logins): the kept secrets, those of the kept file and those that the
    catalog never had (kept_unknown), that the central vault held at the reconciler's last read of its inventory and
    that the catalog does not hold (the owner sees a secret once), each {login, title, kind, env, at, grant, pooled}
    (kept_grant), sorted; none before a first read; or {"state": "unreadable"} when the kept file cannot be trusted
    (also while a restore's list waits for a start)."""
    entries = kept_list(db_path) if db_path else []
    if entries is None:
        return {"state": "unreadable"}
    with CENTRAL_LOCK:
        inventory = CENTRAL.get("inventory") or frozenset()
    catalog = {ref.lower() for ref in logins() if isinstance(ref, str)}
    shown = {}
    for entry in entries + (kept_unknown() if db_path else []):
        ref = entry["login"].lower()
        if ref in inventory and ref not in catalog:
            grant, pooled = kept_grant(entry)
            shown.setdefault(ref, {"login": ref, "title": entry["title"], "kind": entry["kind"], "env": entry["env"],
                                   "at": entry["at"], "grant": grant, "pooled": pooled})
    return [shown[ref] for ref in sorted(shown)]


def kept_taken(db_path, ref):
    """(the kept file's entries, the one of `ref`, which can be one of kept_unknown) for Put back and Delete for good,
    under KEPT_LOCK: 409 while a restore's list waits for a start, 503 when the kept file cannot be trusted, 404
    not_kept when `ref` is not kept."""
    if not db_path:
        raise Refusal(404, "this secret is not kept", extra={"code": "not_kept"})
    if os.path.lexists(db_path + RESTORE_KEPT + ".staged"):
        raise Refusal(409, "a restore's list of kept secrets waits for the hub to start again")
    entries = kept_file_entries(db_path + RESTORE_KEPT)
    if entries is None:
        raise Refusal(503, "the hub cannot read its list of kept secrets")
    mine = [entry for entry in entries + kept_unknown() if entry["login"].lower() == ref]
    if not mine:
        raise Refusal(404, "this secret is not kept", extra={"code": "not_kept"})
    return entries, mine[0]


def kept_no_grant(ref):
    """Before the owner's Remove of a secret of the catalog (save_team_entry): an entry of it that is on the kept list,
    or on a restore's list that waits for a start, keeps no record of its pool from now on, as kept_restored has it for
    each secret of the catalog. That record is older than the standing that goes with the Remove, and Put back must not
    give a pool that the owner narrowed since. Both lists are read before one is written: when either cannot be read,
    the Remove is refused (503) with nothing changed. One that cannot be written refuses it too (503): the catalog stays
    as it is, and the entry of a list that was written before keeps no record, so Put back gives no pool for it. The
    caller holds KIT and not LOCK, so nothing here takes LOCK."""
    db_path = CFG.get("db_path")
    if not db_path:
        return
    with KEPT_LOCK:
        lists = [(path, kept_file_entries(path)) for path in (db_path + RESTORE_KEPT, db_path + RESTORE_KEPT + ".staged")]
        if any(entries is None for _path, entries in lists):
            raise Refusal(503, "Founderizer cannot read its list of kept secrets, so it removes no secret until it can")
        for path, entries in lists:
            if any(e["login"].lower() == ref.lower() and kept_grant(e) != (None, None) for e in entries):
                kept_write(path, [dict(e, grant=None, pooled=None) if e["login"].lower() == ref.lower() else e
                                  for e in entries])


def kept_put_back(body):
    """POST /ui/vault/kept/put-back (owner feature kept_logins): a kept secret goes back into the catalog with the
    title, kind and variable name that the kept list holds, in one commit, and then leaves the kept list. The pool is
    the owner's app's: it signs the secret into the pool itself, at `grant` of the answer, the standing that the secret
    had before the restore (kept_grant); null where only the owner gave it then, or where the entry has no record, and
    the app then signs no pool, and the same commit writes the secret's standing as the owner's "Only you"
    (resource_kept), or the default of the pool would name it at once (central_pool_due). A reference that the catalog
    has already only leaves the list. An API key whose variable name another key of the catalog has is refused (409,
    key_named)."""
    db_path, ref = CFG.get("db_path"), body["login"]
    with KEPT_LOCK:
        entries, kept = kept_taken(db_path, ref)
        grant, pooled = kept_grant(kept)
        rev = kit_revision(fresh=True)
        team, _current, _ = team_view(rev)
        catalog = dict(team.get("logins") or {})
        entry = {"title": kept["title"], "kind": kept["kind"]}
        if kept["env"] is not None:
            entry["env"] = kept["env"]
        if ref not in catalog:
            if entry["kind"] == "api_key" and key_named(team, entry.get("env"), ref):
                raise Refusal(409, f"The list already has an API key named {entry.get('env')}, and it takes no "
                                   f"second key of that name.")
            team["logins"] = dict(catalog, **{ref: entry})
            if grant is None:
                team["resources"] = dict(sorted({**(team.get("resources") or {}),
                                                 f"secret:{ref}": {"owner": True}}.items()))
            try:
                validate_team(team)
            except ValueError as e:
                raise Refusal(400, str(e)) from None
            rev = commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(),
                                  f"Owner put back the kept {entry['kind'].replace('_', ' ')} {entry['title']}")
            apply_team(team)
            log("owner", f"put {ref} ({entry['title']}) back into the catalog in {rev[:12]}")
        kept_write(db_path + RESTORE_KEPT, [e for e in entries if e["login"].lower() != ref])
    central_due()
    return {"login": ref, "title": entry["title"], "revision": rev, "grant": grant, "pooled": pooled}


def kept_delete(body):
    """POST /ui/vault/kept/delete (owner feature kept_logins): Delete for good. The secret leaves the kept list, and
    the reconciler's next pass removes its value from the central vault as it removes any secret out of the catalog
    (central_removals): the owner's word stands in the record of the catalog (catalog_had) for a secret that these
    records never had, such as each one that a restored copy lacks. The list first: a write of it that fails (503)
    leaves the value where it is."""
    db_path, ref = CFG.get("db_path"), body["login"]
    with KEPT_LOCK:
        entries, kept = kept_taken(db_path, ref)
        kept_write(db_path + RESTORE_KEPT, [e for e in entries if e["login"].lower() != ref])
        catalog_had([ref])
    log("owner", f"deleted the kept secret {ref} ({kept['title']}) for good: the central vault removes its value next")
    central_due()
    return {"login": ref, "deleted": True}


def central_removals(inventory, signed):
    """The secrets that the central vault may remove now (vault.py remove), sorted: out of the catalog, which had them
    (Remove from Founderizer, save_login; a value that this hub's records never had stays: catalog_record), named by no
    grant or pool that the owner signed, and by the hub's own records held by no machine's vault, with no delivery or
    withdrawal of them open. The order is the point: the hub takes a copy back from a machine only while the central
    vault lists the secret (central_plan), so a secret leaves the central vault only after its last copy left the
    machines. A machine whose vault cannot give a copy back keeps the secret in the central vault until it can. Called
    with LOCK held."""
    granted, pooled = signed
    if CFG.get("team_problem"):
        return []           # a team.json that breaks its own rules can lack secrets that were never removed
    # the secrets that a restore of an older copy set aside (kept_references): never removed here; and a kept file that
    # the hub cannot trust stops every removal, with the same answer as team_problem. The unpool goes on regardless
    # (central_pool_due), since it deletes nothing. The release gate reads by ast that this function calls it.
    kept = kept_references(CFG.get("db_path"))
    if kept is None:
        central_said("the hub cannot trust its list of kept secrets (restore-kept.json beside its records), so it "
                     "removes no secret from the central vault until it can")
        return []
    _at, had = catalog_record() or (None, frozenset())
    left = (inventory & had) - set(logins()) - {ref for ref, _machine in granted} - set(pooled) - kept
    for (_machine, ref), (d, w) in central_holdings().items():
        if ref in left and any(vault_holds(d, w)):
            left.discard(ref)
    return sorted(left)


def central_remove(removals):
    """Ask the central vault to remove each of these secrets (central_removals), at most CENTRAL_BATCH of them, and
    give the ones it removed or did not hold. Never under LOCK."""
    removed = []
    for ref in removals[:CENTRAL_BATCH]:
        try:
            answer = central_call("remove", {"login": ref})
        except Refusal as e:
            central_said(f"the central vault did not remove {ref}: {e}")
            continue
        if str(answer.get("login") or "").lower() != ref or answer.get("removed") not in ("removed", "absent"):
            central_said(f"the central vault's answer to the removal of {ref} is not about it")
            continue
        removed.append(ref)
        log("hub", f"the central vault no longer holds {ref} ({answer['removed']}): it is out of the catalog, and no "
                   f"machine's vault holds it")
    return removed


def central_reconcile(t0=None):
    """One pass of the reconciler, while the central status is ok. Never under LOCK: the inventory, each sealed copy
    and each removal come from the central vault's socket, and the rows go in under LOCK between those calls, each
    checked again there. At most CENTRAL_BATCH copies and CENTRAL_BATCH removals a pass, and the next pass goes on with
    the rest. A central vault whose status does not say that it removes (an older program) is asked to remove
    nothing. Returns {"delivered": [ids of deliveries], "withdrawn": [ids of withdrawals], "removed": [references]}."""
    t0 = t0 or now()
    with CENTRAL_LOCK:
        status = CENTRAL["status"]
        pins, signed = central_pins(status), central_signatures(status)
        removes = (status or {}).get("removes") is True
    listed = central_call("inventory").get("logins")
    inventory = {ref.lower() for ref in (listed if isinstance(listed, list) else [])
                 if isinstance(ref, str) and BWS_REF.fullmatch(ref)}
    with CENTRAL_LOCK:
        CENTRAL["inventory"] = frozenset(inventory)     # for the kept list that the owner sees (kept_shown)
    with LOCK:
        catalog_had(logins())       # a start read this catalog, or a restore brought it: no write of it told the record
        deliver, withdraw = central_plan(pins, inventory, t0, signed, status)
        # the word that the central vault needs to seal a key that it made (vault.py seal): only for a machine whose
        # vault keeps such a key out of sessions, as the plan and central_deliver read it
        keeps = {machine: keeps_made_keys(carrier, t0) for machine, _ref, carrier in deliver}
        withdrawn = central_withdraw(withdraw, t0) if withdraw else []
        removals = central_removals(inventory, signed) if removes else []
    removed = central_remove(removals)          # before the seals: the catalog was read under LOCK just now
    delivered = []
    for machine, ref, _carrier in deliver[:CENTRAL_BATCH]:
        try:
            text = central_sealed(central_call("seal", dict({"login": ref, "machine": machine},
                                                            **({"made_keys": True} if keeps[machine] else {}))),
                                  ref, machine, pins[machine])
        except Refusal as e:
            central_said(f"the central vault did not seal {ref} for the vault of {machine}: {e}")
            continue
        with LOCK:
            did = central_deliver(machine, ref, text, pins[machine], t0)
        if did:
            delivered.append(did)
    if len(deliver) > CENTRAL_BATCH or len(removals) > CENTRAL_BATCH or removed:
        central_due()                           # and after a removal, the next read counts the vault's items again
    kept_say()
    return {"delivered": delivered, "withdrawn": withdrawn, "removed": removed}


def central_sweep(t0=None):
    """The central vault's part of the timers (central_timer): its status at most every CENTRAL_READ_EVERY seconds,
    and a pass of the reconciler at most every CENTRAL_PASS_EVERY seconds, or at once when a grant, a machine or the
    catalog changed or an owner command asked for one (central_due). Never under LOCK. Returns what the pass did, or
    None when none ran."""
    t0 = t0 or now()
    with CENTRAL_LOCK:
        due, CENTRAL["due"] = CENTRAL["due"], False
        read = due or t0 - CENTRAL["tried_at"] >= CENTRAL_READ_EVERY
    if read:
        central_read(t0)
    if not central_ok(t0):
        return None
    grants = central_grants()
    with CENTRAL_LOCK:
        if not (due or grants != CENTRAL["grants"] or t0 - CENTRAL["passed_at"] >= CENTRAL_PASS_EVERY):
            return None
        CENTRAL.update(grants=grants, passed_at=t0)
    try:
        return central_reconcile(t0)
    except Refusal as e:
        central_said(f"the central vault's reconciler stopped: {e}")
        return None


def central_timer():
    """The central vault's own thread beside the timers: a slow answer of its socket (CENTRAL_WAIT) holds up no other
    timer, and no call of the vault runs under LOCK. owner_work_vault takes LOCK once after each try to read the
    vault's status (at most once a minute), for vault_view, which asks the vault nothing; cloud_launch_pin_sweep takes
    it at most each 30 seconds while a launch is open (C2b-S1), for its look, and its launch_pin calls of the vault run
    outside LOCK, each in a thread of its own. Neither holds CENTRAL_LOCK while it waits for LOCK."""
    while True:
        time.sleep(CFG["tick"])
        try:
            central_sweep()
        except Exception:
            print_fault()
        try:
            owner_work_vault()          # the mark of the Mac's owed vault work in GET /ui/state (owner_work)
        except Exception:
            print_fault()
        try:
            cloud_launch_pin_sweep()    # C2b-S1: a launch_pin that failed, or a launch that came after a server's key
        except Exception:
            print_fault()
        try:
            cloud_reclaim_sweep()       # B-50: the pending reclaim's countdown and the signed audit checkpoint
        except Exception:
            print_fault()
        try:
            key_table_count()
        except Exception:
            print_fault()
        try:
            google_vault_turn()         # the Google file's key moves to the central vault (UI-API.md 1.202)
        except Exception:
            print_fault()
        try:
            scan_turn()                 # R14: the scan key, and the tags of the logins that the central vault holds
        except Exception:
            print_fault()


def scan_turn():
    """The search's part of the central vault's thread (R14), never under LOCK: once the vault's status names this
    version of the tags (scan_tags: a program that makes them as this hub reads them), its scan key (hub_key
    secret_scan), asked once for each status read while the key that this process holds is not the one that the status
    names, and kept in memory only (scan_key_set); then the tags of the rows that have none of that key: of the values
    that the hub holds itself (scan_held_taken), and of bws:// logins, up to SCAN_TAGS_MOST logins a request, which the
    vault makes of the values that it holds (vault.scan_tags) and which the search reads from then on (scan_parts): one
    pass for each status read (about once a minute), of SCAN_BATCHES requests at most. A row is asked about once for
    each key in this process: one whose value no vault holds (an old value of a replaced login, one that an agent's own
    vault took), or whose value scan_tag gives no tag, keeps its hash's search, and asks nothing again until the hub
    starts again. The vault names each tag's row by its fingerprint, which the hub's row must have under the login's
    salt. Returns how many rows got a tag. What it says goes to the hub's output only, never to the board. A process
    whose functions of the tags do not give their known answer (vault.SCAN_SOUND) asks for none."""
    with CENTRAL_LOCK:
        status, read_at = CENTRAL["status"], CENTRAL["read_at"]
    if not SCAN_SOUND or not central_ok() or (status or {}).get("scan_tags") != SCAN_VERSION:
        return 0
    ids = status.get("hub_key_ids")
    named = ids.get(SCAN_KEY) if isinstance(ids, dict) else None
    if (SCAN["kid"] is None or SCAN["kid"] != named) and SCAN["asked_for"] != read_at:
        SCAN["asked_for"] = read_at
        try:
            text = central_call("hub_key", {"name": SCAN_KEY}).get("key")
        except Refusal:
            return 0
        if isinstance(text, str) and re.fullmatch(r"[0-9a-f]{64}", text):
            scan_key_set(bytes.fromhex(text))
    kid = SCAN["kid"]
    if kid is None or kid != named and named is not None or SCAN["passed_for"] == read_at:
        return 0
    SCAN["passed_for"] = read_at
    return scan_held_taken(kid) + sum(scan_tags_taken(kid) for _ in range(SCAN_BATCHES))


def scan_tags_taken(kid):
    """One scan_tags request of scan_turn, for the next SCAN_TAGS_MOST logins whose rows have no tag of this version and
    of the key `kid` and that this process has not asked about: how many rows got a tag."""
    mine = f"{SCAN_VERSION}:{kid}:"
    with LOCK:
        rows = read_rows("SELECT label, salt, hash, len FROM secrets WHERE label LIKE 'bws://%' AND len >= ? AND "
                         "(tag IS NULL OR substr(tag, 1, ?) != ?) ORDER BY id", (SCAN_TAGGED_LEAST, len(mine), mine))
        wanted = {}
        for r in rows:
            ref, _, kind = r["label"].rpartition(" ")
            if kind in ("password", "totp") and (kid, r["salt"], r["hash"], r["len"]) not in SCAN["asked"]:
                wanted.setdefault(ref.lower(), []).append((r["salt"], r["hash"], r["len"]))
        batch = dict(list(wanted.items())[:SCAN_TAGS_MOST])
        if not batch:
            return 0
        salts = {ref: {kind: fingerprint_salt(fingerprint_label(ref, kind)) for kind in ("password", "totp")}
                 for ref in batch}          # under LOCK: fingerprint_salt may write its key
    try:
        answer = central_call("scan_tags", {"logins": salts})
    except Refusal as e:
        print(f"hub: the central vault gave no tags of the logins for the search: {e}", flush=True)
        return 0
    SCAN["asked"].update((kid,) + row for rows in batch.values() for row in rows)
    tags = answer.get("tags") if isinstance(answer.get("tags"), list) else []
    taken = 0
    with LOCK, transaction():
        for t in tags:
            if not (isinstance(t, dict) and t.get("login") in batch and t.get("kind") in ("password", "totp") and
                    isinstance(t.get("tag"), str) and SCAN_TAG.fullmatch(t["tag"]) and t["tag"].startswith(mine) and
                    isinstance(t.get("hash"), str) and type(t.get("len")) is int):
                continue
            taken += DB.execute("UPDATE secrets SET tag=? WHERE label=? AND salt=? AND hash=? AND len=?",
                                (t["tag"], fingerprint_label(t["login"], t["kind"]), salts[t["login"]][t["kind"]],
                                 t["hash"], t["len"])).rowcount
    if taken:
        print(f"hub: the central vault gave the tags of {taken} login row(s), which the search finds in one pass",
              flush=True)
    return taken


def scan_held_taken(kid):
    """The tags of the rows of the values that the hub holds itself (a Google or MCP token, a chat app's token, the
    practice site's key: scan_held_values) that it registered before it held the scan key `kid`: each row with no tag of
    this version and key, of a value long enough for one, that this process has not tried, gets the tag of the value
    whose fingerprint it is (scan_tag_here), and a row of no value that the hub holds now (an old token, the key of the
    practice site before a start) keeps its hash's search. How many rows got a tag."""
    mine = f"{SCAN_VERSION}:{kid}:"
    with LOCK:
        rows = [r for r in read_rows("SELECT id, salt, hash, len FROM secrets WHERE label NOT LIKE 'bws://%' AND "
                                     "len >= ? AND (tag IS NULL OR substr(tag, 1, ?) != ?)",
                                     (SCAN_TAGGED_LEAST, len(mine), mine))
                if (kid, r["salt"], r["hash"], r["len"]) not in SCAN["asked"]]
    if not rows:
        return 0
    values, made = scan_held_values(), []
    for r in rows:
        SCAN["asked"].add((kid, r["salt"], r["hash"], r["len"]))
        for value in values:
            if len(value) == r["len"] and hashlib.sha256((r["salt"] + value).encode("utf-8", "surrogatepass")) \
                    .hexdigest() == r["hash"]:
                tag = scan_tag_here(value)
                if tag and tag.startswith(mine):
                    made.append((tag, r["id"], r["salt"], r["hash"]))
                break
    taken = 0
    if made:
        with LOCK, transaction():
            for tag, rid, salt, digest in made:
                taken += DB.execute("UPDATE secrets SET tag=? WHERE id=? AND salt=? AND hash=?",
                                    (tag, rid, salt, digest)).rowcount
    if taken:
        print(f"hub: the tags of {taken} row(s) of logins that the hub holds itself, which the search finds in one pass",
              flush=True)
    return taken


def scan_held_values():
    """The values of the logins that the hub holds itself, as texts long enough for a tag: each text of its Google file
    and of its MCP file (their tokens and their clients' secrets), the Google client's secret that founderizer.com gave,
    the token of each chat app's file, and the practice site's key of now. Read only to find the rows of their
    fingerprints (scan_held_taken): a file that cannot be read gives none."""
    values = set()

    def walk(item, depth=0):
        if isinstance(item, str):
            values.add(item)
        elif isinstance(item, (dict, list)) and depth < 16:
            for one in item.values() if isinstance(item, dict) else item:
                walk(one, depth + 1)
    for read in (google_saved, mcp_saved):
        try:
            walk(read()[0])
        except Exception:       # noqa: BLE001 -- only tags: such a row keeps its hash's search
            print_fault()
    with GOOGLE_LOCK:
        walk(dict(GOOGLE["secrets"]))
    for aid in chat_apps():
        values.add(chat_token_now(aid)[1])
    values.add(PRACTICE_KEY_SHOWN["key"])
    return {value for value in values if isinstance(value, str) and len(value) >= SCAN_TAGGED_LEAST}


KEY_TABLE_PASS = "key_table_pass"       # kv: the one pass of the table over the catalog of today (Part C, point 7)


def key_table_count():
    """The step that only counts (the changed key swap, Part C, point 7; release 1): once, when the hub's last read of
    the central vault is good and its status says key_addresses (a program that serves it), how many API keys of
    today's list the table would give a site, for each row, and how many each condition leaves out. One line of the
    hub's log with numbers only, no key's name and no address, and a record in kv, so a restart does not count
    again. It writes no site, and no pass writes one: the owner left that pass out (C39, 15 November 2026), after this
    line counted no key of the list to give a site."""
    with LOCK:
        if kv_get(KEY_TABLE_PASS):
            return
    # Only a central vault that the hub's own status read took as this fleet's (central_ok), and whose program says
    # that it serves the operation: an older one refuses it, and a refusal at each tick would fill its log.
    with CENTRAL_LOCK:
        status = CENTRAL["status"]
    if not central_ok() or (status or {}).get("key_addresses") is not True:
        return
    try:
        rows = central_call("key_addresses").get("rows")
    except Refusal:
        return                          # no central vault, or one that does not know the operation yet: a later tick
    if not isinstance(rows, dict):
        return
    with LOCK:
        if kv_get(KEY_TABLE_PASS):
            return
        team = team_read()
        try:
            refs, envs = key_hold_index(team)
        except Refusal:
            return                      # a profile that git does not give now: a later tick counts the list
        catalog = team.get("logins") or {}
        would = {name: 0 for name in lifecycle.KEY_TABLE}
        left = {"with a site": 0, "with a mark": 0, "held": 0, "of a row that is gone": 0}
        for ref, row in rows.items():
            if not isinstance(row, str):
                continue                # an answer of another shape: not a row, and never a fault of this count
            entry = catalog.get(ref)
            if not isinstance(entry, dict) or entry.get("kind") != "api_key":
                continue                # a stored value with no API key in the list: not a key of the list
            reason = "with a site" if entry.get("site") else "with a mark" if entry.get("table") else \
                "held" if ref in refs or entry.get("env") in envs else \
                "of a row that is gone" if row not in lifecycle.KEY_TABLE else None
            if reason:
                left[reason] += 1
            else:
                would[row] += 1
        keys = sum(1 for e in catalog.values() if isinstance(e, dict) and e.get("kind") == "api_key")
        none = keys - sum(would.values()) - sum(left.values())
        log("hub", f"the table of well-known services counted the list of {keys} API keys and wrote nothing: it would "
                   f"give {sum(would.values())} a site (" + ", ".join(f"{n} {c}" for n, c in would.items()) +
                   f"); left out: {none} with no address of a row, " + ", ".join(f"{c} {k}" for k, c in left.items()))
        kv_set(KEY_TABLE_PASS, json.dumps({"step": "counted", "at": now(), "keys": keys, "would": would,
                                           "left": dict(left, **{"with no address of a row": none})}))


def vault_view(t0=None):
    """GET /ui/vault: this fleet's id, which the owner's app needs before any central vault exists (it signs its
    statements with it); the central vault as the timers last read it; each machine with a worker or a lead, with its
    central pin and what keeps the reconciler from it; and what each machine's vault holds by the hub's own records.
    No call to the vault and never a value. It names no path: the app installs the vault from the root-owned clone at
    its one fixed place (hubsetup.ROOT_KIT), never from a folder that the hub names (DevOps plan V2). Called with LOCK
    held.

    program: the SHA-256 of the vault.py of the release this hub runs (vault_source), or None. The central vault's
    status names the program it runs as its `source`; where the two differ, the owner's app brings the vault up to
    date by itself, with the root step of its install (kit-clone, then central-vault), as a machine's server service
    brings its broker up to date. Nothing here can make root run another program: kit-clone takes only a release that
    a release key signed, and never an older one. hub: the machine of the central vault, which is the hub's own
    (team.json hub.machine), its address and how the fleet reaches it (its access record, or None): the app runs that
    root step there, and no agent need run on that machine for the app to find it."""
    t0 = t0 or now()
    with CENTRAL_LOCK:
        status, read_at, error = CENTRAL["status"], CENTRAL["read_at"], CENTRAL["error"]
        signing, signed_at = CENTRAL["signing"], CENTRAL["signed_at"]
    pins, machines, deposit = central_pins(status), [], deposit_machines(None, t0)
    for name, m in sorted(deposit.items()):
        key, pinned = store_key(TEAM, name), pins.get(name)
        missing = list(m["missing"])
        if status is not None:
            missing += ["not_pinned"] if not pinned else ["pin_mismatch"] if pinned != key else []
        # When the owner's app signed the pin that the hub keeps of this machine (owner_pin), or None when it keeps
        # none: the app signs a trusted machine's pin again when it is missing or old (feature kept_pins).
        machines.append({"machine": name, "carrier": m["carrier"], "broker_recipient": key, "pinned": pinned,
                         "matches": pinned is not None and pinned == key, "missing": missing,
                         "kept_pin_at": pin_at(machine_pin(name))})
    held = dict({m["machine"]: [] for m in machines}, **central_held(None if status is None else pins))
    try:
        fleet = fleet_id()
    except ValueError:              # N2: a cloud hub with no id of its own, whose socket stays shut (cloud_start)
        fleet = None
    own = (TEAM.get("hub") or {}).get("machine")
    ways = (TEAM.get("access") or {}).get(own) or {}
    reach = {"machine": own, "address": (TEAM.get("addresses") or {}).get(own),
             "ssh": {"user": ways["ssh_user"], "port": ways.get("ssh_port", 22)} if ways.get("ssh_user") else None}
    return {"fleet": fleet, "central": status, "read_at": read_at, "error": error, "machines": machines,
            "held": held, "program": vault_source(kit_revision()), "hub": reach if own else None,
            # only with a status that central_ok calls fresh: an older one can name a grant that the vault replaced
            # since; and only with one that the timers read after each grant and pool statement that the hub passed on
            # (central_statement): one read before it can miss it, while the owner's app signs on what it says
            "standing": central_standing(status) if status is not None and error is None and read_at is not None
            and t0 - read_at < CENTRAL_FRESH and not signing and (signed_at is None or read_at > signed_at) else None}


def central_intake(ref, text, statement=None, signature=None):
    """POST /ui/vault/intake's call: the secret's title and kind from the catalog, the salts and the fingerprints the
    owner's vault registered under its reference (POST /ui/secrets/add), and the copy the owner's app sealed to the
    central vault's own key. The central vault keeps the value only when its fingerprints are those. Never under
    LOCK.

    statement, signature: the owner's signed replace of this reference's value (owner feature secret_replace), as
    they came. The hub cannot make one and does not read it: the central vault checks it against the owner's keys
    and the copy, and only then puts the new value in the place of the old one (vault.py intake)."""
    entry = logins().get(ref)
    if entry is None:
        raise Refusal(404, "no such secret: its hub step (POST /ui/secrets/add) comes first")
    labels = {kind: fingerprint_label(ref, kind) for kind in ("password", "totp")}
    # The newest CENTRAL_PRINTS of each kind, oldest first: the central vault takes 32 in all, and each save of the
    # owner's under this reference puts its own at the end (register_fingerprints, newest). So the number of values
    # that a reference had sets no limit to the next one.
    prints = [{"kind": kind, "hash": r["hash"], "len": r["len"]} for kind, label in labels.items()
              for r in reversed(q("SELECT hash, len FROM secrets WHERE label=? ORDER BY id DESC LIMIT ?",
                                  (label, CENTRAL_PRINTS)))]
    if not prints:
        raise Refusal(409, "the owner's vault registered no fingerprint of this secret, so the central vault could "
                           "not tell that it holds their value: POST /ui/secrets/add with its fingerprints comes "
                           "first")
    signed = {"statement": statement, "signature": signature} if statement is not None else {}
    answer = central_call("intake", dict({"login": ref, "title": entry["title"], "item": entry.get("kind") or "login",
                                          "ciphertext": text, "fingerprints": prints,
                                          "salts": {kind: fingerprint_salt(label) for kind, label in labels.items()}},
                                         **signed))
    if answer.get("saved") not in (("new", "same", "replaced") if signed else ("new", "same")) \
            or str(answer.get("login") or "").lower() != ref:
        raise Refusal(502, "the central vault's answer is not about this secret")
    return answer


CENTRAL_PRINTS = 16             # fingerprints of one kind that an intake gives the central vault: its newest ones
CENTRAL_STATEMENT_MAX = 2000    # characters of one signed statement; a client-end of 16 keys is the longest, about 1150
CENTRAL_SIGNATURE = re.compile(r"[A-Za-z0-9+/]{8,200}={0,2}")      # base64 of a DER signature: about 96 characters


CENTRAL_KINDS = ("pin", "unpin", "recovery", "grant", "ungrant", "pool", "unpool",     # the owner's signed statements
                 "client-add", "client-end",            # and those of the list of their devices (F17, P1)
                 "default_pool",        # owner feature pool_default: the app's pool for the default (vault.py)
                 "model_grant",         # the typed grant of a model account's key, which the hub records as a grant
                 "launch")              # Founderizer Cloud (B2a, C-M6): new servers that may pin themselves for an hour


def statement_kind(statement):
    """The kind of one of the owner's signed statements (CENTRAL_KINDS), or None. It is the one field the hub reads:
    the central vault checks the signature and everything else."""
    try:
        kind = json.loads(statement).get("kind")
    except (ValueError, AttributeError, TypeError):
        return None
    return kind if kind in CENTRAL_KINDS else None


def replace_statement(statement):
    """True for a text that says it is the owner's replace statement (vault.py STATEMENTS "replace"): the one kind
    that travels with an intake and not on a route of its own, so it is not one of CENTRAL_KINDS. The hub reads this
    one field; the central vault checks the signature and everything else."""
    try:
        return json.loads(statement).get("kind") == "replace"
    except (ValueError, AttributeError, TypeError, RecursionError):
        return False


def central_statement(body):
    """POST /ui/vault/pin, /recovery, /grant and /client: the owner's signed statement and its signature, as they came,
    to the central vault's op of the statement's own kind. The hub keeps no copy of the owner's key. Never under LOCK.

    A pin that the central vault took is kept as it came too (owner_pin), so that a machine's broker can check with the
    owner's own keys that a handover goes to a key the owner pinned (DevOps plan 0.3); an unpin ends it.

    A grant, an ungrant, a pool or an unpool counts while it is on its way to the vault (CENTRAL signing), and the
    hub's time when its call ended stays (signed_at), also for a call that failed: vault_view gives no `standing` of
    a status that the timers read before that time, because such a status can miss the statement (choice C50).

    A model_grant (the typed grant of a model account's key, which the vault keeps as a grant) is a grant here too:
    the hub's own record of it (GRANTS_HEARD) is a grant's."""
    kind = statement_kind(body["statement"])
    grants = kind in ("grant", "ungrant", "pool", "unpool", "default_pool", "model_grant")
    if grants:
        with CENTRAL_LOCK:
            CENTRAL["signing"] += 1
    try:
        answer = dict(central_call(kind, {"statement": body["statement"], "signature": body["signature"]}), kind=kind)
    finally:
        if grants:
            with CENTRAL_LOCK:
                CENTRAL.update(signing=CENTRAL["signing"] - 1, signed_at=now())
    machine = answer.get("machine")
    if kind in ("grant", "ungrant", "model_grant") and answer.get("saved") != "same":      # the same again: nothing new
        with CENTRAL_LOCK:
            heard = (str(answer.get("login")).lower(), str(answer.get("agent")))
            GRANTS_HEARD.pop(heard, None)
            if kind in ("grant", "model_grant"):
                GRANTS_HEARD[heard] = (machine, now())
    if kind == "ungrant" and answer.get("saved") != "same":
        # the owner took a grant back in the app: the agent's placeholder ends at once on its machine, as at a take-back
        # by grant_access, and not only at the hub's next delivery of its view
        agent, login = str(answer.get("agent")), str(answer.get("login")).lower()
        if agent != "door" and agent in (TEAM.get("agents") or {}) and BWS_REF.fullmatch(login):
            entry = logins().get(login) or {}
            emit(agent, "swap_ungrant", f"end swap placeholder of {entry.get('env') or entry.get('title') or login}",
                 extra={"login": login})
    if kind in ("pin", "unpin") and isinstance(machine, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,62}", machine):
        with LOCK:
            kv_set(f"owner_pin:{machine}", json.dumps({"statement": body["statement"], "signature": body["signature"]})
                   if kind == "pin" else None)
    return answer


CLOUD_LAUNCHES = "cloud_launches"   # kv: {launch id: {machines, expires}} of the launch statements the vault took
LAUNCH_PIN_TRIED = set()            # (machine, recipient) whose launch_pin runs now or was taken, in this process: a
#                                     try that failed leaves it, so the next trigger asks again (C2b-S1)
LAUNCH_PIN_EVERY = 30               # seconds between the sweeps of cloud_launch_pin_sweep (the central vault's timer)
LAUNCH_PIN_SWEPT = {"at": 0.0}


def launch_kept(answer):
    """After POST /ui/vault/launch, under LOCK: the machines and the end of a launch statement that the central vault
    took, so that the hub asks launch_pin for them alone (cloud_launch_pin_later), and only until that end."""
    t0 = now()
    try:
        kept = json.loads(kv_get(CLOUD_LAUNCHES) or "{}")
    except ValueError:
        kept = {}
    kept = {lid: e for lid, e in kept.items() if isinstance(e, dict) and isinstance(e.get("expires"), (int, float))
            and e["expires"] > t0}
    machines, expires, lid = answer.get("machines"), answer.get("expires"), answer.get("launch")
    if isinstance(lid, str) and isinstance(machines, list) and isinstance(expires, int) and expires > t0:
        kept[lid] = {"machines": [m for m in machines if isinstance(m, str) and SERVER_NAME.fullmatch(m)],
                     "expires": expires}
    kv_set(CLOUD_LAUNCHES, json.dumps(kept, sort_keys=True))


def launch_covers(machine, t0=None):
    """True while a launch statement that the central vault took names this machine and has not ended (launch_kept)."""
    t0 = t0 or now()
    try:
        kept = json.loads(kv_get(CLOUD_LAUNCHES) or "{}")
    except ValueError:
        return False
    return any(isinstance(e, dict) and machine in (e.get("machines") or ()) and
               isinstance(e.get("expires"), (int, float)) and e["expires"] > t0 for e in kept.values())


def cloud_launch_pin_later(machine, recipient):
    """C-M6, under LOCK: when a launch statement of the owner's names this server, the owner pinned no key of it, and
    `recipient` is its first vault key, a thread asks the central vault's launch_pin for that key, outside LOCK
    (cloud_launch_pin), so the server gets its secrets while the owner's Mac is closed. Its triggers (C2b-S1): the
    server's first key (keep_first_store), the launch statement that came after that key (ui_vault_launch), and a sweep
    while a launch covers a server with a first key and no pin (cloud_launch_pin_sweep). One try at a time for each
    (machine, key), and none after one that the vault took; a try that failed (a 503 of a vault that restarted, a
    refusal) is forgotten, so the next trigger asks again, until the launch ends; the owner's Mac pins it at its next
    start, as before. The thread, or None."""
    if not AGE_RECIPIENT.fullmatch(recipient or "") or machine_pin(machine) is not None or \
            not launch_covers(machine) or (machine, recipient) in LAUNCH_PIN_TRIED:
        return None
    LAUNCH_PIN_TRIED.add((machine, recipient))
    thread = threading.Thread(target=cloud_launch_pin, args=(machine, recipient), name="launch-pin", daemon=True)
    thread.start()
    return thread


def cloud_launch_pins_due(machines=None):
    """Under LOCK (C2b-S1): cloud_launch_pin_later for each server that a launch the vault took names (or of
    `machines`), that has a first vault key (first_store) and no binding of its own. The threads that it started."""
    try:
        kept = json.loads(kv_get(CLOUD_LAUNCHES) or "{}")
    except ValueError:
        return []
    t0, team = now(), TEAM
    named = sorted({m for e in kept.values() if isinstance(e, dict) and isinstance(e.get("expires"), (int, float))
                    and e["expires"] > t0 for m in (e.get("machines") or ()) if isinstance(m, str)})
    started = []
    for machine in named:
        if machines is not None and machine not in machines:
            continue
        key = first_store(machine)
        if key and not store_key(team, machine):
            thread = cloud_launch_pin_later(machine, key)
            if thread is not None:
                started.append(thread)
    return started


# B-50 (cloud_recovery): root's recovery record, which root's maintenance writes (hubsetup.CLOUD_RECOVERY), and the
# central vault's configuration, whose owner_keys are the owner key set (hubsetup.CENTRAL_CONF). Tests change them.
CLOUD_RECLAIM_FILES = {"recovery": "/etc/founderizer/cloud/recovery.json",
                       "anchor": "/etc/fleet-vault-central/recovery-anchor.json",
                       "central": "/etc/fleet-vault-central/vault.json"}
# The Hub-Owner CA's SPKI SHA-256, by its certificate's (inode, mtime, size): OpenSSL runs again only when it changed.
CLOUD_CA_SPKI = {"stat": None, "spki": None}
# The last look of cloud_reclaim_sweep: its mark, the view it made and the CA's signed checkpoint. cloud_reclaim_view
# reads only this, under LOCK or not: OpenSSL runs in the sweep, outside LOCK.
CLOUD_RECLAIM_SEEN = {"mark": None, "view": None}


def cloud_reclaim_spki(crt):
    """The SHA-256 of the CA certificate's SubjectPublicKeyInfo, from the cache while the file is the same one."""
    st = os.stat(crt)
    seen = (st.st_ino, st.st_mtime_ns, st.st_size)
    if CLOUD_CA_SPKI["stat"] != seen:
        der = cloud_hub._openssl("x509", "-in", crt, "-noout", "-pubkey")
        spki = cloud_hub._openssl("pkey", "-pubin", "-outform", "DER", stdin_bytes=der)
        CLOUD_CA_SPKI.update(stat=seen, spki=hashlib.sha256(spki).hexdigest())
    return CLOUD_CA_SPKI["spki"]


def _cloud_reclaim_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read(1 << 20)
    except FileNotFoundError:
        return None


def cloud_reclaim_read():
    """(state, owner_keys, ca_spki_sha256, ca_key_path) of this moment, or None where one of them cannot be read or
    cannot be trusted: the record (cloud_recovery.parse_state; none is the defaults), checked against root's anchor
    (cloud_recovery.anchored: one committed text, no write in progress), the central vault's owner keys, whose
    configuration must name exactly this hub's fleet (fleet_id), and the SHA-256 of the Hub-Owner CA's
    SubjectPublicKeyInfo. None signs no view.

    One committed snapshot (Hugo 8): a record whose journal holds an effect (applying) is a change that root carries
    out now, whose keys are half in place, so it signs no view; the owner keys are read after the record, and the
    record and its anchor are read again after them and must be the same texts, so keys that root changed in between
    are never signed beside the record of before."""
    ca_dir = CFG.get("cloud_ca_dir")
    if not ca_dir:
        return None
    try:
        text = _cloud_reclaim_text(CLOUD_RECLAIM_FILES["recovery"])
        anchor = _cloud_reclaim_text(CLOUD_RECLAIM_FILES["anchor"])
        fleet = fleet_id()
        cloud_recovery.anchored(text, anchor, fleet)
        state = cloud_recovery.parse_state(text, fleet)
        if state["applying"] is not None:
            return None
        central = cloud_recovery.loads(_cloud_reclaim_text(CLOUD_RECLAIM_FILES["central"]), "the central vault's file")
        if not isinstance(central["fleet"], str) or central["fleet"] != fleet:
            return None
        keys = cloud_recovery.owner_key_set(central["owner_keys"])
        if _cloud_reclaim_text(CLOUD_RECLAIM_FILES["recovery"]) != text or \
                _cloud_reclaim_text(CLOUD_RECLAIM_FILES["anchor"]) != anchor:
            return None
        spki = cloud_reclaim_spki(os.path.join(ca_dir, "hub-ca.crt"))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    return state, keys, spki, os.path.join(ca_dir, "hub-ca.key")


def cloud_central_owner_keys():
    """The central vault's owner keys of now (CLOUD_RECLAIM_FILES' central, the owner key set), whose configuration
    must name exactly this hub's fleet, for the check of an owner certificate's binding (B4); None when they cannot be
    read or trusted."""
    try:
        central = cloud_recovery.loads(_cloud_reclaim_text(CLOUD_RECLAIM_FILES["central"]), "the central vault's file")
        if not isinstance(central, dict) or not isinstance(central.get("fleet"), str) or central["fleet"] != fleet_id():
            return None
        return cloud_recovery.owner_key_set(central["owner_keys"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def cloud_recovery_kept():
    """The owner certificates that root's last recovery kept (the record's kept), which the hub's cascade from a revoked
    parent spares (auth.cloud_cert_descendants_revoked, Hugo 7): an empty set on a hub that is no cloud hub or has no
    record; None when the record cannot be read or trusted, and the cascade then spares nothing: it revokes every
    renewal of the revoked parent, kept or not, so the owner can always revoke a lost device. A write that root has in
    progress passes with either of its texts (anchored's settling): root writes kept before it revokes, so both texts
    name what the revocation spares."""
    if not cloud_mode():
        return set()
    try:
        text = _cloud_reclaim_text(CLOUD_RECLAIM_FILES["recovery"])
        anchor = _cloud_reclaim_text(CLOUD_RECLAIM_FILES["anchor"])
        if text is None and anchor is None:
            return set()
        fleet = fleet_id()
        cloud_recovery.anchored(text, anchor, fleet, settling=True)
        return set(cloud_recovery.parse_state(text, fleet)["kept"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def cloud_reclaim_sweep(t0=None):
    """From the central vault's timer: the pending-reclaim view of root's record, again when the record, the owner
    keys or the CA changed, or each CHECKPOINT_EVERY seconds, with an audit checkpoint that the Hub-Owner CA signs
    (ECDSA P-256, SHA-256, DER, base64). A new view marks the state's header field cloud_reclaim, so that GET
    /ui/stream gives it to an open stream at once and GET /ui/state holds it. Nothing on a hub that is no cloud hub."""
    if not cloud_mode():
        return None
    t0 = int(t0 or now())
    read = cloud_reclaim_read()
    if read is None:
        mark = None
    else:
        state, keys, spki, _ = read
        mark = hashlib.sha256(cloud_recovery.canonical(
            [state, keys, spki, t0 // cloud_recovery.CHECKPOINT_EVERY]).encode()).hexdigest()
    if mark == CLOUD_RECLAIM_SEEN["mark"] and mark is not None:
        return CLOUD_RECLAIM_SEEN["view"]
    view = None
    if read is not None:
        state, keys, spki, ca_key = read
        text = cloud_recovery.checkpoint(state, owner_keys=keys, ca_spki_sha256=spki, issued=t0)
        try:
            der = cloud_hub._openssl("dgst", "-sha256", "-sign", ca_key, stdin_bytes=text.encode("utf-8"))
            sig = base64.b64encode(der).decode("ascii")
        except (OSError, ValueError):
            text, sig = None, None
        view = cloud_recovery.view(state, owner_keys=keys, ca_spki_sha256=spki, now=t0, checkpoint_text=text,
                                   checkpoint_sig=sig)
    with LOCK:
        moved = view != CLOUD_RECLAIM_SEEN["view"]
        CLOUD_RECLAIM_SEEN.update(mark=mark, view=view)
        if moved:
            cursor_mark({("header", "cloud_reclaim")})
            changed(external=False)     # wakes GET /ui/wait and each open GET /ui/stream, which gives the field's delta
    return view


def cloud_reclaim_view():
    """The state's field cloud_reclaim on a cloud hub (feature cloud_mtls): reclaim_policy, the pending change with its
    counted and remaining seconds, an open dispute, the pins and the signed audit checkpoint (cloud_recovery.view), as
    the last sweep saw them; None until it has, or where root's record cannot be read."""
    return CLOUD_RECLAIM_SEEN["view"]


def cloud_launch_pin_sweep(t0=None):
    """C2b-S1, from the central vault's timer, at most each LAUNCH_PIN_EVERY seconds: launch_pin again for each server
    of an open launch that has its first key and no pin (cloud_launch_pins_due), after a try that failed or a launch
    statement that came after the key, or the hub's restart. Nothing while no launch is open."""
    t0 = t0 or now()
    if 0 <= t0 - LAUNCH_PIN_SWEPT["at"] < LAUNCH_PIN_EVERY or not kv_get(CLOUD_LAUNCHES):
        return []
    LAUNCH_PIN_SWEPT["at"] = t0
    with LOCK:
        return cloud_launch_pins_due()


def cloud_launch_pin(machine, recipient):
    """One launch_pin of the central vault for a new server's vault key, outside LOCK (cloud_launch_pin_later). A try
    that failed is forgotten (LAUNCH_PIN_TRIED), so the next trigger asks again."""
    try:
        answer = central_call("launch_pin", {"machine": machine, "recipient": recipient})
    except Exception as e:
        LAUNCH_PIN_TRIED.discard((machine, recipient))
        log("hub", f"the central vault did not pin {machine} under the owner's launch statement: {e}. The hub asks "
                   f"again while the launch is open, and the owner's Mac pins it at its next start")
        return None
    central_due()
    log("hub", f"the central vault pinned {machine}'s vault key under the owner's launch statement "
               f"({answer.get('saved')})")
    return answer


def central_takes_lists():
    """True while the central vault answers and its program takes the statements of the list of the owner's devices (its
    status says lists: true). An older program would refuse each one as an operation that it does not know."""
    with CENTRAL_LOCK:
        status = CENTRAL["status"]
    return central_ok() and (status or {}).get("lists") is True


def client_statement_taken(body, answer):
    """The receipt of a statement about the list of the owner's devices that the central vault took: its kind, the
    device that it added or the devices that it ended, and what the vault did (saved: new, replaced, ended or same). The
    hub keeps the statement as it came (owner_client_statements): a record, and no list of its own. The same statement
    again keeps its first row. The next pass reads the vault's list again."""
    central_due()
    q("INSERT OR IGNORE INTO owner_client_statements(kind,statement,signature,saved,taken) VALUES(?,?,?,?,?)",
      (answer["kind"], body["statement"], body["signature"], str(answer.get("saved")), now()))
    log("owner", f"the central vault took a {answer['kind']} statement of the list of the owner's devices "
                 f"({answer.get('saved')})")
    return {k: answer[k] for k in ("kind", "device", "devices", "left_out", "saved") if k in answer}


def handover_unpinned(name, t0=None):
    """Why nothing may be locked for this broker agent now, in one sentence for its `hand_over` refusal, or None: it
    has a vault key with the hub, the owner's kept pin of its machine names that key, and that pin is not older than
    PIN_LIFE or dated more than PIN_AHEAD after now, as each broker checks it (vault.py `owner_pinned`, package 4 of the
    vault's gates)."""
    conf = agents().get(name) or {}
    recipient, pin = conf.get("vault_recipient"), owner_pin(name)
    who = f"{shown_role(name)}'s server"
    if not recipient:
        return f"The vault of {who} has no key with the hub yet, so nothing can be locked for it."
    if pin_said(pin) is None or pin_at(pin) is None:
        entry = deposit_machines(None).get(conf.get("machine"))     # the machines of the vault page, which the app pins
        if entry is None:
            return (f"The owner has not pinned the vault key of {who}, so nothing can be locked for it. The owner's "
                    f"Founderizer app pins only the servers that have a worker or a lead.")
        if not entry["carrier"]:
            return (f"The owner has not pinned the vault key of {who} yet, so nothing can be locked for it. The owner's "
                    f"Founderizer app pins it by itself once that server's vault can take deliveries, and it cannot now.")
        return (f"The owner has not pinned the vault key of {who} yet, so nothing can be locked for it. The owner's "
                f"Founderizer app pins it by itself.")
    if pin_recipient(pin) != recipient:
        return (f"The owner's pin of {who} names another key than its vault's, so nothing is locked for it. The owner "
                f"looks at that server first.")
    age = (t0 or now()) - pin_at(pin)
    if age > PIN_LIFE:
        return (f"The owner's pin of the vault key of {who} is more than 90 days old, so nothing can be locked for it. "
                f"The owner's Founderizer app signs it again by itself while it runs on the owner's Mac.")
    if age < -PIN_AHEAD:
        return (f"The owner's pin of the vault key of {who} is dated after now, so nothing can be locked for it. The "
                f"owner looks at that server first.")
    return None


def pin_said(pin):
    """The fields of a kept pin's statement ({v, kind, fleet, machine, recipient, at}), or None for anything else."""
    try:
        said = json.loads(pin["statement"]) if isinstance(pin, dict) and isinstance(pin.get("statement"), str) else None
    except ValueError:
        said = None
    return said if isinstance(said, dict) and said.get("kind") == "pin" else None


def pin_recipient(pin):
    """The key that a kept pin names, or None."""
    said = pin_said(pin)
    return said.get("recipient") if said and isinstance(said.get("recipient"), str) else None


def pin_at(pin):
    """The time that a kept pin names (when the owner's app signed it), or None."""
    said = pin_said(pin)
    at = said.get("at") if said else None
    return at if isinstance(at, int) and not isinstance(at, bool) else None


def machine_pin(machine):
    """The owner's kept pin of one machine, {statement, signature}, or None: also for a damaged row, which never stops
    the vault page or a handover check."""
    kept = kv_get(f"owner_pin:{machine}")
    try:
        pin = json.loads(kept) if kept else None
    except ValueError:
        return None
    return pin if isinstance(pin, dict) else None


# The lifetime of the owner's kept pin of a machine (package 4 of the vault's gates, C2 and C5), with the numbers of each
# broker (vault.py PIN_LIFE and PIN_AHEAD): a kept pin locks a handover for 90 days from the time that it names, and not
# when it is dated more than a day after now. The owner's app signs the pin of each trusted machine again after 7 days
# (its VaultPlan), so a pin is that old only when the owner's Mac has not done so for 83 days. The hub warns 30 days
# before the end (PIN_WARN), and tells the fleet manager once each PIN_TOLD_EVERY while that holds (pin_end_sweep).
PIN_LIFE = 90 * 86400
PIN_AHEAD = 86400
PIN_WARN = 30 * 86400
PIN_TOLD_EVERY = 7 * 86400
PIN_SWEEP_EVERY = 600       # pin_end_sweep reads the vault page's machines at most this often
PIN_SWEPT = {"at": 0.0}


def pin_ends(t0=None, machines=None):
    """C5: each machine of the vault page whose kept pin ends within PIN_WARN, or has ended, while its vault takes copies
    (it has a carrier): [{machine, carrier, at, ends}], by machine. The owner's app signs a pin again only for such a
    machine, so only there do the words "Open Founderizer on your Mac" help. A machine whose vault does not report now,
    or takes no copy, has its own reason on the vault page and its own warning (the manager's answer b). machines: the
    vault page's machines (deposit_machines), when the caller has read them."""
    t0 = t0 or now()
    out = []
    for name, m in sorted((deposit_machines(None, t0) if machines is None else machines).items()):
        at = pin_at(machine_pin(name)) if m["carrier"] else None
        if at is not None and at + PIN_LIFE - t0 <= PIN_WARN:
            out.append({"machine": name, "carrier": m["carrier"], "at": at, "ends": at + PIN_LIFE})
    return out


def pin_end_words(entry, t0=None):
    """The health warning of one entry of pin_ends: its kind, its fact and its way out, in the owner's words (the
    manager's words of 13 November 2026, with "trust" as the Secrets page says it)."""
    ended, day = entry["ends"] <= (t0 or now()), owner_day(entry["ends"])
    detail = (f"It ended on {day}. Since that day, no agent can hand a login over to an agent on {entry['machine']}."
              if ended else
              f"It ends on {day}. From that day, no agent can hand a login over to an agent on {entry['machine']}.")
    return ("vault_pin_ended" if ended else "vault_pin_ends", detail,
            "Open Founderizer on your Mac. It signs the trust again by itself. If this warning stays, look at the "
            "server's row in Settings › Secrets.")


def pin_end_message(entries, t0):
    """The quiet message to the fleet manager about the trust that ends in these machines' vaults (entries of pin_ends):
    one message for all of them, so that one act of the owner gets one Needs-you item. With one machine, the manager's
    words of 13 November 2026; with more, each machine with its day, and the newest of their signatures."""
    entries = sorted(entries, key=lambda e: (e["ends"], e["machine"]))
    if len(entries) == 1:
        e = entries[0]
        ended = e["ends"] <= t0
        return (f"[hub] The owner's trust in the vault of {e['machine']} {'ended' if ended else 'ends'} on "
                f"{owner_day(e['ends'])}: Founderizer on the owner's Mac has not signed it again since {owner_day(e['at'])}. "
                f"{'Since' if ended else 'From'} that day, no login can be handed over to the agents of {e['machine']}. "
                f"Raise a Needs-you item: the owner must open Founderizer on the Mac.")
    named = [f"{e['machine']} (it {'ended' if e['ends'] <= t0 else 'ends'} on {owner_day(e['ends'])})" for e in entries]
    return (f"[hub] The owner's trust ends in the vaults of {len(entries)} servers: {', '.join(named[:-1])} and "
            f"{named[-1]}. Founderizer on the owner's Mac has signed none of them again since "
            f"{owner_day(max(e['at'] for e in entries))}. From each of those days, no login can be handed over to the agents "
            f"of that server. Raise one Needs-you item for all of them: the owner must open Founderizer on the Mac.")


def pin_end_sweep(t0):
    """C5 on the owner's phone: the hub tells the fleet manager in a quiet message when the owner's trust in a server's
    vault starts to end (pin_ends), when it has ended, and again each PIN_TOLD_EVERY while it holds. The iPhone app shows
    no list of the hub's warnings, and the manager raises the Needs-you item, which is the phone's place (the manager's
    answer 1). One message in a sweep names each machine whose trust ends, with its day (pin_end_message): when the
    owner's Mac is off, all pins reach their warning together, and one act of the owner settles them all. The record
    keeps the time of the kept pin that it told of: a machine leaves it only when the owner's app signed its pin again or
    it leaves the vault page, so a later end is told at once, and a vault that is silent for a while (a Mac that sleeps,
    a restart) makes no second message when it reports again."""
    if t0 - PIN_SWEPT["at"] < PIN_SWEEP_EVERY:
        return
    PIN_SWEPT["at"] = t0
    try:
        told = json.loads(kv_get("pin_told") or "{}")
    except ValueError:
        told = {}
    told = {m: x for m, x in told.items() if isinstance(x, dict) and isinstance(x.get("at"), (int, float))} \
        if isinstance(told, dict) else {}
    machines = deposit_machines(None, t0)
    ending = {e["machine"]: e for e in pin_ends(t0, machines)}
    kept, manager = {}, manager_name()
    for machine, last in told.items():          # silent now, with the same kept pin: its record stays
        if machine not in ending and machine in machines and last.get("pin") == pin_at(machine_pin(machine)):
            kept[machine] = last
    fresh = {}
    for machine, e in ending.items():           # told of this very pin and state in the last PIN_TOLD_EVERY
        last = told.get(machine)
        if last and last.get("pin") == e["at"] and t0 - last["at"] < PIN_TOLD_EVERY and \
                last.get("ended") == (e["ends"] <= t0):
            fresh[machine] = last
    kept.update(fresh)
    if len(fresh) < len(ending) and manager:    # one machine is due: one message names each of them again
        emit(manager, "say", pin_end_message(list(ending.values()), t0), extra={"quiet": True})
        for machine, e in ending.items():
            kept[machine] = {"at": t0, "ended": e["ends"] <= t0, "pin": e["at"]}
    if kept != told:
        kv_set("pin_told", json.dumps(kept) if kept else None)


READ_TOLD_FOR = 86400       # C11: at most one message a day for each read key of an agent (vault_read_missing)
READ_REASONS = ("login", "made", "other")       # why a read key was not given (vault_missing)


def vault_missing(agent):
    """C11: {variable: "login", "made" or "other"} for each read key that this agent's vault did not give at its last
    session read, as the agent's helper reported it: "login" for a value with the shape of a login, "made" for a key
    that the fleet made, which a session gets only as a placeholder for its own site, "other" for each other reason.
    {} when none, before such a report, or for a damaged row.

    A start text reads it, and the hub writes a task's start text and a duty's watch task inside a transaction
    (admit_task, duty_save), so it reads with read_row: kv_get commits, and the hub's guard refuses a commit there."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"read_missing:{agent}",))
    try:
        kept = json.loads((row["v"] if row else None) or "{}")
    except ValueError:
        return {}
    return {k: v for k, v in kept.items() if isinstance(k, str) and v in READ_REASONS} \
        if isinstance(kept, dict) else {}


def vault_told(agent):
    """C11: {variable: {"why", "at"}}: when the manager was told last that this read key was missing. A key that came
    back keeps its entry for READ_TOLD_FOR, so an agent's own reports bring at most one message a day for each key.
    It reads with read_row, as vault_missing does, so that no read of these records commits."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"read_told:{agent}",))
    try:
        kept = json.loads((row["v"] if row else None) or "{}")
    except ValueError:
        return {}
    return {k: v for k, v in kept.items() if isinstance(k, str) and isinstance(v, dict) and v.get("why") in
            READ_REASONS and isinstance(v.get("at"), (int, float)) and not isinstance(v.get("at"), bool)} \
        if isinstance(kept, dict) else {}


def missing_words(name, why, machine, who):
    """The quiet message to the manager when a read key starts to be missing from an agent's sessions (C11)."""
    if why == "login":
        return (f"[hub] The vault of {machine} left {name} out of the sessions of {who}: the value under that key has a "
                f"user name or an authenticator seed, so it is a login's value and not a key. If it is a login, or its "
                f"service needs the user name, the owner takes \"Reads it\" back and gives \"Uses it\". Only if it is "
                f"a key that was saved with a user name by mistake, the owner saves it again under the same name in "
                f"Settings › Secrets (Add secret), which replaces it with a key that has no user name.")
    if why == "made":
        return (f"[hub] The vault of {machine} left {name} out of the sessions of {who}: the fleet made that key for a "
                f"route, and a session gets such a key only as a placeholder for the key's own site, on a server whose "
                f"vault swaps keys, for an agent that runs Claude Code or Codex. Elsewhere give {who} \"Uses it\" in "
                f"place of \"Reads it\": call_api then sends the key to its site.")
    return (f"[hub] The vault of {machine} did not give {name} to the sessions of {who}: it could not read or protect "
            f"that key there. Look at the key's delivery to {machine} in Settings › Secrets.")


def vault_read_missing(agent, data, t0=None):
    """C11: the hub keeps what the last session read of this agent did not give (security.vault.read_missing of its
    helper's report), and it tells the manager in a quiet message when a key starts to be missing, as for a failed
    delivery. Only the names of the agent's own read grants count, so a report can make no other message. A key is
    told at most once a day (READ_TOLD_FOR), whatever its reason, so an agent's own reports cannot make many messages.
    A key whose delivery to that machine is still on its way is not told: the delivery's own message follows. A report
    without the field (an older helper, or a helper before its first read) changes nothing."""
    report = ((data.get("security") or {}).get("vault") or {}).get("read_missing")
    if not isinstance(report, dict):
        return
    t0 = t0 or now()
    granted = {env: ref for ref, env in read_secrets(agent)}
    missing = [n for n in report.get("missing") or [] if isinstance(n, str) and n in granted]
    logins = {n for n in report.get("logins") or [] if isinstance(n, str) and n in missing}
    with CENTRAL_LOCK:
        named = central_named(CENTRAL["status"]) or frozenset()
    # the reason "made" only for a key that the central vault's status names as made: the helper's list is the word of a
    # process of the agent, which can say it of any key
    made = {n for n in report.get("made") or [] if isinstance(n, str) and n in missing and granted[n].lower() in named}
    now_missing = {n: "login" if n in logins else "made" if n in made else "other" for n in missing}
    told = vault_told(agent)
    told_now = {n: e for n, e in told.items() if n in now_missing or t0 - e["at"] < READ_TOLD_FOR}
    machine = (agents().get(agent) or {}).get("machine") or "its server"
    for name, why in sorted(now_missing.items()):
        if name in told_now:
            continue
        row = latest_deposits(granted[name]).get(machine)
        if row and not row["finished"]:
            continue
        emit(manager_name(), "say", missing_words(name, why, machine, shown_role(agent)), extra={"quiet": True})
        told_now[name] = {"why": why, "at": t0}
    if now_missing != vault_missing(agent):
        kv_set(f"read_missing:{agent}", json.dumps(now_missing) if now_missing else None)
    if told_now != told:
        kv_set(f"read_told:{agent}", json.dumps(told_now) if told_now else None)


def owner_pin(agent):
    """The owner's signed pin of the machine of this agent, {statement, signature} as the app sent it and the central
    vault took it, or None: what a giving broker checks a handover's recipient with (vault.owner_pinned)."""
    machine = (agents().get(agent) or {}).get("machine")
    return machine_pin(machine) if machine else None


def withdrawal_waiting(wid, agent):
    """The withdrawal that this agent's helper carries, while it waits, or None. DELIVERY_MATCH asks the same in SQL."""
    row = q1("SELECT * FROM withdrawals WHERE id=? AND agent=?", (wid, agent))
    return row if row and not row["finished"] else None


def finish_withdrawal(row, ok, text, t0=None):
    """End one withdrawal and tell the manager quietly, as finish_deposit does: it comes with his next read and wakes
    nobody. One that failed is asked again after CENTRAL_RETRY, as long as nobody there holds the secret."""
    t0 = t0 or now()
    q("UPDATE withdrawals SET ok=?, result=?, finished=? WHERE id=?", (1 if ok else 0, text, t0, row["id"]))
    entry = logins().get(row["login"]) or {}
    name = f"The API key {entry['env']}" if entry.get("env") else f"The login {entry.get('title') or row['login']}"
    if ok:
        said = f"[hub] {name} ({row['login']}) is out of the vault of {row['machine']}: no agent there holds it any more."
    else:
        said = f"[hub] {name} ({row['login']}) is still in the vault of {row['machine']}, which no agent there holds: " \
               f"{text} The hub asks again in {CENTRAL_RETRY // 3600} hours."
    emit(manager_name(), "say", said, extra={"quiet": True})
    log(row["agent"], f"withdrawal {row['id']} of {row['login']} from {row['machine']}: "
                      f"{'done' if ok else 'failed: ' + text}")


WITHDRAWALS_OPEN = "SELECT * FROM withdrawals WHERE finished IS NULL"   # expire_withdrawals' rows


def expire_withdrawals(t0):
    """A withdrawal that its machine did not take in WITHDRAW_WAIT is dropped, and so is one whose carrier lost its
    broker access: no broker could take it any more."""
    for r in q(WITHDRAWALS_OPEN):
        why = ("Its server did not take it in a week." if t0 - r["created"] > WITHDRAW_WAIT else
               f"{r['agent']} has no broker access any more." if agents().get(r["agent"], {}).get("vault") != "broker"
               else None)
        if why:
            finish_withdrawal(r, False, why, t0)


def central_refusal():
    """None while the central vault answers and holds the owner's recovery key, else why no new secret comes in now:
    a value that the central vault cannot keep and back up must not enter the fleet at all (DevOps plan V1, "If the
    vault does not answer, the save stops, and nothing is sent"). A vault with the list of the owner's devices takes no
    recovery key any more (central_listed), so it needs none."""
    if not central_ok():
        return "the central vault does not answer, so nothing was sent: try again in a moment"
    with CENTRAL_LOCK:
        status = CENTRAL["status"] or {}
    if not status.get("recovery") and not central_listed():
        return "the central vault holds no recovery key yet, so nothing was sent: try again in a moment"
    return None


def central_backup():
    """(the export, the manifest's entry): the central vault's export for a copy of this fleet and what the manifest
    says of it, or None and the one line that says why not. The export is the store as it is on disk and the store's
    key sealed to the owner's recovery key, so only his recovery code in the app opens it, and the hub never does.
    Asked only of a central vault that answers now and holds a recovery key, and never of one with the list of the
    owner's devices, which makes no copy of its store (central_listed). Never under LOCK (ui_backup).

    The sealed key is scanned for a registered value as every sealed copy is; the store is not, because it is an age
    file of megabytes, and secret_hit hashes a window at each character of it for each registered value."""
    if not central_ok():
        return None, {"in": None, "vault": False, "why": "no central vault answered this hub when this copy was made"}
    with CENTRAL_LOCK:
        status = CENTRAL["status"] or {}
    if central_listed():
        return None, {"in": None, "vault": True, "why": "the central vault has the list of your devices, so it makes no "
                                                        "copy of its store"}
    if not status.get("recovery"):
        return None, {"in": None, "vault": True,
                      "why": "the central vault holds no recovery key, so its store is not in this copy"}
    try:
        answer = central_call("export")
        if answer.get("v") != 1 or not all(isinstance(answer.get(k), str) for k in ("store", "key", "recovery")) \
                or not answer["store"].startswith("-----BEGIN AGE ENCRYPTED FILE-----") \
                or sealed_copy(answer["key"]) is None:
            raise Refusal(502, "its export is not one the hub can carry")
        if secret_hit(answer["key"]):
            raise Refusal(422, "its export holds a registered value in plain text")
    except Refusal as e:
        return None, {"in": None, "vault": True, "why": f"the central vault gave no copy of its store: {e}"}
    return answer, {"in": CENTRAL_MEMBER, "vault": True, "items": answer.get("items"),
                    "recovery": answer["recovery"], "store_recipient": answer.get("store_recipient")}


def unanswered_owner_message(agent):
    """The chat message of the owner's to this agent whose turn it is, or None: the oldest one that the agent has
    read, that no report is linked to, and whose turn no report has taken (owner_reports.turn). Its request id, and
    its origin, which is null for a message that the owner wrote in the app.

    A message from a chat app has a turn only while its chat can take the report (chat_takes) and the owner handle
    that its sender has now was linked before the message came (owner_since). So none has a turn whose account is
    gone or whose handle the owner removed, nor, after the owner links that handle again, one from before that link.
    A report that names no message is then for the next one that waits, which can be the owner's first message from
    a new number. With the turn kept, that report was the answer to an old message, and the owner's newest one got
    its answer one report late. A message that the owner stopped has no turn (owner feature chat_stop, NOT_STOPPED):
    the next report is for his correction."""
    for row in q("SELECT u.request_id, u.origin, u.created, e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id "
                 "WHERE u.recipient=? AND u.kind='message' AND u.need_id IS NULL AND e.read_at IS NOT NULL "
                 "AND NOT EXISTS (SELECT 1 FROM owner_reports r WHERE r.agent=u.recipient AND r.in_reply_to=u.request_id) "
                 "AND NOT EXISTS (SELECT 1 FROM owner_reports r WHERE r.agent=u.recipient AND r.turn=u.request_id) "
                 f"AND {NOT_STOPPED} ORDER BY u.created, u.event_id", (agent,)):
        o = json.loads(row["origin"]) if row["origin"] else None
        since = owner_since(o) if o else None
        if o is None or (o.get("account") in chat_apps() and since is not None and since <= row["created"]):
            return row
    return None


def owner_wrote(agent, event_id):
    """True when the message that read_messages gave this agent the name M-<event_id> holds the owner's own words: a
    chat message, read or not and answered or not, a message from the board, the owner's answer to a Needs-you item,
    from the app or from the board, or the owner's word in the discussion of one. The hub starts each of them with
    "[owner", and nothing else that an agent reads. A notice of the hub that carries words of the owner's (a goal's
    note, a steer) starts as the hub's own, and is one."""
    return bool(q1("SELECT 1 FROM events WHERE id=? AND agent=? AND text LIKE '[owner%'", (event_id, agent)))


def owner_chat_message(agent, event_id):
    """The chat message of the owner's to `agent` that read_messages gave the name M-<event_id>: its request id and
    when it was read. None for any other message: the owner's answer to a Needs-you item, a word of the hub or of an
    agent, and a message to another agent."""
    return q1("SELECT u.request_id, u.origin, e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id "
              "WHERE u.event_id=? AND u.recipient=? AND u.kind='message' AND u.need_id IS NULL", (event_id, agent))


def owner_report(agent, request_id):
    """The report of `agent` that is linked to this message of the owner's, or None."""
    return q1("SELECT * FROM owner_reports WHERE agent=? AND in_reply_to=?", (agent, request_id))


def early_word(agent, request_id):
    """The sentence that a worker or a lead wrote before its start_task for this message of the owner's
    (tell_owner with before_task), while it is not the message's reply yet; or None."""
    return q1("SELECT * FROM owner_reports WHERE agent=? AND in_reply_to IS NULL AND turn=? ORDER BY id LIMIT 1",
              (agent, request_id))


def early_word_rows(agent, request_id):
    """Inside a transaction: the task of this message exists, so the sentence before it becomes the message's reply.
    True when it did. Never beside another reply: one message has one."""
    in_transaction("early_word_rows")
    if DB.execute("SELECT 1 FROM owner_reports WHERE agent=? AND in_reply_to=?", (agent, request_id)).fetchone():
        return False
    return DB.execute("UPDATE owner_reports SET in_reply_to=?, turn=NULL, turn_word=NULL WHERE id=(SELECT MIN(id) FROM owner_reports "
                      "WHERE agent=? AND in_reply_to IS NULL AND turn=?)", (request_id, agent, request_id)).rowcount > 0


def task_of_message(agent, request_id):
    """The task that this agent's start_task opened for this message of the owner's, from its receipt, or None."""
    kept = q1("SELECT receipt FROM tool_commands WHERE agent=? AND request_id=? AND tool='start_task'",
              (agent, wakeups.request_ref(request_id)))
    receipt = json.loads(kept["receipt"]) if kept else None
    return receipt.get("task") if isinstance(receipt, dict) else None


def after_task_words(agent, request_id):
    """Inside the transaction that opened the task of this message: what the chat writes to the owner now.

    The sentence before the task becomes the reply (early_word_rows), and nothing more is written. With no such
    sentence the chat tells one time, as before the rule: a chat that started before it, or a message whose reply
    was a question, so that the owner's later message waits. And when the message has its reply and none of the
    owner's read messages waits, there is nothing to tell: the hub would refuse a second reply (tell_owner), and a
    message_owner would be one more message than the owner got before."""
    in_transaction("after_task_words")
    if early_word_rows(agent, request_id):
        return ("Your sentence before this call is now the reply to the owner's message: write nothing more to them "
                "about this task now. ")
    replied = DB.execute("SELECT 1 FROM owner_reports WHERE agent=? AND in_reply_to=?", (agent, request_id)).fetchone()
    waits = DB.execute(         # (a message that the owner stopped waits for nothing: NOT_STOPPED)
        "SELECT 1 FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND u.kind='message' AND "
        "u.need_id IS NULL AND e.read_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM owner_reports r WHERE "
        f"r.agent=u.recipient AND r.in_reply_to=u.request_id) AND {NOT_STOPPED} LIMIT 1", (agent,)).fetchone()
    if replied and not waits:
        return "The owner's message has its reply already: write nothing more to them about this task now. "
    return "Tell the owner with tell_owner that it started. "


def owner_message(agent, reply):
    """The owner's own message to this agent, read in its chat, that the request UUID `reply` names: its ui_requests
    row, or a ToolError. Nothing else starts work from a chat: a message of another agent is in agent_messages, and a
    person's is in a conversation, never here."""
    try:
        reply = str(uuid.UUID(str(reply)))
    except (ValueError, AttributeError, TypeError):
        raise ToolError("in_reply_to must be the request UUID of the owner's message.") from None
    source = q1("SELECT u.*,e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.request_id=?", (reply,))
    if not source or source["recipient"] != agent or source["kind"] != "message" or source["read_at"] is None:
        raise ToolError("Read this agent's owner message first: in_reply_to must name a message of the owner's own in "
                        "this chat. Another agent's message, or a message to another agent, cannot be named.")
    return source


def chat_task_opening(source):
    """The first words of the details of the task that start_task opens from the owner-chat message `source` (its
    ui_requests row), which also say who asked in its why and in its requester's line: HISTORY_OWNER_TASK for the
    owner's own hand (the app, an owner device, a chat app, or a row of before the hand was kept, whose message has no
    mark either), and for words that the owner did not type the same mark as the message's own in the chat
    (owner_message_text): HISTORY_APP_TASK for a connected app's, HISTORY_TOOL_TASK for an AI session's
    (via=ai-session), and HISTORY_PROGRAM_TASK for each other hand that request_via marks (a program's, the release
    job's), so that no hand that is not the owner's reads as theirs. A chat app's forward (chat_in.forwarded 1, which
    the row's origin finds by its account and message ID) is HISTORY_FORWARD_TASK, as the hub's line before its words
    in the chat (chat_context_line), which ui_requests.text does not hold: its words were written elsewhere. A bridge
    that did not say (forwarded NULL) reads as before. The gap that T-4212 found: the task of an AI session's message
    began with the owner's own words, and its requester's line said that the owner asked, so neither its session nor
    the manager could see that a session wrote it; a forward of a stranger's words did the same."""
    if source["connection"] is not None:        # request_via has no mark for "connected": its mark is the app's name
        return HISTORY_APP_TASK
    via = request_via(source["hand"])
    if via is not None:
        return HISTORY_TOOL_TASK if via == OWNER_TOOL_VIA else HISTORY_PROGRAM_TASK
    origin = json.loads(source["origin"]) if source["origin"] else None
    forwarded = isinstance(origin, dict) and read_row(
        "SELECT 1 FROM chat_in WHERE account=? AND msg_id=? AND forwarded=1", (origin.get("account"), origin.get("id")))
    return HISTORY_FORWARD_TASK if forwarded else HISTORY_OWNER_TASK


# The one plain line that refuses a task's details that begin with an opening of start_task's (chat_opening_refusal)
CHAT_OPENING_REFUSAL = ("A task's details cannot begin with the words that the hub writes for a task that the owner "
                        "chat opened, such as \"The owner asked for this in their own words\": begin them with your "
                        "own words.")


def chat_opening_refusal(details):
    """CHAT_OPENING_REFUSAL for a task's details that begin with one of start_task's openings (HISTORY_CHAT_TASKS, the
    "his own words" form of before included), else None. The apps' Task page and the history read those first words
    alone as a task that the owner chat opened, and the page shows the words after them as the owner's own ask (or an
    AI session's): so no route that writes a task's details from an agent's words may begin them so (create_task and
    the runs of the owner's rules and of check rules through check_task, open_work, save_trigger and the runs of the
    rules that it saved before, wake_admission), and admit_task refuses them for every task that start_task did not
    open (the readers of the "Tasks and board" area, 30 November 2026)."""
    return CHAT_OPENING_REFUSAL if str(details or "").lstrip().startswith(HISTORY_CHAT_TASKS) else None


def t_start_task(agent, a):
    """The owner asks a worker or a lead for work in its own chat, and it opens the task itself (plan C17; the owner,
    26 October 2026: no unnecessary gates). The task is the agent's own, with its line as its requester (the manager,
    or its lead, in whose one task for its team's results it is a subtask, as open_work's work is: wakeups.wake_route),
    which checks its result as for every task and is told at once, quietly. Only a message of the owner's own that
    this chat has read starts work, and one message is one task: its request UUID is this call's request_id, so the
    same message again gives the same task. Its result comes back into this chat by itself (chat_result).

    The checks of create_task that apply run here, and not check_task: its lead_task reads this call's context, which
    is the owner chat of the agent and no session of the lead's.

    needs (18 November 2026): the task's session has a browser or the screen when the agent names that need, under
    create_task's two checks: the agent holds it, and the desktop of its machine is free (desktop_refusal). Until
    then each task from a chat had the need "none", which nobody had decided: the first version gave check_task no
    need. So the owner's "use the screen" in the chat of an agent that holds a screen started a session with no
    screen tool, two times, and the task failed. The lead's one task that such a task hangs on keeps the need
    "none" (lead_batch_rows)."""
    chat_fence(agent)
    source = owner_message(agent, a.get("in_reply_to"))
    # owner feature chat_stop: a message that the owner stopped opens no task, also when the press came between its
    # read and this call; a task that it opened before the press stays, and a repeat of that call gets its receipt
    stopped = read_row("SELECT hand FROM chat_stops WHERE request=?", (source["request_id"],))
    if stopped and not task_of_message(agent, source["request_id"]):
        raise ToolError(chat_stop_refusal(source, stopped["hand"]))
    title, done_when = str(a.get("title") or "").strip(), str(a.get("done_when") or "").strip()
    asked = " ".join(str(a.get("asked") or "").split())     # owner feature asks: the name of this work for the owner
    needs = str(a.get("needs") or "none").strip().lower()
    guard(agent, title, done_when, asked, needs)
    # asked is no part of the receipt's body: the same message again is the same task, whatever name comes with it.
    # needs is part of it when the task has one: a repeat that names another need is another call and is refused,
    # where the first answer would say that the task it asks for is open. A task with none keeps the body of before
    # the field, so the receipt of an earlier release still answers its repeat.
    body = {"title": title, "done_when": done_when}
    if needs != "none":
        body["needs"] = needs
    try:
        command, stored = agent_write(agent, "start_task", {"request_id": source["request_id"]}, body)
    except ToolError:
        # The message has its task, and this call names another body. agent_write's own words ask for a new
        # request_id, which this tool does not take: the owner's message is the request. Its sentence before the
        # task is the message's reply by now (early_word_rows), and tell_owner refuses a second one, so the words
        # name message_owner. With no task, the id is the receipt of another tool (an agent gave the message's UUID
        # as the request_id of a message_owner or a message_agent), and agent_write's words stand, as before.
        opened = task_of_message(agent, source["request_id"])
        if not opened:
            raise
        raise ToolError(f"{tref(opened)} was opened for this message already, and one message is one task: this "
                        f"call names another title, done_when or needs, and it changes nothing. If that task has "
                        f"no browser or screen and the work cannot be done without one, tell the owner so with "
                        f"message_owner (with tell_owner, if this message has no reply of yours yet): their next "
                        f"message can open a task that has it.") from None
    if stored:
        return stored["text"]
    if not title or not done_when:
        raise ToolError("A task needs a title and a done_when line.")
    if needs not in ("none", "browser", "screen"):
        raise ToolError("needs must be none, browser or screen.")
    can = agents()[agent].get("can") or []
    if needs != "none" and needs not in can:
        if needs == "browser" and "screen" in can:
            raise ToolError("You have no browser, but you have a screen: give needs screen.")
        raise ToolError(f"You have no {needs}. Leave needs out if the work can be done without one. If it cannot, "
                        f"tell the owner so with tell_owner: the work is for an agent that has a {needs}.")
    wrong = asked_words(asked) if asked else None
    if wrong:
        raise ToolError(wrong)
    # The message is the ask of its task, under the name that the agent gave or else one made from the task's own
    # title (ask_name_of): start_task asked for no name before, and it refuses no title now. A correction of a
    # message that is an ask already belongs to that ask (ask_message).
    ask = ask_message(agent, source["request_id"])["request_id"]
    # owner feature asks: a message that goes on with an earlier ask of the owner's is on that ask's card, its task too
    # (by the head of its corrections, which the task's ask names, so that the task goes onto the card with it); it
    # takes the card's name, which the apps that read no follow-up yet show (the validator's M1, 25 November 2026)
    first = ask_to_join(agent, a.get("ask"), ask) if a.get("ask") not in (None, "") else None
    card = read_row("SELECT asked FROM ui_requests WHERE request_id=?", (first,)) if first else None
    asked = asked or (card["asked"] if card else None) or ask_name_of(title)
    route, why_not = wakeups.wake_route(wake_org(), agent)        # authority() and the agent active, at each step
    if route is None or route["kind"] != "task":
        raise ToolError(f"No task can be opened for you: {why_not or 'there is no line to request it'}")
    requester = route["requester"]
    # the agent is the caller: it reads no other task's ID, and the reason itself, which it tells the owner
    busy = desktop_refusal(agent, needs, agent, exact=True)
    if busy:
        raise ToolError(busy + " No task is open for this message: tell the owner so with tell_owner.")
    # the message's words with their lines: the Task page shows the owner's own in their bubble (FleetTask.ownersWords)
    opening = chat_task_opening(source)
    who = opening.partition(" asked ")[0]           # "The owner", "An AI session that acts for the owner", ...
    details = opening + agent + "'s chat: " + clip_lines(source["text"] or "", 2000)
    if opening == HISTORY_FORWARD_TASK:             # no ask of anybody's: the words of a forward
        why, requested = (f"{HISTORY_FORWARD_WORDS} to {agent_name(agent)} in its own chat.",
                          f"{HISTORY_FORWARD_WORDS} to {agent} in its own chat")
    else:
        why, requested = (f"{who} asked {agent_name(agent)} for it in its own chat.",
                          f"{who} asked {agent} for work in its own chat")
    guard(agent, details, why)
    t0 = now()
    about = message_about_read(source["about"])     # owner feature message_about: the task that the message is about
    with transaction():
        parent = lead_batch_rows(requester, t0) if route["parent"] else None    # plan P9.11: the lead's one task
        # A message about a task or a job opens work that follows that task, when the hub still has it: its session
        # starts with what came before (warm_follows), and a finished task is never reopened (RULES.md, rule 2). The
        # message stays the task's own ask.
        follows = message_about_task(about) if about and DB.execute(
            "SELECT 1 FROM tasks WHERE id=?", (message_about_task(about),)).fetchone() else None
        tid = admit_task(requester, {"owner": agent, "title": title, "details": details, "done_when": done_when,
                                     "needs": needs, "goal": "", "goal_id": None, "parent": parent, "step": None,
                                     "follows": follows, "case_id": None, "why": why, "ask": ask, "asked": asked,
                                     "label": "owner",         # b5-privacy.md, R1 (task_birth_label)
                                     # Local Work Bridge, section 3.1: the message's own ref, with no walk of its ask
                                     "repo_refs": [r for r in (held_repo_ref(source["repo_ref"], agent),) if r]})
        if first:
            ask_join_rows(ask, first)
        # **The sentence before the task becomes the reply now** (after_task_words; the chat's rules since 13
        # November 2026, fleet.chat_command): a request for work got its first words only after this call, which
        # the model wrote for 5 to 8 seconds.
        has = f", which has the {needs}" if needs != "none" else ""
        text = (f"Opened {tref(tid)} ({title}) for you, with {requester} as its requester. It starts in its own task "
                f"session{has}: do the work there, not here. " + after_task_words(agent, source["request_id"]) +
                f"Its result comes back into this chat by itself when it ends: then tell the owner with message_owner.")
        # with the receipt: a repeat of this call answers from the receipt alone, so a notice after it could be lost
        event_rows([(requester, "say", filed_under(requester, "say", tid),
                     f"[hub] {requested}, and {agent} opened {tref(tid)} "
                     f"({title}). You are its requester: check its result when it comes. The result also goes back "
                     f"into {agent}'s chat by itself, so do not pass it on to the owner.", QUIET_SAY)], t0)
        keep_command(command, {"task": tid, "text": text}, t0)
    log(agent, f"opened {tref(tid)} from the owner's message {source['request_id']}")
    return text


def report_again(agent, text, about, ids, page_ids=()):
    """The agent's newest report when this call has its words, `about` and files and no message of the owner's was
    read since it: the same call again, which is told as saved and sends nothing twice (RULES.md, rule 9); else None."""
    last = q1("SELECT * FROM owner_reports WHERE agent=? ORDER BY id DESC LIMIT 1", (agent,))
    if last and (last["text"], last["about"], report_file_ids(last["id"]), report_page_ids(last["id"])) == (
            text, about, sorted(ids), sorted(page_ids)) and not q1(
            "SELECT 1 FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND u.kind='message' "
            "AND u.need_id IS NULL AND e.read_at>? LIMIT 1", (agent, last["created"])):
        return last
    return None


def t_tell_owner(agent, a):
    text = str(a.get("text") or "").strip()
    about = str(a.get("about") or "").strip()
    if not text or len(text) > 16000 or len(about) > 500:
        raise ToolError("A report needs 1 to 16000 characters; about is at most 500 characters.")
    guard(agent, text, about, str(a.get("asked") or ""))     # asked: a name in the owner's apps (owner feature asks)
    ids, page_ids = chat_files_and_pages(a.get("files"))    # CHAT-APPS.md 20 + artifacts H2: A-<id> and PG-<id>
    chat_files_check_session(agent, ids or page_ids)
    reply, role = a.get("in_reply_to"), agents()[agent].get("role")
    before = a.get("before_task")
    if before is not None and not isinstance(before, bool):
        raise ToolError("before_task is true or false.")
    closed = shell_tools(agent) if before else None      # the tools of a chat whose Shell box is off: no start_task
    if before and (role not in ("worker", "lead") or closed is not None and "start_task" not in closed):
        raise ToolError("before_task is for an owner chat that can open the work with start_task: the chat of a "
                        "worker or a lead whose Shell box is on.")
    if role in ("worker", "lead"):
        chat_fence(agent)
        if not reply:
            # The one moment an agent is already reaching for the owner with nothing of his to answer, which is
            # what message_owner is for. Nothing else an agent reads named it.
            raise ToolError("Reply with in_reply_to set to the owner request UUID from read_messages. To write to "
                            "the owner first, with no message of theirs to answer, use message_owner: short and rare.")
    # **A manager's report is linked to the message that it names, and to no other.** read_messages gives every
    # message the name M-<id>, which is the only name a manager has for a message of the owner's (its messages carry
    # no request id, as a worker's do), and `about` is where this tool asks for "the message you are answering
    # (M-<id>)".
    # - in_reply_to names one message, M-<id>: a report is linked to that one or to none. A message that has its
    #   answer, and a name that is no chat message of the owner's, give no link and no refusal: the report is a later
    #   word, and it still goes to that message's chat app. The M-<id> was refused 18 times in ten days for a request
    #   UUID that the manager never gets, after which it sent its whole report again.
    # - with no in_reply_to, the first message that `about` names and that still waits gets the report: the first
    #   one that the owner wrote in the app or whose chat can take it (chat_takes), and the first one that waits
    #   only when none of them can. A chat cannot when the owner removed that handle or deleted the account, and the
    #   report would then reach no chat while the owner's message from the chat that they use now waits for it.
    # - a report that names the owner's own words to the manager, none of which waits for its link (owner_wrote: a
    #   chat message that has its answer or is not read, a message from the board, the owner's answer to a Needs-you
    #   item, the owner's word in the discussion of one), is about those words: it is linked to none and takes no
    #   turn (below). It goes to a chat app only by the name of a chat message that the manager has read
    #   (chat_source). A notice of the hub that carries words of the owner's is a word of the hub's. The hub took the
    #   manager's word on a Needs-you answer as the answer to the oldest chat message that waited: on the first
    #   fleet, the word on a GitHub permission under a release test of the day before.
    # - **a report that names no word of the owner's takes the turn of the oldest message that waits** (read, with
    #   no report linked to it, and with no turn taken). From 21 October 2026 the hub linked such a report to that
    #   message: a manager could name none then. For a message that the owner sent from a chat app, that stays as it
    #   was: the link is also what carries the report to WhatsApp or Discord (chat_source). **For a message that the
    #   owner wrote in the app, the turn leaves no link** (10 November 2026), only its mark on the report
    #   (owner_reports.turn), so the order of the turns, and with it what reaches each chat app, is the same as
    #   before. On the first fleet the link of a turn was wrong each time: 14 of the manager's 190 reports stood under
    #   a message that the manager had carried out with its tools and no words, and none was the answer to it (a word
    #   about a standing item under a test instruction of days before). A message from the app whose turn was
    #   taken still gets the report that names it.
    # - the manager's newest report again, with the same words and `about` and no message of the owner's read since
    #   it, is the same call again: it is told as saved, and nothing is saved or sent twice. With a message read since,
    #   the same words are a report of their own.
    note, also, turn, word = "", None, None, None
    # owner feature asks: a call that gives ask or asked. The same words again (a retry, or words that the agent had
    # said before it learned that the message goes on with an ask) send nothing twice, and the join is made all the same
    # (the validator, 25 November 2026: it got "already saved", and the message stayed off the card).
    joins, saved = bool(a.get("ask") not in (None, "") or str(a.get("asked") or "").strip()), None
    if role == "manager":
        if isinstance(reply, str) and not reply.strip():
            reply = None        # an empty field is no name
        last = report_again(agent, text, about, ids, page_ids)
        if last and not joins:
            return f"Report R-{last['id']} already saved. No duplicate was sent."
        saved = last["id"] if last else None
    named = OWNER_MESSAGE.fullmatch(reply.strip()) if role == "manager" and isinstance(reply, str) else None
    # the manager named the message itself, as M-<n> or by its request id, and not the hub's own choice below
    chosen = role == "manager" and isinstance(reply, str)
    if named:
        m = owner_chat_message(agent, int(named.group(1)))
        if m and m["read_at"] is None:
            raise ToolError(f"Read {named.group(0)} before you answer it: call read_messages.")
        old = owner_report(agent, m["request_id"]) if m else None
        if old and (old["text"], old["about"], report_file_ids(old["id"]), report_page_ids(old["id"])) == (
                text, about, sorted(ids), sorted(page_ids)):
            if not joins:
                return f"Report R-{old['id']} already saved. No duplicate was sent."
            saved = old["id"]
        if not old:
            saved = None        # the message has no answer yet, so the same words are its own answer, not a repeat
        reply, also = (None, m["request_id"]) if old else (m["request_id"] if m else None, None)
        if reply is None:
            note = (f" {named.group(0)} has its answer already, so this report has no link." if old else
                    f" {named.group(0)} is no chat message of the owner's to you, so this report has no link.")
    elif reply is None and role == "manager":
        names = [int(n) for n in ABOUT_EVENT.findall(about)]
        first = None
        for event_id in names:
            m = owner_chat_message(agent, event_id)
            if m and m["read_at"] is not None and not owner_report(agent, m["request_id"]):
                if not m["origin"] or chat_takes(json.loads(m["origin"])):
                    first = m       # the first one that waits and whose chat can take the report
                    break
                first = first or m  # when none can: the first one that waits, as before
        reply = first["request_id"] if first else None
        waits = None if reply or any(owner_wrote(agent, n) for n in names) else unanswered_owner_message(agent)
        if waits:
            # from a chat app: linked, and so sent there, as before; from the app: its turn alone, with no link
            reply, turn = (waits["request_id"], None) if waits["origin"] else (None, waits["request_id"])
            # The apps' turn (owner API 1.190): only words of the runtime turn that read the message. A turn that
            # ended since its read did the work with tools and no words, and these words are about something later.
            word = turn if turn and turn_ended(agent) <= (waits["read_at"] or 0) else None
    if reply is not None:
        try:
            reply = str(uuid.UUID(reply))
        except (ValueError, AttributeError, TypeError):
            raise ToolError("in_reply_to names the owner's message as read_messages gives it, for example M-12. Leave "
                            "it out for a report that answers none." if role == "manager" else
                            "in_reply_to must be an owner request UUID.") from None
        source = q1("SELECT u.*,e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.request_id=?", (reply,))
        if not source or source["recipient"] != agent or source["kind"] != "message" or source["read_at"] is None:
            raise ToolError("Read this agent's owner message before replying; another agent's message cannot be answered.")
        old = q1("SELECT * FROM owner_reports WHERE agent=? AND in_reply_to=?", (agent, reply))
        if old and (old["text"], old["about"], report_file_ids(old["id"]), report_page_ids(old["id"])) == (
                text, about, sorted(ids), sorted(page_ids)):
            if not joins:
                return f"Report R-{old['id']} already saved. No duplicate was sent."
            saved = old["id"]
        if not old and chosen:
            saved = None        # as for M-<n>: the message that it named has no answer yet, so these are its words
        if old and joins:
            # owner feature asks: a message that has its reply (a join writes one) still takes another card, or its own
            # back after a wrong join, as the manager's `also` does: this report is linked to none (the Needs-you
            # area's read, 25 November 2026: a worker could not take a wrong join back). The same call again (a cut
            # turn, a retry) is told as saved, as the manager's is (report_again), and sends nothing twice.
            last = report_again(agent, text, about, ids, page_ids)
            saved = last["id"] if last else saved
            reply, also = None, reply
        elif old:
            raise ToolError("This owner message already has a different reply. Do not replace it.")
        if before and reply is not None:
            # **The sentence before the task is shown at once, and it is the reply only when the task exists**
            # (early_word). The reply is what ends the hub's giving of an owner message (the poll and read_messages
            # give it while it has none). A reply before start_task would end that with no task: a turn that is cut
            # between the two calls would leave the owner with "I open a task for this" and nothing behind it, and
            # nothing would give the message again. So this report has no link: it takes the message's turn
            # (owner_reports.turn, as a manager's report can), the owner reads it, the message stays open, and
            # start_task links it. It still goes to the chat app that the message came from.
            early, opened = early_word(agent, reply), task_of_message(agent, reply)
            if early and (early["text"], early["about"], report_file_ids(early["id"]),
                          report_page_ids(early["id"])) != (text, about, sorted(ids), sorted(page_ids)):
                raise ToolError("You told the owner already what you will do for this message. Call start_task for "
                                "it now; if you open no task, reply with tell_owner without before_task.")
            if early:
                return (f"Report R-{early['id']} already saved. No duplicate was sent. Call start_task for this "
                        f"message now.")
            if opened:      # the message is given again after a cut turn, and its task exists: nothing to wait for
                note = (f" {tref(opened)} was opened for this message already, so this sentence is its reply: do "
                        f"not call start_task for it again.")
            else:
                reply, also, turn = None, reply, reply
                word = turn
                note = (" It is not the reply to the owner's message yet: call start_task with the same in_reply_to "
                        "now, which makes it the reply. If you open no task, reply with tell_owner without "
                        "before_task.")
    # owner feature asks: `ask` puts the message that this answers on the card of an earlier ask of the owner's
    # (ask_to_join), and `asked` gives it a card of its own: a question that takes no task, or a message that was put
    # on a card by mistake, which then takes its tasks back with it
    target, join = reply or also or turn, a.get("ask")
    named_ask = " ".join(str(a.get("asked") or "").split())
    first, joined = None, ""        # joined: the join's own words, which a repeat says alone (it writes no report)
    if joins:
        if join not in (None, "") and named_ask:
            raise ToolError("Give ask or asked, not both: ask puts the owner's message on an earlier ask's card, "
                            "asked gives it a card of its own.")
        if not target or a.get("in_reply_to") in (None, ""):
            raise ToolError("ask and asked are about the owner's message that this reply answers: give in_reply_to.")
        target = ask_message(agent, target)["request_id"]   # a correction: the head of its chain, which its tasks name
        wrong = asked_words(named_ask) if named_ask else None
        if wrong:
            raise ToolError(wrong)
        first = ask_to_join(agent, join, target) if not named_ask else None
        card = read_row("SELECT event_id, asked FROM ui_requests WHERE request_id=?", (first,)) if first else None
        own = read_row("SELECT ask, asked FROM ui_requests WHERE request_id=?", (target,)) if named_ask else None
        if own and own["ask"] is None and own["asked"]:
            named_ask = own["asked"]        # a card of its own with a name: it keeps that name (as the write below)
        if own and own["ask"]:              # a join moved this message's own follow-ups too, and they stay there
            joined += (" Messages that went on with it before it was joined stay on that card: take each one back "
                       "the same way if it is not about that ask.")
        joined += (f" The owner's apps show their message on the card of M-{card['event_id']}"
                   + (f" (\"{card['asked']}\")." if card["asked"] else ".")) if card else \
            f" The owner's apps show their message as \"{named_ask}\"."
        note += joined

    def join_rows():
        in_transaction("join_rows")
        if first:
            ask_join_rows(target, first)
        elif named_ask:     # off the card that it was on, with this name; else the name that it has stays
            DB.execute("UPDATE ui_requests SET asked=CASE WHEN ask IS NOT NULL OR asked IS NULL THEN ? ELSE asked "
                       "END, ask=NULL WHERE request_id=?", (named_ask, target))

    if saved:               # the same words again: the join alone
        with transaction():
            join_rows()
        return f"Report R-{saved} already saved. No duplicate was sent.{joined}"
    chat = chat_source(agent, reply or also, about)  # owner feature chat_apps: the reply goes back to that chat
    t0 = now()
    rows = chat_files_rows(agent, ids, chat["origin"]["app"] if chat else None, t0)
    page_rows = page_link_rows(agent, page_ids) if page_ids else []
    with transaction():
        rid = DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to,turn,turn_word) "
                         "VALUES(?,?,?,?,?,?,?)", (text, about, t0, agent, reply, turn, word)).lastrowid
        join_rows()
        files = chat_files_carry(rows, t0, report=rid)
        page_links_carry(page_rows, rid, t0)
        # a linked artifact adds no line and no file to the copy in a chat app: the owner said yes to none
        failure = queued_failure(chat_answer(agent, chat, rid, text, t0, files)) if chat else None
    if failure:
        return (f"Report R-{rid} added to the owner's {agent} chat, but not sent to {chat['label']}: {failure}."
                f"{chat_files_words(rows, page_rows)}{note}")
    if chat:
        return (f"Report R-{rid} added to the owner's {agent} chat and queued for {chat['label']}."
                f"{chat_files_words(rows, page_rows)}{note}")
    return f"Report R-{rid} added to the owner's {agent} chat. No notification was sent.{chat_files_words(rows, page_rows)}{note}"


# The owner chat of a worker or lead lives in two halves, and only one of them travels: the hub keeps every message
# for ever, but the agent's side is its runtime's own session, recorded per runtime (fleet.chat_record_file), so the
# first chat on a runtime the owner just switched to starts blind. This is the hub's own record of what was said,
# which that session gets instead, the way a person's locked window gets one for the same reason
# (conversation_prompt). The first line says what it is, because a record of a conversation is not a memory of doing
# the work: an agent that reads here that it would do something has not done it.
OWNER_CHAT_RECAP = (
    "This session has no memory of this chat: a chat's memory is its runtime's own, and this runtime has none of it. "
    "So what follows is the hub's own record of what was said, oldest first, and not your memory of the work: "
    "nothing in it is done because it was said here, and you remember deciding nothing that you only read here. "
    "Check before you repeat anything that leaves the building (rule 9). The unread messages still come to you with "
    "read_messages.")


def chat_recap_text(agent):
    """The owner chat of a worker or lead as the hub recorded it, for a session that starts without its conversation
    (fleet.chat_recap): a first chat, or the first chat after a runtime switch. "" when nothing was said yet and no
    standing item steers the agent. The owner's messages are the ui_requests of this agent, its own replies are its
    owner_reports, and the two caps are a person window's, which starts without a memory for the same reason:
    CONVERSATION_RECAP messages, inside CONVERSATION_PROMPT_MAX characters. It is built newest first and turned round,
    so a long conversation loses its oldest messages and never its newest. Each message is one line, its own line breaks
    flattened, so one message is one line of it whoever wrote it, which begins with the writer's name (the helper gives
    the recap whole, from a file, since 16 November 2026: fleet.chat_command). Each message is masked on the way out, as
    start_text is: these are real messages, and a login registered after one of them was stored was never masked at the
    write. Each on its own, so a message that mask_secrets can only hold back whole does not take the rest of the chat
    with it, and so the budget counts what really goes out.

    The standing items that steer the agent come first, each one whole and with no limit, as a Shell-off task's
    start has them, and no KPI, which measures task work: a wish that the owner said in this chat, which the chat
    kept (CHAT_TOOLS), reaches its next conversation, and so does each other item (the design "An agent keeps its own
    rules", slice 4). A chat has no see_standing, and the items come oldest first, so a limit cut the newest one, often
    the chat's own, to its id (the coordinator, 22 November 2026: no limit; usage is no reason to cut). They come also
    when nothing was said yet, so that a first chat knows them too. The messages get the room that the items leave
    inside CONVERSATION_PROMPT_MAX, and never less than CHAT_RECAP_FLOOR: so the whole stays inside that cap while the
    items leave the floor, and passes it by what they take beyond that, and the owner's newest words are always in it
    (Fable's read of 22 November 2026, finding 3: a chat whose Shell box is off has no search_history to find them)."""
    items = standing_start_text(agent, None, kpis=False, closed=True, reader="owner").strip("\n")
    away = standing_away(agent, "owner")        # the ones that it keeps for others: this chat has no other way to them
    if away:
        items += ("\n" if items else "") + ("ITEMS THAT YOU KEEP FOR OTHER AGENTS OF YOUR TEAM, which do not steer "
                                            f"you: {' | '.join(away)}.")
    rows = q("SELECT created, text, 'owner' AS side FROM ui_requests WHERE recipient=? AND kind='message' "
             "UNION ALL SELECT created, text, 'agent' AS side FROM owner_reports WHERE agent=? "
             "ORDER BY created DESC, side LIMIT ?", (agent, agent, CONVERSATION_RECAP))
    said = {"owner": "The owner", "agent": agent_display(agent)}
    lines, budget = [], max(CHAT_RECAP_FLOOR, CONVERSATION_PROMPT_MAX - len(OWNER_CHAT_RECAP) - 1 -
                            (len(items) + 2 if items else 0))
    for r in rows:
        line = mask_secrets(f"{said[r['side']]}: {' '.join((r['text'] or '').split())}")
        if len(line) + 1 > budget:
            if lines:
                break               # the older messages that no longer fit
            line = line[:budget]    # one message longer than the whole recap: its own start is what is left of it
        lines.append(line)
        budget -= len(line) + 1
    # OWNER_CHAT_RECAP is the hub's own line, not a message, so only the messages go through the mask. The items are
    # masked each on its own (standing_line).
    recap = OWNER_CHAT_RECAP + "\n" + "\n".join(reversed(lines)) if lines else ""
    return "\n\n".join(part for part in (items, recap) if part)


# ---- Founderizer for Teams: the kept licence (teams-design-1-shop-and-licence.md, sections 3.8, 3.9 and 3.12)
#
# A licence of Founderizer for Teams is the entitlement's token with plan `teams`. teams_on() is the only way that
# any code asks whether this fleet has Teams, and it keeps the launch's rule "silence changes nothing": it is true
# from the moment that the hub keeps a token that our key signed for this fleet with that plan, until the channel's
# signed word that the licence of that token ended (take_ended_word). No date, no failed call and no refusal of one
# of our services makes it false: the token's `until` is for a person to read, and nothing compares it with a clock.
# `verified` is written when the token is stored, so a release that replaces the key turns no fleet off.
#
# Nothing of Core asks teams_on() for its own work. Teams code stands in files of its own, which a later release
# loads through one seam: only that seam writes TEAMS_PARTS, and it refuses through need_teams(), so the two
# refusals of a Teams part come from one place. A fleet with no licence has no `teams` in its state, lists no Teams
# part, and makes no new call.

TEAMS_PLAN = "teams"
TEAMS_PARTS = {}        # a part's feature name -> its own condition (a function with no argument), or None
TEAMS_WAKE = threading.Condition()      # a part's thread that holds its calls waits on it (teams_moved)
TEAMS_WAKES = {"n": 0}                  # one more at each teams_moved, under TEAMS_WAKE: a part's thread that read it
                                        # before its round waits only when it is the same (B9's ping thread)


def teams_held(row):
    """The rule of teams_on() for one read of the entitlement row (plan, verified, ended)."""
    return bool(row and row["verified"] and row["plan"] == TEAMS_PLAN and row["ended"] is None)


def teams_on():
    """True from the moment that the hub keeps a token that our key signed for this fleet with plan `teams`, until
    the channel's signed word that it ended. No date, no failed poll and no missing answer makes it False. It commits
    nothing (read_row), because the seam asks it inside the caller's transaction (teams_part)."""
    return teams_held(read_row("SELECT plan, verified, ended FROM entitlement WHERE id=1"))


def teams_licence():
    """The token, for a call to a paid service of ours (`Authorization: Bearer`), or None while teams_on() is false.
    A part keeps no copy of it: it reads this for each call, also inside the caller's transaction (read_row)."""
    row = read_row("SELECT token, plan, verified, ended FROM entitlement WHERE id=1")
    return row["token"] if teams_held(row) and row["token"] else None


def teams_token(token):
    """The claims of `token` when it is a licence of Founderizer for Teams for this fleet that our entitlement key
    signed, else None: the only token that may take the place of one, because only the signed word turns Teams off
    (the licence's poll, licence_take, and the release poll, poll_release)."""
    try:
        claims = releases.read_entitlement(token, entitlement_keys())
    except releases.Untrusted:
        return None
    ours = claims["verified"] and claims["fleet"] == kv_get("fleet_id") and claims["plan"] == TEAMS_PLAN
    return claims if ours else None


def teams_kept():
    """Inside LOCK: True while the entitlement row holds a licence of Founderizer for Teams that our key signed. Then
    only a licence (teams_token) takes its place (the coordinator's decision of 22 November 2026): a token of another
    plan would turn Teams off with no signed word, and the sweep would then remove each package (teams_sweep). The
    release poll (poll_release) and the owner's route (ui_release_entitlement) ask it."""
    kept = q1("SELECT plan, verified FROM entitlement WHERE id=1")
    return bool(kept and kept["verified"] and kept["plan"] == TEAMS_PLAN)


def need_teams(part_there=True):
    """The one place that refuses for a Teams part. teams_off: this fleet does not have Teams. teams_part_missing:
    it has Teams, and the caller says that this hub has not loaded the part."""
    if not teams_on():
        raise Refusal(409, code="teams_off")
    if not part_there:
        raise Refusal(409, code="teams_part_missing")


def teams_moved():
    """The kept licence changed (a token was stored, or the signed word was marked): wake each thread of a Teams part
    that waits on TEAMS_WAKE, so that it reads teams_on() and teams_licence() again at once. Its caller can hold LOCK
    (store_entitlement runs in the act of an owner command, in the release poll and in the licence's poll, which hold
    it), so a thread reads those two after its wait, never while it holds TEAMS_WAKE. TEAMS_WAKES counts each such
    wake, so a thread that compares it under TEAMS_WAKE before it waits never misses one that came after its round.
    A hold of the owner's pings for an entitlement (_ping_hold's `licence`: our side's 401 or 402) ends here too when
    the fleet holds another one (owner_hold_until); any other hold stays."""
    with TEAMS_WAKE:
        TEAMS_WAKES["n"] += 1
        TEAMS_WAKE.notify_all()
    if _ping_hold.get("licence") is not None:   # our side refused the owner's pings for an entitlement: a new one
        if owner_hold_until() == 0.0:           # ends that hold now
            PING_WAKE.set()


def teams_features():
    """The names of the Teams parts that this hub serves now, for ui_features(): only while teams_on(), only a name
    that the seam wrote into TEAMS_PARTS (the part's code is loaded), and only while the part's own condition holds.
    A condition that raises lists no name, and the read of the state goes on: also one that raises SystemExit, which
    is no Exception and would end the thread of the read. Only a KeyboardInterrupt goes on up, to stop the hub."""
    if not TEAMS_PARTS or not teams_on():
        return []
    names = []
    for name, own in sorted(TEAMS_PARTS.items()):
        try:
            if own is None or own():
                names.append(name)
        except KeyboardInterrupt:
            raise
        except BaseException:           # a fault of a part must never break the state read of a fleet
            print_fault()
    return names


def teams_state():
    """The field `teams` of GET /ui/state and of its head, as {"teams": {...}}, or {} while the hub holds no token that
    our key signed with plan `teams`: a fleet with no licence has no such key in its state. `on` is teams_on(),
    `until` the end of the paid period that the token names, `renews` what the platform said last with this token
    (None: not known), and `ended` the time of the signed word, or None. It says nothing of a part's own condition.
    The two times are whole epoch seconds, never a float, so that a reader of a whole number (a C# long) takes them."""
    row = q1("SELECT plan, verified, until, renews, ended FROM entitlement WHERE id=1")
    if not (row and row["verified"] and row["plan"] == TEAMS_PLAN):
        return {}
    return {"teams": {"on": teams_held(row), "until": int(row["until"]),
                      "renews": None if row["renews"] is None else bool(row["renews"]),
                      "ended": None if row["ended"] is None else int(row["ended"])}}


def take_ended_word(word, say=None):
    """The channel's signed word that the licence of the token which this hub holds ended: the one way that teams_on()
    goes false. releases.read_ended checks its shape, this fleet, the SHA-256 of the token held now and a key of
    entitlement-key.pub. It is marked only while the row still holds the token that it names, as that token was
    stored, so a token that a claim stored in the meantime is not ended by it. Any other word changes nothing and
    gives one line to `say` (the hub's log; the licence's poll passes licence_said, so that a word which comes again
    each hour is said once). True when the word was marked.

    A word whose `at` is before the second in which the hub stored its token is refused too (the coordinator's
    decisions D45 a and D53, 21 and 22 November 2026): a licence that moves to another fleet and back in the same
    period comes back as a token of the same bytes, for which the word of the first move is still signed. The two are
    compared in whole seconds, because our side writes `at` as whole seconds: a real end in the same second as the
    store is taken. The licence's poll keeps `stored` where the token first came (licence_take), so the word of an end
    after that moment is taken."""
    say = say or (lambda line: log("hub", line))
    row = q1("SELECT token, stored FROM entitlement WHERE id=1")
    token, stored = (row["token"], row["stored"]) if row else (None, None)
    try:
        if not token:
            raise releases.Untrusted("this fleet holds no licence")
        word = releases.read_ended(word, kv_get("fleet_id"), token, entitlement_keys())
        if word["at"] < int(stored):
            raise releases.Untrusted(f"it is older than the token that this fleet stored at {clock(stored)}")
    except releases.Untrusted as e:
        say(f"the word that this fleet's licence ended was not taken: {e}")
        return False
    with LOCK:
        if not q1("SELECT 1 AS held FROM entitlement WHERE id=1 AND token=? AND stored=?", (token, stored)):
            say("the word that this fleet's licence ended names a token that this fleet no longer holds")
            return False
        q("UPDATE entitlement SET ended=?, ended_word=? WHERE id=1", (word["at"], json.dumps(word, sort_keys=True)))
    teams_moved()
    log("hub", f"the release channel says, signed, that this fleet's licence ended at {clock(word['at'])}")
    return True


# ---- Founderizer for Teams: the licence's own poll (teams-design-1-shop-and-licence.md, 3.10; J6)
#
# While this fleet holds a licence, the hub asks the release channel for it one time each LICENCE_POLL, at the hub's
# start and right after a new token, with the count of its users (licence_users; POST /api/entitlement/renew,
# releases.renew). It keeps what comes back by its signature, never by its status: a token that our key signed for
# this fleet with plan `teams` (a new period, a new count of users), or the signed word that the licence ended
# (take_ended_word). Each other answer, and no answer, changes nothing: the launch's rule 5, silence changes nothing.
# After the word it asks one time a LICENCE_DAY, LICENCE_ASKS times, with no count, and then makes no call: the way
# back with no step of the owner, when our records have this fleet bound and live again. A fleet with no licence
# makes no call at all.
#
# It runs only on a hub that hub.sh installed (installed_hub), so no hub of a test asks, and only to founderizer.com
# or a host below it (releases.licence_endpoint). The switch of automatic updates does not hold it. The call runs in
# a thread of its own, as the error report's does, because a call over the network must not hold the tick.

LICENCE_POLL = 3600             # seconds between two polls while Teams is on
LICENCE_DAY = 86400             # seconds between two asks after the word "ended"
LICENCE_ASKS = 30               # the asks after the word; then no call
LICENCE_ASKED = "licence_sweep_at"      # kv, quiet: the asks after the word, {"token": <its SHA-256>, "asks", "at"}
# The one poll that may run at a time; the SHA-256 of the token that the last poll sent, and when, which a start of
# the hub forgets, so that the first tick polls; and the line that the poll wrote last to the log.
_licence = {"thread": None, "token": None, "at": 0.0, "said": None}


def licence_sweep(t0):
    """Once a pass of the tick (under LOCK): start the licence's poll when it is due, in a thread of its own. With a
    licence that did not end, the poll is due when the hub holds another token than the last poll sent (the hub's
    start, a claim, the owner's route) or LICENCE_POLL after it, and it sends the count of the fleet's users
    (licence_users). A fault of the count sends the poll with no count, which the platform reads as no count, so
    that the poll still brings a new token or the signed word. After the word, one ask is due a LICENCE_DAY after the
    one before, with no count, until LICENCE_ASKS asks went; an ask is counted before it goes, so that a fault or a
    stop of the hub cannot make it go again and again."""
    if not installed_hub():
        return
    thread = _licence["thread"]
    if thread is not None and thread.is_alive():
        return
    row = q1("SELECT token, plan, verified, ended, stored FROM entitlement WHERE id=1")
    if not (row and row["token"] and row["verified"] and row["plan"] == TEAMS_PLAN):
        return                  # no licence that our key signed: no call
    try:
        url = releases.licence_endpoint(release_channel())
    except releases.Untrusted as e:
        licence_said(str(e))
        return
    digest = hashlib.sha256(row["token"].encode()).hexdigest()
    if row["ended"] is None:
        if digest == _licence["token"] and 0 <= t0 - _licence["at"] < LICENCE_POLL:
            return
        _licence.update(token=digest, at=t0)
        try:
            count = licence_users()
        except Exception:       # a fault of the count never stops the poll, nor the signed word "ended" that it brings
            print_fault()
            licence_said("the licence's poll could not count this fleet's users, so it asks with no count")
            count = None
    else:
        asked = licence_asked(digest)
        if asked["asks"] >= LICENCE_ASKS or 0 <= t0 - asked["at"] < LICENCE_DAY:
            return
        kv_set(LICENCE_ASKED, json.dumps(dict(asked, asks=asked["asks"] + 1, at=t0)))
        count = None
    thread = threading.Thread(target=licence_poll, args=(url, row["token"], row["stored"], count, t0),
                              name="licence-poll", daemon=True)
    _licence["thread"] = thread
    thread.start()


def licence_tools(person):
    """True when the licence counts this person's role: its tools are on (the coordinator's D92 and D95, 25 November
    2026, from the owner's answer that a person whose role has tools off never counts). It is the switch that the
    conversations read (person_access), so a role that the table does not hold reads as the most limited one: off.

    While contacts.v2 is off, its default, no conversation runs with tools, and the people hold the old names, of which
    the table holds customer alone. Until the one conversion has run (contacts_v2_on's kv mark contacts_v2_roles), a
    key of ROLES_RENAMED reads as the role that the conversion will give it (employee and supervisor as peer, deputy as
    manager), by the table as the owner set it: those are the people that contacts_v2_on converts, so they count the
    same on both sides of the setting, and no fleet leaves it off to pay for nobody; customer is no key. After the
    mark every name reads by the table on both sides: the setting can go off again after it was on, and an old name
    that came later is converted by nothing, so it reads as the table holds it (a name that it does not hold: off).
    Plain reads (read_row, never kv_get, which commits), so that person_route asks it inside chat_route's transaction
    (person_of_org)."""
    mark = read_row("SELECT v FROM kv WHERE k='contacts_v2_roles'")
    if not contacts_v2() and not (mark and mark["v"]) and person["role"] in ROLES_RENAMED:
        person = dict(person, role=ROLES_RENAMED[person["role"]])
    return person_access(person)["tools"]


SHOP_OPEN = False           # D166: True only from the release that opens the shop; never a setting, file or env var
LICENCE_UNREAD = "licence_unread"           # kv: SHA-256 of stored tokens whose claims could not be read, newest last
LICENCE_UNREAD_MOST = 16


def licence_users(team=None, strict=False):
    """The count that the licence's poll sends (the coordinator's D81 and D92, 25 November 2026): 1 for the owner, and 1
    for each person of the fleet's People list (POST /ui/people) whose role has tools on (licence_tools, asked first)
    and who can write to an agent, by D85: a way to write that reaches an agent which person_reaches, the gate that
    person_route asks for each message, lets the person's messages reach. So the count asks the gate's own function,
    never a copy of its checks: not blocked, the agent on the person's list, a daily limit above 0.
    The ways, each found as the path of its messages finds it:
    - a chat app's handle (person_handles) that is not the owner's own (owner_handle, which chat_route asks before
      person_at: the owner's code link can make a person's handle the owner's): each account of chat_apps() of that
      app that is not turned off (chat_enabled), as chat_route takes the account that a message came by, with that
      account's agent (acc["agents"][0], as person_route takes it). An account that the owner removed is not in
      chat_apps();
    - a Founderizer app link: the agents that the Teams part's link_agents gives by link_inbound's own checks (an
      active link; an agent of `list`). With no loaded part a link is no way: no message of it is taken. When `strict`
      is True (a write's licence_room check), a fault of the part raises 503 licence_count_failed instead of lowering
      the count.
    `team`: evaluate against a candidate team.json dict without mutating global TEAM."""
    with (team_as(team) if team is not None else contextlib.nullcontext()):
        accounts = [acc for acc in chat_apps().values() if chat_enabled(acc)]
        links = teams_part("person_links")
        v2 = contacts_v2()
        mark = read_row("SELECT v FROM kv WHERE k='contacts_v2_roles'")
        unconverted = not (mark and mark["v"])
        count = 1
        for person in read_rows("SELECT * FROM people ORDER BY id"):
            # When evaluating a candidate contacts.v2=True team before contacts_v2_on() renames DB rows,
            # apply ROLES_RENAMED so licence_tools/person_daily/person_reaches reads the post-conversion role (audit P1 #4).
            effective = dict(person, role=ROLES_RENAMED[person["role"]]) \
                if team is not None and v2 and unconverted and person["role"] in ROLES_RENAMED else person
            if not licence_tools(effective):
                continue                # a role with tools off: no user, whatever it can reach (D92)
            apps = {r["app"] for r in read_rows("SELECT app, handle, alias FROM person_handles WHERE person=?",
                                                (person["id"],))
                    if not owner_handle(r["app"], r["handle"], r["alias"])}
            agents_reached = [acc["agents"][0] for acc in accounts if acc["app"] in apps]
            if links:
                try:
                    agents_reached += links.link_agents(effective)
                except Exception:
                    print_fault()
                    if strict:
                        raise Refusal(503, ("Founderizer can't check the number of licenses right now. Try again in a "
                                            "minute."),
                                      extra={"code": "licence_count_failed"}) from None
                    links = None
            if any(person_reaches(effective, agent) is None for agent in agents_reached):
                count += 1
        return count


def licence_bought():
    """The licences of the newest verified Teams token that this hub holds, or None when the fleet holds no Teams
    token. {"users", "next_users", "ended", "unread"}: `unread` is True for a verified token whose claims the hub
    cannot read now, which counts users 0 for a write that raises the count (licence_limit) and pauses nobody
    (person_licence_paused). Read-only (read_row only)."""
    row = read_row("SELECT token, plan, verified, ended FROM entitlement WHERE id=1")
    if not (row and row["token"] and row["verified"] and row["plan"] == TEAMS_PLAN):
        return None
    try:
        claims = releases.read_entitlement(row["token"])
    except Exception:
        return {"users": 0, "next_users": None, "ended": row["ended"] is not None, "unread": True}
    return {"users": claims.get("users") or 0, "next_users": claims.get("next_users"),
            "ended": row["ended"] is not None, "unread": False}


def licence_unread():
    """Inside a write's transaction: log once per unreadable stored Teams token (by 12-char SHA-256 prefix only)."""
    if not getattr(TX, "open", 0):
        return
    row = read_row("SELECT token, plan, verified FROM entitlement WHERE id=1")
    if not (row and row["token"] and row["verified"] and row["plan"] == TEAMS_PLAN):
        return
    try:
        releases.read_entitlement(row["token"])
        return
    except Exception as e:
        why = str(e) if isinstance(e, releases.Untrusted) else type(e).__name__
    digest = hashlib.sha256(row["token"].encode()).hexdigest()
    mark = read_row("SELECT v FROM kv WHERE k=?", (LICENCE_UNREAD,))
    try:
        said = json.loads(mark["v"]) if mark else []
    except ValueError:
        said = []
    said = [d for d in said if isinstance(d, str)] if isinstance(said, list) else []
    if digest in said:
        return
    in_transaction("licence_unread")
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (LICENCE_UNREAD, json.dumps((said + [digest])[-LICENCE_UNREAD_MOST:])))
    log_row("hub", f"this fleet holds a licence token that the hub cannot read (SHA-256 {digest[:12]}): {why}. "
                   f"It counts no licence of it")


def licence_limit():
    """The most users that a write which raises the count may leave, and why: {"most", "why"}, or None when nothing
    is refused (D147, D154, D166, Gap 1):
    1. Signed ended word: {"most": 1, "why": "ended"}, whatever SHOP_OPEN says.
    2. No Teams token (or old users=0 token): None while SHOP_OPEN is False; {"most": 1, "why": "none"} once SHOP_OPEN
       is True, on every hub, one that had people before it too: only the owner is free (Miguel, 21 December 2026,
       "Remove it: everyone pays"; the free floor of Gap 3 is gone, and a kv licence_free_floor that an earlier
       release stored is read by nothing). person_licence_paused stops the messages of those whom it leaves out.
    3. Verified Teams token with users >= 1: {"most": max(1, min(users, next_users)), "why": "bought"}."""
    bought = licence_bought()
    if bought is not None and bought["ended"]:
        return {"most": 1, "why": "ended"}
    if bought is None or bought["users"] < 1:
        return {"most": 1, "why": "none"} if SHOP_OPEN else None
    most = bought["users"] if bought["next_users"] is None else min(bought["users"], bought["next_users"])
    return {"most": max(1, most), "why": "bought"}


def licence_before(team=None):
    """Read inside a write's transaction before its mutations: the count now (strict), or None when unlimited."""
    licence_unread()
    return None if licence_limit() is None else licence_users(team, strict=True)


def licence_left(team=None, strict=False):
    """Free licences remaining now (may be negative on an over-seat fleet), or None when unlimited."""
    limit = licence_limit()
    return None if limit is None else limit["most"] - licence_users(team, strict=strict)


def licence_counts(person):
    """True when `person` (dict with role, daily, blocked) has tools on and can count as a seat."""
    if not person or person.get("blocked") is not None or not licence_tools(person):
        return False
    daily = person_daily({"role": person.get("role"), "daily": person.get("daily")})
    return daily is None or daily > 0


def licence_room(before, person_after=None, team=None):
    """The one seat gate for every Core and Teams write (Gap 1 + Gap 2, D147/D154/D166). Call inside the write's
    transaction after mutations and before commit: refuses 409 licence_full (rolling back the whole write) if the
    change raises licence_users() above licence_limit()["most"]. Never refuses a write that keeps or lowers the count,
    even on an over-seat fleet."""
    limit, left = licence_limit(), licence_left(team, strict=True)
    if limit is None or left is None:
        return None
    left -= 1 if person_after is not None and licence_counts(person_after) else 0
    after = limit["most"] - left
    if left < 0 and (before is None or after > before):
        more = after - limit["most"]
        fields = {"code": "licence_full", "needed": after, "most": limit["most"], "limit": limit["why"], "more": more}
        if limit["why"] == "bought":
            msg = "This needs 1 more licence." if more == 1 else f"This needs {more} more licences."
            fields["names"] = {"more": more}
        else:
            msg = f"This needs {after} {'licence' if after == 1 else 'licences'}. You have none."
            fields["names"] = {"needed": after}
        raise Refusal(409, msg, extra=fields)
    return left


def licence_asked(digest):
    """The asks after the word for the token whose SHA-256 is `digest`, as {"token", "asks", "at"}. The asks that the
    end of another token counted, or a value out of shape, are none."""
    try:
        asked = json.loads(kv_get(LICENCE_ASKED) or "null")
    except ValueError:
        asked = None
    if not (isinstance(asked, dict) and asked.get("token") == digest and isinstance(asked.get("asks"), int)
            and isinstance(asked.get("at"), (int, float))):
        return {"token": digest, "asks": 0, "at": 0.0}
    return asked


def licence_poll(url, token, stored, count, t0):
    """One licence's poll, outside LOCK (releases.renew), and then what the hub keeps of its answer, under LOCK."""
    try:
        answer = releases.renew(url, token, count)
        with LOCK:
            licence_take(answer, token, stored, t0)
    except Exception:
        print_fault()


def licence_take(answer, token, stored, t0):
    """What the hub keeps of one answer of the licence's poll that went at `t0`, under LOCK, and only while the row
    still holds the token that the poll sent, as it was stored then: a token that a claim or the owner's route stored
    during the poll wins, also one of the same bytes.

    - The token that the row holds already, while its licence did not end, changes only `renews`, by one small write
      when it differs (the coordinator's note on H1 step 1): a full store each hour would write a log line, wake the
      apps and the parts' threads, and move `stored`, after which take_ended_word would refuse the word of an end that
      came before the last poll. Its signature is not checked again, because the row's was at its store: so the
      hourly answer costs no check of a signature under LOCK, and a release that replaced the key refuses nothing.
    - Each other token is kept only when our key signed it for this fleet with plan `teams` (teams_token), and then
      it takes the row's place through store_entitlement: a new period, a new count of users, or a licence that is
      live again after the word. Another key's, another fleet's or another plan's token is not kept, because only the
      word turns Teams off.
    - The word "ended" goes to take_ended_word, which checks it, and the asks after it start from none.
    - Each other answer changes nothing. Each line of this goes to the log once while it comes again (licence_said)."""
    row = q1("SELECT token, stored, ended FROM entitlement WHERE id=1")
    if not (row and row["token"] == token and row["stored"] == stored):
        log("hub", "the licence's poll came back after this fleet stored another token, so its answer is not kept")
        return
    if answer["token"] and answer["token"] == token and row["ended"] is None:
        licence_said(None)
        if answer["renews"] is not None:
            renews = int(answer["renews"])
            q("UPDATE entitlement SET renews=? WHERE id=1 AND renews IS NOT ?", (renews, renews))
        return
    if answer["token"]:
        if not teams_token(answer["token"]):
            licence_said("the licence's poll got a token that is not this fleet's licence signed by our entitlement "
                         "key, so the hub did not keep it")
            return
        try:
            store_entitlement(answer["token"], answer["renews"])
        except (Refusal, releases.Untrusted) as e:
            licence_said(f"the licence's poll got a token that the hub did not keep: {e}")
            return
        licence_said(None)
        _licence.update(token=hashlib.sha256(answer["token"].encode()).hexdigest(), at=t0)      # its poll went
        return
    if answer["ended"] is not None:
        if row["ended"] is None and take_ended_word(answer["ended"], say=licence_said):
            licence_said(None)
            kv_set(LICENCE_ASKED, json.dumps({"token": hashlib.sha256(token.encode()).hexdigest(), "asks": 0,
                                              "at": t0}))
        return
    licence_said(answer["says"])


def licence_said(line):
    """A line of the licence's poll for the log, written only when it is not the line that it wrote last: a channel
    that refuses for weeks writes one line, not one each hour. None: the poll went well, so the next refusal is
    written again."""
    if line and line != _licence["said"]:
        log("hub", line)
    _licence["said"] = line
