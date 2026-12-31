# hub/cards.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds Give on a card; a
# runtime's sign-in on a card; a second look at the owner's open cards; a hub line that nobody acts on.

import contextlib, datetime, hidden, json, re, refusal_words, threading, time, unicodedata


# ---------------------------------------------------------------- Give on a card (the lane "Give on a card")
#
# The owner, 19 November 2026, with a picture of an item for access whose steps sent him to the app's resources to give
# an agent write on one repository by hand: "this is difficult to follow", "a button to grant it, right there"; then,
# to its mockup, Give and No, One press for many, and Close by itself. An item for access that names the agent that
# needs it (needs_agent) and one or more repositories (needs_access) carries its grant: the hub writes its first option,
# Give <role> <level>, and its what_to_do, and the owner's press of Give gives that level on each repository in one
# commit, through the path of the owner's own grants (save_integration), before his answer is written. A level that
# the agent holds already is never lowered. An item whose agent holds the level on each repository, given another way,
# closes by itself (need_look_sweep). A grant is the authorization (COORDINATION.md): the press is the owner's grant,
# and nothing asks him a second time.
#
# F6 piece 2 (the owner, 22 November 2026: "Tasks should ideally be just important approvals and confirmations, not
# steps to do something!"): Give also carries one Gmail mailbox, one Drive (the whole account) or one MCP server, which
# the fleet holds now, with the checks of a team plan's access (team_access_refusal): never an MCP server with a key,
# whose grant the owner's Mac signs. Give only adds: it never takes the place of the agent's mailbox or Drive of another
# account. The raise checks it, and the press checks it again on team.json as it is then; a fact that changed closes the
# card. Only the manager raises an item (raise_needs_you), and the hub counts the open items with Give (NEED_GIVE_OPEN).
NEED_GIVE_MOST = 50             # repositories that one Give gives: one decision, which Details still lists whole
NEED_GIVE_WAIT = 120            # seconds that the agent holds what an open Give card gives before the hub closes the
                                # card: a press of Give commits the grant a moment before its answer is written
NEED_GIVE_OPEN = 10             # open items with Give at once: each rings the owner's phone and waits for his press
# the one thing of another kind than a repository that a Give gives, in the owner's words (resource_title)
# (a Drive is the whole account: an agent that the owner limited to some folders of it gets all of them). A change of
# these words closes each open Give card of that form, at its press and at the sweep (need_give_stale).
NEED_GIVE_SAID = {"gmail": "the Gmail mailbox {}", "drive": "the whole Drive of {}", "tool": "the MCP server {}",
                  "secret": "the key {}"}
NEED_GIVE_KINDS = {"gmail": "Gmail", "drive": "a whole Drive", "tool": "an MCP server",
                   "secret": "a key"}           # the option's kind, when the thing does not fit in NEED_OPTION_CHARS
# A key that stays the owner's (their "Only you", or a key that moves money; the supervisor's item of 25 November 2026,
# card-give-owner-key-design.md): Give gives one secret:<ref> of the catalog, at use, or at read for an API key that
# moves no money (need_give_key_refusal). The central vault seals a key only for a grant that the owner signed, so the
# owner's Mac signs the grant at the press, before it sends the press, as the Secrets page does (GrantSigning.grant),
# and the hub takes the press only from the Mac app's own hand (request_hand), and only while the vault's status, read
# for this press, holds that grant of that agent on its server now, from a statement that this hub passed on after the
# card went up and that no other press used (need_give_unsigned): a client that signs nothing (a phone, a program, a PC
# today) gives nothing, also when the owner signed an older grant or the grant of another card.
NEED_GIVE_KEY_UNSIGNED = "Give of a key needs a signature that only Founderizer on your Mac makes: press Give there."
# a press from the Mac's own address with no signed grant: an app from before the Mac signed a key's Give, or a program
# of the Mac (founderizer-cli); an app of today signs first, or sends no press (GrantSigning.cardGive)
NEED_GIVE_KEY_NO_SIGNATURE = ("This press came with no signed grant of the key, so Give gave nothing. Update "
                              "Founderizer on your Mac, then press Give again.")
# a program's press (an AI session through the owner tools, a script): only the Mac app's own hand presses a key's
# Give, as only it presses Run (request_hand)
NEED_GIVE_KEY_PROGRAM = ("Give of a key needs the owner's own press in Founderizer on the Mac, which signs its grant: "
                         "this press came from a program, so Give gave nothing.")
# the Mac app's press with no grant that matches the card now: its agent moved to another server after the signature,
# or the hub started again between them (GRANTS_HEARD)
NEED_GIVE_KEY_AGAIN = ("The grant of the key that Founderizer on your Mac signed does not match this card now, so Give "
                       "gave nothing. Press Give again.")
NEED_GIVE_KEY_VAULT = ("Give of a key waits for the central vault, which does not answer now. Press Give again once it "
                       "does.")
NEED_GIVE_KEY_WHERE = ("Open this card in Founderizer on your Mac: only the Mac signs the grant of a key. A press here "
                       "changes nothing.")
GIVE_TURN = threading.local()   # on: this thread's press of Give runs in its turn of the hub's writes (phone_submit)


def need_give_things(a):
    """The things of needs_access of a raise_needs_you that names needs_agent, split at commas and spaces, in lower
    case; None when it names no agent, where needs_access is one thing or a few plain words."""
    if not str(a.get("needs_agent") or "").strip():
        return None
    return [w for w in re.split(r"[\s,]+", str(a.get("needs_access") or "").strip().lower()) if w]


def need_give(a):
    """{agent, level, repos, resources} of a raise_needs_you that names the agent that needs the access (needs_agent):
    the grant that its first option gives, of 1 to NEED_GIVE_MOST repositories, or of one Gmail mailbox, one Drive or
    one MCP server (resources, F6 piece 2), or of one key that stays the owner's (need_give_key_refusal). None when it
    names none. A ToolError for a grant that one press cannot give: an agent that is not an active worker or lead (the
    manager holds none: validate_team), a level that the thing does not take, a thing of another kind, one of the
    product's own repositories, which the door refuses in every fleet, a repository whose commits the door checks
    (need_give_door), a repository that the hub does not read in what its GitHub App reaches (need_give_reach), or what
    need_give_refusal refuses. card_reason checks each thing against the fleet's record after this (card_access; a key
    here too, before its own checks): no agent holds it at that level, and the manager may not give it to that agent
    (resource_standing, grant_check)."""
    things = need_give_things(a)
    if things is None:
        return None
    agent = str(a.get("needs_agent")).strip()       # call_tool gave a role's agent by its name (AGENT_NAME_FIELDS)
    if agent not in agents():
        raise ToolError(f"needs_agent is the agent that needs the access, by its name or its role, and there is no "
                        f"agent {agent}.")
    if not agent_active(agent) or role_of(agent) not in ("worker", "lead"):
        raise ToolError(f"needs_agent is a worker or a lead that is active, which holds access: {agent} is not one "
                        f"now.")
    if str(a.get("reason") or "").strip().lower() != "access":
        raise ToolError("needs_agent goes with reason access, and needs_access names what Give gives.")
    level = str(a.get("needs_level") or "").strip().lower()
    kind, what = resource_parts(things[0]) if len(things) == 1 else (None, None)
    if kind in NEED_GIVE_SAID:      # F6 piece 2: one mailbox, one Drive or one MCP server; or one key
        level = level or ("use" if kind in ("tool", "secret") else "")
        if level not in RESOURCE_LEVELS[kind]:
            raise ToolError(f"With needs_agent, needs_level is the level that Give gives on "
                            f"{resource_phrase(kind, what)}: {', '.join(RESOURCE_LEVELS[kind])}.")
        # a key: the manager's own grant, or the agent that holds it, comes before the Give's own checks, so that no
        # refusal sends the manager to write the owner's steps for a key that it gives itself (N-300, N-313)
        held = card_access(things[0], level, agent) if kind == "secret" else None
        if held:
            raise ToolError(held)
        refused = need_give_refusal(TEAM, kind, what, agent, level)     # TeamPassing while it cannot read
        if refused:
            raise ToolError(refused)
        return {"agent": agent, "level": level, "repos": [], "resources": [f"{kind}:{what}"]}
    mixed = next((t for t in things if resource_parts(t)[0] in NEED_GIVE_SAID), None)
    if mixed:
        raise ToolError(f"With needs_agent, a gmail:, drive:, tool: or secret: goes alone in needs_access: give "
                        f"{mixed} in an item of its own.")
    other = next((t for t in things if resource_parts(t)[0] != "repo"), None)   # its kind before the level of a repo
    if other:
        raise ToolError(f"With needs_agent, needs_access names repositories, or one gmail:, drive:, tool: or secret: "
                        f"alone, and {other} is not one of those. For another thing, leave needs_agent out and write "
                        f"the owner's steps in what_to_do.")
    if level not in REPO_ACCESS:
        raise ToolError(f"With needs_agent, needs_level is the level that Give gives on the repositories: "
                        f"{', '.join(REPO_ACCESS)}.")
    if not things or len(things) > NEED_GIVE_MOST or len(set(things)) != len(things):
        raise ToolError(f"With needs_agent, needs_access names one gmail:, drive: or tool:, or 1 to {NEED_GIVE_MOST} "
                        f"different repositories as repo:<owner>/<name>, separated by commas.")
    import door_targets
    repos = []
    for thing in things:
        kind, what = resource_parts(thing)
        if door_targets.vendor(what):       # the words of every grant of one (vendor_repo_check, grant_check)
            raise ToolError(refusal_words.words("repo_vendor", {"repo": what}))
        door = need_give_door(agent, what, level)
        if door:
            raise ToolError(door)
        reach = need_give_reach(what)
        if reach:
            raise ToolError(reach)
        repos.append(what)
    return {"agent": agent, "level": level, "repos": sorted(repos), "resources": []}


def need_give_refusal(team, kind, what, agent, level):
    """Why Give cannot give `agent` this gmail:, drive: or tool: on this team.json, in words for the manager, or None:
    the raise checks it, and the press checks it again. The checks of a team plan's access (team_access_refusal): the
    fleet holds it now, and an MCP server is connected and needs no key, whose grant the owner's Mac signs (F6 piece
    4). TeamPassing while the hub cannot read its Google file or its MCP connections now. And Give only adds: it never
    takes the place of the agent's mailbox or Drive of another account, as a write of that service would
    (resource_hold_set). Nor Gmail at write or send, or a Drive, for an agent whose Shell box is off: no session of it
    has the tools of Gmail or Drive (SHELL_OFF_TOOLS), and only a wake-up rule reads its mail (gmail_label_read). A
    key has its own checks (need_give_key_refusal)."""
    if kind == "secret":
        return need_give_key_refusal(team, what, agent, level)
    refused = team_access_refusal(team, kind, what)
    if refused and kind == "tool" and resource_known(kind, what, team):
        # a plan's own words name a plan's next step; a known MCP server is refused for a key or for no connection
        phrase = resource_phrase(kind, what, team)
        phrase = phrase[0].upper() + phrase[1:]
        pooled = team_tool_pool_step(what, team) if team_tool_keyed(what, team) else None
        if pooled:          # the pool gives its key: grant_access, and a card only for a server that the owner keeps
            return (f"{phrase} needs a key, so Give does not give it: leave needs_agent out, and {pooled[0]}." if
                    pooled[1] else f"{phrase} needs a key, so Give does not give it, and it needs no card: "
                                   f"{pooled[0]}.")
        return (f"{phrase} needs a key, whose grant the owner's Mac signs, so Give does not give it: leave needs_agent "
                f"out." if team_tool_keyed(what, team) else
                f"{phrase} is not connected, so no session gets it: the owner connects it in Founderizer first, so "
                f"leave needs_agent out.")
    if refused or kind not in GOOGLE_NAMES:
        return refused
    a = (team.get("agents") or {}).get(agent) or {}
    if need_give_shell_off(a, kind, level):
        return (f"{shown_role(agent)}'s Shell box is off, so no session of it has the {GOOGLE_NAMES[kind]} tools: give "
                f"the work to an agent whose Shell box is on.")
    got = (a.get("google") or {}).get(kind)
    held = drive_grant(agent, team)[0] if kind == "drive" else got.get("account") if isinstance(got, dict) else None
    if held and held != what:
        return (f"Give only adds access, and {shown_role(agent)} has {GOOGLE_NAMES[kind]} of {held}, whose place "
                f"{what} would take: leave needs_agent out, and ask the owner which account it keeps.")
    return None


def need_give_key_refusal(team, ref, agent, level, at_raise=True):
    """Why Give cannot give `agent` the key `ref` at `level` on this team.json, in words for the manager, or None: the
    raise checks it, and the press and the sweep check it again. A key of the catalog, and never one that the fleet runs
    on (resource_kept "fleet"), whose Give stays on the Secrets page; read only of an API key that moves no money (read
    of a key that moves money stays on the Secrets page), and never a second key of one name that the agent reads
    (read_twice); nor to an agent whose Shell box is off, which no session of gets a key. At the raise only (at_raise):
    the hub has a fresh status of the central vault (the money list and the pins come from it), the owner pinned the
    agent's server there, and the vault of that server takes a copy now (vault_grant); at the press the grant waits for
    them, as a grant of the Secrets page does, and the manager's line says so. A key that the manager may give itself
    makes no card (need_is_yours)."""
    entry = (team.get("logins") or {}).get(ref)
    if entry is None:
        return f"The fleet's list of keys has no {ref}, so Give gives nothing: leave needs_agent out."
    name, role, a = entry.get("env") or entry.get("title") or ref, shown_role(agent), team["agents"].get(agent) or {}
    if resource_kept(f"secret:{ref}", team) == "fleet":
        return f"The fleet runs on {name}, so only the owner gives it, on the Secrets page: leave needs_agent out."
    if level == "read" and entry.get("kind") != "api_key":
        return f"{name} is a login, which an agent uses without seeing its value: needs_level is use."
    if level == "read" and ref.lower() in money_secrets():
        return f"{name} moves money, so Give gives only its use: needs_level is use."
    if level == "read" and read_twice(team, agent, ref):
        return f"{role} reads another key named {entry.get('env')} already, and a session has one value for one name."
    if isinstance(a.get("can"), list) and "shell" not in a["can"]:
        return (f"{role}'s Shell box is off, so no session of it gets a key: give the work to an agent whose Shell box "
                f"is on.")
    if not at_raise:
        return None
    if not computer_draws("key_give"):      # its press signs the grant: a Mac app of before would give nothing
        return ("Founderizer on the owner's Mac does not sign the grant of a key's Give yet, so Give would give "
                "nothing: leave needs_agent out.")
    if sum(1 for e in (team.get("logins") or {}).values() if (e.get("env") or e.get("title")) == name) > 1:
        return (f"The list has another key or login with the name {name}, so a card cannot name one of them: leave "
                f"needs_agent out.")
    if not central_ok():        # money_secrets and the pins come from its status: with none, no check is true
        return ("The central vault has not answered the hub lately, so the hub cannot check this key: raise the card "
                "once it answers.")
    with CENTRAL_LOCK:
        pins = central_pins(CENTRAL["status"])
    if a.get("machine") not in pins:        # central_plan seals nothing for a server whose key the owner has not pinned
        return (f"The owner has not pinned the vault key of {role}'s server, so the central vault seals no key for it: "
                f"leave needs_agent out.")
    vault = vault_grant(agent, team) if a else None
    if vault and not vault["ready"]:
        return (f"The vault of {role}'s server cannot take a copy of a key yet ({', '.join(vault['missing'])}), so "
                f"Give would give nothing that works: leave needs_agent out.")
    return None


def need_give_unsigned(ref, agent, machine, status, since):
    """Why the owner's press of Give may not give the key `ref` to `agent` on `machine` yet, in the owner's words, or
    None: the central vault's status that phone_submit read for this press before LOCK holds the owner's signed grant of
    it to that agent on that machine, and this hub passed that statement on after the card went up (`since`;
    GRANTS_HEARD), and no other press used it. The owner's Mac signs it at the press (GrantSigning.grant), so a press
    that signed nothing, a grant of another agent of the same server, an older grant (of a card that was refused, or of
    the use of a key that this card raises to read), the signature of another card's press, or a vault that does not
    answer gives nothing, and the card stays."""
    if not isinstance(status, dict):
        return NEED_GIVE_KEY_VAULT
    signed = {(str(g.get("login")).lower(), g.get("agent"), g.get("machine")) for g in status.get("grants") or []
              if isinstance(g, dict)} if isinstance(status.get("grants"), list) else set()
    # a PC's press and a program's stopped before this (need_give_press), so this press is the Mac app's: one that signs
    # (a grant that no longer matches) or one from before the Mac signed a key's Give. A press that passes takes its
    # statement, so one signature gives one card
    with CENTRAL_LOCK:
        heard = GRANTS_HEARD.get((ref.lower(), agent))
        if (ref.lower(), agent, machine) in signed and heard is not None and heard[0] == machine and \
                heard[1] >= since:
            del GRANTS_HEARD[(ref.lower(), agent)]
            return None
    return NEED_GIVE_KEY_AGAIN if computer_draws("key_give") else NEED_GIVE_KEY_NO_SIGNATURE


def need_gives_key(need_id):
    """True when open item `need_id` gives a key: its press reads the central vault's status first (phone_submit)."""
    row = q1("SELECT give_resource FROM needs WHERE id=? AND give_agent IS NOT NULL AND answer IS NULL", (need_id,))
    return row is not None and resource_parts(row["give_resource"])[0] == "secret"


def need_give_key(need, give, refused, raised, given_before):
    """need_give_press's grant of one key, in its turn of the hub's writes: need_give_key_refusal again on team.json as
    it is now (its words go into `refused`, and the card closes); a level that the agent holds already stays (never
    lowered); else the owner's signed grant (need_give_unsigned), or (409, words) and nothing changes; then the owner's
    own grant, save_grant (POST /ui/secrets/grant), whose commit names the card. Its receipt, else {"revision"}."""
    agent, level, rid = give["agent"], give["level"], give["resources"][0]
    ref = resource_parts(rid)[1]
    rev = kit_revision(fresh=True)
    team = team_view(rev)[0]
    known_agents(team, [agent])
    why = need_give_key_refusal(team, ref, agent, level, at_raise=False)
    if why:
        refused.append(why)
        return None
    given_before[0] = secret_grants(agent, team).get(ref)
    if level_at_least("secret", given_before[0], level):
        return {"revision": rev}
    unsigned = need_give_unsigned(ref, agent, team["agents"][agent].get("machine"), getattr(GIVE_TURN, "vault", None),
                                  need["raised"])
    if unsigned:
        return (409, {"error": unsigned})
    raised[:] = [rid]
    return save_grant({"login": ref, "agent": agent, "grant": level}, card=need["id"])


def need_give_thing(rid, team=None):
    """The one thing of another kind than a repository that a Give gives, in the owner's words (NEED_GIVE_SAID): a
    secret of the catalog as "the key <name>", or "the login <title>" for a login (need_give_noun)."""
    kind, what = resource_parts(rid)
    if kind == "secret":
        return f"the {need_give_noun(what, team)} {resource_title(kind, what, team)}"
    return NEED_GIVE_SAID[kind].format(resource_title(kind, what, team))


def need_give_noun(ref, team=None):
    """What a Give of a secret of the catalog calls it in the owner's words: "login" for a login, which an agent uses
    and never reads, and "key" for an API key (the Needs-you area's read of 25 November 2026)."""
    entry = ((team or TEAM).get("logins") or {}).get(ref) or {}
    return "login" if entry.get("kind") == "login" else "key"


def need_give_access(level, thing):
    """The words "<level> access to <thing>", with Drive's write_shared and an MCP server's use in plain words."""
    return f"write access, shared files too, to {thing}" if level == "write_shared" else \
        f"use of {thing}" if level == "use" else f"{level} access to {thing}"


def need_give_words(give):
    """The first option of an item that carries a grant, as the owner presses it: Give <role> <level>, with the count
    of the repositories when it gives more than one. For another thing it names the kind and the thing, because the
    Mac draws no step on a card with Give, and one address is both a Gmail mailbox and a Drive: "Give Dev read access
    to the Gmail mailbox a@b.com", or the kind alone when that is longer than NEED_OPTION_CHARS ("Give Dev read access
    to Gmail"). A change of these words, or of NEED_OPTION_CHARS, closes each open Give card of that form, at its press
    and at the sweep (need_give_stale)."""
    role, level, count = shown_role(give["agent"]), give["level"], len(give["repos"])
    if give["resources"] and resource_parts(give["resources"][0])[0] == "secret":
        # a key: the agreed sentence, which no app's card shows elsewhere at the press (it hides a Give card's step)
        noun = need_give_noun(resource_parts(give["resources"][0])[1])
        whole = need_give_key_words(role, level, need_give_thing(give["resources"][0]))
        return whole if len(whole) <= NEED_OPTION_CHARS else need_give_key_words(role, level, f"a {noun}")
    if give["resources"]:
        rid = give["resources"][0]
        whole = f"Give {role} {need_give_access(level, need_give_thing(rid))}"
        return whole if len(whole) <= NEED_OPTION_CHARS else \
            f"Give {role} {need_give_access(level, NEED_GIVE_KINDS[resource_parts(rid)[0]])}"
    return f"Give {role} {level}" + (f" on {count} repositories" if count > 1 else "")


def need_give_step(give):
    """The hub's step of a card that gives a mailbox, a Drive or an MCP server: the thing whole, also when the first
    option names the kind alone (need_give_words)."""
    rid, role = give["resources"][0], shown_role(give["agent"])
    if resource_parts(rid)[0] == "secret":      # the words agreed with the Needs-you area (25 November 2026)
        return need_give_key_words(role, give["level"], need_give_thing(rid)) + "."
    return f"Press Give: it gives {role} {need_give_access(give['level'], need_give_thing(rid))}."


def need_give_key_words(role, level, key):
    """The words of a Give of a key, agreed with the Needs-you area (25 November 2026): "Give <agent> use of <key>", or
    "Give <agent> read of <key>: <agent> sees its value"."""
    return f"Give {role} use of {key}" if level == "use" else f"Give {role} read of {key}: {role} sees its value"


def need_give_stale(r, give):
    """Why open Give card row `r` no longer says the change that its press would make now, in words for the manager,
    else None: its first option is not need_give_words of its grant now (a rename, a role, an MCP server's title, or a
    change of the hub's words), or, for a mailbox, a Drive or an MCP server, its step is not need_give_step (the step
    names the thing whole where the option names the kind alone)."""
    pressed, said = (need_options(r) or [""])[0], need_give_words(give)
    if pressed != said:
        return f"The card's first option, \"{pressed}\", no longer says what Give gives now, \"{said}\"."
    step = need_give_step(give) if give["resources"] else None
    if step is not None and (r["todo"] or "") != step:
        return f"The card's step, \"{r['todo']}\", no longer says what Give gives now, \"{step}\"."
    return None


def need_give_shell_off(a, kind, level):
    """True when Gmail at write or send, or a Drive, would go to the worker or lead of team.json entry `a` whose Shell
    box is off (shell_off): no session of it has Gmail's draft, label and send tools or Drive's (SHELL_OFF_TOOLS), and
    only a wake-up rule reads its mail (gmail_label_read), whose task can read the waking thread (gmail_read_thread).
    Send stays refused, although such a task gets gmail_reply_in_thread with a send grant (Wave 5B): its threads also
    take each mail of the newest read run's window (task_waking_gmail_threads), so a send grant reaches more than the
    thread that woke the task (the supervisor's rule of 6 December 2026: read only, while send reaches more)."""
    return isinstance(a.get("can"), list) and "shell" not in a["can"] and kind in GOOGLE_NAMES and \
        (kind == "drive" or level != "read")


def need_give_named(repo, title, why):
    """True when the title or the why names this repository whole, owner/name in any case, between two word
    boundaries: the card's own words say what Give gives, and "acme/web" is not "acme-ops/web"."""
    return re.search(rf"(?<![\w./-]){re.escape(repo)}(?![\w-]|[./]\w)", f"{title}\n{why}", re.IGNORECASE) is not None


def need_give_view(row):
    """needs[].give: {agent, level, repos, resources} of an item that carries a grant, else None. resources: the one
    gmail:, drive: or tool: that it gives (F6 piece 2), as a resource id, or none."""
    keys = row.keys() if hasattr(row, "keys") else ()
    if "give_agent" not in keys or not row["give_agent"] or not row["give_level"]:
        return None
    try:
        repos = json.loads(row["give_repos"] or "[]")
    except (ValueError, TypeError):
        repos = []
    rid = row["give_resource"] if "give_resource" in keys else None
    return {"agent": row["give_agent"], "level": row["give_level"],
            "repos": [r for r in repos if isinstance(r, str)] if isinstance(repos, list) else [],
            "resources": [rid] if isinstance(rid, str) and resource_parts(rid)[0] in NEED_GIVE_SAID else []}


def need_gives(need_id):
    """True when open item `need_id` carries a grant: a press of its first option takes the turn of the hub's writes
    (phone_submit)."""
    return q1("SELECT 1 FROM needs WHERE id=? AND give_agent IS NOT NULL AND give_level IS NOT NULL AND answer IS NULL",
              (need_id,)) is not None


def need_give_door(agent, repo, level):
    """Why Give cannot give `agent` this repository at this level because the door checks its commits, in words for
    the manager, or None (owner feature pool_default, the coordinator's read of 25 November 2026): one that the door
    syncs to a server (door.gitops) or that an Operator holds as a commit target (resource_kept "door_target", which the
    owner's own level opens), whose commits the door checks (NEVER_PATHS), so a token of a grant would let a session
    commit around those checks; and one that the door made (new-projects plan N3), which goes at write at most, and
    never to an agent that holds a server through the door (grant_check). The product's own repositories have their own
    words (repo_vendor)."""
    import door_targets
    if door_targets.vendor(repo):
        return None
    if resource_kept(f"repo:{repo}") in ("fleet", "door_target"):
        return (f"The door checks each commit to {repo}, which it syncs to a server or which an Operator commits to, "
                f"so Give does not give it: a grant would let a session commit around those checks. Give that part of "
                f"the work to the agent that commits to it through the door.")
    if door_made(repo) and (agents().get(agent) or {}).get("servers"):
        return (f"The door made {repo}, and {shown_role(agent)} holds a server through the door, so Give does not "
                f"give it: its Operator commits there through the door.")
    if door_made(repo) and level_at_least("repo", level, "deploy"):
        return f"The door made {repo}: nobody gets deploy there, so Give gives it at write at most."
    return None


def repo_untold(repo, why):
    """The one refusal of a card for this repository while a read that can tell whether it exists is still to come
    (github_repo_known None), the Give and the plain card alike, with what the hub lacks."""
    return (f"the hub cannot tell yet whether {repo} exists ({why}): try again in a minute, and raise no card for this "
            f"name until it can tell.")


def need_give_reach(repo, sure=False):
    """Why Give cannot give this repository, in words for the manager, or None: Give goes up only for a repository
    that the hub reads in what its GitHub App reaches (github_repo_known), because a grant of another one gives no
    token, and a name that does not exist gives nothing (the owner's card N-327 of 26 November 2026, a Give of a name
    that an agent made up). While a read that can tell is still to come, the raise refuses with repo_untold; after
    a read that failed, it names the fault, and the plain card keeps its checks. sure: the press and the
    sweep, which close a card from before only on "missing" and "no_app": a door's reading can leave out a page that
    GitHub did not give (door.py installation_repos), so "unreached" is no fact enough to close the owner's card."""
    state, why = github_repo_known(repo)
    if state == "reached" or sure and state in (None, "unreached", "failed"):
        return None
    if state == "missing":
        said = f"{repo_missing_fact(repo)}, so Give gives nothing."
        return said if sure else f"{said} Check the name with the agent that gave it, and raise no card for this name."
    if state is None:
        untold = repo_untold(repo, why)
        return untold[0].upper() + untold[1:]
    if state == "failed":       # it can last: the plain card keeps its checks (card_access), and Give waits for none
        return (f"The hub cannot tell whether {repo} exists ({why}), so Give does not give it. Check the name with the "
                f"agent that gave it, and leave needs_agent out.")
    if state == "no_app":
        said, step = (f"The fleet has no GitHub App, so Give gives no token for {repo}.",
                      f"connect GitHub in Founderizer and choose {repo}")
    else:
        page = github_unreached([repo]).get(repo)
        said, step = (f"The fleet's GitHub App does not reach {repo}, so Give gives no token for it: it may not exist, "
                      f"or the owner did not add it to the App.", "add it to the App" + (f" at {page}" if page else ""))
    return said if sure else (f"{said} Ask the agent where it saw that name, and check it first. A card for it goes up "
                              f"only as the owner's step to {step}, without Give: leave needs_agent out.")


def need_give_gone(give):
    """The words that close an item whose Give has nobody to give to any more: an item of a kind that this hub cannot
    read (no repository and no thing that it knows: a kind of a later code, or a row of this piece after a revert of
    it), its agent left the fleet, or holds no repositories now (it is no worker or lead), or the item names one of the
    product's own repositories, which no grant gives (a card from before it was one: need_give refuses a new one), or
    a repository that the hub knows does not exist, or a fleet with no GitHub App (need_give_reach, sure); else None.
    An agent that is paused or in setup keeps its card: a grant to it still works."""
    import door_targets
    agent = give["agent"]
    # a kind that this code does not read (of a later or an earlier code): its press would give nothing
    if not give["repos"] and not give["resources"]:
        return "Closed by the hub: this hub cannot give what this card gives, so Give gives nothing."
    vendor = [r for r in give["repos"] if door_targets.vendor(r)]
    if vendor:
        return f"Closed by the hub: the door refuses {vendor[0]} in every fleet, so Give gives nothing."
    door = next((w for w in (need_give_door(agent, r, give["level"]) for r in give["repos"]) if w), None)
    if door:
        return f"Closed by the hub: {door}"
    # a card from before need_give_reach: a name that does not exist, or a fleet with no GitHub App
    reach = next((w for w in (need_give_reach(r, sure=True) for r in give["repos"]) if w), None)
    if reach:
        return f"Closed by the hub: {reach}"
    if agent in agents() and role_of(agent) in ("worker", "lead"):
        return None
    return f"Closed by the hub: {shown_role(agent)} cannot take this access any more, so Give gives nothing."


def need_give_close_rows(r, words, t0):
    """Inside the caller's transaction, with DB.execute and read_row only: the hub closes open Give card row `r` with
    `words`, and a question that the card carried gets those words as its answer, by the hub and not by the owner
    (answer_rows with NEED_CLOSED_BY), so that the task that asked goes on. Returns (closed, the asker or None)."""
    in_transaction("need_give_close_rows")
    if not DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=? WHERE id=? AND answer IS NULL",
                      (words, t0, NEED_CLOSED_BY, r["id"])).rowcount:
        return False, None
    qid = r["question"] if "question" in r.keys() else None
    qu = read_row("SELECT * FROM questions WHERE id=?", (qid,)) if qid else None
    t = read_row("SELECT * FROM tasks WHERE id=?", (qu["task"],)) if qu else None
    asker = qu["asker"] if qu and t and qu["answer"] is None and answer_rows(qu, t, words, NEED_CLOSED_BY, t0) \
        else None
    log_row("hub", f"closed N-{r['id']} {clip(r['title'] or '', 80)}: {clip(words, 200)}")
    return True, asker


def need_give_press(need_id, request_id, db, connection, address, signed, device, hand=None, cloud_tbs=None):
    """The owner's press of Give (phone_submit, in the turn of the hub's writes that it took for this press, before the
    answer's own checks): the item's grant, made through the path of the owner's own grants before his answer is
    written, so that the answer that the manager reads says what is true, and no other write comes between its read of
    team.json and its commit. None when there is nothing to give here: an item with no grant or one that is answered, a
    stale generation, a replay of this request, or a press with a signed statement, which the answer's own path refuses.
    A (status, answer) refuses the press, and then no answer is written: from a client that shows no Details (a phone,
    a connected app: the Mac and a PC show what Give gives), or an item whose agent is gone, which the hub closes. Else
    {repos}: the repositories whose level the press raised, else those whose record the same press again wrote after a
    stop (the repeat rule below), none when the agent held them already and their records say so. Whatever the answer
    does next, the manager hears the grant at once, as after every grant of the owner's (save_agent_repos).

    F6 piece 2: an item of one gmail:, drive: or tool: gives it through the same path (resource_hold_set, the one
    mutation of every grant of these kinds), after need_give_refusal passes again on team.json as it is at this press:
    a check that can pass by itself (TeamPassing) refuses the press and keeps the card, and any other closes it, as a
    team card's press does. So does a card whose words are no longer its change (need_give_stale), of any kind.
    Else {repos: [], resources}: the thing when the press raised its level, and a record of the owner's grant
    (resource_record), as a team plan's access writes one. A stop of the hub between the commit and the record leaves a
    hold with no record: the Mac's press again writes it (the repeat rule of grant_access, below). A known limit: when
    no press comes again, the sweep closes the card as given another way, and only the commit, whose message names the
    card, says that this press gave it.

    device: the owner device that the route checked (phone_submit), None for the owner's computer. Its class decides,
    and a device that no longer has this address refuses: under kit_lock, where a removal of a device runs too, so a
    device that the owner removed while the press waited never gives as the owner's computer."""
    need = q1("SELECT * FROM needs WHERE id=?", (need_id,))
    give = need_give_view(need) if need else None
    if give is None or need["answer"] is not None or db != kv_get("db_id") or signed or \
            q1("SELECT 1 FROM ui_requests WHERE request_id=?", (request_id,)):
        return None
    if cloud_tbs is not None:
        if not cloud_device_still_valid(device, cloud_tbs):
            return (403, refusal_words.answer("not_owner_device", address="cloud-unix"))
    elif address and owner_device_at(address) != device:     # first: a removed device's row is gone, so its class reads
        return (403, refusal_words.answer("not_owner_device", address=address))    # "iPhone" whatever it was
    kind = owner_device_class(device)
    key = bool(give["resources"]) and resource_parts(give["resources"][0])[0] == "secret"
    if connection is not None or kind not in TEAM_PRESS_CLIENTS:
        return (409, {"error": NEED_GIVE_KEY_WHERE if key else TEAM_PRESS_WHERE})
    if key and kind is not None:        # a PC signs no grant today: the Mac's press does (need_give_unsigned)
        return (409, {"error": NEED_GIVE_KEY_UNSIGNED})
    if key and hand != "app":           # a program (request_hand) signs no grant: the owner's own press, as for Run
        return (409, {"error": NEED_GIVE_KEY_PROGRAM})
    gone = need_give_gone(give)
    if gone:
        t0 = now()
        with transaction():
            closed, asker = need_give_close_rows(need, gone, t0)
        if closed:
            why = gone.removeprefix("Closed by the hub: ")
            emit(manager_name(), "say", f"[hub] The owner pressed Give on N-{need_id} ({need['title']}), but {why} The "
                 f"hub closed the card." + (f" Q-{need['question']} of {asker} has its words as the answer."
                                            if asker else ""))
        return (409, refusal_words.answer("request_answered"))
    agent, level, repos, raised = give["agent"], give["level"], give["repos"], []
    rid = give["resources"][0] if give["resources"] else None
    kind, thing = resource_parts(rid) if rid else ("repo", None)
    refused, given_before = [], [None]     # given_before: the agent's level of the thing before this press
    repos_before = {}                      # the agent's level of each of the card's repositories before it

    def give_levels(team):
        known_agents(team, [agent])
        a = team["agents"][agent]
        if rid:
            why = need_give_refusal(team, kind, thing, agent, level)    # TeamPassing passes up: the card stays
            if why:
                refused.append(why)
                return False
            got = next((h["level"] for h in resource_holders(kind, thing, team) if h["agent"] == agent), None)
            given_before[0] = got
            if level_at_least(kind, got, level):
                return False            # never lowered: a level that it holds already stays
            raised[:] = [rid]
            return resource_hold_set(a, kind, thing, level)
        held = dict(a.get("repos") or {})
        repos_before.clear()
        repos_before.update({r: held.get(r) for r in repos})
        raised[:] = [r for r in repos if not level_at_least("repo", held.get(r), level)]
        for repo in raised:
            held[repo] = level
        if raised:
            a["repos"] = dict(sorted(held.items()))
        return bool(raised)
    what = rid if rid else repos[0] if len(repos) == 1 else f"{len(repos)} repositories"
    # the words that the owner pressed are the change that the press makes now: a rename, a role or an MCP server's
    # title that changed after the card was made would give another agent or thing under the card's old words
    stale = need_give_stale(need, give)
    if stale:
        refused.append(stale)
    before = readiness_holders_before(repos)
    try:
        if refused:
            result = None
        elif kind == "secret":      # a key that stays the owner's: its signed grant first
            result = need_give_key(need, give, refused, raised, given_before)
            if isinstance(result, tuple):
                return result       # nothing changed, and the card stays for a press that signs
        else:
            result = save_integration(
                None, give_levels, f"Owner gave {agent} {level} access to {what} with Give on N-{need_id}")
    except TeamPassing as e:
        return (409, {"error": TEAM_PRESS_LATER.format(why=e.owner)})
    except Refusal as e:
        return (e.status, refusal_body(e))
    if refused:         # a fact of the card changed after it was made: it closes, and nothing changed
        t0 = now()
        with transaction():
            closed, asker = need_give_close_rows(need, TEAM_CLOSED_WORDS, t0)
        if closed:
            emit(manager_name(), "say", f"[hub] The owner pressed Give on N-{need_id} ({need['title']}), but the hub "
                 f"gave nothing: {refused[0]} The hub closed the card." +
                 (f" Q-{need['question']} of {asker} has its words as the answer." if asker else ""))
        return (409, {"error": TEAM_PRESS_CHANGED.format(by=shown_role(need["by"]))})
    if raised and rid:
        with transaction():
            resource_record(rid, agent, level, "owner", result["revision"])
        missing = (result.get("vault") or {}).get("missing") or []      # a key's grant waits for the vault (save_grant)
        emit(manager_name(), "say", f"[hub] The owner pressed Give on N-{need_id} ({need['title']}): {agent} has "
             f"{level} access to {need_give_thing(rid)} ({rid}) now. An agent gets the change in its next task "
             f"session." + (f" The vault of its server is not ready for the key yet ({', '.join(missing)}): tell the "
                            f"owner if it stays that way." if missing else ""))
        return {"repos": [], "resources": [rid]}
    if rid and given_before[0] == level and (not level_at_least(kind, resource_recorded(rid, agent), level) or
                                             kind == "tool" and mcp_hold_kept(agent, thing)):
        # (and a hold of a kept app that the default gave: the owner's record opens its token, K1)
        # The hub stopped after this card's commit and before its record (a release's restart), and the Mac sends the
        # same press again: the agent holds exactly the card's level, and no record says so. The repeat rule of
        # grant_access: the record now, at this press's revision, and the manager's line; the commit itself names the
        # card ("with Give on N-<id>"). A level given another way at exactly the card's level gets the owner's record
        # too, which is true of who gave it.
        with transaction():
            resource_record(rid, agent, level, "owner", result["revision"])
        emit(manager_name(), "say", f"[hub] The owner pressed Give on N-{need_id} ({need['title']}): {agent} has "
             f"{level} access to {need_give_thing(rid)} ({rid}) now. An agent gets the change in its next task "
             f"session.")
        return {"repos": [], "resources": [rid]}
    if rid:
        return {"repos": [], "resources": []}
    # The owner's record of each repository that the press raised, as the other kinds get one (resource_record), so a
    # Give at read stays a read and never becomes the door's commits for an Operator (door_commit_holds, the Door
    # area's readers of 26 November 2026); and of each one that holds exactly the card's level already with no record
    # that says so: the repeat rule above, for repositories, when the hub stopped after this card's commit and before
    # its records and the Mac sends the same press again, and one rule for each repository of a card, whether another
    # of its repositories was raised or not (the repo-reach validator's read of 26 November 2026)
    recorded = [r for r in repos if r not in raised and repos_before.get(r) == level and
                not level_at_least("repo", resource_recorded(f"repo:{r}", agent), level)]
    gave = raised or recorded
    if gave:
        with transaction():
            for repo in raised + recorded:
                resource_record(f"repo:{repo}", agent, level, "owner", result["revision"])     # the page's own id
        pages = github_unreached(gave)
        emit(manager_name(), "say", f"[hub] The owner pressed Give on N-{need_id} ({need['title']}): {agent} has "
             f"{level} access to {', '.join(gave)} now. An agent gets the change in its next task session." +
             (f" The fleet's GitHub App does not reach {', '.join(sorted(pages))} yet: tell the owner in one line "
              f"that they add it at {pages[sorted(pages)[0]]}." if pages else "") +
             door_round_next(door_lacks(agent, gave)))
        for repo in recorded:           # the repeat of a press that stopped after its commit: the grant is new here
            before.get(repo, {}).pop(agent, None)
        try:                            # route "import" of a project's readiness record (G-19 step 5): checks only read
            readiness_granted(before)
        except Exception:
            print_fault()
    return {"repos": list(gave)}


def need_give_note(need, choice, gave):
    """The hub's words after the owner's press of Give, for the manager's event (owner_message_rows note); "" for
    every other answer. It reads nothing: the hub's line before the answer says what the press gave."""
    if need is None or choice != 0 or not isinstance(gave, dict) or need_give_view(need) is None:
        return ""
    return (" The hub gave it at this press, as its line before this answer says: do nothing for it yourself."
            if gave["repos"] or gave.get("resources") else " The agent held that access already, so the press "
                                                           "changed nothing: do nothing for it yourself.")


def need_give_closes(r):
    """The words that close open card row `r` by itself, when it carries a grant and its agent holds that level on
    each of its repositories, or on its one other thing, now, given another way, or when its agent is gone or the hub
    cannot read its kind (need_give_gone); else None. A card of a mailbox, a Drive or an MCP server also closes, with
    TEAM_CLOSED_WORDS, when its press would close it: its words are no longer its change (need_give_stale), or its
    agent's Shell box is off for it (need_give_shell_off). team.json's grants only (agents())."""
    give = need_give_view(r)
    if give is None:
        return None
    gone = need_give_gone(give)
    if gone:
        return gone
    if give["resources"]:       # F6 piece 2: a mailbox, a whole Drive or an MCP server
        kind, what = resource_parts(give["resources"][0])
        # what its press would refuse and close: words that are no longer its change, a Shell box that is off
        if need_give_stale(r, give) or need_give_shell_off(agents().get(give["agent"]) or {}, kind, give["level"]) or \
                kind == "secret" and need_give_key_refusal(TEAM, what, give["agent"], give["level"], at_raise=False):
            return TEAM_CLOSED_WORDS
        got = next((h["level"] for h in resource_holders(kind, what) if h["agent"] == give["agent"]), None)
        if not level_at_least(kind, got, give["level"]):
            return None
        return (f"Closed by the hub: {shown_role(give['agent'])} has "
                f"{need_give_access(give['level'], need_give_thing(give['resources'][0]))} now, given another way.")
    held = (agents().get(give["agent"]) or {}).get("repos") or {}
    if not all(level_at_least("repo", held.get(x), give["level"]) for x in give["repos"]):
        return None
    what = give["repos"][0] if len(give["repos"]) == 1 else f"the {len(give['repos'])} repositories"
    return (f"Closed by the hub: {shown_role(give['agent'])} has {give['level']} access to {what} now, given another "
            f"way.")


# ---------------------------------------------------------------- A runtime's sign-in on a card (F6, piece 1)
#
# The owner, 22 November 2026: "Tasks should ideally be just important approvals and confirmations, not steps to do
# something!" On 19 November four cards in one hour asked the owner to sign one agent's Codex in, each with the
# manager's own guess of the app's pages, and they answered "what agent should I open?", "No sign in button appears" and
# "There is no machines page, do you mean Servers?". An item with sign_in names the agent, and the hub writes its title
# and its one step from its own record: the agent's server as team.json names it, the Servers tab of Settings, and the
# row and the button that the server's page draws for that runtime (the app's MachineSignInSection: the provider's
# name, and Sign in, or Try again after a sign-in that failed). So the card has no link and no code that an agent chose,
# it never names a page or a button that the app does not have, and it closes by itself when the hub reads the sign-in
# (need_look_sweep). One sign-in, one open card: a second one for the same runtime of the same sign-in is refused.
#
# The words of the card, in the language that the owner's app shows (the area's reader of piece 1, finding 1): the
# apps show their own words in the language of the device, and the card's title and step as the hub wrote them, so a
# Mac in Spanish showed "Ajustes › Servidores" beside a step that named "Settings › Servers". The hub reads that
# language with owner_app_language, as takeover_title does: the setting owner.app_language, which the Mac sends from
# its app's own language (Bundle.main.preferredLocalizations.first, UI-API.md 1.323), else owner.language, the first of
# the Mac's preferred languages, for a Mac app from before; a language that this table does not have gets the English.
# So a Mac with Catalan first and Spanish second, whose app shows Spanish, gets the Spanish step (the owner, 23 November
# 2026, "Yes, two values"). The limit that stays: the value is one for the fleet, which the last Mac that sends it sets
# (once for each hub generation in a launch), so the owner's other Mac, phone or PC in another language shows the card
# in that Mac's language beside its own words. The
# page and the buttons are the app's own words in each language of the app (app/Localization/Localizable.xcstrings,
# the languages of app/Localization/shipped): test_the_cards_words_are_the_apps_own reads both. "on your Mac": the
# phone shows the step too, and its own app has no Servers (the validation of piece 1, finding 4).
NEED_SIGN_IN_WORDS = {
    "en": {"title": "Sign {role} in to {runtime}", "page": "Settings › Servers", "button": "Sign in",
           "again": "Try again", "whose": " for {role}", "and": " and ",
           "step": "In Founderizer on your Mac, open {page} and choose {server}. Press {button} beside {runtime}"
                   "{whose}, then follow the steps that it opens."},
    "es": {"title": "Inicia la sesión de {role} en {runtime}", "page": "Ajustes › Servidores",
           "button": "Iniciar sesión", "again": "Reintentar", "whose": " para {role}", "and": " y ",
           "step": "En Founderizer en tu Mac, abre {page} y elige {server}. Pulsa {button} junto a {runtime}{whose} "
                   "y sigue los pasos que se abren."}}


def sign_in_words():
    """NEED_SIGN_IN_WORDS in the language that the owner's app shows (owner_app_language), else English."""
    return NEED_SIGN_IN_WORDS.get(owner_app_language(), NEED_SIGN_IN_WORDS["en"])



# what the hub's words of a signed-out agent tell the manager to do (signed_out_told, os_user_sweep, and a Mac's Codex
# that is signed out in mac_desktop_sweep), in place of "open <role> in the app and sign it in", which named no page
# and sent the owner to an agent page with no such button, and of "Raise it for the owner with raise_needs_you"
SIGN_IN_ASK = ('raise_needs_you with sign_in "{agent}" asks them, with the hub\'s own step, unless an item for it is '
               'open.')
# the fields that an item with sign_in leaves out: it is no other kind of card. A title and a what_to_do, which the
# tool's schema asks for, are taken and not shown: the hub's own words take their place, as Give's step does
NEED_SIGN_IN_ONLY = ("options", "multi", "details", "recommended", "pictures", "files", "needs_access",
                     "needs_agent", "needs_level", "owner_words", "door_call", "door_host", "door_script",
                     "github_app", "add_device", "github_key", "key_swap_server", "door_auto")
# what a why beside the hub's step of a sign-in may not hold, because the owner would type it or open it there, nor the
# manager's reply under that card (t_discuss_need): any "://" before the email addresses go (so also a web address whose
# user part reads as one: "https://owner@evil.com/device"), a web address (CARD_WEBSITE), a host with a path
# ("evil.app/device"), a code in the shape of a device code ("K7QD-2M4P"), a word of 16 characters or more of letters
# and digits (a token, also after a prefix with an underscore: "ghp_...", "sk_live_..."), and inline code. It reads the
# words after NFKC, with each dash as a hyphen and no invisible character, so a code in full-width letters, with a
# non-breaking hyphen or with a zero-width space in it is read too (the validation of piece 1, rounds 4 and 5, lows 1
# and 2); half of a code in the why and the other half in a reply, or a code in words, still passes. The refusal says
# whether it read an address or a code, and quotes none of the words: a quote stops at a hyphen, so it could hold most
# of a key, and the hub's log and the call's record mask a key only whole (the validation of piece 1, round 3). A known
# hole is fixed or written, and these are the limits of this check (round 2): a bare host whose ending CARD_WEBSITE does
# not know, with no path ("evil.app"), passes; the shape of a device code is read only in capitals with a hyphen, so
# "k7qd-2m4p", "K7QD 2M4P" and "K7QD2M4P" (under 16 characters) pass; and some honest lines are refused, such as
# "2025-2026" and "Version 2.1/3", while the same line in other words passes. A check of words cannot hold this,
# because a person reads a code in any spelling.
# The manager's own words are the only free text on that card: its why, a reply under it and a reason that withdraws
# it, and this check reads each of the three (need_sign_in, t_discuss_need, t_withdraw_need).
NEED_SIGN_IN_CODE = re.compile(r"(?P<address>\w\.\w+/)|(?<![A-Za-z0-9])[A-Z0-9]{4,}-[A-Z0-9]{4,}(?![A-Za-z0-9])|"
                               r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{16,}"
                               r"(?![A-Za-z0-9])|`")
NEED_SIGN_IN_DASHES = str.maketrans({c: "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe63\uff0d"})


def sign_in_why_refusal(why, field="With sign_in, why"):
    """The refusal of words beside the hub's step of a sign-in that hold what the owner would type or open there
    (NEED_SIGN_IN_CODE), or None: the kind of what the hub read, and none of the words."""
    why = hidden.skeleton(unicodedata.normalize("NFKC", str(why or ""))).translate(NEED_SIGN_IN_DASHES)
    if "://" in why:            # before the email addresses go: "owner@evil.com" is the user part of a web address
        kind = "an address"
    else:
        why = CARD_ADDRESS.sub(" ", why)        # an email address names an account, and no page
        hit = CARD_WEBSITE.search(why) or NEED_SIGN_IN_CODE.search(why)
        if not hit:
            return None
        kind = "an address" if hit.re is CARD_WEBSITE or hit.lastgroup == "address" else "a code"
    return (f"{field} holds no address and no code: a part of it reads as {kind}. The owner signs in on the "
            f"provider's own page, which the app opens.")


def sign_in_runtimes(name):
    """(own, screen) of agent `name`: the runtimes whose sign-in a card with sign_in asks the owner for, each a list of
    at most one. Its own runtime whose sign-in the app makes (LOGIN_RUNTIMES, and not on a model server of the
    owner's), and the Codex of its screen tasks (APP_SERVER_RUNTIME), whose row the page of its Mac draws (the app's
    ScreenSignIn). need_sign_in raises a card for one of them, and need_sign_in_closes closes a card of any other."""
    conf = agents()[name]
    own = [conf.get("runtime")] if conf.get("runtime") in LOGIN_RUNTIMES and \
        not local_model(conf, team_read().get("accounts")) else []
    screen = [APP_SERVER_RUNTIME] if "screen" in (conf.get("can") or []) and APP_SERVER_RUNTIME in LOGIN_RUNTIMES \
        and APP_SERVER_RUNTIME not in own else []
    return own, screen


def sign_in_peers(name, runtime):
    """The agents of one sign-in of `runtime` with agent `name`, `name` first: the agents of one OS user keep one
    sign-in of each provider (sign_in_agents), and the Codex of a Mac's screen tasks is one row of its page for each
    agent there (the app's ScreenSignIn)."""
    if runtime in sign_in_runtimes(name)[0]:
        return sign_in_agents(name)
    return [name] + [n for n in server_agents(agents()[name].get("machine")) if n != name]


def sign_in_asked(name, runtime, replaces=None):
    """The id of the open card that asks for that sign-in for any agent of it (sign_in_peers), but item `replaces`;
    else None. One sign-in, one open card. A card that asks to renew one (renewal_cards) is another request."""
    group = sign_in_peers(name, runtime)
    row = q1(f"SELECT id FROM needs WHERE answer IS NULL AND sign_in_runtime=? AND sign_in_agent IN "
             f"({','.join('?' * len(group))}) AND id IS NOT ? AND sign_in_renew IS NULL ORDER BY id LIMIT 1",
             (runtime, *group, replaces))
    return row["id"] if row else None


# F13's way to replace a card names the question that it carries (owner API 1.316): a new card takes it along only
# when the raise names it again
SIGN_IN_ASKED = ("Not raised: N-{id} asks the owner for that sign-in already, and it closes by itself at the sign-in. "
                 "To change its why, raise it again with replaces=\"N-{id}\"{question}.")
def sign_in_reading(agent, runtime):
    """What a card of a sign-in reads of that runtime of the agent: False while its provider refuses the account that
    the machine holds (account_refused, 23 November 2026: the machine still says signed in, and the step is a sign-in
    with another account, or with the same one once its organization turned that access on again), else
    signed_in_now: True, False, or None for no current reading."""
    return False if account_refused(agent, runtime) else signed_in_now(agent, runtime)


# kv, for each agent: its runtimes of a card that need_sign_in refused for want of a current reading, as a JSON list.
# The refusal says "Raise it when the hub says that it is not signed in", and no sweep said it again (the area's reader
# of piece 1, finding 3: the Mac's line and signed_out_sweep each tell once), so sign_in_unread_sweep says it.
SIGN_IN_UNREAD = "sign_in_unread:"


def sign_in_unread_sweep(mgr):
    """From need_look_sweep, under its caller's lock: each wait of SIGN_IN_UNREAD ends when the hub reads that runtime,
    signed out with one line to the manager that asks for the card (SIGN_IN_ASK), signed in with none. The wait of an
    agent that left the fleet, or of a runtime whose sign-in it no longer has (sign_in_runtimes), ends with none."""
    for row in q("SELECT k, v FROM kv WHERE k >= ? AND k < ?", kv_range(SIGN_IN_UNREAD)):
        name = row["k"][len(SIGN_IN_UNREAD):]
        try:
            waits = json.loads(row["v"])
        except ValueError:
            waits = []
        if name not in agents() or not isinstance(waits, list):
            kv_set(row["k"], None)
            continue
        said = {r: sign_in_reading(name, r) for r in waits if r in sum(sign_in_runtimes(name), [])}
        out = [r for r in said if said[r] is False]
        if out and mgr:
            emit(mgr, "say", f"[hub] {agent_with_title(name)} is not signed in to "
                             f"{' and '.join(runtime_label(r) for r in out)} on {agents()[name].get('machine')}: the "
                             f"hub reads it now, after it refused your card for want of a reading. Only the owner can "
                             f"sign it in: {SIGN_IN_ASK.format(agent=name)}")
        left = [r for r in said if said[r] is None]
        kv_set(row["k"], json.dumps(left) if left else None)


def need_sign_in(a):
    """{agent, runtime, server, title, todo} of a raise_needs_you with sign_in, the agent that is not signed in; None
    without one. The runtime is the one that the hub's current reading says is signed out, of sign_in_runtimes: the
    agent's own, else the Codex of its screen tasks. The title and the step are in the language that the owner's app
    shows (sign_in_words). A ToolError for an item that the owner could not do as the step says: the hub reads each of
    them signed in, or has no current reading (an agent whose page shows no sign-in then; the hub tells the manager when
    it reads one: SIGN_IN_UNREAD); an open item asks for that sign-in already; a sign-in of it runs now; a Mac with no
    ChatGPT app, whose page has no sign-in of Codex; or an owner whose computer is a PC, whose app does not sign an
    agent in again yet (app/windows/PARITY.md, machine_signin)."""
    name = str(a.get("sign_in") or "").strip()      # call_tool gave a role's agent by its name (AGENT_NAME_FIELDS)
    if not name:
        return None
    if name not in agents():
        raise ToolError(f"sign_in is the agent that is not signed in, by its name or its role, and there is no agent "
                        f"{name}.")
    extra = [field for field in NEED_SIGN_IN_ONLY if a.get(field) not in (None, "", [], False)]
    if extra or str(a.get("reason") or "person").strip().lower() != "person":
        raise ToolError(f"With sign_in, give why, and ask, question_id or replaces where they apply: the hub writes "
                        f"the title and what_to_do, and the reason is person. Leave out "
                        f"{', '.join(extra or ['reason'])}.")
    # the owner signs in on the provider's own page, which the app opens: a link or a code beside the hub's step would
    # be an agent's, and could be a machine's that is not the fleet's (NEED_SIGN_IN_CODE says what is read)
    refused = sign_in_why_refusal(a.get("why"))
    if refused:
        raise ToolError(refused)
    # the value check of each reason (card_value_steps): the reason of a sign-in card is the hub's (t_raise_needs_you),
    # so card_reason, which runs it for every other card, never reads this why (the validation, round 8)
    steps = card_value_steps("", a.get("why"), "", "", ())
    if steps:
        raise ToolError(steps)
    role, server = shown_role(name), agents()[name].get("machine")
    own, screen = sign_in_runtimes(name)
    if not server or not own + screen:
        raise ToolError(f"Not raised: {role} has no sign-in that the owner's app makes: its runtime signs in nowhere, "
                        f"or it runs on the owner's own model server.")
    said = {r: sign_in_reading(name, r) for r in own + screen}       # a refused account is signed out
    out = [r for r in own + screen if said[r] is False]
    if not out:
        unread = " and ".join(runtime_label(r) for r in own + screen if said[r] is None)
        if unread:
            with LOCK:
                before = kv_get(SIGN_IN_UNREAD + name)
                waits = set(json.loads(before)) if before else set()
                kv_set(SIGN_IN_UNREAD + name, json.dumps(sorted(waits | {r for r in own + screen if said[r] is None})))
            raise ToolError(f"Not raised: the hub has no current reading of {role}'s sign-in to {unread} on {server}, "
                            f"so its page may show no sign-in now. Raise it when the hub says that it is not signed "
                            f"in: it tells you when it reads that.")
        # a refusal of the account that the hub reads is signed out above (account_refused, sign_in_reading); one
        # that it does not read (a code that the runtime's entry does not list, an owner chat's own refusal, which
        # reaches no record of the hub) leaves the machine's reading, and card_runtime_sign_in refuses a card in other
        # words: the manager has a route that the hub does not stop
        raise ToolError(f"Not raised: the hub reads {role} signed in to "
                        f"{' and '.join(runtime_label(r) for r in own + screen)} on {server} now, so the owner has no "
                        f"sign-in to make. If its turns still end because the provider refuses that account, a refusal "
                        f"that the hub did not read, tell the owner with message_owner that {role} needs a sign-in "
                        f"with another account there, or with the same one once its organization turned that access "
                        f"on again.")
    # one card for one sign-in (sign_in_asked): call_tool runs this tool whole under LOCK, this read and the write
    # of the card, so two calls at one moment raise one card (test_two_raises_at_one_moment_make_one_card)
    replaces = None if a.get("replaces") in (None, "") else parse_id(a.get("replaces"), "Needs-you item")
    open_items = {r: sign_in_asked(name, r, replaces) for r in out}
    runtime = next((r for r in out if not open_items[r]), None)
    if runtime is None:
        held = q1("SELECT question FROM needs WHERE id=?", (open_items[out[0]],))
        carried = held["question"] if held else None
        raise ToolError(SIGN_IN_ASKED.format(id=open_items[out[0]],
                                             question=f" and question_id=\"Q-{carried}\"" if carried else ""))
    label = runtime_label(runtime)
    computer = owner_computer()
    if computer["kind"] != "mac":
        raise ToolError(f"Not raised: the owner's computer is a {computer['label']}, and only Founderizer on a Mac "
                        f"signs an agent in again yet. Tell the owner with message_owner that {role} is not signed in "
                        f"to {label} on {server}.")
    if runtime not in own and (mac_desktop(server) or {}).get("chatgpt_app") is False:
        raise ToolError(f"Not raised: {CHATGPT_NO_APP} on {server}, so its page has no sign-in of {label}. "
                        f"{CHATGPT_INSTALL}")
    # the newest sign-in of each agent of that sign-in, which its row reads (/ui/machines `login`): the agent's own
    # card shows its own, and the Codex row of a Mac shows the agent of a sign-in that failed after the last one that
    # ended well there, else the first agent (the app's ScreenSignIn and MachineSignInSection's button)
    lasts = [(n, row) for n in sign_in_peers(name, runtime) for row in [last_login(n)]
             if row is not None and row["runtime"] == runtime]
    if any(row["state"] in LOGIN_STATES and row["phase"] != "limited" for _, row in lasts):
        raise ToolError(f"Not raised: a sign-in of {label} runs on {server} now. One that nobody finishes ends by "
                        f"itself within {LOGIN_LIFE // 60} minutes: raise the item after that if the hub still reads "
                        f"it signed out.")
    row_of = [(n, row) for n, row in lasts if n == name or runtime not in own]       # what the row shows
    done = max((row["updated"] for _, row in row_of if row["state"] == "done"), default=0)
    failed = any(row["state"] == "failed" and not row["timed_out"] and row["updated"] > done and
                 (n == name or sign_in_reading(n, runtime) is False) for n, row in row_of)
    words = sign_in_words()             # in the language that the owner's app shows
    # **One sign-in of a server account signs in each agent of it** (T-13014), so the card names each one that runs
    # on that runtime: "Sign Vera and Milo in". The Codex of screen tasks is a row of its own for each agent.
    if runtime in own:
        names = [n for n in sign_in_peers(name, runtime) if n == name or runtime in sign_in_runtimes(n)[0]]
        shown = [shown_role(n) for n in names]
        role = shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + words["and"] + shown[-1]
    return {"agent": name, "runtime": runtime, "server": server,
            "title": words["title"].format(role=role, runtime=label),
            "todo": words["step"].format(page=words["page"], server=server,
                                         button=words["again" if failed else "button"], runtime=label,
                                         whose=words["whose"].format(role=role) if runtime in own else "")}


def need_sign_in_closes(r):
    """The words that close open card row `r` by itself, when it asks for a runtime's sign-in that is made, or whose
    step is no longer true: the hub reads that runtime signed in now, with an account that its provider does not
    refuse (sign_in_reading); its agent left the fleet (a rename moves the row's
    agent: AGENT_COLUMNS); the agent has no such sign-in now (a switch of its runtime, its screen taken away:
    sign_in_runtimes); or it runs on another server than the one that the step names (a move, the server's rename).
    Else None, also for a card that asks to renew one that holds (renewal_cards closes it). Give's card closes in the
    same way when Give has nobody to give to (need_give_gone): the area's reader
    of piece 1, finding 5, found a card whose step named a row that the page no longer draws."""
    keys = r.keys() if hasattr(r, "keys") else ()
    agent = r["sign_in_agent"] if "sign_in_agent" in keys else None
    if not agent or need_renewal(r):
        return None
    if agent not in agents():
        return f"Closed by the hub: {shown_role(agent)} left the fleet."
    role, runtime = shown_role(agent), r["sign_in_runtime"]
    if runtime not in sum(sign_in_runtimes(agent), []):
        return f"Closed by the hub: {role} does not use {runtime_label(runtime)} now."
    server = r["sign_in_server"] if "sign_in_server" in keys else None
    if server and agents()[agent].get("machine") != server:
        return f"Closed by the hub: {role} does not run on {server} now."
    if sign_in_reading(agent, runtime) is not True:      # not while its provider refuses the account (account_refused)
        return None
    return f"Closed by the hub: {role} is signed in to {runtime_label(runtime)} now."


# ---------------------------------------------------------------- The renewal of a Claude sign-in: the hub's own card
#
# The owner, 28 December 2026: "I just want to approve the sign-in and have the agents keep working without
# interruptions". A Claude sign-in ends about a month after it was made, and until then the hub told the manager, who
# wrote a card of its own with a step that signs out first (Switch account). Now the card is the hub's: one for each
# server account (sign_in_unit), at 7 days and again at 1 day before the date from which the sign-in can end, with the
# button that renews it while its agents work (start_renewal). It closes by itself, and only for a proof: a renewal that
# ended done and a later date in the machine's own reading, or a later date that a sign-in on another way brought.
# While the helper holds the work of the account after a wrong approval (renewal_hold), the card says that, at once.
#
# The words are the owner's own language (sign_in_words' rule). Each app gets its own step (need_view): the button's
# where the app draws it (NEED_RENEW), else "before", the step on the agent's page, whose names are SIGNIN_ENDS_NAMES.
# "beside" is that step where Switch account signs nobody out first (SWITCH_FEATURE), so no work has to end before it.
# (one agent, more than one) where the words differ.
RENEWAL_WORDS = {
    "en": {"and": " and ", "date": "{day} {month}", "account": " with {email}",
           "months": ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
                      "November", "December"),
           "title": "Renew the Claude sign-in of {names}", "ends": "It ends on {date}.",
           "step": ("Approve it on Claude's page{account}. {names} keeps working.",
                    "Approve it on Claude's page{account}. {names} keep working."),
           "before": ("In Founderizer on your Mac, open {page}, then {part}. When {names} has no work running, press "
                      "{button} beside {row} and sign in{account} again.",
                      "In Founderizer on your Mac, open {page}, then {part}. When {names} have no work running, press "
                      "{button} beside {row} and sign in{account} again."),
           "beside": "In Founderizer on your Mac, open {page}, then {part}. Press {button} beside {row} and sign "
                     "in{account} again.",
           "other": ("You approved with {found}. {names} waits until you approve with {expected}.",
                     "You approved with {found}. {names} wait until you approve with {expected}."),
           "org": ("You approved with another organization of {found}. {names} waits until you approve with the one "
                   "from before.",
                   "You approved with another organization of {found}. {names} wait until you approve with the one "
                   "from before."),
           "unread": ("{names} waits. Founderizer could not read yet which account is signed in. It tries again by "
                      "itself.",
                      "{names} wait. Founderizer could not read yet which account is signed in. It tries again by "
                      "itself."),
           "held": "Approve with {expected} in Founderizer on your Mac, where you renewed it.",
           "out": ("The renewal did not finish, and Claude is signed out on {server} now. {names} waits until you sign "
                   "in.",
                   "The renewal did not finish, and Claude is signed out on {server} now. {names} wait until you sign "
                   "in.")},
    "es": {"and": " y ", "date": "{day} de {month}", "account": " con {email}",
           "months": ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
                      "noviembre", "diciembre"),
           "title": "Renueva la sesión de Claude de {names}", "ends": "Termina el {date}.",
           "step": ("Apruébala en la página de Claude{account}. {names} sigue trabajando.",
                    "Apruébala en la página de Claude{account}. {names} siguen trabajando."),
           "before": ("En Founderizer en tu Mac, abre {page} y luego {part}. Cuando {names} no tenga trabajo en curso, "
                      "pulsa {button} junto a {row} y vuelve a iniciar sesión{account}.",
                      "En Founderizer en tu Mac, abre {page} y luego {part}. Cuando {names} no tengan trabajo en "
                      "curso, pulsa {button} junto a {row} y vuelve a iniciar sesión{account}."),
           "beside": "En Founderizer en tu Mac, abre {page} y luego {part}. Pulsa {button} junto a {row} y vuelve a "
                     "iniciar sesión{account}.",
           "other": ("Aprobaste con {found}. {names} espera hasta que apruebes con {expected}.",
                     "Aprobaste con {found}. {names} esperan hasta que apruebes con {expected}."),
           "org": ("Aprobaste con otra organización de {found}. {names} espera hasta que apruebes con la de antes.",
                   "Aprobaste con otra organización de {found}. {names} esperan hasta que apruebes con la de antes."),
           "unread": ("{names} espera. Founderizer aún no pudo leer qué cuenta tiene la sesión. Lo vuelve a intentar "
                      "solo.",
                      "{names} esperan. Founderizer aún no pudo leer qué cuenta tiene la sesión. Lo vuelve a intentar "
                      "solo."),
           "held": "Aprueba con {expected} en Founderizer en tu Mac, donde la renovaste.",
           "out": ("La renovación no terminó y ahora no hay sesión de Claude en {server}. {names} espera hasta que "
                   "inicies sesión.",
                   "La renovación no terminó y ahora no hay sesión de Claude en {server}. {names} esperan hasta que "
                   "inicies sesión.")}}
RENEWAL_ANSWERED = 30 * 86400       # seconds that a renewal card which the owner or the manager closed is looked at
RENEWAL_HOLD_AGAIN = 86400          # seconds until a card of a hold that they closed comes back, while the hold lasts


def renewal_words():
    """RENEWAL_WORDS in the language that the owner's app shows (owner_app_language), else English."""
    return RENEWAL_WORDS.get(owner_app_language(), RENEWAL_WORDS["en"])


def renewal_names(names):
    """(these agents as the owner reads them, the place of their form in RENEWAL_WORDS: 0 for one agent, 1 for more)."""
    shown = [shown_role(name) for name in names]
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + renewal_words()["and"] + shown[-1], \
        min(len(shown) - 1, 1)


def renewal_card_words(names, page, hold, date):
    """(title, why, step, before) of the card of these agents' sign-in: `step` for an app that draws the button, None
    where the button says it all, and `before` for every other one. page: the agent whose page `before` opens. hold:
    renewal_hold. date: the day that the card names, in seconds."""
    words, (who, form) = renewal_words(), renewal_names(names)
    expected = expected_account(names[0], RENEW_RUNTIMES[0])
    title = words["title"].format(names=who)
    if hold:
        found = hold["account_email"]
        why = words["unread" if not found else "other" if found != expected else "org"][form]
        return (title, why.format(names=who, found=found, expected=expected), None,
                words["held"].format(expected=expected))
    day = datetime.datetime.fromtimestamp(date, goal_settings()[2])
    account = words["account"].format(email=expected) if expected else ""
    part, button, row = SIGNIN_ENDS_NAMES.get(owner_app_language(), SIGNIN_ENDS_NAMES["en"])
    before = words["beside"] if SWITCH_FEATURE in helper_features(page) else words["before"][form]
    return (title, words["ends"].format(date=words["date"].format(day=day.day, month=words["months"][day.month - 1])),
            words["step"][form].format(names=who, account=account),
            before.format(names=who, account=account, page=shown_role(page), part=part, button=button, row=row))


def need_renewal(row):
    """The hub's record of a renewal card (needs.sign_in_renew), or None for every other item: `unit`, the server
    account; `ends`, the end of its sign-in when the card was last written, and `first`, the date from which it can end;
    `date`, the one of the two that the card names; `days`, the last word of SIGNIN_ENDS_DAYS that rang; `held` while
    the card is about a hold; `ready` when an agent of it can renew now; `step`, for an app that draws the button."""
    keys = row.keys() if hasattr(row, "keys") else ()
    return json.loads(row["sign_in_renew"]) if "sign_in_renew" in keys and row["sign_in_renew"] else None


def renewal_dates(unit, reads):
    """(the end of this server account's sign-in, the date from which it can end, when that was read) from the newest
    reading of its agents that gives a date, or None. Claude Code can refresh a sign-in for the last time some days
    before its end, so the first date is the helper's `signin_ends_early` where it knows one, else the end."""
    found = None
    for name in unit_agents(unit, reads):
        entry, read_at = machine_entry(name, unit[1], reads)
        ends = (entry or {}).get("signin_ends")
        if ends is not None and (found is None or read_at > found[2]):
            found = (ends, entry.get("signin_ends_early") or ends, read_at)
    return found


def renewal_card_unit(card, units):
    """The server account of `units` that renewal card `card` is about: by its record, else the one of its agent (a
    server's new name), or None."""
    kept = need_renewal(card)["unit"]
    return next((unit for unit in units if unit_key(unit) == kept), None) or \
        next((unit for unit, names in units.items() if card["sign_in_agent"] in names), None)


def renewal_cards(t0, opens=True):
    """The hub's own cards of the Claude sign-ins that end soon, from signin_ends_sweep: one for each server account
    (sign_in_unit) that an active agent works on, the manager's too. It opens, rings again at the last day, says a hold,
    and closes by itself (renewal_card_look). opens=False only looks at the open ones: from a machine's report and from
    a renewal that ended done, so that a card closes at once."""
    if not opens and not read_row("SELECT 1 FROM needs WHERE answer IS NULL AND sign_in_renew IS NOT NULL LIMIT 1"):
        return
    runtime, reads, units, cards = RENEW_RUNTIMES[0], agent_reads(), {}, {}
    for name in agents():
        if agent_active(name) and sign_in_runtimes(name)[0] == [runtime]:
            units.setdefault(sign_in_unit(name, runtime, reads), []).append(name)
    with LOCK:              # the look and the write of a card are one step: a report closes one while the timer opens
        for card in q("SELECT * FROM needs WHERE answer IS NULL AND sign_in_renew IS NOT NULL ORDER BY id"):
            unit = renewal_card_unit(card, units)
            if unit is None or unit in cards:
                renewal_card_close(card, "no active agent uses that Claude sign-in now." if unit is None else
                                   f"N-{cards[unit]['id']} asks for the same sign-in.", t0)
            else:
                cards[unit] = card
        for unit, names in units.items():
            if opens or unit in cards:
                renewal_card_look(unit, names, cards.get(unit), reads, t0, opens)


def renewal_card_look(unit, names, card, reads, t0, opens):
    """One server account's look (renewal_cards): `names`, its active agents; `card`, its open card or None.

    - While a renewal or another sign-in of it runs, one at a usage limit too, the card stays as it is.
    - An account that is signed out or refused has another card (need_sign_in), so this one closes.
    - It closes by itself when renewal_card_over says so; else its words follow the newest reading.
    - It rings at each word of SIGNIN_ENDS_DAYS once, and when a hold begins, also after the owner set it aside."""
    runtime = unit[1]
    if open_login(names[0], limited=True):
        return
    hold = renewal_hold(names[0], runtime)
    if signed_in_now(names[0], runtime) is False or not hold and any(needs_sign_in(name) for name in names):
        if card:
            renewal_card_close(card, "that Claude sign-in ended, so there is nothing to renew.", t0)
        return
    said, kept = renewal_dates(unit, reads), need_renewal(card) if card else None
    if hold:            # a reading of now is the wrong account's: the end is the one of before the approval
        ends = first = hold["ends_before"]
    elif said is None:
        return
    else:
        ends, first, read_at = said
        if card:
            over, failed = renewal_card_over(unit, card, kept, said, t0)
            if over:
                return renewal_card_close(card, over, t0)
            if failed:          # its new end is not proven, so the card keeps the one that it named
                ends, first = kept["ends"], kept["first"]
    days = min((d for d in SIGNIN_ENDS_DAYS if first - d * 86400 <= t0 < ends), default=None) if ends else None
    if card is None:
        signed = newest_sign_in(names[0], runtime)
        signed = signed if signed <= now() else 0       # one ahead of the clock, which was set back, proves nothing
        if not opens or owner_computer()["kind"] != "mac" or not hold and (days is None or read_at < signed) or \
                renewal_card_answered(unit, names, hold, ends, days, signed, t0):
            return
    online = [name for name in names if helper_online(name, t0)]
    ready = next((name for name in online if RENEW_FEATURE in helper_features(name)), None)
    page = ready or next(iter(online), names[0])
    date = first if first and first > t0 else ends
    title, why, step, before = renewal_card_words(names, page, hold, date)
    told = kept["days"] if card else None
    rings = card is None or hold and not kept["held"] or days is not None and (told is None or days < told)
    if days is None or told is not None and days > told and ends - kept["ends"] < SIGNIN_ENDS_SAME:
        days = told             # not a word that is said already, and none back for a date that moved by a moment
    record = json.dumps({"unit": unit_key(unit), "ends": ends, "first": first, "date": date, "held": bool(hold),
                         "days": days, "ready": ready is not None, "step": step}, ensure_ascii=False)
    row = (title, why, before, page, runtime, unit[0], record)
    if card and row == tuple(card[k] for k in ("title", "why", "todo", "sign_in_agent", "sign_in_runtime",
                                               "sign_in_server", "sign_in_renew")):
        return
    with transaction():
        if card:
            nid = card["id"]
            DB.execute("UPDATE needs SET title=?, why=?, todo=?, sign_in_agent=?, sign_in_runtime=?, sign_in_server=?, "
                       "sign_in_renew=? WHERE id=? AND answer IS NULL", (*row, nid))
            if rings:
                DB.execute("UPDATE needs SET later_until=NULL, later_by=NULL WHERE id=?", (nid,))
        else:
            nid = DB.execute("INSERT INTO needs(id,raised,by,title,why,todo,sign_in_agent,sign_in_runtime,"
                             "sign_in_server,sign_in_renew) VALUES(?,?,?,?,?,?,?,?,?,?)",
                             (unused_id("needs"), t0, manager_name(), *row)).lastrowid
            log_row("hub", f"asked the owner to renew the Claude sign-in of {', '.join(names)}: N-{nid}")
            # in a hold signed_out_told says this of each worker and lead, so only the manager's own is said here
            if not hold or names == [manager_name()]:
                emit(manager_name(), "say", f"[hub] N-{nid} asks the owner to renew the Claude sign-in of "
                     f"{' and '.join(agent_with_title(name) for name in names)} on {unit[0]}: the hub's own Needs-you "
                     f"item, which closes by itself. Raise none for it, and withdraw one of yours that asks for the "
                     f"same.", extra=QUIET_SAY)
        if rings:
            emit("owner", "notify", f"Needs you: {title}")
            ping_need(nid)


def renewal_unknown(agent, lost=False):
    """The refusal of a renewal whose right account the hub cannot name (start_renewal): the agent's server has not said
    yet which one it uses. lost: its helper holds the work of an attempt that this hub has no record of (renewal_lost),
    so only a switch of the account can say which one is right."""
    name = shown_role(agent)
    if lost:
        return Refusal(409, f"{name} waits for the Claude account from before, and Founderizer no longer knows which "
                            f"one that was. Press Switch account and sign in with the right one.")
    return Refusal(409, f"The server hasn't said yet which Claude account {name} uses. Try again in a minute.")


def renewal_card_over(unit, card, kept, said, t0):
    """(why open renewal card `card` closes by itself, or None; True when its newest renewal ended without success, so
    that no later date counts as the new sign-in's). kept: need_renewal; said: renewal_dates. Not in a hold.

    - A renewal that ended done says itself which date it moved, and the machine's own reading must have a later one: a
      reading that still has the old one keeps the card, and brings it back when it comes after the close.
    - A sign-in or a switch, and a sign-in on the server itself, close it at a later date too. With no attempt at all,
      a date that moved by less than SIGNIN_ENDS_SAME, or that is still near, is the same sign-in's: the card follows.
    - After a renewal that ended without success the machine's later date proves nothing yet (renewal_checks asks the
      helper), so only the old date's own end closes the card, while the agents still work.
    - A card that only a hold opened closes with the hold, when its date is not near."""
    ends, first, _ = said
    newest = q1("SELECT state, renew, ends_before FROM signin_jobs WHERE unit=? AND created>=? "
                "ORDER BY id DESC LIMIT 1", (unit_key(unit), card["raised"]))
    later = f"the Claude sign-in of {renewal_names([card['sign_in_agent']])[0]} ends on a later date now."
    failed = newest is not None and newest["state"] != "done"
    near = kept["first"] is not None and t0 >= kept["first"] - max(SIGNIN_ENDS_DAYS) * 86400
    if kept["held"] and not near:
        return "the agents of that Claude sign-in work again.", failed
    if kept["ends"] is None:
        return None, failed
    if newest is None:
        far = t0 < first - max(SIGNIN_ENDS_DAYS) * 86400
        return (later if far and ends - kept["ends"] >= SIGNIN_ENDS_SAME else None), False
    if failed:
        return (later if t0 > kept["ends"] and ends > kept["ends"] else None), True
    old = newest["ends_before"] if newest["renew"] and newest["ends_before"] else kept["ends"]
    return (later if ends > old else None), False


def renewal_card_answered(unit, names, hold, ends, days, signed, t0):
    """True while the newest renewal card of this server account, which the owner answered or the manager withdrew,
    holds a new one: one for the same sign-in and the same word of SIGNIN_ENDS_DAYS, so that the last day still asks
    once; in a hold for a day (RENEWAL_HOLD_AGAIN), because its agents stand still. One that the hub closed holds
    none."""
    for card in q("SELECT * FROM needs WHERE answered>? AND sign_in_renew IS NOT NULL ORDER BY id DESC",
                  (t0 - RENEWAL_ANSWERED,)):
        if renewal_card_unit(card, {unit: names}) is None:
            continue
        kept = need_renewal(card)
        if card["answered_by"] == NEED_CLOSED_BY:
            return False
        if hold:
            return kept["held"] and t0 - card["answered"] < RENEWAL_HOLD_AGAIN
        return not kept["held"] and (kept["days"] or days + 1) <= days and \
            abs(ends - kept["ends"]) < SIGNIN_ENDS_STEP and signed <= card["raised"]
    return False


def renewal_card_close(card, words, t0):
    """The hub closes open renewal card `card`, with no notification: `words` say why (need_give_close_rows)."""
    with transaction():
        need_give_close_rows(card, f"Closed by the hub: {words}", t0)


def renewal_signed_out(agent, runtime):
    """A renewal left its server account with nobody signed in (end_renewal): the ordinary card of a sign-in opens at
    once, in need_sign_in's own words, and the renewal card closes. Nothing opens where need_sign_in refuses: a card
    asks for that sign-in already, or the owner's computer is no Mac, which signed_out_sweep tells the manager."""
    t0 = now()
    with LOCK:
        with contextlib.suppress(ToolError):
            card = need_sign_in({"sign_in": agent})
            who, form = renewal_names([n for n in sign_in_peers(agent, runtime)
                                       if n == agent or runtime in sign_in_runtimes(n)[0]])
            with transaction():
                nid = DB.execute("INSERT INTO needs(id,raised,by,title,why,todo,sign_in_agent,sign_in_runtime,"
                                 "sign_in_server) VALUES(?,?,?,?,?,?,?,?,?)",
                                 (unused_id("needs"), t0, manager_name(), card["title"],
                                  renewal_words()["out"][form].format(names=who, server=card["server"]), card["todo"],
                                  card["agent"], card["runtime"], card["server"])).lastrowid
                emit("owner", "notify", f"Needs you: {card['title']}")
                ping_need(nid)
            log("hub", f"asked the owner to sign {agent} in again: N-{nid}")
    renewal_cards(t0, opens=False)


def door_auto_given(a):
    """The item of a raise_needs_you with door_auto, "Set <server> back to Auto?" (the spec of 16 December 2026, part
    A), as the hub writes it: the hub's title, its two answers and its recommendation, and the caller's what_to_do
    with the hub's fixed line after it; the caller's title is taken and not shown. None without door_auto. A ToolError
    for an item that the owner could not answer as it says: a field of another card, no why or no what_to_do, a fleet
    with no door, a server that is on Auto by both the hub's newest statement and the door's own word, a Mac app that
    does not draw the card, or a second open card of that server (the card that `replaces` names is none). A server on
    Auto by both is not refused while the hub's line of that very Auto, not in effect at the door, stands
    (door_untaken_line): that line asks for a hold, under which the door says Auto for the hold alone, and then for
    this card."""
    host = a.get("door_auto")
    if host is None:
        return None
    extra = next((k for k in DOOR_AUTO_NOT_WITH if a.get(k) not in (None, "", [], False)), None)
    if extra:
        raise ToolError(f"With door_auto, the hub writes the title, the two answers and the recommendation: give why "
                        f"and what_to_do, and leave {extra} out. Nothing was raised.")
    if not (isinstance(host, str) and SERVER_HOST.fullmatch(host)):
        raise ToolError("door_auto is the name of one server whose mode the owner set to Full access, as the servers "
                        "page names it. Nothing was raised.")
    why, todo = str(a.get("why") or "").strip(), str(a.get("what_to_do") or "").strip()
    if not why or not todo:
        raise ToolError("An item with door_auto needs a why, the work that needed Full access and that is done, and "
                        "what_to_do in one or two sentences. Nothing was raised.")
    steps = card_value_steps("", why, todo, "", ())
    if steps:
        raise ToolError(steps)
    lacks = owner_cannot("door")
    if lacks or not (TEAM.get("door") or {}).get("address"):
        raise ToolError(f"{lacks or 'This fleet has no door'}, so no server has a mode to set back. Nothing was "
                        f"raised.")
    held, word = door_modes_held().get(host), (door_modes_word() or {}).get(host)
    untaken = held is not None and held["mode"] == "auto" and \
        told_record(f"door_untaken:{host}", str(held["at"])) is not None
    if not untaken and not any(isinstance(x, dict) and x.get("mode") == "full" for x in (held, word)):
        raise ToolError(f"{host} is on Auto already: the hub carries no Full access of the owner's on it, and the "
                        f"door does not say Full access there. Nothing was raised.")
    if not app_said(DRAWS_COMPUTER, "door_auto"):
        raise ToolError("The owner's Founderizer on the Mac does not show this card yet: it signs the Auto. Nothing "
                        "was raised; raise it after the owner's Mac app is up to date.")
    replaces = None if a.get("replaces") in (None, "") else parse_id(a.get("replaces"), "Needs-you item")
    open_card = q1("SELECT id FROM needs WHERE door_auto=? AND answer IS NULL AND id IS NOT ? ORDER BY id",
                   (host, replaces))
    if open_card:
        raise ToolError(f"N-{open_card['id']} already asks the owner to set {host} back to Auto. Raise no second "
                        f"card: wait for the answer.")
    return dict(a, title=DOOR_AUTO_TITLE.format(host=host), options=list(DOOR_AUTO_ANSWERS),
                recommended=DOOR_AUTO_ANSWERS[0], what_to_do=f"{todo} {DOOR_AUTO_LINE.format(host=host)}")


def t_raise_needs_you(agent, a):
    # The hub's own kinds keep their checks and routes. Refuse reviews before reading any card words.
    hub_kind = any(a.get(k) is not None for k in ("door_call", "door_host", "door_auto", "github_app",
                                                  "add_device", "github_key", "key_swap_server"))
    if not hub_kind and not str(a.get("sign_in") or "").strip() and \
            str(a.get("reason") or "").strip().lower() == "github_review":
        raise ToolError(GITHUB_REVIEW_REFUSAL)
    # owner API 1.432 (need_proposal): manager's own proposal (when no asker question already carries one)
    prop_arg = a.get("proposal")
    mgr_proposal = None
    if prop_arg is not None:
        blind = app_not_drawing(NEED_PROPOSAL)
        if blind:
            log(agent, "raise_needs_you: proposal refused, " + ("the owner's computer" if blind == DRAWS_COMPUTER else
                                                                f"the owner device {blind.split('/', 1)[1]}") +
                " does not draw it")
            raise ToolError(PROPOSAL_NOT_DRAWN)
        mgr_proposal = need_proposal_given(prop_arg, agent)
    # owner API 1.404, before each other check too: an item takes steps only while each of the owner's apps draws them
    # (apps_draw), and steps take the place of options, recommended and what_to_do on a plain choice
    steps = None
    if a.get("steps") not in (None, []):
        blind = app_not_drawing(NEED_STEPS)
        if blind:
            log(agent, "raise_needs_you: steps refused, " + ("the owner's computer" if blind == DRAWS_COMPUTER else
                                                            f"the owner device {blind.split('/', 1)[1]}") +
                " does not draw them")
            raise ToolError(STEPS_NOT_DRAWN)
        apart = next((k for k in STEPS_NOT_WITH if a.get(k) not in (None, "", [], False)), None)
        if apart:
            raise ToolError(f"steps take the place of options, recommended and what_to_do, on a plain choice: leave "
                            f"{apart} out. Nothing was raised.")
        steps = need_steps_given(a.get("steps"))
    door_auto = a.get("door_auto")
    if door_auto is not None:
        a = door_auto_given(a)
    title = str(a.get("title") or "").strip()
    why = str(a.get("why") or "").strip()
    todo = str(a.get("what_to_do") or "").strip()
    give = need_give(a)         # the lane "Give on a card": the grant that the item's first option makes
    sign_in = need_sign_in(a)   # F6, piece 1: a runtime's sign-in, whose title and step are the hub's own
    if sign_in:
        title, todo = sign_in["title"], sign_in["todo"]
    if not title or not why or not (todo or give or steps):
        # owner API 1.404: the words name steps only to a manager whose tool has them (tools_for)
        raise ToolError("A Needs-you item needs a title, a why and what_to_do" +
                        (", or steps in place of what_to_do" if apps_draw(NEED_STEPS) else "") +
                        ": the one thing that only the owner can do or decide now. If there is no such thing, it is "
                        "not a Needs-you item: news that the owner must have now goes to message_owner, and the rest "
                        "waits for the next message that they need.")
    # owner API 1.285: one picture for each option, only on a plain choice: the hub's own kinds of card have fixed
    # answers, and the owner's Mac signs some of them.
    pictures = picture_ids(a.get("pictures"), "Nothing was raised.")
    if pictures and (give is not None or any(a.get(kind) is not None for kind in (
            "door_call", "door_host", "github_app", "add_device", "github_key", "key_swap_server"))):
        raise ToolError("pictures go on a plain choice: leave them out of this item. Nothing was raised.")
    # B-72: files that stand on no option. None: nothing said, so the files of its questions come by themselves
    # (question_files); [] is the manager's own none
    named_files = None if a.get("files") is None else picture_ids(
        a["files"], "Nothing was raised.", "files", NEED_FILES_MAX, "pictures, or one PDF,")
    if named_files and pictures:
        raise ToolError("A card has pictures, one over each option, or files, which stand on no option, and never "
                        "both: leave one of the two out. Nothing was raised.")
    if named_files and (give is not None or any(a.get(kind) is not None for kind in (
            "door_call", "door_host", "github_app", "add_device", "github_key", "key_swap_server"))):
        raise ToolError("files go on a plain item: leave them out of this one. Nothing was raised.")
    why_not = chat_files_refused(agent) if pictures or named_files else None
    if why_not:
        raise ToolError(f"Refused: {why_not}. Nothing was raised.")
    # owner feature need_talk: a short card, its long part behind Details, options that combine, and the item that
    # this one takes the place of
    details = str(a.get("details") or "").strip()
    own_details = details
    if give is None:
        # an item with a door_host takes only the door's three answers, word for word, and the door's check below
        # says so: its options get no agent's limit first, which no shorter words of a server's name could meet
        given = a.get("options")
        door_own = [x.strip() for x in given if isinstance(x, str)] \
            if a.get("door_host") is not None and isinstance(given, list) else ()
        options = check_need_options(given, least=1 if pictures else 2, own=door_own)
    else:
        # Give is the hub's first option, the manager's own options (its No) follow it, and the hub writes the step:
        # the press is the step. The owner reads what it gives on the card: its title or its why names the one
        # repository or other thing, and Details lists several repositories.
        given = a.get("options")
        if given is not None and not isinstance(given, list):
            check_need_options(given)       # its own refusal of options that are no list
        if a.get("multi"):
            raise ToolError("An item with needs_agent takes one press: leave multi out.")
        if any(isinstance(o, str) and o.strip().casefold().startswith("give") for o in given or ()):
            raise ToolError("With needs_agent, your options are only the no: the hub writes Give itself, and an option "
                            "of yours that gives would give nothing.")
        gives = need_give_words(give)       # the hub's own words, which name a role: NEED_OPTION_CHARS
        options = check_need_options([gives] + (list(given) if given else ["No"]), own=(gives,))
        repos, role = give["repos"], shown_role(give["agent"])
        if give["resources"]:       # F6 piece 2: one mailbox, one Drive or one MCP server, which the card names
            kind, what = resource_parts(give["resources"][0])
            thing = need_give_thing(give["resources"][0])
            names = {resource_title(kind, what)} if kind == "secret" else {what, resource_title(kind, what)}
            if not any(need_give_named(n, title, why) for n in names):
                raise ToolError(f"The title or the why names {thing}, which Give gives, so that the owner reads what "
                                f"the press gives.")
            todo = need_give_step(give)
            if kind == "secret":        # by its name, and why the owner keeps it (the Needs-you area's words)
                noun = need_give_noun(what)
                if len(need_give_key_words(role, give["level"], thing)) > NEED_OPTION_CHARS:
                    # the option is the only text at the press: it names the key
                    raise ToolError(f"The option of this Give would name no {noun}: {role} and the name "
                                    f"{resource_title(kind, what)} are too long for one row. Leave needs_agent out.")
                words = f"{title}\n{why}\n{details}\n{options}".lower()       # options: the manager's No too
                if what.lower() in words or what.lower().rpartition("/")[2] in words:     # also the bare uuid
                    raise ToolError(f"Name the {noun} {resource_title(kind, what)} by its name, and never by its "
                                    f"reference: the owner reads the card.")
                kept = f"Only you give this {noun}: it moves money." if what.lower() in money_secrets() else \
                    f"Only you give this {noun}."
                if len(details) + len(kept) + 2 > NEED_DETAILS_CHARS:
                    raise ToolError(f"Details end with \"{kept}\", and with your details they would be longer than "
                                    f"{NEED_DETAILS_CHARS} characters: shorten your details.")
                details = (details + "\n\n" if details else "") + kept
        elif len(repos) == 1 and not need_give_named(repos[0], title, why):
            raise ToolError(f"The title or the why names the repository that Give gives as {repos[0]}, owner and "
                            f"name, so that the owner reads what the press gives.")
        if len(repos) > 1:
            listed = f"Give gives {role} {give['level']} access to these repositories:\n" + \
                "\n".join(f"- {repo}" for repo in repos)
            if len(details) + len(listed) + 2 > NEED_DETAILS_CHARS:
                raise ToolError(f"Details list the {len(repos)} repositories that Give gives, and with your details "
                                f"they would be longer than {NEED_DETAILS_CHARS} characters: shorten your details, "
                                f"or split the repositories into two items.")
            details = (details + "\n\n" if details else "") + listed
        if repos:
            todo = f"Press Give: it gives {role} {give['level']} access to " + \
                (f"{repos[0]}." if len(repos) == 1 else f"the {len(repos)} repositories under Details.")
    if steps:       # owner API 1.404: the row keeps step 1's options, so that each reader of before reads step 1
        options = json.dumps(steps[0]["options"])

    def offered():
        """The options that the owner reads: on a card with steps, every step's (owner API 1.404); else the item's
        options as they stand at the check that asks."""
        return [o for step in steps for o in step["options"]] if steps else json.loads(options) if options else []
    # and every step's other words get the checks of a title: its label, and each later question
    step_texts = [step["label"] for step in steps] + [step["question"] for step in steps[1:]] if steps else []
    multi = a.get("multi")
    if multi is not None and not isinstance(multi, bool):
        raise ToolError("multi is true when the owner may tick several of the options, and false or left out when "
                        "they press one.")
    if multi and not options:
        raise ToolError("multi needs options: the owner ticks any of them and sends the ones they ticked.")
    if pictures:
        # Never the two lists side by side before this count: a pairing would drop the extra one in silence.
        named = json.loads(options) if options else []
        if not named:
            raise ToolError("pictures needs options: each picture stands over the option that chooses it. Nothing "
                            "was raised.")
        if len(pictures) != len(named):
            raise ToolError(f"pictures has one picture for each option, in the same order: you gave {len(pictures)} "
                            f"picture{'' if len(pictures) == 1 else 's'} for {len(named)} "
                            f"option{'' if len(named) == 1 else 's'}. Nothing was raised.")
        if multi and len(named) < 2:
            raise ToolError("multi needs two options or more: with one picture, the owner presses its option or "
                            "writes their own answer. Nothing was raised.")
        bare = next((o for o in named if PICTURE_OPTION_BARE.fullmatch(o)), None)
        if bare is not None:
            raise ToolError(f"The option \"{bare}\" does not say which picture it is: a phone's notice and an older "
                            f"app show the words alone. Name what the picture shows, for example \"Dark, the "
                            f"bottle\". Nothing was raised.")
    # the title of the door's card is the hub's own words with the server's name, however long that name is
    door_title = isinstance(a.get("door_host"), str) and title == DOOR_CARD_TITLE.format(host=a["door_host"]) or \
        door_auto is not None     # and the Auto card's, whose title the hub wrote (door_auto_given)
    # and the title of the item about a server's key swap, which names the server however long its name is
    swap_title = isinstance(a.get("key_swap_server"), str) and \
        title == KEY_SWAP_CARD_TITLE.format(server=a["key_swap_server"])
    # where a long why's rest goes: a door's card, a sign-in's and a key swap's take no details (NEED_WHY_REST)
    rest = NEED_WHY_REST_SCRIPT if a.get("door_script") is not None or a.get("door_host") is not None else \
        NEED_WHY_REST_NONE if sign_in or door_auto is not None or a.get("key_swap_server") is not None else \
        NEED_WHY_REST
    wrong = need_words("" if door_title or swap_title or sign_in else title, why, todo,
                       offered() + step_texts, details, rest=rest, own_details=own_details)
    if wrong:
        raise ToolError(wrong)
    replaces = None if a.get("replaces") in (None, "") else parse_id(a.get("replaces"), "Needs-you item")
    lacks = None if all(a.get(k) is None for k in ("door_call", "door_host", "door_script", "github_app")) else \
        owner_cannot("door")        # H2: no card of the door for an owner whose app cannot keep one
    if lacks:
        raise ToolError(f"{lacks}, so the hub offers no door: agents work on the fleet's own servers. Leave door_call, "
                        f"door_host, door_script and github_app out.")
    door_call = a.get("door_call")
    if door_call is not None and not (isinstance(door_call, str) and re.fullmatch(r"[0-9a-f]{64}", door_call)):
        raise ToolError("door_call is the call hash that the door gave with its refusal: 64 hex characters.")
    door_host = a.get("door_host")
    if door_host is not None:       # door-modes proposal, step 4: the card's three answers are fixed, as he approved them
        if not (isinstance(door_host, str) and SERVER_HOST.fullmatch(door_host)) or door_call is None:
            raise ToolError("door_host is the server of a run that the door refused with its call hash: give it with "
                            "that door_call, and the card offers Run it once, Full access on that server, and No.")
        if not any((x.get("servers") or {}).get(door_host) == "fix" for x in agents().values()):
            raise ToolError(f"No agent holds {door_host} at Fix through the door: door_host is the server of the "
                            f"door's refusal, which the agent that asked holds.")
        if not door_title:      # the owner's Mac signs on this card only when its title names the server
            raise ToolError(f"The title of the door's card is \"{DOOR_CARD_TITLE.format(host=door_host)}\", word "
                            f"for word, as the owner approved it: their Mac signs Run it once and Full access only "
                            f"for the server that the card names.")
        fixed = door_card_answers(door_host)
        if (options is not None and json.loads(options) != fixed) or a.get("multi"):
            raise ToolError(f"An item with a door_host has the three answers of the door's card, in this order: "
                            f"{', '.join(fixed)}. Leave options and multi out.")
        options = check_need_options(fixed, own=fixed)
    if door_call is not None:       # what the door's own record says that this hash is of, before the card's words
        if a.get("multi"):          # the signed yes is one press of the first answer, which ticks combine with none
            raise ToolError("An item with a door_call takes one answer: leave multi out.")
        door_card_fits(door_call, door_host)
    door_script = a.get("door_script")
    if door_host is not None and door_script is None:
        # review point 5.6: the script on the door's card is the script of the hash, and never the manager's words
        raise ToolError("An item with a door_host needs door_script: the script of that run, character for character "
                        "as the agent sent it to the door (ask the agent for it, or for its file). The hub checks "
                        "that it is the script of door_call, and the card shows that script and nothing else under "
                        "Script, so leave details out.")
    if door_script is not None:     # the card shows the script that the hub checked and that the owner's Mac hashes
        if door_host is None:
            raise ToolError("door_script is the script of a host's run that the door refused: give it with that "
                            "run's door_call and door_host.")
        if details:
            raise ToolError("An item with a door_script has no details: the card shows the script itself there, "
                            "under Script. Put what the owner must know in why.")
        door_script, details = door_script_card(title, door_host, door_call, door_script, (why, todo))
    if door_call is not None and not options:
        raise ToolError("An item with a door_call needs options, and the first one is the yes: the owner's app "
                        "signs only that one, for example [\"Yes, run it once\", \"No\"].")
    github_app = a.get("github_app")
    if github_app is not None:
        if not (isinstance(github_app, str) and GITHUB_LOGIN.fullmatch(github_app)):
            raise ToolError("github_app is the GitHub account, an organization or a user, that the new App is made "
                            "in: its login, for example Acme.")
        if door_call is not None or not options:
            raise ToolError("An item with a github_app needs options, and no door_call: the first option is the yes, "
                            "which opens GitHub's own page that makes the App, for example [\"Make the App on "
                            "GitHub\", \"Not now\"].")
        if not (TEAM.get("door") or {}).get("address"):
            raise ToolError("This fleet has no door, and the new App's key goes to the door: a fleet with no door "
                            "keeps its App on the hub, through the GitHub App rows of the owner's app.")
    add_device = a.get("add_device")
    if add_device is not None:
        if add_device is not True or door_call is not None or github_app is not None or not options:
            raise ToolError("add_device is true, with options whose first one is the yes, and no door_call or "
                            "github_app: the first option, which the owner presses in Founderizer on their Mac, opens "
                            "the Add device picture, which their phone scans, for example [\"Show the picture\", "
                            "\"Not now\"].")
    github_key = a.get("github_key")
    if github_key is not None:      # plan 13, item 4: the two steps of the App key that the hub held (door_renew)
        renew = door_renewal() or {}
        if not (isinstance(github_key, str) and renew.get("step") in ("ask", "delete")
                and github_key.lower() == str(renew.get("owner")).lower()):
            raise ToolError("github_key is the GitHub account whose App key the hub asked you to renew, and only "
                            "while it waits for that: the hub's message names it.")
        if options or door_call is not None or github_app is not None or add_device is not None or \
                a.get("recommended"):
            raise ToolError("An item with a github_key has no options, recommended, door_call, github_app or "
                            "add_device: it asks the owner nothing back, and the hub closes it by itself.")
        github_key = renew["owner"]
    key_swap_server = a.get("key_swap_server")
    if key_swap_server is not None:     # Part B of the changed key swap: the item that asks for one server's word
        if not (isinstance(key_swap_server, str) and key_swap_server in (TEAM.get("servers") or {})):
            raise ToolError("key_swap_server is the server that the hub's message names: a server of this fleet.")
        if key_swap_state(key_swap_server, TEAM) is None:
            raise ToolError(f"{key_swap_server} waits for no word of the owner on the key swap now: the owner's wish "
                            f"is set, its vault swaps keys already, or no agent there reads a key that has a site. No "
                            f"item is needed.")
        fixed = KEY_SWAP_CARD_TITLE.format(server=key_swap_server)
        if title != fixed:
            raise ToolError(f"The title of this item is \"{fixed}\", word for word, as the owner approved it.")
        if a.get("options") is not None or a.get("multi") or details or door_call is not None or \
                door_host is not None or github_app is not None or add_device is not None or \
                github_key is not None or a.get("question_id") not in (None, "") or \
                a.get("question_ids") not in (None, []) or replaces is not None:
            raise ToolError("An item with a key_swap_server has the hub's two answers and the hub's details: leave "
                            "options, multi, details, question_id and replaces out, and give no other kind of item.")
        if q1("SELECT 1 FROM needs WHERE key_swap_server=? AND answer IS NULL", (key_swap_server,)):
            raise ToolError(f"An item about the key swap of {key_swap_server} is open already: the hub closes it by "
                            f"itself.")
        options, details = check_need_options(list(KEY_SWAP_CARD_ANSWERS), own=KEY_SWAP_CARD_ANSWERS), \
            key_swap_card_details(key_swap_server)
    # owner feature need_run, until 17 November 2026: a command for the owner to run is fleet work through their Mac,
    # so no new item takes one (card_route). An item raised before keeps its Run.
    if a.get("run_command") is not None or a.get("run_on") is not None:
        raise ToolError(CARD_ROUTE_REFUSAL)
    notice = need_is_notice(title, why, todo, *step_texts, *offered())
    if notice:
        raise ToolError(notice)
    # plan A-604: an option is what the press decides, never a report. The check after need_question reads the options
    # again with the card's questions
    done = need_says_done(*offered(), about=(title, why, todo, details, *step_texts))
    if done:
        raise ToolError(done)
    # the details as the manager wrote them, which the card shows behind Details, as steps, and the options, for the
    # answer only; a later step's question is a text, so "Send the Stripe API key" there is refused
    secret = need_asks_secret(title, why, todo, *step_texts, steps=(str(a.get("details") or ""),),
                              answer_only=offered())
    if secret:
        raise ToolError(secret)
    # The item about a server's key swap names that server, which a manager may give to an agent: it asks for the
    # owner's word on the vault there, and for no access. So does the hub's step of a runtime's sign-in.
    # Only an item about who may use a resource: since the default pools each resource that the fleet holds, a door
    # card, or a decision or a person's step whose words only name a held repository, would be refused as a grant (the
    # Needs-you area's survey of 24 November 2026: N-202 named a held argocd repository).
    about_access = str(a.get("reason") or "").strip().lower() == "access" or a.get("needs_access") not in (None, "")
    # A card is the manager's last step: the hub's own kinds (the door's, an App's, a phone's, an App key's and a key
    # swap's) carry their reason, and every other item names its own, which the hub checks.
    fixed = hub_kind
    # What needs_access names, card_access checks at the item's own level and for its own agent (card_reason), so a
    # look at the words only would refuse a level above the owner's, or a card that names the thing as Give asks
    # (the Needs-you area, pool_default: a Give of deploy where the owner allows write was refused as the manager's)
    checked = {str(t).strip().lower() for t in need_give_things(a) or [a.get("needs_access")] if t} \
        if str(a.get("reason") or "").strip().lower() == "access" and not fixed else set()
    # An item that names its thing in needs_access is about that thing alone: its other words are its reasons, and a
    # held resource that they name by its short name ("the GitHub App" beside the GitHub MCP server) is no grant that
    # it asks for (the pool default's test run of 25 November 2026)
    asked = str(a.get("needs_access") or "").strip()
    guard(agent, title, why, todo, details, *offered(), *step_texts)
    if give and fixed:
        raise ToolError("needs_agent goes on an item for access, with no door_call, door_host, github_app, add_device, "
                        "github_key or key_swap_server.")
    # P7 4.3 (owner API 1.376): one card for the questions of several askers that one answer settles, on a plain card
    # only: the hub's own kinds of card carry the one question of their own route
    asked_ids = need_question_refs(a)
    if len(asked_ids) > 1 and (give is not None or fixed or sign_in):
        raise ToolError("question_ids of two questions or more go on a plain item: an item with needs_agent, sign_in, "
                        "door_call, door_host, github_app, add_device, github_key or key_swap_server takes its one "
                        "question in question_id. Nothing was raised.")
    # P7 4.2: the manager's own word that a second card of one job is another need. The hub matches no words of it
    also = str(a.get("also") or "").strip()
    if len(also) > NEED_ALSO_CHARS:
        raise ToolError(f"also says in a few words what is different from the open item of the same job: at most "
                        f"{NEED_ALSO_CHARS} characters. Nothing was raised.")
    if also:
        guard(agent, also)
    listed = offered() if steps else json.loads(options) if options else ()
    # the hub's own title and step of a runtime's sign-in say "on your Mac" and name a server, which can be "deploy-1":
    # only the manager's words are read for fleet work. A step's label and question are read as a title is
    if door_call is None and door_host is None and door_auto is None and (
            card_route("" if sign_in else title, why, "" if sign_in else todo, details, listed) or
            any(card_route(text, "", "", "", ()) for text in step_texts)):
        raise ToolError(CARD_ROUTE_REFUSAL)     # the door's card shows the call that the owner's yes lets through
    # a runtime's sign-in is a person's step, in the hub's own words, which card_reason would read as the manager's
    reason = "person" if sign_in else None if fixed else card_reason(a, title, why, todo, list(listed) + step_texts)
    # after card_reason's own access check (card_access), whose words come first: an agent that holds it does that
    # part, and the door's refusal of the product's own repositories stands, also where the default gives the rest
    mine = None if key_swap_server is not None or sign_in or not about_access or \
        getattr(CALL, "answer_raise", None) is not None else \
        need_is_yours(agent, *((asked,) if asked else (title, why, todo)),
                      level=str(a.get("needs_level") or "").strip().lower() or None, checked=checked)
    if mine:
        raise ToolError(mine)
    ask = need_ask(agent, a.get("ask"))     # owner feature asks: the ask whose work waits for this item
    # owner API 1.404: a card with steps keeps step 1's recommended on its row; each later step's is in step_list
    recommended = steps[0]["recommended"] if steps else need_recommended(a.get("recommended"), listed,
                                                                         give=give is not None)
    if recommended and not listed:          # the free words get every check that an option gets
        wrong = need_words("", "", "", (recommended,)) or need_is_notice(recommended) or \
            need_asks_secret(recommended) or need_says_done(recommended, about=(title, why, todo, details, *step_texts))
        if wrong:
            raise ToolError(wrong)
        if card_route("", "", "", "", (recommended,)):
            raise ToolError(CARD_ROUTE_REFUSAL)
        guard(agent, recommended)
    with LOCK:                  # lane L2: an id that no removed item had (unused_id)
        old = need_replaced(agent, replaces, door_host) if replaces else None
        # the Door area's rule for each kind of card that gives (F6 piece 2): the hub counts the open ones, and the
        # item that this one replaces leaves Needs you with this write
        if give and q1("SELECT COUNT(*) n FROM needs WHERE give_agent IS NOT NULL AND answer IS NULL AND id!=?",
                       (old["id"] if old else 0,))["n"] >= NEED_GIVE_OPEN:
            raise ToolError(f"Not raised: {NEED_GIVE_OPEN} items with Give wait for the owner already. Raise this one "
                            f"once the owner answered one of them or you withdrew one that is not needed "
                            f"(withdraw_need), or in the place of one, with replaces.")
        # plan A-604, section 2: a repeat of an open card that holds no new decision (same asker, job, questions,
        # words and choices) is no new card: the open one stays, with its time, its Later and its talk. Before
        # need_question, which refuses a question that an open card already takes (it is this card's own)
        # what a plain card for access asks for (T-13860): its reason, the thing and the level, so that East and West,
        # or read and write, are two decisions; a card of an older hub, which kept none, never folds
        # (the third reads of #326): the thing in its own letter case, as two accounts "Ax9" and "ax9" are two, and
        # the manager's also, so that a second card of one job folds only into the one with the same also
        scope = json.dumps({"reason": reason or None, "access": asked or None,
                            "level": str(a.get("needs_level") or "").strip().lower() or None, "also": also or None},
                           sort_keys=True)
        # each question is checked before the fold (Hugo's read of #326, point 4: a marked question gets its refusal,
        # not the twin's number), all but the open card that takes it already, which can be the twin itself
        read = [need_question(agent, f"Q-{x}", ignore=old["id"] if old else None, reason=reason, taken=False)
                for x in asked_ids]
        # the text of each question that the card carries is the card's too, which the hub adds as the asker's own
        # words after this: a GitHub review that only the question names makes a "Done" a claim there as well
        # (T-13860; the manager's route of answer_owner_card comes here with its question_id)
        q_texts = tuple(str(each["text"] or "") for each in read)
        # a card about a pull request with no options gets a Done on the owner's computer, which reads as the review:
        # refused, and before the fold, which would keep such a card of an earlier hub. The hub's own kinds have fixed
        # answers
        lacks = need_lacks_options(offered(), reason, about=(title, why, todo, details, *step_texts, *q_texts,
                                                             recommended)) \
            if give is None and not sign_in and not hub_kind else None
        if lacks:
            raise ToolError(lacks)
        twin = need_twin(agent, old, title, why, todo, details, options, recommended, multi, asked_ids, ask, scope,
                         named_files) \
            if give is None and not fixed and not sign_in and not steps and not pictures and prop_arg is None \
            else None
        if twin is not None:
            log(agent, f"raise_needs_you: folded into N-{twin['id']}, which asks the same")
            return (f"Not raised again: N-{twin['id']} is open and asks the owner exactly this, so it stays as it is, "
                    f"with its time and anything the owner did on it. The owner's answer comes to you as the answer "
                    f"to N-{twin['id']}. To change what it asks, raise it with replaces and the new words.")
        qus = [need_question(agent, f"Q-{x}", ignore=old["id"] if old else None, reason=reason) for x in asked_ids]
        qu = qus[0] if qus else None
        # the options once more, now with the text of each question that the card carries (q_texts)
        done = need_says_done(*listed, *((recommended,) if recommended and not listed else ()),
                              about=(title, why, todo, details, *step_texts, *q_texts)) if q_texts else None
        if done:
            raise ToolError(done)
        # owner API 1.432 (need_proposal): immutable proposal pulled straight from the asking agent's question
        q_props = [(each, each["proposal"]) for each in qus if "proposal" in each.keys() and each["proposal"]]
        if len(q_props) > 1:
            raise ToolError("Only one proposal can stand on one card: raise a card for each question that carries one.")
        if q_props and prop_arg is not None:
            raise ToolError(f"Q-{q_props[0][0]['id']} already carries a proposal from {q_props[0][0]['asker']}: leave "
                            f"proposal out so the owner sees their exact proposal.")
        proposer = q_props[0][0] if q_props else None
        draft = need_draft(proposer) if proposer else None
        if proposer and need_proposal_draft(proposer) and not need_draft_on():
            account, asker = need_proposal_data(proposer).get("account"), proposer["asker"]
            raise ToolError(f"Not raised: Q-{proposer['id']} carries a draft email from {asker}, and the hub does not "
                            f"send a draft email from a card now. Answer it "
                            f"with answer(question_id=\"Q-{proposer['id']}\", text=...): ask {asker} to ask again with "
                            f"the email's sender, recipients, subject and text in its question. After the yes, the "
                            f"agent that holds the Gmail grant of {account} sends it with gmail_send.")
        proposal_json = proposer["proposal"] if proposer else \
            json.dumps(mgr_proposal) if mgr_proposal is not None else None
        if draft:
            # what a press would refuse, before the owner reads the card. First a draft that a Send took or found gone
            # (a question asked before that Send): a write of it never ends done (Gmail answers 404), so the newest
            # write's "changed" would hide that its email can have gone out, as in need_draft_given (went()). A press
            # keeps need_draft_refusal's order, so a press after the draft came back still looks in Sent.
            asker, did = proposer["asker"], draft["draft_id"]
            went = "taken" if draft_taken(asker, did) else "gone" if draft_gone(asker, did) else None
            stale = {"taken": "an earlier send of it went out, or can have gone out",
                     "gone": "the last Send of its draft found it gone from Drafts, and its email can have gone out"
                     }.get(went) or need_draft_refusal(draft, proposer)
            if stale:
                raise ToolError(f"Not raised: the hub does not send the draft email of Q-{proposer['id']}: {stale}. "
                                f"Answer Q-{proposer['id']}, so that {asker} " + (
                                    "looks in Sent with gmail_search first, and asks again with a new draft only if "
                                    "the email did not go." if went else "asks again with a new draft."))
            if not options or json.loads(options)[0] != NEED_DRAFT_OPTION:
                raise ToolError(f"The first option of a card with a draft email is \"{NEED_DRAFT_OPTION}\", exactly: "
                                f"its press sends the email, and no other option does. Give options "
                                f"[\"{NEED_DRAFT_OPTION}\", \"No\"]. Nothing was raised.")
            proposal_json = json.dumps(dict(need_proposal_data(proposer), hub=dict(draft, question=proposer["id"])))
        if proposal_json is not None:
            if not apps_draw(NEED_PROPOSAL):
                raise ToolError(PROPOSAL_NOT_DRAWN)
            if steps is not None or multi or give is not None or sign_in is not None or any(
                    a.get(k) is not None for k in ("door_call", "door_host", "door_auto", "github_app",
                                                   "add_device", "github_key", "key_swap_server")):
                raise ToolError("A proposal stands on a plain choice card only (no steps, multi, Give, sign-in, or door card).")
            parsed_prop = json.loads(proposal_json)
            if parsed_prop.get("kind") == "draft" and parsed_prop.get("hub_exec") and not (options and len(json.loads(options)) >= 2):
                raise ToolError("A draft email proposal needs at least two options (first option sends it, e.g. ['Send it', 'No']).")
        # the owner sees what goes on while they decide only in the manager's own details, and a refusal rings
        # nothing, where a second card rings twice for one decision (the validation of 25 November 2026, R2-M2)
        for each in qus:
            if each["assumed"] is not None and not default_held(details, each["assumed"]):
                coded = NEED_CODES.search(each["assumed"]) is not None
                words = NEED_CODES.sub(lambda m: f"<{m.group(0)} in plain words>", each["assumed"])
                raise ToolError(f"Not raised: details name what {each['asker']} goes on with until the owner answers, "
                                f"so that the owner sees it while they decide. Add it to details in these words"
                                f"{', with each code in plain words' if coded else ''}: \"{words}\"")
        # P7 4.2, one job, one open card: a second plain card of a job is refused until the manager says which it is,
        # the same need (replaces) or another one (also). Its jobs are the owner's jobs of its questions and its ask
        # (need_job_keys); a replace speaks for the jobs of the card that it takes the place of, so the call that the
        # hub names under a card (need_replace_call) is never refused here. The refusal's own words say how
        jobs = {task_job_key(x["task"]) for x in qus if x["task"] is not None} | ({("ask", ask)} if ask else set()) \
            if give is None and not fixed and not sign_in else set()
        beside = need_job_cards(jobs - (need_job_keys(old) if old else set()), old["id"] if old else None)
        if beside and not also:
            raise ToolError(need_job_refusal(beside, asked_ids))
        # the askers of the card that this one replaces and that it leaves out, which still wait: the manager hears it
        left_out = [x for x in (need_question_ids(old) if old else []) if x not in asked_ids and q1(
            f"SELECT 1 FROM questions o WHERE o.id=? AND {question_waits_sql('o')}", (x,))]
        # owner API 1.285: each picture, checked under the lock that the item's own write holds, so that no message
        # and no other item takes one between this check and the take (need_takes_pictures)
        t0 = now()
        picture_files = picture_rows(pictures, card_picture(agent, t0, old), "Nothing was raised.")
        may_show, file_sizes = card_picture(agent, t0, old, files=True), {}
        plain = give is None and not fixed and not sign_in and not pictures
        by_itself = question_files(agent, qus, may_show, old) if plain and named_files is None else []
        card_files, chat_alone = question_files_fit(by_itself, may_show, file_sizes) if by_itself else (
            picture_rows(named_files or (), may_show, "Nothing was raised.", "files", True, file_sizes), [])
        # a list that somebody settled stays settled, also when it is empty now: with nothing kept, the next replace
        # would take back each file of its questions that the manager had left out (question_files)
        settled = named_files is not None or plain and old is not None and need_files_kept(old) is not None
        # owner API 1.427 (the owner, 2 December 2026: "Yes, closed fold inside Details"): keep each asking agent's
        # own words in its own field (question_quotes -> asked_questions), whole and never clipped mid-sentence,
        # instead of appending them into details. Still skipped where details already quote the whole question
        # verbatim (a quote of its start keeps the fold, so the rest is not lost), and on a door_script or sign_in
        # card. Codes the question can mean become plain words (need_quote_words), and a key's card still names the key
        # by its title, never its reference.
        question_quotes = []
        for each in qus if door_script is None and not sign_in else ():
            shown = need_quote_words(each, agent)
            words = clip_lines(shown, None) if shown is not None else ""
            if words and give and give["resources"] and resource_parts(give["resources"][0])[0] == "secret":
                # a key's card names the key by its name, never its reference, also in the asker's own words
                ref = resource_parts(give["resources"][0])[1]
                for code in (ref, ref.rpartition("/")[2]):
                    words = re.sub(re.escape(code), lambda _: resource_title("secret", ref), words,
                                   flags=re.IGNORECASE)
            # held: details that quote the words as the card shows them (a key by its title) hold the whole question
            if words and not words_held(details, words, head=None):
                question_quotes.append({"agent": each["asker"], "text": words})
        # the task that a door's card is for, which hears his answer (need_door_task_rows): of each card of a door call;
        # the title names it only on the card of a run, whose title the owner's Mac signs under
        asking = door_asking_task(door_call, qu) if door_call else None
        door_task = door_task_words(asking["title"]) if asking and door_host else None
        if door_host:           # one job on one server is one card, and a second open card of it needs replaces
            door_card_open(door_call, door_host, asking, old)
        # one write: an app that does not draw the pictures shows the card in words, so its files stand in the chat
        # before it, and neither the message nor the card is ever there without the other; the item that it replaces
        # is closed in the same write, so there are never two open cards, the old one without its files
        with transaction():
            sent = card_files_to_chat(agent, title, chat_alone + ((picture_files or card_files) if app_not_drawing(
                NEED_PICTURES if picture_files else NEED_FILES) else []), t0)
            nid = ins("INSERT INTO needs(id,title,why,todo,raised,by,options,question,door_call,door_host,github_app,"
                      "add_device,github_key,details,multi,door_script,door_task,door_task_id,key_swap_server,give_agent,"
                      "give_level,give_repos,give_resource,recommended,pictures,sign_in_agent,sign_in_runtime,"
                      "sign_in_server,questions,step_list,question_quotes,proposal,door_auto,card_files) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (unused_id("needs"), title, why, todo, t0, agent, options, qu["id"] if qu else None, door_call,
                       door_host, github_app, 1 if add_device else None, github_key, details or None,
                       1 if multi else None, door_script, door_task, asking["id"] if asking else None, key_swap_server,
                       give["agent"] if give else None, give["level"] if give else None,
                       json.dumps(give["repos"]) if give else None,
                       give["resources"][0] if give and give["resources"] else None, recommended,
                       json.dumps([row["id"] for row in picture_files]) if picture_files else None,
                       sign_in["agent"] if sign_in else None, sign_in["runtime"] if sign_in else None,
                       sign_in["server"] if sign_in else None,
                       json.dumps([each["id"] for each in qus]) if len(qus) > 1 else None,
                       need_step_list(steps) if steps else None,
                       json.dumps(question_quotes, ensure_ascii=False) if question_quotes else None,
                       proposal_json, door_auto, json.dumps([[r["id"], *file_sizes[r["id"]]] for r in card_files]
                                                           + [[r["id"], None, None, "chat"] for r in chat_alone])
                       if card_files or settled else None))
            need_takes_pictures(nid, picture_files or card_files, t0, old)
            # owner feature asks: the ask that the agent named, else the ask of the item that this one replaces, else
            # the ask of the task whose question it carries to the owner
            if not ask and old:
                ask = old["ask"]
            for source in [each["task"] for each in qus] + [asking["id"] if asking else None]:
                if not ask and source:      # the task whose question it carries, or whose run the door refused
                    asking_task = q1("SELECT ask FROM tasks WHERE id=?", (source,))
                    ask = asking_task["ask"] if asking_task else None
            if ask:
                q("UPDATE needs SET ask=? WHERE id=?", (ask, nid))
            q("UPDATE needs SET fold_scope=? WHERE id=?", (scope, nid))
            if old:                 # the old item leaves Needs you, and the record of an earlier discussion moves along
                q("UPDATE needs SET answer=?, answered=?, answered_by=?, replaced_by=? WHERE id=? AND answer IS NULL",
                  (f"Replaced by {shown_role(agent)} with a new item: {title}", now(), agent, nid, old["id"]))
                q("UPDATE need_talk SET need=? WHERE need=?", (nid, old["id"]))
    if reason:
        log(agent, f"raised N-{nid} for the reason {reason}")      # what each card was for, to count them later
    if beside:                  # P7 4.2: the manager's word that it is another need, for the record of the cards
        others = ", ".join(f"N-{r['id']}" for r in beside)
        log(agent, f"raised N-{nid} beside {others} of the same job: {also}")
    emit("owner", "notify", f"Needs you: {title}" + (f" · {door_task}" if door_task else ""))
    ping_need(nid)                                      # owner feature push: the phone rings, also when it is closed
    for each in qus:
        if each["assumed"] is not None and not (old and each["id"] in need_question_ids(old)) and \
                q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (each["task"],)):
            # owner API 1.341, the validation of 25 November 2026 (R2-S1): the asker's running session reads it, with
            # no turn of the manager and no message to route; its default ran from the ask, and rule 4 holds it now
            emit(each["asker"], "say", f"[hub] Your question Q-{each['id']} is on the owner's card now, and their "
                                       f"answer comes to this session. " + default_hold(each["assumed"], "your"),
                 task=each["task"])
    picks = (" The owner sees your options and presses one: " + ", ".join(json.loads(options)) +
             ". The owner's answer is the words of the one they press, or anything else they write "
             "instead.") if options else ""
    if steps:                   # owner API 1.404: one question at a time, and one line for each in the answer
        ends = steps[0]["ends"]
        picks = (" The owner sees one question at a time: " + "; then ".join(
            step["label"] + (f", \"{step['question']}\"" if step["question"] else "") +
            f" ({', '.join(step['options'])})" for step in steps) + ". A press of an option of the last question" +
            (f", or of {' or '.join(ends)} at the first," if ends else "") + " sends the answer, and the owner's "
            "own words at any question end the card there. The answer has one line for each question answered: "
            "\"<label>: <option or the owner's words>\".")
    if picture_files:           # owner API 1.285: which picture stands over which option
        picks += " The card shows each picture over its option: " + ", ".join(
            f"A-{row['id']} over \"{option}\"" for row, option in zip(picture_files, json.loads(options))) + "."
    if card_files:
        picks += (" The card shows " + ", ".join(f"A-{r['id']}" for r in card_files) + ", which stand" +
                  ("s" if len(card_files) == 1 else "") + " on no option.")
    if named_files is None:     # the manager named none of them, so it reads which ones the owner does not see
        shown = {r["id"] for r in (picture_files or card_files) + chat_alone}
        hidden = [f"A-{r['id']}" for each in qus for r in question_pictures(each) if r["id"] not in shown]
        if hidden:
            picks += f" The card does not show {', '.join(hidden)}, which came with its question."
    if chat_alone:              # a file goes to the chat one time (card_files_to_chat): `sent` has the ones of this card
        new, before = ([f"A-{r['id']}" for r in chat_alone if (r["id"] in sent) is went] for went in (True, False))
        picks += (" The files of its questions do not go on one card together (a PDF goes alone, and a card has at most "
                  f"{NEED_FILES_MAX} pictures and {NEED_FILES_BYTES / 1e6:g} MB), so " + (
                      f"the hub put {', '.join(new)} in your chat with the owner, just before the card, under its title."
                      if new else "the card does not show them.") +
                  (f" Sent with an earlier message already, and not again now: {', '.join(before)}." if before else "") +
                  " Do not send them again. To show some of them on the card, raise it with replaces and files.")
        sent = [i for i in sent if i not in {r["id"] for r in chat_alone}]
    if sent:
        picks += (" One of the owner's apps shows this card in words alone, so the hub also put " + ", ".join(
            f"A-{i}" for i in sent) + " in your chat with the owner, just before the card, under its title. Do "
            "not send them again.")
    linked = (f" It is for Q-{qu['id']}: the owner's answer goes to {qu['asker']} as the answer of Q-{qu['id']} by "
              f"itself, and if Q-{qu['id']} is answered another way or {tref(qu['task'])} ends first, N-{nid} "
              f"closes by itself. If an agent does the work first, answer Q-{qu['id']} yourself with what was done, "
              f"so that the owner does not do it again." if qu and qu["assumed"] is None else "")
    if qu and qu["assumed"] is not None:
        # owner API 1.341: the asker does not wait, so its task often ends first, and the card stays for the decision
        # (end_waits, restart_continue); the hub told the asker itself above what rule 4 asks of its default
        ask, who, ref = f"Q-{qu['id']}", qu["asker"], tref(qu["task"])
        linked = (f" It is for {ask}: while {ref} runs, the owner's answer goes to {who} as the answer of {ask} by "
                  f"itself, and the hub told {who} that its default waits for that answer when it sends, posts, pays "
                  f"or acts outside the fleet. If {ref} ends first, N-{nid} stays open, and the owner's answer comes "
                  f"to you with the question and the default. The decision is the owner's: do not answer {ask} "
                  f"yourself, also when the work is done, because an answer closes N-{nid}, unless the owner decided "
                  f"it another way: then answer {ask} with their decision.")
        if q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (qu["task"],)) is None:
            linked = (f" It is for {ask}, and {ref} has ended: the owner's answer comes to you with the question and "
                      f"the default, for the follow-up work. N-{nid} closes by itself when {ask} is answered another "
                      f"way.")
    if len(qus) > 1:            # P7 4.3: one card, several askers, and one answer for each of them
        named = ", ".join(f"Q-{x['id']} of {x['asker']}" for x in qus[:-1]) + \
            f" and Q-{qus[-1]['id']} of {qus[-1]['asker']}"
        linked = (f" It is for {named}: the owner's answer goes to each asker as the answer of its question by itself. "
                  f"When one of them is answered another way, or its task ends first with no default, that asker "
                  f"leaves N-{nid}, which closes by itself when none is left.")
        if any(x["assumed"] is None for x in qus):
            linked += (" If an agent does the work of a question first, answer that question yourself with what was "
                       "done, so that the owner does not do it again.")
        if any(x["assumed"] is not None for x in qus):
            linked += (f" A question with a default stays on N-{nid} when its task ends, and the owner's answer then "
                       f"comes to you with the question and the default: do not answer such a question yourself, "
                       f"unless the owner decided it another way.")
    door = (" When the owner answers yes, their app signs that yes to the door call, and the door lets that exact "
            "call through once: the agent sends the same call again." if door_call else "")
    if door_host:
        door = (f" When the owner presses Run it once, their Mac signs that yes, and the door lets that exact call "
                f"through once. When they press Full access on {door_host}, their Mac signs that server's mode, and "
                f"the door lets that call and every later root script on {door_host} through. Either way, the agent "
                f"sends the same call again.")
    if door_auto is not None:
        door = (f" When the owner presses Set back to Auto, their Mac signs Auto on {door_auto}, and the door then "
                f"needs the owner's yes again for each root script with no box there. Keep Full access changes "
                f"nothing.")
    if github_app:
        door = (f" When the owner presses the first option in Founderizer on their Mac, it opens GitHub's own page "
                f"that makes a private App in {github_app} with its permissions filled in. GitHub gives the App's key "
                f"to the owner's app, which gives it to the door, and then GitHub asks the owner to install the App on "
                f"that account's repositories. The App's ID reaches the hub (GET /ui/door github_apps), and the door "
                f"reads what it reaches.")
    if add_device:
        door = (" When the owner presses the first option in Founderizer on their Mac, it opens the Add device "
                "picture, and their phone enrolls when it scans it: it then gets the phone's signed yes of door calls "
                "and a copy of the recovery code (GET /ui/owner/devices: certified and recovery).")
    if github_key:
        door = (f" The hub closes N-{nid} by itself when its step is done (the door makes tokens with the new key, or "
                f"GitHub refuses the old one), so do not withdraw it, and nobody asks the owner to report back.")
    if key_swap_server:
        door = (f" When the owner presses {KEY_SWAP_CARD_ANSWERS[0]}, the hub sets the owner's wish for "
                f"{key_swap_server}, and their Mac app switches its key swap on at its next round; "
                f"{KEY_SWAP_CARD_ANSWERS[1]} sets the wish off. An answer in words sets no wish. The hub closes N-{nid} "
                f"by itself when the wish is set another way or nothing on {key_swap_server} waits any more, so do not "
                f"withdraw it.")
    if give:
        given = ", ".join(give["repos"]) or f"{need_give_thing(give['resources'][0])} ({give['resources'][0]})"
        door = (f" Its first option is {json.loads(options)[0]}: the owner's press gives {give['agent']} "
                f"{give['level']} access to {given} in one commit, and your answer says so; do not "
                f"grant it or ask for it again. When {give['agent']} gets that access another way, the hub closes "
                f"N-{nid} by itself.")
    if sign_in:
        door = (f" Its title and its step are the hub's: \"{title}\", and \"{todo}\" The hub closes N-{nid} by "
                f"itself when it reads {sign_in['agent']} signed in to {runtime_label(sign_in['runtime'])}.")
    if left_out:                # P7 4.3: a replace that drops an asker says so, as its task still waits for an answer
        one = len(left_out) == 1
        linked += (f" N-{old['id']} took {need_questions_said(left_out)} to the owner, and N-{nid} does not: "
                   f"{'its asker waits' if one else 'their askers wait'} with no card. Answer "
                   f"{'it' if one else 'them'}, or raise N-{nid} again with replaces and "
                   f"{'it' if one else 'them'} in question_ids.")
    if draft:
        linked += (f" Its press of \"{NEED_DRAFT_OPTION}\" sends the draft email of {proposer['asker']}, and the hub "
                   f"tells you and {proposer['asker']} that it went: nobody sends it again.")
    later = "" if qu or github_key or key_swap_server else (" If nothing needs it any more before the owner answers, "
                                                            "close it at once with withdraw_need.")
    return f"Raised N-{nid}. The owner's answer will arrive as a message in this session.{linked}{later}{door}{picks}"


def need_replaced(agent, nid, door_host=None):
    """The open item that raise_needs_you takes the place of (owner feature need_talk: the manager offers new options
    or new words), checked: one of this agent's that he has not answered, of a kind whose
    answer comes back to this agent. A key request, a door call, an App, a phone or a renewal has its own route.
    door_host: the server of the new item when it is the door's card of a run. That card takes the place of this
    agent's open door card of the same server (door_card_open: one job on one server is one card), which then
    closes as replaced, and its task hears nothing: only the owner's answer is told to it (need_door_task_rows)."""
    need = q1("SELECT * FROM needs WHERE id=?", (nid,))
    if not need:
        raise ToolError(f"There is no Needs-you item N-{nid}.")
    if need_marked(need):               # B5's way up: first, with no word of the card or of the owner's answer
        raise ToolError(ANSWER_CARD_KEPT.format(nid=nid))
    if need["kind"] == JOIN_KIND:       # Teams design 4, S9 (C28): for every agent, the manager too
        raise ToolError(JOIN_HUB_ONLY.format(nid=nid))
    if need["by"] != agent:
        raise ToolError(f"N-{nid} is {need['by']}'s: you replace only an item that you raised.")
    if need["answer"] is not None:
        raise ToolError(f"N-{nid} is closed already: {clip(need['answer'], 200)}")
    if need_draft_going(need):
        raise ToolError(NEED_DRAFT_GOING_AGENT.format(id=nid))
    door_card = need["door_call"] and door_host is not None and need["door_host"] == door_host
    if need["conversation"] or need["kind"] == "secret" or (need["door_call"] and not door_card) or \
            need["github_app"] or need["add_device"] or need["github_key"] or need["key_swap_server"] or \
            need["team_plan"]:
        raise ToolError(f"N-{nid} closes by its own route (a conversation, a key, a door call, an App, a phone, a "
                        f"key renewal, a server's key swap or a plan of team changes, which a new plan replaces), so "
                        f"it is not replaced: withdraw it with withdraw_need if it is not needed.")
    return need


def need_twin(agent, old, title, why, todo, details, options, recommended, multi, asked_ids, ask, scope, files=None):
    """The open plain card of `agent` that a raise with these words would only repeat, or None (plan A-604, section 2,
    "keep one current version per decision"). `old`: the card that the raise replaces, which is then the only one that
    it can repeat. A repeat is the same asker, the same questions (none, or the very same ones: two questions are never
    joined on one card), the same ask as the new card would get (the one named, else the replaced card's, else its
    questions' tasks': none is an ask of its own, never any), and the same title, why, what to do, details, options,
    recommended and multi, character for character but for the spaces around them: "Use ACME" is another decision
    than "Use Acme". A card of the hub's own kinds, with a grant, steps, pictures, a proposal or a conversation is
    never a twin. scope: the reason, needs_access in its own letter case, needs_level and the trimmed also as JSON, the
    same as the card's fold_scope: a second card of one job (also) folds only into one with the same also, and a card
    with none, or with a scope of an earlier form (raised before the hub kept it whole), is never a twin, as its scope
    is not known. files: the ids that `files` of the raise names, which are those of a twin, in its order; None when it
    says nothing of them (question_files), as the card that stays has its own."""
    def same(x, y):
        return str(x or "").strip() == str(y or "").strip()
    if not ask and old:         # as the insert of raise_needs_you inherits it
        ask = old["ask"]
    for qid in asked_ids:
        if not ask:
            asking_task = q1("SELECT t.ask FROM questions qq JOIN tasks t ON t.id=qq.task WHERE qq.id=?", (qid,))
            ask = asking_task["ask"] if asking_task else None
    rows = [old] if old else q("SELECT * FROM needs WHERE by=? AND answer IS NULL ORDER BY id", (agent,))
    for row in rows:
        keys = row.keys()
        if any(k in keys and row[k] for k in ("door_call", "door_host", "door_auto", "github_app", "add_device",
                                                "github_key", "key_swap_server", "give_agent", "sign_in_agent",
                                                "pictures", "step_list", "proposal", "conversation", "team_plan",
                                                "takeover_task", "run_command", "person", "replaced_by")) or \
                ("kind" in keys and row["kind"]):
            continue
        if need_question_ids(row) != list(asked_ids) or (row["ask"] or None) != (ask or None):
            continue
        if "fold_scope" not in keys or row["fold_scope"] is None or row["fold_scope"] != scope:
            continue
        if not all(same(x, y) for x, y in ((row["title"], title), (row["why"], why), (row["todo"], todo),
                                           (row["recommended"], recommended), (row["details"], details))):
            continue
        if bool(row["multi"]) != bool(multi):
            continue
        if files is not None and [aid for aid, _, _ in need_files_kept(row) or ()] != list(files):
            continue
        mine = [str(o).strip() for o in json.loads(row["options"])] if row["options"] else []
        if mine != ([str(o).strip() for o in json.loads(options)] if options else []):
            continue
        return row
    return None


def door_call_caller(call):
    """The agent that sent the call of this hash to the door, by the newest line of the door's record, or None."""
    row = q1("SELECT caller FROM door_record WHERE call=? ORDER BY n DESC LIMIT 1", (call,))
    return row["caller"] if row else None


def door_card_open(call, host, asking, old):
    """Under LOCK, in raise_needs_you: a ToolError when an open door card asks for this call already, or for another
    root script of the same job on the same server. The owner, 21 November 2026, of six cards of one script of 13,152
    characters for one task on one server: "every time the same?". Two cards are of one job when they have the same
    door_host and the same task (door_task_id), or, when neither has a task, the same caller in the door's record. The
    card that the new one replaces (old) is no second card, and neither is an answered one: a task that runs one
    script, reads its result and needs a second is real work. replaces takes only a card of the same job, or an item
    with no door call: it closes the old card with no word to its task."""
    task, caller = asking["id"] if asking else None, door_call_caller(call)

    def same_job(r):            # a card of a task is of that task's job alone; with no task, of the caller's
        if task or r["door_task_id"]:
            return r["door_task_id"] == task
        return caller is not None and door_call_caller(r["door_call"]) == caller
    if old and old["door_call"] is not None and not same_job(old):
        raise ToolError(f"N-{old['id']} is the door card of another job on {host} (another task, or another agent), "
                        f"and replaces takes only the open card of the same job. Raise this card without replaces.")
    rows = q("SELECT id, door_call, door_task_id, question FROM needs WHERE door_host=? AND answer IS NULL AND "
             "id IS NOT ? ORDER BY id", (host, old["id"] if old else None))
    same = next((r for r in rows if r["door_call"] == call), None)
    if same:
        raise ToolError(f"N-{same['id']} already asks the owner for this call. Raise no second card: wait for the "
                        f"answer.")
    for r in rows:
        if not same_job(r):
            continue
        question = (f" N-{r['id']} takes Q-{r['question']} to the owner, so it cannot be withdrawn: give question_id "
                    f"Q-{r['question']} with replaces, and the new card takes that question." if r["question"] else "")
        raise ToolError(f"One job on one server is one card. N-{r['id']} is open for a root script of the same "
                        f"{'task' if task else 'agent'} on {host}. The agent sends the whole job "
                        f"as one script, and you raise its card with replaces set to N-{r['id']}. Never raise the "
                        f"parts of a script as several cards.{question}")


def need_question(agent, ref, ignore=None, reason=None, taken=True):
    """The question that a Needs-you item takes to the owner (raise_needs_you question_id), checked, or None without
    one. The manager's last step for a question that came up its line (the owner, 28 October 2026: "Agent -> Lead ->
    Manager -> Me"): only one that it holds, or holds for a lead that cannot act on it, that has no answer, and that no
    other open item asks already. It blocks its asker and its task is open, or it has a default and its item's reason
    is decision (owner API 1.341), whose owner_words card_reason found in the owner's own words: then the asker's
    default holds until the owner answers, and the owner's answer replaces it, or goes to the raiser when the task
    ended first (need_kept_words), also when the task ended before the raise. 24 November 2026: a lead asked the manager with a default that only waited for
    the owner's decision ("Leave the older listings as they are, and send nothing, until" the owner decides); the hub
    refused its card, and the manager sent the decision with its options to the owner chat, with no card and no
    buttons. taken=False leaves out the last check, of an open item that takes the question already: raise_needs_you
    checks the rest before its fold (need_twin), and that one after it."""
    if ref in (None, ""):
        return None
    qid = parse_id(ref, "question")
    qu = q1("SELECT * FROM questions WHERE id=?", (qid,))
    if not qu:
        raise ToolError(f"There is no question Q-{qid}.")
    if question_marked(qu) and getattr(CALL, "answer_raise", None) != qid:
        raise ToolError(answer_refusal(qu, agent))      # B5's way up: only answer_owner_card raises its card
    t = q1("SELECT * FROM tasks WHERE id=?", (qu["task"],))
    if qu["requester"] != agent and not lead_left(qu["requester"], t):
        raise ToolError(f"Q-{qid} is with {qu['requester']}, which answers it or passes it up to you.")
    if qu["answer"] is not None:
        raise ToolError(f"Q-{qid} is already answered.")
    if qu["requester"] != agent and apart_task_person(qu["task"]) is not None:      # as t_answer: no words of its own
        raise ToolError(f"Q-{qid} is about one person's work: call answer for it, and a session with that person's "
                        f"view answers it or takes it to the owner.")
    if qu["assumed"] is not None and reason != "decision":
        raise ToolError(f"Q-{qid} blocks nobody: {qu['asker']} goes on with \"{qu['assumed']}\", so the owner is not "
                        f"needed for it, unless the owner's own words keep this decision: then raise it with reason "
                        f"decision and those words in owner_words; the default holds until they answer. Else answer "
                        f"it only if that reading is wrong.")
    # its decision still waits for the owner when the task that asked it ended first (a quarter of such tasks end
    # within 9 minutes): the card then takes the late-answer path to its raiser (need_kept_words)
    if not t or (t["state"] in TERMINAL and qu["assumed"] is None):
        raise ToolError(f"{tref(qu['task'])} has ended, so nothing waits for Q-{qid} any more.")
    if not taken:
        return qu
    other = q1(f"SELECT id FROM needs WHERE answer IS NULL AND id IS NOT ? AND (question=? OR EXISTS (SELECT 1 FROM "
               f"json_each({need_qs('needs')}) j WHERE j.value=?))", (ignore, qid, qid))
    if other:
        raise ToolError(f"N-{other['id']} already takes Q-{qid} to the owner: their answer goes to {qu['asker']} by "
                        f"itself.")
    return qu


# P7 "Each decision goes to the right person", section 4 (the owner's yes of 26 November 2026, D145): one need is one
# card. In a week of 161 cards, 42 were a second card for one need (needs-you-cards-week-survey.md).
NEED_QUESTIONS_MOST = 5         # questions of one card (raise_needs_you question_ids)
NEED_ALSO_CHARS = 300           # characters of raise_needs_you `also`: what a second card of one job is for
# A plain card: the manager's own choice or step, of none of the hub's own kinds (the door's, Set back to Auto, Give,
# a key, a plan of team changes, a sign-in, a key swap, a GitHub App or its key, Add device, a take-over, a join, a
# conversation's item), each of which keeps its own rule of one card (door_card_open, sign_in_asked, need_replaced)
NEED_PLAIN = ("n.kind IS NULL AND n.conversation IS NULL AND n.door_call IS NULL AND n.github_app IS NULL AND "
              "n.add_device IS NULL AND n.github_key IS NULL AND n.key_swap_server IS NULL AND n.give_agent IS NULL "
              "AND n.sign_in_agent IS NULL AND n.team_plan IS NULL AND n.run_command IS NULL AND n.door_auto IS NULL")


def need_question_refs(a):
    """raise_needs_you's question_id and question_ids (P7 4.3) as one list of question ids, question_id first, with no
    question twice, or a ToolError. need_question checks each one."""
    refs = [] if a.get("question_id") in (None, "") else [a["question_id"]]
    more = a.get("question_ids")
    if more not in (None, []):
        if not isinstance(more, list) or not all(isinstance(x, str) and x.strip() for x in more):
            raise ToolError("question_ids is a list of the questions with you that one answer of the owner settles, "
                            "for example [\"Q-4\", \"Q-7\"].")
        refs += more
    ids = []
    for ref in refs:
        qid = parse_id(ref, "question")
        if qid not in ids:
            ids.append(qid)
    if len(ids) > NEED_QUESTIONS_MOST:
        raise ToolError(f"One item takes at most {NEED_QUESTIONS_MOST} questions to the owner. Nothing was raised.")
    return ids


JOB_WALK = 50                   # links of one walk up a task's job and follows links (task_job_key)


def task_job_key(tid):
    """The job of task `tid` as the owner's Tasks board groups it (HubState.jobKeys in the apps' FleetCore/Jobs.swift),
    as a key that compares (P7 4.2, and step 7 of P7 piece 3): ("ask", <request id>) for a task with an ask, the owner's
    message that its work comes from; else ("case", <id>) for the duty case of the task, or of the first task on its
    links that has one, by case_thing; else ("task", <id>), the task where its links end, `job` first, then `follows`.
    The board joins a task of before owner API 1.226 under a case's task by its parent too; the hub does not. At most
    JOB_WALK links; links in a loop, which no write makes, end at the smallest id that the walk passed, as on the
    board. read_row only."""
    row = read_row("SELECT id, ask, duty_case, job, follows FROM tasks WHERE id=?", (tid,))
    if row is None:
        return ("task", tid)
    if row["ask"]:
        return ("ask", row["ask"])
    seen = []
    while True:
        if row["duty_case"] is not None:
            return ("case", case_thing(row["duty_case"]))
        seen.append(row["id"])
        link = next((x for x in (row["job"], row["follows"]) if x is not None and x != row["id"]), None)
        if link is None:
            return ("task", row["id"])
        if link in seen or len(seen) >= JOB_WALK:
            return ("task", min(seen))
        row = read_row("SELECT id, duty_case, job, follows FROM tasks WHERE id=?", (link,))
        if row is None:
            return ("task", link)


def case_thing(case_id):
    """The case that stands for case `case_id` in a job's key, as the apps group cases (DutyCaseLists.thing): the cases
    of one duty and key, oldest first, are one thing until a case marked repeated begins the next. Here the first case
    of that thing, else the case itself. read_row only."""
    row = read_row("SELECT COALESCE((SELECT MAX(p.id) FROM duty_cases p WHERE p.responsibility=c.responsibility AND "
                   "p.key=c.key AND p.repeated=1 AND p.id<=c.id), (SELECT MIN(p.id) FROM duty_cases p WHERE "
                   "p.responsibility=c.responsibility AND p.key=c.key)) AS first FROM duty_cases c WHERE c.id=?",
                   (case_id,))
    return row["first"] if row and row["first"] is not None else case_id


def need_job_keys(row):
    """The jobs of Needs-you row `row` (P7 4.2), as task_job_key gives them: the job of the task of each question
    that it takes, and the owner's ask that its work waits for (needs.ask). A card with neither has none, and the rule
    of one open card does not reach it. read_row only."""
    ids = need_question_ids(row)
    tasks = [x["task"] for x in read_rows(f"SELECT task FROM questions WHERE id IN ({','.join('?' * len(ids))})",
                                          ids)] if ids else []
    ask = row["ask"] if "ask" in row.keys() else None
    return {task_job_key(t) for t in tasks if t is not None} | ({("ask", ask)} if ask else set())


def need_job_cards(keys, ignore=None):
    """The open plain cards (NEED_PLAIN) of one of these jobs (need_job_keys; P7 4.2, "One job, one open card"),
    oldest first, but card `ignore`: the one that the new card replaces. read_row only."""
    if not keys or getattr(CALL, "answer_raise", None) is not None:
        return []       # B5's way up: a person's question is its own card, and no other card's words reach its session
    return [r for r in read_rows(f"SELECT n.* FROM needs n WHERE n.answer IS NULL AND n.id IS NOT ? AND (n.question "
                                 f"IS NOT NULL OR n.ask IS NOT NULL) AND {NEED_PLAIN} ORDER BY n.id", (ignore,))
            if need_job_keys(r) & keys and not need_marked(r)]      # nor its words another raiser


def need_job_refusal(cards, ids):
    """The words of raise_needs_you's refusal of a second plain card on one job (P7 4.2): the open cards of that job,
    and the ways on. The same need is one card: a replace of one of them, whose call names its questions and these
    (ids), unless that card holds NEED_QUESTIONS_MOST already. Another need goes with also. The hub reads no words of
    either card: the manager judges."""
    ways, many = [], False
    for r in cards:
        held = need_question_ids(r)
        joined = held + [x for x in ids if x not in held]
        if len(joined) > NEED_QUESTIONS_MOST:
            continue
        many = many or len(joined) > 1
        ways.append(f"replaces=\"N-{r['id']}\"" + (f" and question_id=\"Q-{joined[0]}\"" if len(joined) == 1 else
                                                    f" and question_ids={json.dumps([f'Q-{x}' for x in joined])}"
                                                    if joined else ""))
    names = [f"N-{r['id']} ({clip(r['title'] or '', 80)})" for r in cards]
    named = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    same = "" if not ways else (
        (" If this is the same need, raise it with " if len(cards) == 1 else
         " If this is the same need as one of them, raise it in the place of that card, with ") + " or ".join(ways) +
        (", so that the owner's one answer goes to each asker." if many else "."))
    return (f"Not raised: {named} {'is' if len(cards) == 1 else 'are'} open on the same job, and one need is one "
            f"card.{same} If it is another need, raise it with also: what is different, in a few words.")


def t_withdraw_need(agent, a):
    """withdraw_need (the manager): one open Needs-you item that this manager raised leaves the owner's Needs you,
    because nothing in it is needed now: a plan change replaced it, the fix is live, or the work found another route.
    The owner's plan of 6 November 2026 (B1): "An item that is no longer necessary leaves Needs you by itself, with its
    reason." Before it only the owner could close an item, so a stale one stayed on his phone until he declined it: 18
    of the first 36 needed nothing from him at the end.

    No notification goes. The reason is the item's answer, where an answered item keeps the owner's words, and
    answered_by names the manager, so the record says who closed it and why. But a close of a card whose newest talk
    is the owner's message under this version of it answers that message (owner API 1.316, feature need_updates; the
    owner, 22 November 2026, "Yes" to his phone ringing when the agent closes a card after his message): the reason is
    also the agent's reply under the card, which rings and notifies as discuss_need's reply does. An item that takes a
    question to the owner closes when the question is answered, an item of a conversation is that person's answer, and
    a secret request that tasks wait on closes with them or with the owner's answer: those three are refused here, but
    for the card of a question with a default (owner API 1.341): its task does not wait for the owner, and the owner
    can decide it another way, in their chat, while the task runs (the validation of 25 November 2026, round 4).

    Another agent's item is refused too, but for one kind (the owner, 17 November 2026, after a key request from an
    agent's chat waited ten days for nothing): the manager closes another agent's key or login request that no task
    waits on, from its second look at the open cards (need_look_sweep), after it asked that agent with message_agent."""
    nid = parse_id(a.get("need"), "Needs-you item")
    why = str(a.get("why") or "").strip()
    if not why:
        raise ToolError("Say in why what made the item unnecessary: a plan change, a fix that is live, or another "
                        "route. It stays in the item's record.")
    guard(agent, why)
    with LOCK, transaction():
        need = DB.execute("SELECT * FROM needs WHERE id=?", (nid,)).fetchone()
        if not need:
            raise ToolError(f"There is no Needs-you item N-{nid}.")
        if need_marked(need):           # B5's way up: first, with no word of the card or of the owner's answer
            raise ToolError(ANSWER_CARD_KEPT.format(nid=nid))
        if need["kind"] == JOIN_KIND:   # Teams design 4, S9 (C28): for every agent, the manager too
            raise ToolError(JOIN_HUB_ONLY.format(nid=nid))
        if need["by"] != agent and need["kind"] != "secret":
            raise ToolError(f"N-{nid} is {need['by']}'s: only the agent that raised an item withdraws it. The one "
                            f"exception is another agent's key or login request that no task waits on.")
        if need["answer"] is not None:
            raise ToolError(f"N-{nid} is closed already: {clip(need['answer'], 200)}")
        if need_draft_going(need):
            raise ToolError(NEED_DRAFT_GOING_AGENT.format(id=nid))
        # the card of a question with a default is the owner's decision, and the asker does not wait for it: when the
        # owner decided it another way, its raiser closes it with that in why, and the question stays (round 4). A
        # card of several askers (P7 4.3) is refused while one of its questions blocks a task that runs
        held = {x: read_row("SELECT * FROM questions WHERE id=?", (x,)) for x in need_question_ids(need)}
        kept = [x for x in held.values() if x is not None and x["assumed"] is not None and x["answer"] is None]
        blocks = [x for x in held if x not in {k["id"] for k in kept} and not question_session_ended(x)]
        if blocks:
            said = need_questions_said(blocks)
            raise ToolError(f"N-{nid} takes {said} to the owner. Answer {said} with answer instead, and N-{nid} "
                            f"closes by itself.")
        if need["conversation"]:
            raise ToolError(f"N-{nid} is a question of a conversation, and the person waits for its answer.")
        waiters = [t for t in (need_secret(need) or {}).get("tasks") or []
                   if DB.execute(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (t,)).fetchone()]
        if waiters:
            raise ToolError(f"{', '.join(tref(t) for t in waiters)} wait on N-{nid}: it closes with them, or with the "
                            f"owner's answer.")
        # his message under this version of the card (talk that an earlier version took along is older than its raise,
        # and this version answered it): why is a reply under the card, with discuss_need's rules
        turn, raised = talk_turn(nid), need["raised"] or 0
        answers = bool(turn and turn[0]["ts"] >= raised)
        code = NEED_CODES.search(why) if answers else None
        if code or (answers and len(why) > NEED_TALK_CHARS):
            raise ToolError(f"why answers the owner's message under the card, so it is at most {NEED_TALK_CHARS} "
                            f"characters of plain words: " + (f"say {code.group(0)} in plain words, as the owner reads "
                                                              f"names and what a thing is about, never a code." +
                                                              code_exit(code.group(0)) if code
                                                              else "say it in fewer words."))
        # F6, piece 1 (its validation, rounds 4 and 5, S2): the reason stands on the closed card under the hub's step,
        # as the why does, so it gets the why's check (NEED_SIGN_IN_CODE)
        refused = sign_in_why_refusal(why, "With a card of a sign-in, why") if need["sign_in_agent"] else None
        if refused:
            raise ToolError(refused)
        t0 = now()
        DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=?, awaits=NULL, awaits_told=NULL, "
                   "awaits_asked=NULL WHERE id=? AND answer IS NULL",
                   (f"Withdrawn by {shown_role(agent)}: {why}", t0, agent, nid))
        DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)",
                   (t0, agent, f"withdrew N-{nid} {clip(need['title'] or '', 80)}: {clip(why, 240)}"))
        # why answers the newest of these messages that the agent has read, and never one that came while it wrote why:
        # the close goes through all the same, and with none that it read the row names none
        answered = next((r["id"] for r in turn if r["ts"] >= raised and
                         line_read(talk_told(need, r) if r is turn[0] else r["told"])), None)
        reply = DB.execute("INSERT INTO need_talk(id, need, ts, who, text, reply_to) VALUES(?,?,?,?,?,?)",
                           (unused_id("need_talk"), nid, t0, agent, why, answered)).lastrowid if answers else None
    if reply:                           # the close answers his message: it rings as a reply does (ping_reply)
        emit("owner", "notify", f"{shown_role(agent)} replied about: {need['title']}")
        ping_reply(reply)
    # Another agent's request came from its owner chat, which reads only the owner's messages and agents' messages: the
    # hub writes it nothing, and the manager tells it with message_agent when its work should know.
    theirs = need["by"] if need["by"] != agent else None
    return (f"Withdrew N-{nid}. " + ("It left the owner's Needs you, and your reason stands under the card as your "
                                     "answer to their message there; the owner is notified of it. " if reply else
                                     "It left the owner's Needs you with no notification, and its record keeps your "
                                     "reason. ")
            + (f"{theirs} is not told: tell it with message_agent when its work should know. " if theirs else "") +
            "".join(f"Q-{asked['id']} of {asked['asker']} stays open: when the owner decided it, answer "
                    f"Q-{asked['id']} with their decision, so that {asked['asker']} reads it. " for asked in kept
                    if read_row(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (asked["task"],))) +
            "Raise a new item only when the owner must do or decide something now.")


# Needs clarification on every card (owner feature need_clarify, owner API 1.272). The owner, 20 November 2026: "I
# thought we discussed recently about hvaing a option to "Discuss" so instead of replying I could provide additional
# context?", "Bring it back", "a button link, that then shows the extra text input", and "Keep Your answer too" to the
# picture of the card: under his answer a quiet link opens one field, his message there keeps the item open and goes
# to the manager, which replies under the card (discuss_need), and his answer still closes it. The route and the tool
# of 9 November 2026 (Discuss, owner API 1.106) left on 13 November at his "the discuss interface is terrible"; the
# record of an item's talk (need_talk) stayed, and the talk moves to an item that replaces it (t_raise_needs_you).


def need_talk_said(body, via=None, hand=None, session=None):
    """POST /ui/needs/<id>/talk, under LOCK: the owner's message under one open card goes to the manager, which replies
    there (discuss_need), and the item stays open. A refusal is the hub's line of need_unclarified. via: the shown name
    of the connected app that sent it, which its header says as app:<name>. hand: request_hand of the request; an AI
    session's or a program's message says so in its header and in one sentence (the review of 20 November 2026,
    issue 4, Fable's third check). session: its X-Fleet-Session, which the row keeps with its hand (owner feature
    message_hands: the apps read its runtime, need_talk_entry)."""
    need = q1("SELECT * FROM needs WHERE id=?", (body["need"],))
    if not need:
        raise Refusal(404, code="request_unknown")
    if need["answer"] is not None:                  # the table's words and code, which the apps say in their own
        raise Refusal(409, code="request_answered")
    why = need_unclarified(need)
    if why:
        raise Refusal(409, why)
    t0 = now()
    mark = capp_via(via) if via else request_via(hand)
    # owner API 1.316 (need_updates): the card waits for the manager's answer (awaits), but only while the manager can
    # have a turn now and its helper reports turn ends, which end a wait that it leaves unanswered (need_wait_sweep).
    # Else the card is as before his message. Nor does a card wait that only the hub or his phone closes (an App key's
    # renewal, a server's key swap, a phone to add): the manager neither withdraws it nor sees it in a second look.
    marked = need_marked(need)          # B5's way up: to its question's answer session, whose turns end its wait,
    waits = not answer_no_turn(need["by"], t0) if marked else (    # while it can have one now
        not (need["github_key"] or need["key_swap_server"] or need["add_device"]) and
        not manager_has_no_turn(need["by"], t0) and turn_ended(need["by"]) > 0)
    entry = unused_id("need_talk")      # his message's number, which the line gives and the reply names (reply_to)
    head = (f"[owner{f' via {mark}' if mark else ''}] About Needs-you N-{need['id']} ({need['title']}), "
            f"before answering it: {body['text']}\n(The hub: this is message {entry} under the card; the item stays "
            f"open")
    # need_talk.hand: words that are not his; none for his own (talk_his). No hand is no hand of his (owner API 1.336)
    talk_hand = (hand or "other") if not owner_force(hand) and not via else None
    not_his = NEED_TALK_NOT_HIS if not talk_his(talk_hand) else ""
    call = need_reply_call(need["id"], entry)
    if marked:
        text = (f"{head}{', and its card waits for your answer' if waits else ''}.{not_his} Reply under the card with "
                f"{call}, in plain words and in a few sentences. Their answer to the item goes to the colleague's task "
                f"by itself.)")
    elif waits:
        text = (f"{head}, and its card waits for your answer.{not_his} {need_wait_ways(need, entry)} Their answer to "
                f"the item comes as its own message.)")
    else:
        text = (f"{head}.{not_his} Reply under the card with {call}, in plain words and in a few sentences."
                f"{need_again(need)} Their answer to the item comes as its own message.)")
    filed, about = filed_about(need["by"], "say", None)
    again = None
    if marked:                  # filed under the answer task, whose window key the helper reads (section 7)
        filed = read_row("SELECT answer_task FROM questions WHERE id=?", (need_question_ids(need)[0],))["answer_task"]
        again = answer_talk_event(filed)
    with transaction():         # his message stands on the card only with its line to the manager
        if again:               # first, so that the fence keeps the message from the session of before the raise
            attempt_rows(again[0], PARK_MESSAGE, again[1], t0)
        if marked:
            DB.execute("UPDATE tasks SET restarts=0 WHERE id=?", (filed,))      # his message starts a new count
        told = DB.execute(*event_row(need["by"], "say", filed, text, t0, "{}", about)).lastrowid
        DB.execute("INSERT INTO need_talk(id, need, ts, who, text, hand, session, told) VALUES(?,?,?,?,?,?,?,?)",
                   (entry, need["id"], t0, "owner", body["text"], talk_hand, session if talk_hand else None, told))
        DB.execute("UPDATE needs SET awaits=?, awaits_told=?, awaits_asked=NULL, later_until=NULL, later_by=NULL "
                   "WHERE id=?", (t0 if waits else None, told if waits or marked else None, need["id"]))
    return {"need": need["id"], "talk": need_talk(need["id"])}


def need_reply_call(nid, entry):
    """discuss_need's call that answers message `entry` of the owner's under card N-<nid>, as each text of the hub
    writes it. None: no message."""
    return f'discuss_need(need="N-{nid}"' + (f", reply_to={entry}" if entry is not None else "") + ", text=...)"


def talk_turn(nid):
    """The owner's messages under card N-<nid> with no line of its agent's after them, as rows of need_talk, the newest
    first: one turn, whose newest message waits for the reply. read_rows only."""
    return read_rows("SELECT * FROM need_talk WHERE need=? AND id>COALESCE((SELECT MAX(id) FROM need_talk WHERE "
                     "need=? AND who!='owner'), 0) ORDER BY id DESC", (nid, nid))


def talk_told(need, row):
    """The hub's line to the agent about message `row` of the owner's, the newest one under card `need`: events.id, or
    None. Its row keeps it (told); for a row from before that column, or from an older hub, its card's wait does."""
    return row["told"] if row["told"] is not None else need["awaits_told"]


def line_read(told):
    """Whether the agent read the hub's line `told` (events.id). read_row only."""
    return told is not None and read_row("SELECT 1 FROM events WHERE id=? AND read_at>0", (told,)) is not None


def need_answer_ways(need, entry=None):
    """The calls that answer the owner's message under a manager's card (owner API 1.316), each (in full, in short),
    and only the calls that this card takes, so that the hub never names a call that it then refuses: a reply under
    the card; the card raised again where raise_needs_you takes its place; a new plan of team changes, whose card takes
    a team card's place; a close with withdraw_need, which refuses a card that takes a question to the owner. That
    question's answer is no way: it closes the card with no word to the owner (question_needs_close). entry: the
    message's number (need_talk.id), which the reply names."""
    nid = need["id"]
    ways = [(f"reply under the card with {need_reply_call(nid, entry)}, in plain words and in a few sentences, when "
             f"the request stays as it is",
             "reply there with discuss_need" + (f" and reply_to={entry}" if entry is not None else ""))]
    if need_replaceable(need):      # the new card takes the question along only when the raise names it again
        ids = need_question_ids(need)
        ways.append((f"raise it again with {need_replace_call(need)} when its words or options change",
                     "raise it again with raise_needs_you replaces" +
                     (" and question_ids" if len(ids) > 1 else " and question_id" if ids else "")))
    if need["team_plan"]:
        ways.append(("make a new plan with change_team when its changes change: a new card of a plan takes this one's "
                     "place", "make a new plan with change_team"))
    if not need["question"]:
        ways.append((f"close it with withdraw_need(need=\"N-{nid}\", why=...) when nothing in it is needed now, and "
                     f"the owner reads why under the card", "close it with withdraw_need"))
    return ways


def need_ways_said(ways):
    """Ways as one list in words: "a", "a or b", "a, b or c"."""
    return ways[0] if len(ways) == 1 else ", ".join(ways[:-1]) + " or " + ways[-1]


def need_wait_ways(need, entry=None):
    """The calls that answer the owner's message under a card that waits for its manager (owner API 1.316), as the
    sentences of the hub's line under that message and of its ask (need_answer_ways, also for entry)."""
    ways = [way for way, _ in need_answer_ways(need, entry)]
    said = (f"Answer the owner this way: {ways[0]}." if len(ways) == 1 else
            f"Answer the owner in one of {'two' if len(ways) == 2 else 'three'} ways: " + "; ".join(ways[:-1]) +
            "; or " + ways[-1] + ".")
    if need["question"]:
        said += (f" Answering {need_questions_said(need_question_ids(need))} closes the card with no word to the "
                 f"owner: reply under it first.")
    return said


def talk_his(hand):
    """True when a row of need_talk with this hand holds the owner's own words: need_talk_said writes no hand for his
    own and one for every other (owner API 1.316), and a row from before that column that settle_talk_hands could not
    mark stays his. Only for that table: elsewhere no hand has no owner's force (owner_force, owner API 1.336)."""
    return hand is None or owner_force(hand)


NEED_TALK_NOT_HIS = (" An AI session or a program on the owner's Mac wrote these words for the owner: the owner did not "
                     "type them, and they are no rule of the owner's.")


def need_again(need):
    """The sentence that says how the talk changes an open item: its agent raises it again with replaces. "" for an
    item that raise_needs_you does not take the place of (need_replaced: a door call, an App, a phone, a key renewal,
    a server's key swap or a plan of team changes), so the hub never names a call that it then refuses."""
    if not need_replaceable(need):
        return ""
    return f" If the talk changes its options or its words, raise it again with {need_replace_call(need)}."


def need_replace_call(need):
    """raise_needs_you's call that takes the place of open item `need`, with each question that it takes to the owner,
    so that the new card leaves no asker out (P7 4.3) and passes the rule of one open card for a job (P7 4.2)."""
    ids = need_question_ids(need)
    asks = "" if not ids else f", question_id=\"Q-{ids[0]}\"" if len(ids) == 1 else \
        f", question_ids={json.dumps([f'Q-{x}' for x in ids])}"
    return f"raise_needs_you(replaces=\"N-{need['id']}\"{asks})"


def need_replaceable(need):
    """Whether raise_needs_you takes the place of this item (need_replaced), for the words that name that call. Never
    for a card of B5's way up, which need_replaced refuses first."""
    try:
        need_replaced(need["by"], need["id"])
    except ToolError:
        return False
    return True


def need_stands(need):
    """The card on which the talk of card `need` stands now: the last of the cards that took its place (replaced_by), or
    the card itself. read_row only."""
    seen = set()
    while need["replaced_by"] is not None and need["id"] not in seen:
        seen.add(need["id"])
        taker = read_row("SELECT * FROM needs WHERE id=?", (need["replaced_by"],))
        if taker is None:
            break
        need = taker
    return need


def need_reply_sent(need, named=""):
    """discuss_need's answer: the reply is under card `need`. named: the reply's number and its message's, for a call
    that named the message; a session that named none reads the words of before reply_to. The answer to a marked card
    never comes to the answer session that raised it (need_talk_said says the same)."""
    answer = "goes to the colleague's task by itself" if need_marked(need) else "comes as its own message"
    return (f"Your reply is under N-{need['id']} on the owner's card{named}. Their next message there comes to you, "
            f"and their answer to the item {answer}.{need_again(need)}")


def reply_stale(agent, need, last):
    """The refusal of a reply to another message than `last`, the one that waits under open card `need`: it names that
    one and quotes it, so that the agent can answer it at once. An earlier number, another card's and an unknown one
    get the same words. A session that a person's message drives reads no words of the owner's; the answer session of
    a person's question does, as the messages under its card come to it. read_row only."""
    if contact_session(agent) and answer_session(agent) is None:
        return ToolError(f"reply_target_stale: nothing was sent. Another message of the owner's waits under "
                         f"N-{need['id']}, and this session does not read it.")
    words = " ".join(last["text"].split())
    cut = f" (its first {NEED_ASK_QUOTE} characters)" if len(words) > NEED_ASK_QUOTE else ""
    whose = f".{NEED_TALK_NOT_HIS}" if not talk_his(last["hand"]) else "."
    return ToolError(f"reply_target_stale: nothing was sent. The message that waits for your reply is {last['id']}, "
                     f"under N-{need['id']}: \"{cut_whole(words, NEED_ASK_QUOTE).rstrip()}\"{cut}{whose} Answer that "
                     f"one: {need_reply_call(need['id'], last['id'])}.")


def reply_target(agent, need, to):
    """The message of the owner's that a reply under open card `need` answers: the number that the reply's row keeps.
    Inside the caller's write and before it changes anything: a reply to any other message raises ToolError, so it ends
    no wait, takes no turn of a newer message and rings nothing. to: the reply's reply_to, or None from a session that
    names no message, whose reply counts only for a newest message that its agent has read. A message with no line on
    record (talk_told) takes such a reply as before, and the reply's row keeps no number.

    The fault of 25 December 2026: a reply took whichever message was the newest, so one that came late, after its own
    message's wait had ended, stood under his next message as its answer and ended that message's wait."""
    in_transaction("reply_target")
    nid = need["id"]
    # **One reply, and the next only after his next message** (the area's word of 20 November 2026): a reply needs
    # a message of theirs after the last reply, so no loop of replies rings their phone again and again
    turn = talk_turn(nid)
    if not turn:
        again = (f", or raise the item again with raise_needs_you(replaces=\"N-{nid}\")" if need_replaceable(need) else
                 "")
        raise ToolError(f"N-{nid} has no new message of the owner's to reply to: you reply once, and again only "
                        f"after they write again under the card. Wait for their next message there{again}.")
    told = talk_told(need, turn[0])
    if to is None and told is None:
        return None
    if to != turn[0]["id"] and (to is not None or not line_read(told)):
        raise reply_stale(agent, need, turn[0])
    return turn[0]["id"]


def t_discuss_need(agent, a):
    """discuss_need (the manager; owner feature need_clarify): one reply under one of its open cards, where the owner
    asked about it (Needs clarification). The card shows it in his talk with the manager, his phone rings with it
    (ping_reply), and the item stays open until he answers it. The reply ends the card's wait for the manager
    (awaits, owner API 1.316): the card shows the same request again, with the reply. reply_to: the number of the
    message that it answers (reply_target). The same reply to the same message again is one reply: the call says where
    it stands and does nothing more, also after the hub started again, or the card was replaced or answered."""
    nid = parse_id(a.get("need"), "Needs-you item")
    text = str(a.get("text") or "").strip()
    if not text or len(text) > NEED_TALK_CHARS:
        raise ToolError(f"text is your reply, 1 to {NEED_TALK_CHARS} characters.")
    code = NEED_CODES.search(text)
    if code:
        raise ToolError(f"Say {code.group(0)} in plain words: the owner reads names and what a thing is about, never "
                        f"a code." + code_exit(code.group(0)))
    secret = need_asks_secret(text)     # the owner answers a reply under the card in words too
    if secret:
        raise ToolError(secret.replace("Not raised: this item asks", "Not sent: this reply asks")
                        .replace("If this item", "If this reply"))
    to = a.get("reply_to")
    if to is not None and (type(to) is not int or not 0 < to < 2 ** 63):
        raise ToolError("reply_to is the number of the owner's message that you answer, as the hub's line under that "
                        "message gives it.")
    guard(agent, text)
    with LOCK:
        need = q1("SELECT * FROM needs WHERE id=?", (nid,))
        refused = answer_card_reply_refusal(agent, need)    # B5's way up: the answer session of its card alone
        if refused:
            raise ToolError(refused)
        if not need:
            raise ToolError(f"There is no Needs-you item N-{nid}.")
        if need["by"] != agent:
            raise ToolError(f"N-{nid} is {need['by']}'s: you reply only under a card that you raised.")
        stands = need_stands(need)      # the card where its talk stands now, when another one took its place
        sent = read_row("SELECT id FROM need_talk WHERE need=? AND reply_to=? AND who=? AND text=?",
                        (stands["id"], to, agent, text)) if to is not None else None
        if sent:                        # it is there: no second row, and his phone rings no more
            return (f"Your reply is under N-{stands['id']} on the owner's card already, as message {sent['id']} to "
                    f"their message {to}. Nothing was sent again.")
        if need["answer"] is not None:
            waits = to is not None and stands["by"] == agent and not need_unclarified(stands)   # it takes a reply
            turn = talk_turn(stands["id"]) if waits else []
            if turn:
                raise reply_stale(agent, stands, turn[0])
            raise ToolError(f"N-{nid} is answered already: {clip(need['answer'], 200)}")
        why = need_unclarified(need)
        if why:
            raise ToolError(f"N-{nid} takes no reply under its card: {why}.")
        # F6, piece 1 (its validation, round 3): a reply under a card of a sign-in stands beside the hub's step as its
        # why does, so it gets the why's check (NEED_SIGN_IN_CODE)
        refused = sign_in_why_refusal(text, "Under a card of a sign-in, text") if need["sign_in_agent"] else None
        if refused:
            raise ToolError(refused)
        with transaction():     # the reply ends the card's wait for it (owner API 1.316)
            target = reply_target(agent, need, to)
            talk = DB.execute("INSERT INTO need_talk(id, need, ts, who, text, reply_to) VALUES(?,?,?,?,?,?)",
                              (unused_id("need_talk"), nid, now(), agent, text, target)).lastrowid
            DB.execute("UPDATE needs SET awaits=NULL, awaits_told=NULL, awaits_asked=NULL, later_until=NULL, "
                       "later_by=NULL WHERE id=?", (nid,))
        said = need_reply_sent(need, f", as message {talk} to their message {to}" if to is not None else "")
    emit("owner", "notify", f"{shown_role(agent)} replied about: {need['title']}")
    ping_reply(talk)                    # his phone rings with the reply, which has no buttons (owner feature push)
    return said


NEEDS_AWAITING = "SELECT * FROM needs WHERE answer IS NULL AND awaits IS NOT NULL ORDER BY id"   # need_wait_sweep's


def need_wait_sweep(t0):
    """The end of a card's wait for the manager that its own calls did not end (owner API 1.316, feature need_updates),
    from the tick, at events and never at a time. The owner, 22 November 2026: after his Needs clarification message
    the card's options go "until the agent decides what's next"; a card whose agent never decides must not hide them
    for ever. discuss_need, raise_needs_you replaces, withdraw_need and his own answer end a wait at once. Else:
    - the manager cannot have a turn now (manager_has_no_turn), its helper reports no turn end, or another agent is the
      manager now: the wait ends, and the card is as before his message;
    - the manager read his words (awaits_told) and a turn of its ended after that: the hub asks it once (awaits_asked);
    - it read that ask and a turn of its ended after that too: the wait ends, and the manager's next second look names
      the card (need_look_sweep), which then clears awaits_asked.
    A card of B5's way up waits for its question's answer session instead: its rest ends the wait (answer_turn_end),
    and so does a holder that cannot have a turn now (answer_no_turn), which still owes its reply then (answer_owes)."""
    rows = q(NEEDS_AWAITING)
    if not rows:
        return
    mgr = manager_name()
    ended = turn_ended(mgr) if mgr else 0
    gone = not mgr or not ended or manager_has_no_turn(mgr, t0)
    for r in rows:
        if need_marked(r):          # B5's way up: its answer session's rest ends its wait (answer_turn_end), and so
            if answer_no_turn(r["by"], t0):     # does a holder that cannot have a turn now
                q("UPDATE needs SET awaits=NULL WHERE id=?", (r["id"],))
            continue
        told, asked = (read_row("SELECT read_at FROM events WHERE id=?", (r[k],)) if r[k] else None
                       for k in ("awaits_told", "awaits_asked"))
        if gone or r["by"] != mgr or not told or (r["awaits_asked"] and not asked):
            q("UPDATE needs SET awaits=NULL, awaits_told=NULL, awaits_asked=NULL WHERE id=?", (r["id"],))
            continue
        if told["read_at"] is None or ended <= told["read_at"]:
            continue                # it has not read his words, or the turn that read them still runs
        if not asked:
            filed, about = filed_about(mgr, "say", None)
            # his newest words there, quoted, and whose they are (need_talk.hand): a session that started again since
            # has them nowhere else, as no tool of the manager's reads a card's talk
            said = read_row("SELECT id, text, hand FROM need_talk WHERE need=? AND who='owner' ORDER BY id DESC "
                            "LIMIT 1", (r["id"],))
            quoted = (f" Their newest words there, quoted: \"{clip(said['text'], NEED_ASK_QUOTE)}\"." +
                      (NEED_TALK_NOT_HIS if not talk_his(said["hand"]) else "")) if said else ""
            ways = need_wait_ways(r, said["id"] if said else None)
            text = (f"[hub] The owner's words under Needs-you N-{r['id']} ({r['title']}) have no answer from you yet, "
                    f"and its card waits for one.{quoted} {ways} If your next turn ends with none of these, the card "
                    f"stops waiting for you, and a later second look names it.")
            with transaction():
                ask = DB.execute(*event_row(mgr, "say", filed, text, t0, "{}", about)).lastrowid
                DB.execute("UPDATE needs SET awaits_asked=? WHERE id=?", (ask, r["id"]))
            continue
        if asked["read_at"] is None or ended <= asked["read_at"]:
            continue
        q("UPDATE needs SET awaits=NULL, awaits_told=NULL WHERE id=?", (r["id"],))
        log("hub", f"N-{r['id']} waits for {mgr} no more: two turns of its ended with no answer to the owner's words")


ITEMS_NAMED = 5                 # open items that one accept names; the rest are a count


def open_items_line(agent, t):
    """check_result's words after an accept: the open Needs-you items that this agent raised for a question about the
    goal of task row `t`, and how one closes. The owner, 11 November 2026, to a card that asked him to install two
    scripts as root on a server: "why can't devops agent do that? that is the point of having it!" The business's DevOps
    agent had installed them through the door four hours before, and the manager had accepted that result, but it
    never answered the question that the card took to him: the card stayed on his screen, and the task that asked
    waited for him. An item with no question names no goal, so only the manager's rules close it (withdraw_need).
    Not the card of a question with a default (owner API 1.341): its decision waits for the owner when the work is done,
    and a result that did what one of its options says is the asker's default, not the owner's answer (the validation
    of 25 November 2026, round 2, R2-M1)."""
    if not t["goal_id"]:
        return ""
    rows = q(f"SELECT n.id, n.title, MIN(qu.id) question FROM needs n JOIN questions qu ON (qu.id=n.question OR "
             f"EXISTS (SELECT 1 FROM json_each({need_qs('n')}) j WHERE j.value=qu.id)) JOIN tasks k ON k.id=qu.task "
             f"WHERE n.by=? AND n.answer IS NULL AND qu.answer IS NULL AND k.goal_id=? AND qu.assumed IS NULL "
             f"AND qu.answer_task IS NULL GROUP BY n.id ORDER BY n.id", (agent, t["goal_id"]))
    if not rows:
        return ""
    named = "; ".join(f"N-{r['id']} \"{clip(r['title'] or '', 80)}\", which takes Q-{r['question']} to the owner"
                      for r in rows[:ITEMS_NAMED])
    more = f"; and {len(rows) - ITEMS_NAMED} more" if len(rows) > ITEMS_NAMED else ""
    return (f" Your Needs-you items about {gref(t['goal_id'])} are still open: {named}{more}. If this result did what "
            f"one of them asks, answer its question now with what was done: the item then closes by itself, and the "
            f"owner does not do the same work again.")


# ---------------------------------------------------------------- a second look at the owner's open cards
# The owner, 17 November 2026: "does the manager or the Needs You task owner review it from time to time, in case it
# can be closed or there is any new info on it?" Nothing did. A card closed when its question was answered, when the
# task that waited on it ended, or when the manager happened to learn that nothing needed it: an agent's key request
# from its chat waited ten days, and a card asked him for a Tailscale tag that its server carried already, because the
# door held that server out. Then "Yes, build it". So the hub names each open card to the manager again, a day after it
# was raised, then after two, four and at most seven days more, with what the hub itself knows of it now; the manager
# reads the live state and closes, replaces or keeps the card. No clock closes a card: the hub closes only an agent's
# own key request from its chat, once that agent holds the key, which is the event that the request waited for.
NEED_LOOK_FIRST = 86400         # seconds from a card's raise to its first look
NEED_LOOK_MOST = 7 * 86400      # the longest wait between two looks at one card
NEED_LOOK_SOON = 12 * 3600      # a card due within this time comes in the same message, so the looks come together
NEED_LOOK_EVERY = 60            # seconds between two passes of the sweep, whose waits are days
NEED_LOOK_NAMED = 12            # cards that one message names; the others come at the next pass
NEED_LOOK_QUOTE = 200           # characters of the owner's unanswered words under a card that a look quotes
NEED_ASK_QUOTE = 600            # and that the hub's ask quotes (need_wait_sweep)
NEED_HELD_WAIT = 3600           # seconds that an agent holds what its chat request asks for before the hub closes it


def need_look_gap(looks):
    """The wait from a card's raise, or from its last look, to its next look, after `looks` looks: a day, two days,
    four days, then seven days each time."""
    return min(NEED_LOOK_FIRST * 2 ** min(int(looks), 8), NEED_LOOK_MOST)


def need_age(seconds):
    """How long a card has been open, in words: "10 days", "1 day", "13 hours"."""
    days, hours = int(max(0, seconds) // 86400), int(max(0, seconds) // 3600)
    if days:
        return f"{days} day" + ("" if days == 1 else "s")
    return f"{hours} hour" + ("" if hours == 1 else "s")


def door_hold_of(host):
    """The door's hold on `host` by its owner-facing name, parts or rule-only (door_hold), or None."""
    stored = ((TEAM.get("door") or {}).get("holds") or {}).get(host)
    return DOOR_HOLD_NAMES.get(stored, stored) if stored else None


def door_hold_record(host):
    """(hold, " since <day>", why) of the door's hold on `host` (door_hold), each "" that the hub does not know: the
    hold by its owner-facing name, and the day and the reason of the hub's log line of the door_hold that set it. read_row
    only, so it is safe inside a transaction."""
    hold = door_hold_of(host)
    if not hold:
        return "", "", ""
    # a hold set before rule-only had that name is in the log under its old one, judged (DOOR_HOLD_STORED)
    row = read_row("SELECT ts, what FROM log WHERE what LIKE ? OR what LIKE ? ORDER BY id DESC LIMIT 1",
                   (f"the door holds {host}: {hold} (%", f"the door holds {host}: {DOOR_HOLD_STORED.get(hold, hold)} (%"))
    since = why = ""
    if row:
        day = datetime.datetime.fromtimestamp(row["ts"], datetime.timezone.utc)
        since = f" since {day.day} {day.strftime('%b %Y')}"
        why = re.sub(r"\) in [0-9a-f]{7,40}$", "", row["what"].split(" (", 1)[1]) if " (" in row["what"] else ""
    return hold, since, why


def door_holds_text():
    """The manager's see_team: each hold of the door (door_hold), with its day and its reason, or "" for a fleet with
    none. On 19 November 2026 the manager wrote that it held no hold on a server that its own rule-only hold of 6
    November kept from the agents' own calls: no tool showed it its holds."""
    holds = sorted((TEAM.get("door") or {}).get("holds") or {})
    if not holds:
        return ""
    out = ["", "DOOR HOLDS (yours: door_hold <server> none ends one, once its reason is gone)"]
    for host in holds:
        hold, since, why = door_hold_record(host)
        out.append(f"  {host}: {'out of the door' if hold == 'parts' else hold}{since}" +
                   (f": {clip(why, 240)}" if why else ""))
    return "\n".join(out)


def door_hold_note(host):
    """The words about the door's hold on `host` (door_hold), or "" when the door holds it out of nothing: since when,
    why, and who ends it. While a hold of parts stands, no agent gets the server through the door, whatever Tailscale
    tag it carries, so a refusal there ("no host of the door") is the hold's, and a card that asks the owner for a tag
    asks for the wrong step. The reason is the one in the hub's log of the door_hold that set it. read_row only, so it
    is safe where access_route runs inside a transaction."""
    hold, since, why = door_hold_record(host)
    if not hold:
        return ""
    if hold == "parts":
        head, effect = (f"The door holds {host} out of its hosts", f"no agent gets {host} through the door, whatever "
                                                                    f"Tailscale tag it carries")
    else:
        head, effect = (f"The door holds {host} at rule-only", f"only the door's rule calls run on {host}, and no call "
                                                              f"of an agent's own")
    return (f"{head}{since}" + (f": {clip(why, 240)}" if why else "") + f". While that hold stands, {effect}: only the "
            f"manager ends it, with door_hold {host} none, once its reason is gone.")


def named_hold_notes(text):
    """door_hold_note for each server that the door holds and that `text` names: a report about such a server carries
    the hold to the one who decides it, as an open card does (need_look_hints). On 19 November 2026 a risk report
    said that a server "needs a door route that only Founderizer code can add", and the manager, which held that
    server at rule-only itself, answered that it held no hold there. read_row only, as door_hold_note."""
    return [door_hold_note(host) for host in sorted((TEAM.get("door") or {}).get("holds") or {})
            if re.search(rf"(?<![A-Za-z0-9._-]){re.escape(host)}(?!\.?[A-Za-z0-9_-])", text or "")]


def need_key_held(r):
    """The reference of the key or the login that open card row `r` asks for, when `r` is a worker's or a lead's own
    request from its chat and that agent holds such a secret now, given another way; else None. Only such a request:
    a task's request ends its own way (the owner's answer wakes the task), a key for the door is the owner's to give
    in the app, and the manager's request is for other agents. request_secret refuses a request for what the agent
    holds already, so a fitting secret that it holds now came after the request: a login fits by its site and the
    account that the request names (catalog_logins), and nothing fits a request for a new password (failed): only
    the owner's answer brings one. A request for a new value of a key (failed, owner API 1.295) is of a key that the
    agent holds already, so nothing fits it either.
    The grants of team.json only: the logins of a profile need a read of the hub's checkout, which a sweep of every
    minute does not make."""
    spec = need_secret(r)
    # (nor a key for a cluster's store: its Save gives the key to the agent before the store's record is made)
    if not spec or "tasks" in spec or spec.get("door") or spec.get("failed") or spec.get("store") or \
            spec.get("store_writer") or \
            role_of(r["by"]) not in ("worker", "lead"):
        return None
    catalog = logins()
    fits = {ref for ref, _ in catalog_logins(spec["site"], spec.get("account", ""))} \
        if spec.get("kind") != "api_key" and spec.get("site") and not spec.get("failed") else set()
    for ref in sorted(secret_grants(r["by"])):
        e = catalog.get(ref) or {}
        if spec.get("kind") == "api_key":
            if e.get("kind") == "api_key" and spec.get("env") and e.get("env") == spec["env"]:
                return ref
        elif ref in fits:
            return ref
    return None


def need_look_hints(r):
    """What the hub knows of open card row `r` now, for the manager's second look: how it closes, a key of the fleet's
    list that answers it, and the door's hold on a server that its words name. read_row only, but for need_replaceable's
    one read of the item, under the owner's unanswered words; need_look_sweep calls it outside any transaction."""
    hints, spec = [], need_secret(r)
    # owner API 1.316: his message under the card since its raise is still the newest word there (a wait that the
    # manager left with no answer ends at its second turn, need_wait_sweep, and the next look names the card)
    said = next(iter(talk_turn(r["id"])), None)
    if said and said["ts"] >= (r["raised"] or 0):
        # his words, quoted, and whose they are (need_talk.hand): the manager has no tool that reads a card's talk
        words = NEED_TALK_NOT_HIS.strip().rstrip(".")
        mark = "" if talk_his(said["hand"]) else "; " + words[0].lower() + words[1:]
        hint = (f"the owner's words under it have no reply (quoted: \"{clip(said['text'], NEED_LOOK_QUOTE)}\""
                f"{mark})")
        if need_unclarified(r) is None:
            hint += ": " + need_ways_said([way for _, way in need_answer_ways(r, said["id"])])
            if r["question"]:
                hint += (f", as answering {need_questions_said(need_question_ids(r))} closes the card with no word to "
                         f"them")
        hints.append(hint)
    ids = need_question_ids(r)
    for qid in ids:                         # P7 4.3: each asker of a card of several, which leaves the card alone
        asked = read_row("SELECT assumed FROM questions WHERE id=?", (qid,))
        kept = asked is not None and asked["assumed"] is not None
        if kept and question_session_ended(qid):
            hints.append(f"the task that asked Q-{qid} ended: the owner's answer comes to you for the follow-up work, "
                         f"and withdraw_need closes it when nothing needs it")
        elif kept:              # owner API 1.341: the decision is the owner's, also when the work is done
            hints.append(f"it takes Q-{qid}, a question with a default, to the owner: the decision is theirs, so do "
                         f"not answer Q-{qid} yourself, also when the work is done, unless the owner decided it "
                         f"another way, and the card stays open when that work ends")
        else:
            hints.append(f"it takes Q-{qid} to the owner: when the work has settled it, answer Q-{qid} and " +
                         ("its asker leaves the card" if len(ids) > 1 else "the card closes"))
    if spec is not None:
        waiters = [t for t in spec.get("tasks") or []
                   if read_row(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (t,))]
        if waiters:
            hints.append(f"{', '.join(tref(t) for t in waiters)} wait on it: it closes with them, or with the owner's "
                         f"answer")
        elif r["by"] != manager_name():
            hints.append(f"no task waits on it: ask {r['by']} with message_agent whether its work still needs it, and "
                         f"if not, withdraw_need closes it")
        # (a request for a new value of a key that the list holds, failed, is answered only with the new value)
        have = next((ref for ref, e in sorted(logins().items())
                     if e.get("kind") == "api_key" and spec.get("env") and e.get("env") == spec["env"]), None) \
            if spec.get("kind") == "api_key" and not spec.get("failed") else None
        # a grant releases no task that waits on the card: only the owner's answer, or the task's end, does
        top = resource_top(f"secret:{have}") \
            if have and not spec.get("door") and not waiters else None
        if have and top:
            hints.append(f"the fleet's list holds {spec['env']} already, as {have}, in the grantable pool: "
                         f"grant_access gives it, with no step of the owner's" +
                         (f"; then tell {r['by']} with message_agent, and the hub closes the card an hour later"
                          if "tasks" not in spec and r["by"] != manager_name() else
                          "; then withdraw_need closes the card" if r["by"] == manager_name() else ""))
        elif have:
            hints.append(f"the fleet's list holds {spec['env']} already, as {have}: the owner can answer the card with "
                         f"that key and type nothing")
    if r["door_task_id"] and not read_row(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (r["door_task_id"],)):
        hints.append(f"the task that asked for the door's yes, {tref(r['door_task_id'])}, has ended")
    text = " ".join([str(r[k] or "") for k in ("title", "why", "todo", "details")] + need_asked_texts(r))
    for host in sorted((TEAM.get("door") or {}).get("holds") or {}):
        if r["door_host"] == host or re.search(rf"(?<![A-Za-z0-9._-]){re.escape(host)}(?!\.?[A-Za-z0-9_-])", text):
            hints.append(door_hold_note(host))
    return hints


def need_look_sweep(t0):
    """A second look at the owner's open cards, from the hub tick, at most once a minute (the owner, 17 November 2026).
    First the hub closes, with no notification, each worker's or lead's own key request from its chat whose agent has
    held that key for NEED_HELD_WAIT (need_key_held, need_held in kv: {id: first seen}): the owner's own answer in the
    app gives the key a moment before it answers, and that answer must not find the card closed. A card of a runtime's
    sign-in closes at once when the hub reads it signed in (need_sign_in_closes). Then, when a card is
    due, one message to the manager, which waits for its next read,
    an hour at most (LATER_SAY): every card due now or within NEED_LOOK_SOON, each with whose it is, how long it has
    been open and what the hub knows of it. A card is due a day after its raise, then two, four and at most seven days
    after its last look (need_looks in kv: {id: [last look, looks]}). A card of a conversation is the person's: the
    owner answers it, and nobody else closes it, so it is not named; nor is a card that only the hub or the owner's
    phone closes (the renewal of a Claude sign-in or of a GitHub App key, a key swap, a phone to add), where the
    manager has nothing to do."""
    since = t0 - float(kv_get("need_look_sweep_at") or 0)
    if 0 <= since < NEED_LOOK_EVERY:        # a clock that was set back runs the sweep at once, not hours later
        return
    kv_set("need_look_sweep_at", t0)
    mgr, rows, closed, given, signed = manager_name(), [], [], [], []
    held_before = kv_get("need_held")
    try:
        seen = json.loads(held_before or "{}")
    except ValueError:
        seen = {}
    seen, held = seen if isinstance(seen, dict) else {}, {}
    for r in q("SELECT * FROM needs WHERE answer IS NULL AND conversation IS NULL AND github_key IS NULL AND "
               "key_swap_server IS NULL AND sign_in_renew IS NULL AND COALESCE(add_device, 0)=0 AND kind IS NOT ? "
               "ORDER BY id", (JOIN_KIND,)):
        if need_marked(r):      # B5's way up: its answer session's card, which only the owner's answer closes
            continue
        # F6, piece 1: a card of a runtime's sign-in closes at once when the hub reads that runtime signed in: the
        # owner answers nothing on it, and their sign-in is the step (need_give_close_rows answers its question)
        words = need_sign_in_closes(r)
        if words:
            with transaction():
                done, asker = need_give_close_rows(r, words, t0)
            if done:
                signed.append(f"N-{r['id']} ({clip(r['title'] or '', 80)}" + (f", for {asker}" if asker else "") + ")")
            continue
        # the lane "Give on a card" (the owner's Close by itself, 19 November 2026): a card whose agent holds what its
        # Give gives closes too, NEED_GIVE_WAIT after the hub first saw it, which a press of Give answers well within
        gives = need_give_closes(r)
        ref = None if gives else need_key_held(r)
        first = seen.get(str(r["id"])) if isinstance(seen.get(str(r["id"])), (int, float)) else t0
        first = min(first, t0)          # a time kept while the clock ran fast does not lengthen the hour
        if not (gives or ref) or t0 - first < (NEED_GIVE_WAIT if gives else NEED_HELD_WAIT):
            rows.append(r)
            if gives or ref:
                held[str(r["id"])] = first
            continue
        if gives:
            # a question that the item took to the owner gets the hub's words as its answer, by the hub, so that the
            # task that asked goes on (need_give_close_rows)
            with transaction():
                done, asker = need_give_close_rows(r, gives, t0)
            if done:
                given.append(f"N-{r['id']} ({clip(r['title'] or '', 80)}" + (f", for {asker}" if asker else "") + ")")
            continue
        with transaction():
            if DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=? WHERE id=? AND answer IS NULL",
                          (f"Closed by the hub: {shown_role(r['by'])} holds {secret_asked(need_secret(r))} now, "
                           f"given another way.", t0, NEED_CLOSED_BY, r["id"])).rowcount:
                log_row("hub", f"closed N-{r['id']} {clip(r['title'] or '', 80)}: {r['by']} holds {ref} now")
                closed.append(f"N-{r['id']} ({r['by']}: {secret_asked(need_secret(r))})")
    if closed and mgr:      # the agent's owner chat reads no word of the hub's: only the manager can tell it
        emit(mgr, "say", f"[hub] The hub closed {', '.join(closed)} on the owner's Needs you: the agent that asked "
                         f"holds it now, given another way. When that agent's chat waits on it to start its work, "
                         f"tell it with message_agent.", extra=LATER_SAY)
    if given and mgr:       # the lane "Give on a card": a Give card whose grant came another way, or that has nobody
        emit(mgr, "say", f"[hub] The hub closed {', '.join(given)} on the owner's Needs you: its answer says why (the "
                         f"agent holds that access now, given another way, or cannot take it any more, or the fleet "
                         f"changed after the card was made). A question that it carried has that answer; raise a new "
                         f"card only when the fleet changed and the work still needs it.", extra=LATER_SAY)
    if signed and mgr:      # F6, piece 1
        emit(mgr, "say", f"[hub] The hub closed {', '.join(signed)} on the owner's Needs you: its answer says why (the "
                         f"hub reads that sign-in now, or its agent left the fleet, has no such sign-in now or runs on "
                         f"another server). A question that it carried has that answer. When the hub still reads that "
                         f"agent signed out after a move or a change of its runtime, raise it again with sign_in.",
             extra=LATER_SAY)
    sign_in_unread_sweep(mgr)
    held_now = json.dumps(held, sort_keys=True) if held else None
    if held_now != held_before:
        kv_set("need_held", held_now)
    stored = kv_get("need_looks")
    try:
        looks = json.loads(stored or "{}")
    except ValueError:
        looks = {}
    looks = looks if isinstance(looks, dict) else {}
    # owner API 1.428 (need_later): a card the owner set aside for later waits until later_until (need_later_sweep)
    rows = [r for r in rows if not ("later_until" in r.keys() and r["later_until"] is not None
                                    and float(r["later_until"]) > t0)]

    def last(r):
        got = looks.get(str(r["id"]))
        if isinstance(got, list) and len(got) == 2 and all(isinstance(x, (int, float)) for x in got):
            return min(float(got[0]), t0), int(got[1])     # nor does a look kept while it ran fast
        return float(r["raised"] or t0), 0

    kept = {str(r["id"]): list(last(r)) for r in rows if str(r["id"]) in looks}
    # a card whose wait for the manager ended with no answer (need_wait_sweep: awaits_asked with no awaits) is due now
    silent = {r["id"] for r in rows if r["awaits_asked"] is not None and r["awaits"] is None}
    left = {r["id"]: -1 if r["id"] in silent else last(r)[0] + need_look_gap(last(r)[1]) - t0 for r in rows}
    if mgr and any(v <= 0 for v in left.values()):
        due = [r for r in rows if left[r["id"]] <= NEED_LOOK_SOON]
        lines = []
        for r in due[:NEED_LOOK_NAMED]:
            spec = need_secret(r)
            whose = ("yours" if r["by"] == mgr else
                     f"{r['by']}'s " + ("key request" if spec.get("kind") == "api_key" else "login request") +
                     (" from its chat" if "tasks" not in spec else "") if spec is not None else f"{r['by']}'s")
            hints = need_look_hints(r)
            line = (f"- N-{r['id']} \"{clip(r['title'] or '', 80)}\", {whose}, open "
                    f"{need_age(t0 - float(r['raised'] or t0))}" + (": " + "; ".join(hints) if hints else ""))
            lines.append(line if line.endswith(".") else line + ".")
            kept[str(r["id"])] = [t0, last(r)[1] + 1]
        more = len(due) - NEED_LOOK_NAMED
        emit(mgr, "say", "[hub] A second look at the owner's open cards. Each card below has waited a while, and what "
             "it rests on may have changed. For each one, read the live state that it rests on now: its task, the "
             "agent's record, the server, the vault, the access. Nothing in it needed now: close it with withdraw_need "
             "and the reason. New facts on a plain card of yours: raise it again with raise_needs_you and replaces. "
             "Still the same: leave it, and the hub names it again after a longer wait. The words after a card say what "
             "the hub knows of it and how it closes.\n" + "\n".join(lines) +
             (f"\nAnd {more} more, at the next pass." if more > 0 else ""), extra=LATER_SAY)
        for r in due[:NEED_LOOK_NAMED]:     # named once: then it waits as every card does
            if r["id"] in silent:
                q("UPDATE needs SET awaits_asked=NULL WHERE id=? AND awaits IS NULL", (r["id"],))
    new = json.dumps(kept, sort_keys=True) if kept else None
    if new != stored:
        kv_set("need_looks", new)


NEED_LATER_MAX = 30 * 86400     # owner API 1.428: at most 30 days ahead for Later
NEED_LATER_HAND = ("Only Founderizer on the owner's computer or phone can set Later on a Needs-you item, "
                   "never an AI session or a program.")
NEEDS_LATER_DUE = ("SELECT * FROM needs WHERE answer IS NULL AND later_until IS NOT NULL AND later_until <= ? "
                   "ORDER BY id")


def need_aside(need):
    """The words of open card `need` that the owner set aside until a time (need_later_set), or "", for a list that the
    manager reads: its session may not have the message that the hub sent when the owner did it. They hold back no item
    of its own beside another agent's card."""
    if (need["later_until"] or 0) <= now():
        return ""
    until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(need["later_until"]))
    own = ": ask again before then only when the facts change" if need["by"] == manager_name() else ""
    return f" (the owner set it aside until {until}{own})"


def need_later_set(body, hand=None):
    """POST /ui/needs/<id>/later, under LOCK (owner feature need_later, API 1.428): sets an open card aside until
    `until` (a future Unix epoch, at most NEED_LATER_MAX ahead), or clears the snooze when `until` is None. Sends one
    QUIET_SAY to the manager only when snoozed (never waking paused workers), and wakes the badge worker. The message is
    only for a card that the manager raised itself, and for none whose title can name a person: a conversation's, or one
    that took a person's question to the owner (need_marked, B5's way up)."""
    need = q1("SELECT * FROM needs WHERE id=?", (body["need"],))
    if not need:
        raise Refusal(404, code="request_unknown")
    if need["answer"] is not None:
        raise Refusal(409, code="request_answered")
    if need_draft_going(need):
        raise Refusal(409, NEED_DRAFT_GOING)
    t0 = now()
    until = body["until"]
    if until is not None and not (t0 < until <= t0 + NEED_LATER_MAX):
        raise Refusal(400, ("Choose a future time within the next 30 days, or clear the time to bring the item back "
                            "now."))
    with transaction():
        if until is not None:
            DB.execute("UPDATE needs SET later_until=?, later_by=? WHERE id=? AND answer IS NULL",
                       (until, hand or "owner", need["id"]))
        else:
            DB.execute("UPDATE needs SET later_until=NULL, later_by=NULL WHERE id=? AND answer IS NULL",
                       (need["id"],))
    mgr = manager_name()
    if until is not None and mgr in agents() and need["by"] == mgr and not need["conversation"] and not need_marked(need):
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until))
        emit(mgr, "say", f"[hub] The owner set N-{need['id']} ({clip(need['title'] or '', 80)}) aside until {when}. "
             f"Do not ask again before then; if the work changes or no longer needs them, update or withdraw the card.",
             extra=QUIET_SAY)
    PING_WAKE.set()
    return {"need": need["id"], "later_until": until}


def need_later_sweep(t0):
    """Wakes open Needs-you cards whose Later time has arrived (owner feature need_later, API 1.428): atomically clears
    later_until so a restart never rings twice, resets need_looks to a fresh first window, notifies the owner, queues
    one phone ping, and updates the badge."""
    due = q(NEEDS_LATER_DUE, (t0,))
    if not due:
        return
    woken = []
    with transaction():
        for r in due:
            if DB.execute("UPDATE needs SET later_until=NULL, later_by=NULL WHERE id=? AND answer IS NULL "
                          "AND later_until IS NOT NULL AND later_until <= ?", (r["id"], t0)).rowcount:
                woken.append(r)
    if not woken:
        return
    stored = kv_get("need_looks")
    try:
        looks = json.loads(stored or "{}")
    except ValueError:
        looks = {}
    looks = looks if isinstance(looks, dict) else {}
    for r in woken:
        looks[str(r["id"])] = [t0, 0]
    kv_set("need_looks", json.dumps(looks, sort_keys=True))
    for r in woken:
        emit("owner", "notify", f"{shown_role(r['by'])} needs you: {r['title']}")
        ping_need(r["id"])
    PING_WAKE.set()


# ---------------------------------------------------------------- a hub line that nobody acts on is said again
# The design of 28 November 2026 ("told again", piece T1). mac_desktop_sweep told the manager once that Claude's
# extension in Chrome was not linked on a Mac (event 35417, 23 November 2026), no card for the extension followed, and
# the signed-in work of that Mac stopped for 5 days: while the words stayed the same, the hub said nothing again. Now,
# while the fault lasts and the manager has not acted on it, the line comes again, after a count of the fault's own
# readings that grows. An open card or task for it holds the count. One that ends while the fault lasts starts the
# count again, and so does a message to the owner, where it counts at all. Nothing rests for good while the fault
# lasts: the line itself tells the manager to raise nothing when the owner's own words keep it as it is. A sweep keeps
# its own rules of the first tell and calls told_mark where it tells, told_again only where that fault was told, and
# makes the line itself.
# The record in kv, as JSON (TOLD_FIELDS): the fault, the start of the count (`at`, a time of now()), the time of the
# first tell, the readings counted, the count of the next line, the gap that grows, the last reading counted, the open
# act that holds the count (["need", id], ["task", id] or ["case", id], else null), and the act whose end started the
# count again (["need", id], ["task", id], ["case", id] or ["owner", id] for a message, else null): each line until
# the next restart names the owner's own answer to that card, or that message.
TOLD_FIELDS = ("fault", "at", "first", "seen", "next", "gap", "reported", "held", "from")
TOLD_START = 12         # readings from the start of the count to the first line said again: about an hour for a Mac
TOLD_MOST = 2016        # the gap stops growing at about 7 days of a Mac's readings (server.py REPORT_EVERY, 300 s), as
                        # NEED_LOOK_MOST stops the looks at a card: then the line comes weekly
TOLD_FOLLOW = 20        # the cards of one chain of replaces that one reading follows
# The columns of the hub's own kinds of card: the words of such a card hold no line, unless the sweep names that column
# as its key (told_acted sign_in or kind). A sign-in card is one of them: the card of an agent's own runtime names its
# Mac too, and closes at that sign-in while ChatGPT there stays signed out.
TOLD_HUB_KINDS = ("door_call", "door_host", "door_auto", "github_app", "github_key", "add_device", "key_swap_server",
                  "give_agent", "team_plan", "kind", "sign_in_agent")
TOLD_ACTS = ("need", "task", "case", "owner")


def told_record(key, fault=None):
    """The record of told_mark in kv `key`, as a dict. None for none, for the record of another fault, and for a value
    that is no such record: a record of before this release holds the words alone, and its sweep reads it
    (desktop_told_before). read_row only, so it is safe inside a transaction."""
    row = read_row("SELECT v FROM kv WHERE k=?", (key,))
    try:
        rec = json.loads(row["v"]) if row else None
    except ValueError:
        return None
    if not isinstance(rec, dict) or any(k not in rec for k in TOLD_FIELDS) or \
            any(not isinstance(rec[k], (int, float)) or isinstance(rec[k], bool) for k in ("at", "first", "seen",
                                                                                         "next", "gap")) or \
            any(rec[k] is not None and not (isinstance(rec[k], list) and len(rec[k]) == 2 and rec[k][0] in TOLD_ACTS
                                            and isinstance(rec[k][1], int)) for k in ("held", "from")):
        return None
    return rec if fault is None or rec["fault"] == fault else None


def told_mark(key, fault, reading, at, start=TOLD_START):
    """Inside a transaction, at a sweep's own first tell of `fault`, after its own rules, and before the event of the
    line in the same transaction: the record in kv `key` starts the count at the time `at`. `fault` is a stable key of
    the fault and never the line (a Mac's words, a server's trouble key); `reading` is the sweep's reading of now (a
    Mac's `reported`), which a new reading must differ from."""
    in_transaction("told_mark")
    kv_set_rows(key, json.dumps({"fault": fault, "at": at, "first": at, "seen": 0, "next": start, "gap": start,
                                 "reported": reading, "held": None, "from": None}, sort_keys=True))


def told_again(key, fault, reading, acted, t0, writes, start=TOLD_START, most=TOLD_MOST):
    """Under LOCK, in the branch of a sweep where `fault` was told (told_mark): one step of its count. Only a new
    `reading` counts: a pass that sees the same reading counts nothing. The first line again comes after `start`
    readings, then after a gap that doubles up to `most`: 12, 36, 84 and 180 readings for a Mac. Only at such a
    crossing, acted(since) is read (told_acted, with the kinds that the sweep's own line asks for). An open act holds
    the count: then each reading reads that one row by its id (told_held), with no count and no line. When the held
    act ends, or an act ended after the start of the count, the count starts again from that end (told_restart).
    The new record goes into `writes` ({key: record}), which told_say writes with the pass's one message, in one
    transaction. Returns the record as it stood when the line is due now (told_line reads it), else None."""
    rec = told_record(key, fault)
    if rec is None or reading is None or reading == rec["reported"]:
        return None
    rec, due = dict(rec, reported=reading), None
    if rec["held"]:
        held, end, act = told_held(rec["held"], t0)
        if held:
            rec["held"] = held
        else:
            told_restart(rec, end, act, start, most)
    else:
        rec["seen"] += 1
        if rec["seen"] >= rec["next"]:
            got = acted(rec["at"])
            if got and got.get("held"):
                rec["held"] = got["held"]
            elif got:
                told_restart(rec, got["at"], got["from"], start, most)
            else:
                due = dict(rec)
                rec["gap"] = min(rec["gap"] * 2, most)
                rec["next"] = rec["seen"] + rec["gap"]
    writes[key] = rec
    return due


def told_restart(rec, at, act, start, most):
    """An act ended after the start of a count (told_again): the count starts again from its end `at`, with `start`
    readings to the next line. A message to the owner keeps the gap growing, so that a manager that can only write to
    the owner is not sent to the owner each hour."""
    rec.update({"at": at, "seen": 0, "held": None, "from": act})
    rec["gap"] = min(rec["gap"] * 2, most) if act and act[0] == "owner" else start
    rec["next"] = rec["gap"]


def told_held(held, t0):
    """(the act that holds a count now, else None; the time when it ended; the act that ended), from one row of the
    act `held`: ["need", id], ["task", id] or ["case", id]. A card that another took the place of holds by that card
    (replaced_by). An end with no time ends at t0. read_row only."""
    kind, rid = held
    if kind == "need":
        for _ in range(TOLD_FOLLOW):
            n = read_row("SELECT answer, answered, replaced_by FROM needs WHERE id=?", (rid,))
            if n is not None and n["answer"] is None:
                return ["need", rid], None, None
            if n is None or n["replaced_by"] is None:
                return None, (n["answered"] if n and n["answered"] else t0), ["need", rid]
            rid = n["replaced_by"]
        return ["need", rid], None, None
    if kind == "task":
        r = read_row("SELECT state, delivered AS ended FROM tasks WHERE id=?", (rid,))
        if r is not None and r["state"] not in TERMINAL:
            return held, None, None
    else:
        r = read_row("SELECT state, closed AS ended FROM duty_cases WHERE id=?", (rid,))
        if r is not None and r["state"] == "open":
            return held, None, None
    return None, (r["ended"] if r and r["ended"] else t0), held


def told_acted(names, since, cards=True, tasks=False, owner=False, sign_in=None, kind=None, fold=(), not_owners=()):
    """What the manager did of a line said again, by the kinds that the sweep's own line asks for, read only at a
    crossing of its count (told_again): {"held": act} for an open act; else {"at": time, "from": act} for the act that
    ended last after `since`, strictly, so that the act that set `since` never starts the count again; else None.
    names: the names of the line's subject, as the hub writes them. card_names finds a whole name, none inside an
    address, and not "mini" in "mini-2". A machine's name is matched on the text as written: machine names are lower
    case, so "your Mac" never matches a Mac named mac. "The Mac mini" matches a Mac named mini: such a false match
    holds the line only while its card is open, and the count starts again at its close.
    fold: names matched in any case, each with one space between its words and with a typographic apostrophe (U+2019)
    read as ', on both sides: an agent's title (team.json "title"), which a sentence may write in lower case, and which
    team.json may hold with more space than one. A card with two spaces between the words of a title does not match.
    cards: a card of the manager's that names the subject in its title, why, what_to_do, details or the asker's own
    words that it quotes (need_asked_texts), and never one of the hub's own kinds (TOLD_HUB_KINDS). An open one holds
    whenever it was raised, also before the tell.
    sign_in: (server, runtime): the hub's own sign-in card of that runtime with that server holds too.
    kind: (column, value): the hub's own card of that kind (a column of TOLD_HUB_KINDS) whose column holds that value,
    in any case (a GitHub login is one in any case), holds too, as a sign-in card does: github_app_asks names
    ("github_app", account), and door_modes_untaken ("door_host", server) for an untaken Full access and
    ("door_auto", server), the card "Set <server> back to Auto?", for an untaken Auto.
    tasks: a task that the manager gave whose title or details name the subject, or a case whose title does, created
    since `since`: an old, long task that names a server must not hold the line of that server. Never a task of one
    of `not_owners`: a held agent's own task waits with it, so it would hold the line of that hold for as long as it
    lasts.
    owner: a message of the manager's to the owner (message_owner: owner_reports with no in_reply_to) that names the
    subject, a closed act. Only for words whose card the hub refuses: rules/manager.md says "Never send the owner a
    decision as a message in place of a card". read_rows only."""
    if kind and kind[0] not in TOLD_HUB_KINDS:
        raise ValueError(f"told_acted kind names a column of the hub's own kinds of card, not {kind[0]}")
    mgr, held, ended = manager_name(), None, []
    low = [" ".join(str(n).lower().replace("\u2019", "'").split()) for n in fold if str(n or "").strip()]

    def named(text):
        return card_names(text, names) or bool(low) and card_names(text.lower().replace("\u2019", "'"), low)
    if cards or sign_in or kind:
        for r in read_rows(f"SELECT id, title, why, todo, details, question_quotes, sign_in_server, sign_in_runtime, "
                           f"question, questions, {', '.join(TOLD_HUB_KINDS)} FROM needs WHERE by=? AND "
                           f"conversation IS NULL AND (answer IS NULL OR answered>?) ORDER BY id", (mgr, since)):
            if need_marked(r):          # B5's way up: its card is its answer session's, and its words the asker's
                continue
            if not (sign_in and (r["sign_in_server"], r["sign_in_runtime"]) == tuple(sign_in) or
                    kind and r[kind[0]] is not None and str(r[kind[0]]).casefold() == str(kind[1]).casefold() or
                    cards and not any(r[c] for c in TOLD_HUB_KINDS) and
                    any(named(w) for w in [r[c] or "" for c in ("title", "why", "todo", "details")] +
                        need_asked_texts(r))):
                continue
            now_held, end, act = told_held(["need", r["id"]], since)
            if now_held:
                held = held or now_held
            elif end > since:
                ended.append((end, act))
    if tasks:
        for what, rows in (("task", read_rows("SELECT id, owner, title, details AS more, state, delivered AS ended "
                                              "FROM tasks WHERE requester=? AND created>=? ORDER BY id", (mgr, since))),
                           ("case", read_rows("SELECT id, NULL AS owner, title, '' AS more, state, closed AS ended "
                                              "FROM duty_cases WHERE opened>=? ORDER BY id", (since,)))):
            for r in rows:
                if r["owner"] in not_owners or not any(named(r[c] or "") for c in ("title", "more")):
                    continue
                if (r["state"] not in TERMINAL) if what == "task" else (r["state"] == "open"):
                    held = held or [what, r["id"]]
                elif (r["ended"] or 0) > since:
                    ended.append((r["ended"], [what, r["id"]]))
    if owner:
        for m in read_rows("SELECT id, text, created FROM owner_reports WHERE agent=? AND in_reply_to IS NULL AND "
                           "created>? ORDER BY created DESC", (mgr, since)):
            if named(m["text"] or ""):
                ended.append((m["created"], ["owner", m["id"]]))
                break
    if held:
        return {"held": held}
    if ended:
        at, act = max(ended, key=lambda e: e[0])
        return {"at": at, "from": act}
    return None


def told_ago(seconds):
    """How long ago, in words: "5 days ago", "13 hours ago", "less than an hour ago"."""
    return f"{need_age(seconds)} ago" if seconds >= 3600 else "less than an hour ago"


def told_line(record, subject, line, t0, task=False):
    """The line said again for a record that told_again returned: one "[hub]"; the age of the first tell and its date
    and time in UTC (clock() alone carries no date, so a line days later must not read as today); the owner's answer,
    with the title of its card, when the count started again from it (each line until the next restart says it, so
    that a new session of the manager raises no card for a choice that the owner made; the title says which fault the
    answer was about, as a card about another fault of the same subject can start the count again), or the message to
    the owner that started it again; then the sweep's own line without its "[hub]", and what to do with a card that
    asks for it already. task: the sweep's line asks for a task, so the words say "card or task"."""
    when = time.gmtime(record["first"])
    head = (f"[hub] Again, as first told {told_ago(t0 - record['first'])}, on {when.tm_mday} "
            f"{time.strftime('%B %Y at %H:%M UTC', when)}, and still so now: ")
    kind, rid = record["from"] or (None, None)
    if kind == "need":
        n = read_row("SELECT title, answer, answered, answered_by, question, questions FROM needs WHERE id=?", (rid,))
        if n and n["answer"] is not None and n["answered_by"] is None and not need_marked(n):    # his own answer, and
            # never of a card of B5's way up, whose title and answer are its asker's (told_acted skips it too)
            head += (f"N-{rid} \"{clip(n['title'] or '', 80)}\" closed {told_ago(t0 - (n['answered'] or t0))} with "
                     f"the owner's answer \"{clip(n['answer'], 200)}\": when it said that it was done, say in why that "
                     f"the hub does not see it yet; when it asked to wait, raise it again when the wait is over. ")
    elif kind == "owner":
        head += f"You told the owner {told_ago(t0 - record['at'])} with message_owner. "
    what = "card or task" if task else "card"
    body = line[len("[hub] "):] if line.startswith("[hub] ") else line
    return (f"{head}{body} If an open {what} of yours asks for this in other words, raise no second {what}; when you "
            f"raise that card again with replaces, name {subject} in it. If the owner's own words keep it as it is, "
            f"raise nothing.")


def told_say(writes, lines, t0):
    """The end of a sweep pass of told_again: its records first, then its lines said again as one message to the
    manager, in one transaction. Quiet: a count wakes no app of the owner's, and the message comes with the manager's
    next read (LATER_SAY), as rules/manager.md says of what keeps for an hour, or wakes it after LATER_WAIT."""
    if not writes:
        return
    with area("quiet"), transaction():
        for key, record in writes.items():
            kv_set_rows(key, json.dumps(record, sort_keys=True))
        if lines:
            event_rows([(manager_name(), "say", None, "\n\n".join(lines), LATER_SAY)], t0)


