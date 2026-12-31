# hub/tasks.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds tasks: holds,
# outcomes and usage limits.

import contextlib, datetime, fnmatch, functools, itertools, json, lifecycle, math, os, pwd, re, socketserver, stat
import threading, time, wakeups


# ---------------------------------------------------------------- holds, outcomes and usage limits

def clock(ts):
    return time.strftime("%H:%M UTC", time.gmtime(ts)) if ts else "an unknown time"


def until_clock(ts, t0=None):
    """A time to come that cannot be read a day early: how far off it is, and then the clock. clock() carries no
    date, so "resets at 14:00 UTC" for a reset 31 hours away reads as this afternoon -- and when the question is
    whether to wait for the reset or sign the agent in to another account, that day is the whole answer."""
    left = max(0, ts - (t0 if t0 is not None else now()))
    return (f"in {int(left // 3600)} hours, at {clock(ts)}" if left >= 5400 else
            f"in {int(left // 60)} minutes, at {clock(ts)}")


def owner_clock(ts, t0=None):
    """A time as the owner reads it on his screen: in the fleet's own time zone (team.json goals.timezone), with no
    zone name (T-37: his screen said "UTC" and he lives in another zone). A clock alone reads as the nearest such
    time, so it carries the day when it is 20 hours or more away, and only the date from six days on."""
    import datetime
    if not ts:
        return "an unknown time"
    at = datetime.datetime.fromtimestamp(ts, goal_settings()[2])
    off = abs(ts - (t0 if t0 is not None else now()))
    return (at.strftime("%H:%M") if off < 20 * 3600 else at.strftime("%A %H:%M") if off < 6 * 86400 else
            f"{at.day} {at.strftime('%B')}")


def owner_day(ts):
    """A day as the owner reads it, with its year ("12 February 2027"), in the fleet's own time zone (team.json
    goals.timezone): for a date that can be months away."""
    import datetime
    at = datetime.datetime.fromtimestamp(ts, goal_settings()[2])
    return f"{at.day} {at.strftime('%B')} {at.year}"


def silent_words(agent, last_seen, t0=None):
    """Why an open task of an agent that does not answer has no live path, as the owner reads it in its task: the
    agent by the name he knows ("Mini") and how long it has been silent, never "helper" or "UTC"."""
    name = shown_role(agent)
    return f"{name} has been silent since {owner_clock(last_seen, t0)}" if last_seen else f"{name} has never answered"


def active_hold(task_id):
    return db_read_one("SELECT * FROM holds WHERE task=? AND state<>'released' ORDER BY id DESC LIMIT 1",
                       (task_id,)) if task_id else None


def browser_waits(agent, closed=None, alive=None):
    """{T-<id>: "secret", "limit" or "place"} of this agent's open tasks that wait now for a long time with nothing to
    do: a task that waits on the owner's answer to a request of its session (secret_parked: N-<id>), and, while a
    usage limit holds the agent, each of its open tasks (build plan 04, D10); on a Linux server also a browser task
    whose wait ended and found no free place of its server (browser_places_turn, S3; `closed` and `alive` are what its
    helper said: the tasks whose Chrome it closed, and its windows). Only for an agent with the Browser box, or one on
    a Linux server with an open browser task (the owner can untick the box under it): no other agent's helper has a
    browser of its own to close, and its poll asks the database nothing more."""
    if "browser" not in ((agents().get(agent) or {}).get("can") or []) and not (browser_server(agent) and q1(
            f"SELECT 1 FROM tasks WHERE owner=? AND needs='browser' AND {OPEN_TASK}", (agent,))):
        return {}
    held = active_limit(agent) is not None
    rows = q(f"SELECT id, state, waiting_on, needs FROM tasks WHERE owner=? AND {OPEN_TASK} ORDER BY id", (agent,))
    # a take-over's wait keeps its Chrome and its place, also under a usage limit: he works on that screen (S6)
    taking = {r["takeover_task"] for r in q("SELECT takeover_task FROM needs WHERE kind='takeover' AND answer IS NULL "
                                            "AND by=?", (agent,))}
    waits = {tref(r["id"]): "limit" if held else "secret" for r in rows if r["id"] not in taking and
             (held or (r["state"] == "input-required" and str(r["waiting_on"] or "").startswith("N-")))}
    browser_places_turn(agent, rows, waits, closed, alive)      # S3: and on Linux, `place` for one that has none
    return waits


def browser_poll_places(agent):
    """The browser places of this agent's server now (browser_places, D6), for its helper's poll: only for an agent
    with the Browser box on a Linux server whose reading says its room (browser_room_known), else None: a 0 says
    that the room is full, never that no reading came. One reading of the room decides both."""
    server = browser_server(agent)
    if not server or "browser" not in ((agents().get(agent) or {}).get("can") or []):
        return None
    room = browser_room(server)
    return browser_places(server, room=room) if browser_room_known(server, room) else None


def browser_poll_sets(query):
    """(closed, alive) of a helper's poll (S3): the tasks whose Chrome it closed (`browser_closed`), and its windows
    (`alive`); None where it did not say."""
    split = lambda key: None if query.get(key) is None else {x for x in str(query[key]).split(",") if x}     # noqa: E731
    return split("browser_closed"), split("alive")


# The route of a usage-limit hold in SQL, as limit_route gives it: its own route, else the route of the task that
# reported it (a row from before the route column has none). Only in a statement whose FROM is agent_limits itself.
LIMIT_ROUTE_SQL = ("COALESCE(route, CASE WHEN (SELECT needs FROM tasks WHERE tasks.id=agent_limits.task)='screen' "
                   "THEN 'screen' ELSE 'primary' END)")
# An open hold of the agent's own route: the hold that holds all of the agent's work (active_limit). A read of the open
# holds of one agent names it `+agent=?`: the `+` keeps SQLite on the index of the open holds of every agent
# (state_limit_open), and off the index of every hold that the agent ever had (agent_limit_agent), which each phone frame
# of the agent and each pass of the timers read whole (R24's audit, 3 December 2026).
AGENT_HOLD_SQL = f"ended IS NULL AND {LIMIT_ROUTE_SQL}='primary'"


# **A hold of a route holds only the work of that route** (the owner, 24 November 2026: it is concerning that the
# fleet has wrong data about an agent). An agent with its own account for its primary route can run its desktop tasks
# on the account of another agent (its screen route). When that other account reached its limit, spread_limit wrote a
# hold on the screen route, and every reader of active_limit took it as the agent's own limit: all of its work, its
# chats and the wake-ups of its duties stopped, and every app showed "Usage limit" on its row, while its own account
# was at 6% (18 November 2026, agent_limits id 1). So active_limit gives the hold of one route, by default the
# primary one: that hold is the agent's own, and it holds all of its work as before. A hold of the screen route holds
# only the agent's screen tasks (needs_limit, task_limit), and no app reads it as the agent's.
# **A hold of one task** (route "task", hold_task) holds that task and no route: no other reader of a hold sees it.
def active_limit(agent, route="primary"):
    """The open usage-limit hold of one route of this agent, the newest, or None. The primary route's hold is the
    agent's own: it holds all of its work, and the apps show it as the agent's limit. A screen route's hold holds only
    the agent's screen tasks (needs_limit)."""
    return db_read_one(f"SELECT * FROM agent_limits WHERE +agent=? AND ended IS NULL AND {LIMIT_ROUTE_SQL}=? ORDER BY "
                       f"id DESC LIMIT 1", (agent, route))


def needs_route(agent, needs, held=False, usage=NOT_READ):
    """The route that work of this agent with this `needs` (a task's needs) runs on: screen for a screen task of an
    agent whose screen tasks run on a runtime that is not its own (own_runtime_task: the Codex of its desktop), else
    primary. A Codex agent's screen tasks run on its own runtime and its own account, so their limit is its own,
    unless the readings of its two routes name two accounts (route_account: a desktop signed in by hand to another
    account): then they run on the screen route, and its limit holds only them. `held`: a hold of its screen route
    is open, and keeps them on that route unless both readings name one account (a reading that names none, as one
    that failed, does not end that hold). `usage`: the agent's stored usage (agent_usage.data, AgentReads.usage),
    which a read of the state gives from its one read of that table; by default it is read here."""
    if needs != "screen":
        return "primary"
    if not own_runtime_task(agents().get(agent) or {}, needs):
        return "screen"
    if usage is NOT_READ:
        screen, own = route_account(agent, "screen"), route_account(agent)
    else:
        data = json.loads(usage) if usage else {}
        screen = reading_account((data.get("screen") or {}).get("limits"))
        own = model_group(agent) or reading_account(data.get("limits"))
    if held:
        return "primary" if screen and own and screen == own else "screen"
    return "screen" if screen and own and screen != own else "primary"


def needs_limit(agent, needs):
    """The usage-limit hold that keeps work of this agent with this `needs` (a task's needs) from starting now, or
    None: the agent's own hold, which holds all of its work, else for work that runs on its screen route (needs_route)
    the hold of that route. needs_route reads the routes' accounts only where a hold of the screen route is open."""
    own = active_limit(agent)
    if own or needs != "screen":
        return own
    lim = active_limit(agent, "screen")
    return lim if lim and needs_route(agent, needs, held=True) == "screen" else None


def own_limit(task_id):
    """The open hold of this one task (hold_task), or None. It holds nothing else of its agent."""
    return db_read_one("SELECT * FROM agent_limits WHERE +task=? AND ended IS NULL AND route='task' ORDER BY id DESC "
                       "LIMIT 1", (task_id,))


def task_limit(t):
    """The usage-limit hold that keeps task row `t` waiting now, or None: its agent's (needs_limit), else its own
    (own_limit). A row read without its needs reads them."""
    needs = t["needs"] if "needs" in t.keys() else (read_row("SELECT needs FROM tasks WHERE id=?", (t["id"],)) or
                                                    {"needs": None})["needs"]
    return needs_limit(t["owner"], needs) or own_limit(t["id"])


def limit_words(lim):
    """Who or what a usage-limit hold holds, in words: the agent for a hold of its own route, the task for a hold of
    one task, and "<agent>'s desktop tasks" for a hold of its screen route, in the app's word for that route
    (ProviderAccountSection): such a hold is no limit of the agent's own, so no sentence says that the agent is at its
    usage limit."""
    route = limit_route(lim)
    return f"{lim['agent']}'s desktop tasks" if route == "screen" else tref(lim["task"]) if route == "task" else \
        lim["agent"]


def limit_until_words(lim):
    """One sentence for the requester of held work: the agent is at its usage limit until the reset, or, for a hold
    of its screen route, its desktop tasks wait until then (limit_words)."""
    if limit_route(lim) == "screen":
        return f"{limit_words(lim)} wait for the usage limit of their account until {clock(lim['until'])}."
    if limit_route(lim) == "task":
        return f"{limit_words(lim)} waits after a usage limit until {clock(lim['until'])}."
    return f"{lim['agent']} is at its usage limit until {clock(lim['until'])}."


def limit_ended(agent):
    """When the agent's last usage limit of its own route ended (0 if never). Silence is measured from after it."""
    return q1(f"SELECT MAX(ended) m FROM agent_limits WHERE agent=? AND {LIMIT_ROUTE_SQL}='primary'",
              (agent,))["m"] or 0


def parked(task_id):
    """The open reminder that this task waits for, or None (asking_and_waiting). A task is parked because its own
    agent said when to come back to it, so it is quiet on purpose: the third kind of deliberate quiet beside a hold
    and a usage limit, and the clocks leave all three alone. read_row and not q1: describe_task is reached from
    start_text, which admit_task runs inside the transaction that writes the task."""
    r = read_row("SELECT * FROM reminders WHERE task=? AND done=0 AND (ci_open=1 OR (ci_open IS NULL AND due>?)) "
                 "ORDER BY id DESC LIMIT 1", (task_id, now())) if task_id else None
    if not r:
        return None
    if r["ci_open"]:
        # A CI wait goes on by itself in its row, and the hub ends it: a turn of the session or a new attempt for a
        # message does not end this park, and nobody is told to set it again. With the early end of a time reminder,
        # a task whose session was lost had no park after a message's attempt, and was started again and again
        # until the runs ended.
        return r
    # plan C9: the park ends early at a turn start of the task's session after a turn end stored after the reminder
    # was set (helper_events), or when a new attempt came up after it; the reminder itself still fires.
    newest = read_row("SELECT created, turn, reason FROM attempts WHERE task=? ORDER BY attempt DESC LIMIT 1",
                      (task_id,))
    later = bool(newest and newest["created"] > r["created"])
    if later and newest["reason"] != FRESH_REASON:
        return None
    # **A park that a turn of the same session ended holds again once that session rests** (owner API 1.240), and so
    # does one that a fresh attempt ended: a message to a session whose cache was cold, which is no restart and cannot
    # repeat by itself (fresh_attempt). The woken session stopped as an agent stops, at end_turn, set no new reminder,
    # and nothing of it runs, so the task waits for this one again, as live_reason already judged at that turn end.
    # On the owner's fleet on 19 November 2026 a standing item for the whole team woke four parked tasks, each
    # answered "it does not change this task" and stopped, and the board showed all four as work for hours, one until
    # the next day. A turn that runs or a call that it left in the background keeps the park ended (task_turns
    # "works"), and so does a turn that ended at an error or was cancelled, or that a usage limit hit (an older Codex
    # rollout gives a limit as a record of its own and ends that turn with no error; turn_records "limited"):
    # each brings the task back by its own rule (resume_held, the sign-in restart, liveness), which a park would
    # silence. Any other new attempt keeps the rule above: the message wake (liveness, `woken`) starts sessions that
    # no count limits, so a park that came back after one could start another.
    woke = read_row("SELECT 1 FROM kv WHERE k=?", (f"park_ended:{r['id']}",)) or later
    if woke and not session_rests(newest["turn"] if newest else None):
        return None
    return r


def session_rests(turn):
    """True when an attempt's turn record (its JSON, as attempts.turn holds it) says that its session stopped as an
    agent stops (its last turn ended at end_turn, which every runtime's reader writes for a turn that completed, and
    no usage limit hit it) and nothing of it runs now: no turn, and no call that it started in the background (task_turns "works" false)."""
    try:
        state = json.loads(turn) if turn else None
    except (TypeError, ValueError):
        return False
    return isinstance(state, dict) and bool(state.get("turns")) and state.get("how") == "end_turn" and \
        not state.get("limited") and not turn_busy(state)


def turn_busy(state):
    """Whether a turn state (turn_state) says that its session works now: a turn runs, or a tool call that it started
    in the background is open (each counts until its own end notice)."""
    return bool(state.get("running")) or any(len(c) > 2 and c[2] for c in (state.get("calls") or {}).values())


PARKED_PATH = "waiting until "  # how the live path of a parked task begins (liveness); the owner's state reads it


def park_said(park):
    """What a parked task waits for, in words: "until 14:30", or, for a CI wait (set_reminder ci), which has no time,
    "for the GitHub Actions runs of <commit> in <repo>". A CI wait's live path does not begin with PARKED_PATH, so
    parked_until gives the apps no time for it: they show the task as work in progress."""
    ci = ci_of(park) if park["ci_open"] else None
    if ci:
        return f"for the GitHub Actions runs of {ci['commit'][:12]} in {ci['repo']}"
    return f"until {clock(park['due'])}"


def parked_until():
    """Owner API 1.117: by task, the time of the reminder that its agent parked it with (asking_and_waiting), for each
    open task whose live path says that it waits for that time. The live path is liveness' own judgement at the last
    tick, so a task that a hold or a usage limit holds, or whose lost session a message woke, is not here, and neither
    is one whose park ended (parked). read_rows and read_row: it is read inside the state's own hold of the lock."""
    out = {}
    for t in read_rows(f"SELECT id FROM tasks WHERE {OPEN_TASK} AND live_path LIKE ?", (PARKED_PATH + "%",)):
        park = parked(t["id"])
        if park:
            out[t["id"]] = park["due"]
    return out


# What a task's waiting_on names, and the record whose time says when that wait began: a question that it asked
# (ask_my_requester), the owner's request that it waits on (secret_parked), a person's answer (message_contact with a
# wait), a permission prompt.
WAIT_REF = re.compile(r"^(Q|N|CM|P)-(\d+)\Z")
WAIT_BEGAN = {"Q": ("questions", "asked"), "N": ("needs", "raised"), "CM": ("conversation_messages", "created"),
              "P": ("prompts", "created")}


# The open holds and the newest hold that ended of each (agent, route). LIMIT_ENDS_LIVE reads every hold that ever ended;
# LIMIT_READ reads the open ones through the index state_limit_open and the newest ended ones by the ids that the hub
# keeps (limit_ends, limit_end_triggers), so that the read of a delta reads no hold that its fleet ever had (R24's audit,
# 3 December 2026: twice for each task that a delta changed, 67 times the SQLite steps at 25,000 tasks as at 250).
LIMIT_ENDS_LIVE = f"SELECT MAX(id) FROM agent_limits WHERE ended IS NOT NULL GROUP BY agent, {LIMIT_ROUTE_SQL}"
LIMIT_READ_LIVE = (f"SELECT *, {LIMIT_ROUTE_SQL} AS held_route FROM agent_limits WHERE ended IS NULL OR id IN "
                   f"({LIMIT_ENDS_LIVE}) ORDER BY id DESC")
LIMIT_READ = (f"SELECT *, {LIMIT_ROUTE_SQL} AS held_route FROM agent_limits WHERE ended IS NULL UNION ALL "
              f"SELECT *, {LIMIT_ROUTE_SQL} AS held_route FROM agent_limits WHERE id IN (SELECT id FROM limit_ends) "
              f"ORDER BY id DESC")


def limit_end_triggers():
    """The triggers that keep limit_ends equal to LIMIT_ENDS_LIVE: the id of the newest hold that ended of each agent
    and route. A hold that ends, or comes to another agent or route, takes the place of an older kept one of its agent
    and route; a kept one that leaves (another agent or route, no end any more, its delete) gives its place to the
    newest other hold of its old agent and route that ended (agent_limit_agent: the holds of one agent). Each step reads
    the kept ids, one for each agent and route, and only the give of a kept one reads the holds of its agent: the give
    starts from OLD's kept row (CROSS JOIN keeps that order), because SQLite tested `OLD.id IN (kept ids)` once for each
    hold of the agent, at each end of an open hold too (R24's validation, 3 December 2026: 4.9 times the SQLite steps at
    25,000 tasks as at 250 for an agent with a hold for each 100 tasks). A known limit: the route of a row from before
    the route column comes from its task's needs (LIMIT_ROUTE_SQL), and no trigger follows a later change of those
    needs."""
    def route(ref):
        return LIMIT_ROUTE_SQL.replace("agent_limits.task", f"{ref}.task").replace("COALESCE(route",
                                                                                   f"COALESCE({ref}.route")

    def kept_of(ref, compare):
        """The kept ids of ref's agent and route below or above its id: from the kept ids (CROSS JOIN keeps that
        order), not from every hold of the agent."""
        return (f"SELECT l.id FROM limit_ends k CROSS JOIN agent_limits l ON l.id=k.id WHERE l.agent={ref}.agent AND "
                f"{route('l')}={route(ref)} AND l.id{compare}{ref}.id")

    take = (f"DELETE FROM limit_ends WHERE NEW.ended IS NOT NULL AND id IN ({kept_of('NEW', '<')}); "
            f"INSERT OR IGNORE INTO limit_ends(id) SELECT NEW.id WHERE NEW.ended IS NOT NULL AND NOT EXISTS "
            f"({kept_of('NEW', '>')});")
    give = (f"INSERT OR IGNORE INTO limit_ends(id) SELECT MAX(l.id) FROM limit_ends k CROSS JOIN agent_limits l WHERE "
            f"k.id=OLD.id AND l.agent=OLD.agent AND l.ended IS NOT NULL AND l.id<>OLD.id AND "
            f"{route('l')}={route('OLD')} GROUP BY l.agent; "
            f"DELETE FROM limit_ends WHERE id=OLD.id;")
    bodies = {"insert": ("AFTER INSERT ON agent_limits WHEN NEW.ended IS NOT NULL", take),
              "update": ("AFTER UPDATE OF ended, agent, route, task ON agent_limits", give + " " + take),
              "delete": ("AFTER DELETE ON agent_limits", give)}
    return {f"cursor_limit_ends_{name}": f"CREATE TRIGGER cursor_limit_ends_{name} {when} BEGIN {body} END"
            for name, (when, body) in bodies.items()}


def limit_reads(read):
    """({(agent, route): its newest open limit}, {(agent, route): when its newest limit that ended ended}) in one read
    of agent_limits (LIMIT_READ), with `read` (q, or read_rows outside the lock): the agents' views and task_since take
    both from the one read of the state (AgentReads). The route is the hold's (limit_route): only the primary route's
    hold is the agent's own (active_limit). An open hold of one task (own_limit) stands under (agent, that task's id).
    The kept ids of the newest ended holds only while this process installed their triggers (cursor_on)."""
    limits, ends = {}, {}
    for r in read(LIMIT_READ if cursor_on() else LIMIT_READ_LIVE):
        key = (r["agent"], r["held_route"])
        if r["ended"] is None:
            limits.setdefault(key if r["held_route"] != "task" else (r["agent"], r["task"]), r)
        else:
            ends[key] = max(ends.get(key, r["ended"]), r["ended"])
    return limits, ends


def limit_view(lim, task=True):
    """A usage-limit hold as the apps read it, an agent's `limit` and a task's (owner API 1.330): since, until,
    reset_known and, where the agent's `limit` of that reading has it, the task whose session reported it."""
    if not lim:
        return None
    return dict(since=lim["since"], until=lim["until"], reset_known=bool(lim["reset_known"]),
                **({"task": lim["task"]} if task else {}))


def held_task_limit(t, held, task=True, usage=NOT_READ):
    """Owner API 1.330: a task's `limit`, the hold that keeps task row `t` waiting now (task_limit), from the open holds
    that limit_reads read (`held`), or None for a task that is not open: one that ended, or a row with no state, which
    no open-task read takes either (OPEN_TASK) and a block of older tasks holds (OLDER_REST). The apps read a task's
    wait from it alone: a hold of the agent's screen route is no `limit` of the agent's. `usage`: {agent: its stored
    usage}, the state's one read (AgentReads.usage), for needs_route; by default needs_route reads it."""
    if t["state"] is None or t["state"] in TERMINAL:
        return None
    lim = held.get((t["owner"], "primary"))
    if not lim and t["needs"] == "screen":          # needs_route reads accounts: only where a screen hold is open
        lim = held.get((t["owner"], "screen"))
        own = usage if usage is NOT_READ else usage.get(t["owner"])
        lim = lim if lim and needs_route(t["owner"], t["needs"], held=True, usage=own) == "screen" else None
    return limit_view(lim or held.get((t["owner"], t["id"])), task)


def task_since(parks, reads=None, task_id=None, limits=None):
    """Owner API 1.237: by task, since when each open task is in the state that the owner's apps show for it, in the
    order of the mark that the Mac app draws on its row: a hold that is not released, since it was set; a usage limit
    of its agent that holds it (task_limit), since it began (or since the task was made, when that was later); a
    stall, since it began, or since the hub nudged the task; a lost session, since it was lost; the start of what it
    waits on (waiting_on: WAIT_BEGAN); for a task that its agent parked (parks, as parked_until gives them), the time
    that its reminder was set; for one that no session took yet, its creation; else the time that it came back to
    work: the later of
    the start of its attempt and the last end of a wait of it. A wait can end in the session that waited, with no new
    attempt, so each kind of end counts: a question answered (not one answered after the task went on with its
    default), a prompt decided, the owner's answer to a request that the task waited on, a person's answer that the
    hub gave to the task, a reminder fired or a park that a turn ended, a hold released, and the end of a usage limit
    of its agent. The apps say it on a task's row in the card of its job ("2 h ago"; the owner, 19 November 2026:
    "show its name too and the time it's been in that state"). reads: the state's AgentReads, whose one read of
    agent_limits gives the limits (limit_reads), else None for a read of its own; limits: limit_reads' answer that a
    delta read once for all of its tasks (cursor_task). read_rows: it is read inside the state's own hold of the lock."""
    rows = read_rows(f"SELECT id, owner, needs, state, created, started, waiting_on, stalled_since, nudge_level, "
                     f"nudged_at, missing_since FROM tasks WHERE {OPEN_TASK}" + (" AND id=?" if task_id is not None else ""),
                     (task_id,) if task_id is not None else ())
    if not rows:
        return {}
    waits = {}
    for r in rows:
        ref = WAIT_REF.match(r["waiting_on"] or "")
        if ref:
            waits.setdefault(ref.group(1), set()).add(int(ref.group(2)))
    began = {}
    for kind, numbers in waits.items():
        table, column = WAIT_BEGAN[kind]
        for w in read_rows(f"SELECT id, {column} AS t FROM {table} WHERE id IN ({','.join('?' * len(numbers))})",
                           tuple(numbers)):
            began[f"{kind}-{w['id']}"] = w["t"]
    ids = tuple(r["id"] for r in rows)
    marks = ",".join("?" * len(ids))
    held = {h["task"]: h["t"] for h in read_rows(f"SELECT task, MAX(created) AS t FROM holds WHERE state<>'released' "
                                                 f"AND task IN ({marks}) GROUP BY task", ids)}
    open_limits, unlimited = (reads.held, reads.held_ends) if reads is not None else \
        limits if limits is not None else limit_reads(read_rows)
    # the routes whose hold holds a task (needs_limit): the agent's own, and for a screen task also its screen route's
    def routes(r):
        screen = (r["owner"], "screen")         # needs_route: only where a screen hold has a row, from the state's read
        return ("primary", "screen") if r["needs"] == "screen" and (screen in open_limits or screen in unlimited) and \
            needs_route(r["owner"], r["needs"], held=True, usage=NOT_READ if reads is None else
                        reads.usage.get(r["owner"])) == "screen" else ("primary",)
    ended, parked_at = {}, {}
    for sql in (f"SELECT task, MAX(answered) AS t FROM questions WHERE assumed IS NULL AND task IN ({marks}) "
                f"GROUP BY task",
                f"SELECT task, MAX(decided) AS t FROM prompts WHERE task IN ({marks}) GROUP BY task",
                f"SELECT task, MAX(fired) AS t FROM reminders WHERE task IN ({marks}) GROUP BY task",
                f"SELECT r.task, MAX(CAST(k.v AS REAL)) AS t FROM reminders r JOIN kv k ON k.k='park_ended:' || r.id "
                f"WHERE r.task IN ({marks}) GROUP BY r.task",
                f"SELECT task, MAX(released) AS t FROM holds WHERE task IN ({marks}) GROUP BY task",
                f"SELECT CAST(j.value AS INTEGER) AS task, "
                f"MAX(COALESCE(json_extract(n.secret, '$.woken'), n.answered)) AS t FROM needs n, "
                f"json_each(n.secret, '$.tasks') j WHERE n.secret IS NOT NULL AND json_valid(n.secret) "
                f"AND CAST(j.value AS INTEGER) IN ({marks}) GROUP BY CAST(j.value AS INTEGER)",
                f"SELECT takeover_task AS task, MAX(answered) AS t FROM needs WHERE takeover_task IN ({marks}) "
                f"GROUP BY takeover_task",
                f"SELECT task, MAX(created) AS t FROM conversation_messages WHERE who='person' AND task IN ({marks}) "
                f"GROUP BY task"):
        for e in read_rows(sql, ids):
            if e["t"] is not None:
                ended[e["task"]] = max(ended.get(e["task"], e["t"]), e["t"])
    if parks:
        inside = tuple(parks)
        for p in read_rows(f"SELECT task, MAX(created) AS t FROM reminders WHERE done=0 AND task IN "
                           f"({','.join('?' * len(inside))}) GROUP BY task", inside):
            parked_at[p["task"]] = p["t"]
    out = {}
    for r in rows:
        stall = r["stalled_since"] if r["stalled_since"] is not None else \
            r["nudged_at"] if (r["nudge_level"] or 0) > 0 else None
        ways = routes(r)            # once for each task: without the state's reads, needs_route reads the accounts
        lim = next((open_limits[(r["owner"], x)] for x in (*ways, r["id"]) if (r["owner"], x) in open_limits), None)
        if held.get(r["id"]) is not None:
            out[r["id"]] = held[r["id"]]
        elif lim is not None:
            out[r["id"]] = max(lim["since"], r["created"] or lim["since"])
        elif stall is not None:
            out[r["id"]] = stall
        elif r["missing_since"] is not None:
            out[r["id"]] = r["missing_since"]
        elif began.get(r["waiting_on"]) is not None:
            out[r["id"]] = began[r["waiting_on"]]
        elif parked_at.get(r["id"]) is not None:
            out[r["id"]] = parked_at[r["id"]]
        elif r["state"] == "submitted" or r["started"] is None:
            out[r["id"]] = r["created"]
        else:
            out[r["id"]] = max([r["started"]] + [t for t in (ended.get(r["id"]),
                                                             *(unlimited.get((r["owner"], x)) for x in ways))
                                                 if t is not None])
    return out


DOING_TEXT = 120                # characters of what a session does now, for the owner's apps
# The fleet's own tools in plain words, as the owner reads them in his apps ("you" is the owner). A tool that is not
# here reads as its name with spaces ("See goals").
DOING_FLEET = {
    "read_messages": "Reading its messages", "list_my_tasks": "Reading its tasks",
    "see_earlier_work": "Reading earlier work", "report_progress": "Writing a progress note",
    "ask_my_requester": "Asking its requester", "deliver_result": "Delivering the result",
    "set_reminder": "Setting a reminder", "check_result": "Checking a result", "create_task": "Giving a task",
    "answer": "Answering a question", "see_team": "Reading its team",
    "change_team": "Writing a plan of team changes", "see_capacity": "Reading who can take work",
    "read_knowledge": "Reading a knowledge file", "search_knowledge": "Searching the knowledge files",
    "write_knowledge": "Writing a knowledge file", "raise_needs_you": "Asking you",
    "request_secret": "Asking you for a key", "request_takeover": "Asking you for a step on its screen",
    "start_task": "Starting a task", "tell_owner": "Writing to you",
    "message_owner": "Writing to you", "message_agent": "Writing to a colleague",
    "message_contact": "Writing to a person", "see_responsibilities": "Reading its duties",
    "remind": "Setting a reminder for a person",
    "post_to_chat": "Posting to a Telegram chat",
    "open_case": "Opening a case", "record_step": "Recording a step", "close_case": "Closing a case",
    "see_notes": "Reading its notes", "write_notes": "Writing its notes", "remember": "Saving a lesson",
    "recall": "Reading its lessons", "search_history": "Searching its history", "read_history": "Reading its history",
    "report_up": "Reporting to its line", "write_skill": "Writing a skill", "read_attachment": "Reading a file",
    "read_output": "Reading a task's files", "attach_file": "Preparing a file",
    "see_goals": "Reading the goals", "update_goal": "Updating a goal", "see_triggers": "Reading the wake-up rules",
    "save_trigger": "Saving a wake-up rule", "sign_in": "Signing in", "call_api": "Calling an API",
    "repo_read": "Reading a repository", "repo_search": "Searching a repository", "repo_change": "Changing a repository",
    "gmail_search": "Searching the mail", "gmail_read": "Reading a mail", "gmail_send": "Sending a mail",
    "gmail_read_thread": "Reading the waking email thread", "gmail_reply_in_thread": "Replying in the email thread",
    "drive_search": "Searching the Drive", "drive_read": "Reading a Drive file", "drive_write": "Writing a Drive file",
}


def doing_words(call):
    """Owner API 1.148: what one tool call does, in plain words that the owner's apps show as what its session does
    now, or None for a call that says nothing to a person (a search for a tool). The agent's own line of a command
    comes first (`says`: Claude Code's description of a shell command, which the helper keeps since this version).
    Then fixed words: for a tool of the fleet its line of DOING_FLEET, with no task, case or message code in it; for
    another MCP server its name; for a file its name without its folder. No model writes any of it, and no text of
    the call's output is in it. `call` is a cleaned tool_call record (clean_record). R20: call_capability has the
    words of the tool that its title names (Claude Code's title names it, Codex's does not), and enable_capabilities
    is a search for tools."""
    call = page_read_record(call)
    if call.get("says"):
        return call["says"]
    parts = (call.get("title") or "").split(": ")
    label, kind, server = parts[0], call.get("kind"), call.get("server")
    if server == "fleet":
        tool = parts[1] if len(parts) > 1 else ""
        if tool == "enable_capabilities":
            return None
        if tool == "call_capability":       # the title's first text field: a tool's name, or a code that it never shows
            tool = parts[2] if len(parts) > 2 and re.fullmatch(r"[a-z][a-z0-9_]*", parts[2]) else ""
        return DOING_FLEET.get(tool) or (tool.replace("_", " ").capitalize() if tool else "Using a fleet tool")
    if server:
        return f"Using {server}"
    if label == "ToolSearch":
        return None
    if call.get("subagent"):
        return "Working with a subagent"
    paths = call.get("locations") or []
    name = os.path.basename(str(paths[0].get("path") or "").rstrip("/")) if paths else ""
    words = {"read": ("Reading", "a file"), "edit": ("Editing", "a file"), "delete": ("Deleting", "a file"),
             "move": ("Moving", "a file")}.get(kind)
    if words:
        return cut_whole(f"{words[0]} {name or words[1]}", DOING_TEXT)
    return {"search": "Searching the web" if label in ("WebSearch", "web_search") else "Searching the files",
            "execute": "Running a command", "fetch": "Reading a web page"}.get(kind)


def task_turns(task_id=None):
    """Owner API 1.147 and 1.148: by task, what the hub knows of the session of each task in state working whose
    current attempt has a turn record of its helper (plan C1, turn_state): {"works", "doing"}.
    works: True while a turn of its session runs, or a tool call that it started in the background is open (a command,
    a monitor, a subagent: each counts until its own end notice). False when its last turn ended and nothing of it
    runs: the task then waits, for its reminder, for a message or for the hub's next word, whatever its state says.
    doing: what its running turn does now, in plain words (doing_words of its newest tool call), or None: no turn runs,
    or its turn has made no call that says something yet.
    A task whose attempt has no turn yet (its session starts) is not here, and neither is a task of a helper that sends
    no turn records: nothing is known of them, and an app goes on by the task's state. The apps showed each task in
    state working as work: on the first fleet, on 13 November 2026, 19 tasks were in that state, 12 of them parked on
    a reminder, and one had work that ran. read_rows: it is read inside the state's own hold of the lock. The words of
    the index task_open (OLDER_OPEN), which holds the tasks that have not ended: without them each snapshot read every
    task (R24's audit, 3 December 2026)."""
    out = {}
    for r in read_rows("SELECT a.task, a.turn FROM attempts a JOIN tasks t ON t.id=a.task AND t.attempt=a.attempt "
                       f"WHERE t.state='working' AND t.{OLDER_OPEN} AND a.turn IS NOT NULL"
                       + (" AND t.id=?" if task_id is not None else ""),
                       (task_id,) if task_id is not None else ()):
        try:
            state = json.loads(r["turn"])
        except ValueError:
            continue
        busy = turn_busy(state)
        if busy or state.get("turns"):
            doing = state.get("doing") if state.get("running") else None
            if doing == "Using fleet_web":
                doing = "Reading a web page"
            out[r["task"]] = {"works": busy, "doing": doing if isinstance(doing, str) and doing.strip() else None}
    return out


def tasks_at_work():
    """By task, whether its session works on it now (task_turns "works")."""
    return {task: turn["works"] for task, turn in task_turns().items()}


PRESENCE_SAME = 10              # seconds two pings may disagree about a step's start and still be the same step
TURN_CALLS = 64                 # open calls that one attempt's turn state keeps: the newest
TURN_SAID = 500                 # characters of the attempt's last agent message that its turn state keeps


def turn_state(task_id, attempt):
    """The turn state of one attempt (plan C1), or None before its helper sent a record: {session, seq, turns,
    running, how, at, calls, said}. turns counts the turn ends of its main session, running says whether a turn runs
    now and how the last one ended, at is when that changed, calls maps each open tool call to [title, started,
    background], and said is its last agent message, masked. A read that commits nothing (read_row)."""
    row = read_row("SELECT turn FROM attempts WHERE task=? AND attempt=?", (task_id, attempt))
    try:
        state = json.loads(row["turn"]) if row and row["turn"] else None
    except (TypeError, ValueError):
        return None
    return state if isinstance(state, dict) else None


def turn_ended(agent):
    """When the standing session of this agent last ended a turn, from its helper's report (helper_turn: the manager's
    since plan C1, an owner chat's with the helper feature chat_turns), or 0 before the first. A read that commits
    nothing."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"turn_ended:{agent}",))
    return float(row["v"]) if row else 0.0


def turn_ended_after(agent, ended=None, reads=None, stops=None):
    """When the owner sent the newest chat message that this agent had read at the last turn end of its standing
    session, or None: its helper reported no turn end (helper_turn: the manager's, and an owner chat's with the helper
    feature chat_turns), or it had read no
    chat message of the owner's by then. A chat message is a row that the apps' "Thinking" waits on
    (chat_waited_kinds: for the manager, his answer to a Needs-you item too, owner API 1.283). The turn that took a
    message sent at or before this time is over, so the apps stop saying that the agent works on that message: a
    message that asked the manager for no answer stood under "Thinking" for more than an hour after its turn of 20
    seconds (10 November 2026). A later turn can still answer it; nothing says that one runs. None too while a usage
    limit holds the agent: a turn that the limit cut ends as every turn does, with its work not done, so its end says
    nothing, and the apps go on saying "Usage limit" under the message. `ended` asks the same of a turn end that is not
    kept yet. A read that commits nothing. reads: agent_reads(), for the turn end and the open limits of every agent;
    without it, the agent reads its own.

    A press of Stop that is over (owner feature chat_stop, chat_stop_over) ends the turn of its message too, also for
    a worker or a lead whose helper reports no turn ends: the value is then at least the time of the stopped message, so
    every app, also one from before chat_stop, stops its line under it. A usage limit keeps it None, as above. stops:
    chat_stops_newest() of every agent, for a read with no reads.

    No turn end counts while the agent's newest message of the owner's is late (chat_undelivered, chat_late_sweep):
    the apps say "Not answering" under it (owner API 1.144) only while no turn end covers it, and a worker's chat gives
    that message again at each read, so its next turn can still work on it."""
    if ended is None:
        ended = turn_ended(agent) if reads is None else reads.turn_ended(agent)
    if (kv_get(f"chat_undelivered:{agent}") if reads is None else reads.undelivered.get(agent)):
        ended = 0.0         # a late message (chat_late): its line says "Not answering" (owner API 1.144), turn or not
    stop = (reads.stops if reads is not None else stops if stops is not None else chat_stops_newest(agent)).get(agent)
    stopped = stop["asked"] if stop and chat_stop_over(stop) else None
    if not ended and stopped is None or (
            read_row(f"SELECT 1 FROM agent_limits WHERE +agent=? AND {AGENT_HOLD_SQL} LIMIT 1", (agent,))
            if reads is None else agent in reads.limits):     # its own limit: its chat runs on its own route
        return None
    row = read_row("SELECT MAX(u.created) AS created FROM ui_requests u JOIN events e ON e.id=u.event_id "
                   f"WHERE u.recipient=? AND {chat_waited_kinds(agent, 'u.')} AND e.read_at<=?",
                   (agent, ended)) if ended else None
    turn = row["created"] if row else None
    return stopped if turn is None else turn if stopped is None else max(turn, stopped)


# Seconds after which an owner's chat message is late: with no read that long after it came, or with no reply that
# long after its read (chat_late). The owner's rule of 26 October 2026: no clock of the fleet ends, judges or
# interrupts work, and a heartbeat that labels and tells stays. This clock labels: it ends and closes nothing, and
# the repair, which closes a session, is the helper's and goes by a count of its polls (fleet.CHAT_PROOF_POLLS, 25
# polls of about 2.35 seconds). A chat that starts after that repair reads in 11 to 35 seconds, so a message is late
# only when the repair did not help, or when the helper cannot make it.
CHAT_LATE = 120


def chat_late(name, t0):
    """The event of the owner's newest chat message to this worker or lead when that message is late, else None.

    The hub holds the proof of a delivery, the session's read, so the hub says when it does not come, by its own
    clock and from its own records, with no word of the helper's: on 13 November 2026 an owner's message stood under
    "Thinking" for seven minutes while its helper, which polled all the time, wrote "inbox signal gone" 190 times
    to its own log. The message is late CHAT_LATE seconds after it came with no read, and CHAT_LATE seconds after
    its read with no reply (a read that had no place for it counts as when it came, told_from); never while a usage
    limit holds the agent, when the apps say "Usage limit", and never counted from before the last one ended. A reply
    is a report of the agent that names the message, which is what the helper's poll gives the message for
    (Handler.events) and what read_messages gives it again for: a report with no such name at or after it does not
    end the wait here, as it ends the apps' own line (chat_waits_since), so a chat that said a first word and then
    opened no task is late too. A message whose press of Stop is over is never late (owner feature chat_stop,
    STOP_OVER): nothing waits for its reply. While the interrupt waits, or after one that did not take, the turn can
    hang, and the message can be late as any other."""
    e = q1(f"SELECT e.id, e.read_at, e.extra, u.created, u.request_id, {STOP_OVER} AS over FROM ui_requests u "
           "JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND u.kind='message' AND e.kind='chat' "
           "ORDER BY u.created DESC, u.rowid DESC LIMIT 1", (name,))
    if not e or e["over"] or active_limit(name) or \
            q1("SELECT 1 FROM owner_reports WHERE agent=? AND in_reply_to=? LIMIT 1", (name, e["request_id"])):
        return None
    waits = e["read_at"] or told_from(e["created"], event_extra(e))
    return e["id"] if t0 - max(waits, limit_ended(name)) >= CHAT_LATE else None


def chat_late_sweep(t0):
    """Keep for each worker and lead whether the owner's newest chat message to it is late (chat_late; a step of
    tick): the apps then say "Not answering" under that message, in place of "Thinking" (agents[].chat_undelivered).
    The kept value is that message's event, and it goes when the message is late no longer: at its reply, at a read
    that comes late (until that read is CHAT_LATE seconds old with no reply), and at a usage limit. Each change is
    one write, which wakes the apps; a later message of the owner's takes the value away in its own transaction
    (owner_message_rows), because its own wait starts there."""
    for name, conf in agents().items():     # each agent: one that is a worker no longer keeps no value either
        late = chat_late(name, t0) if conf.get("role") in ("worker", "lead") else None
        kept = kv_get(f"chat_undelivered:{name}")
        if late and kept != str(late):
            kv_set(f"chat_undelivered:{name}", late)
            log("hub", f"M-{late} to {name} has no " + ("reply" if q1("SELECT read_at FROM events WHERE id=?",
                (late,))["read_at"] else "read") + f" after {CHAT_LATE} seconds; the owner's chat says so until it "
                f"has")
        elif kept and not late:
            kv_set(f"chat_undelivered:{name}", None)


AGENT_SEEN = ("last_seen", "alive", "alive_ts", "client", "client_seen")     # what the state shows of an agents row


class AgentReads:
    """What the state reads for each agent, read once for all of them: one read of each table where agent_view reads
    the rows of one agent. In a copy of the first fleet's database (10 November 2026) its 11 agents made 119 reads in
    each read of the state, all under the hub's lock, and 10 of them read all of session_credentials, a table that
    gets a row for each session.
    rows: {agent: its AGENT_SEEN values}, and looks: {agent: its avatar's parts, or None} (avatar_view), of one read.
    usage: {agent: its stored usage}.
    limits: {agent: its newest open limit of its own route}, the agent's own limit (active_limit).
    held and held_ends: {(agent, route): its newest open limit of that route} and {(agent, route): when its newest
    limit of that route that ended ended}, in the same read (limit_reads, task_since).
    status: {agent: its machine_status row}. data(agent) is that row's data, read from JSON once.
    jobs and logins: {(agent, runtime): the time of its newest done sign-in}, as finished_sign_in reads them.
    left_out: {server account: the time of its newest renewal that left nobody signed in}, as renewal_left_out reads it.
    keys: the agents with a key.
    chats: {agent: `ready` of its newest live chat credential of this hub generation}, as chat_session_ready reads it,
    read at the first chat_ready().
    turns: {agent: its stored turn end}.
    undelivered: {agent: the owner's chat message to it that is late} (chat_late_sweep).
    refused: {agent: its stored refusal of its account} (account_refused).
    kpis: {agent: its active KPIs} (lanes/agent-kpis.md).
    stops: {agent: its newest press of Stop} (owner feature chat_stop, chat_stops_newest).
    waiting: {agent: its newest read message that waits}, only of the agents whose press of Stop can be given
    (chat_stoppers, chat_read_waiting): one read for all of them, and none while no helper names chat_stop."""
    def __init__(self):
        rows = q(f"SELECT name,{','.join(AGENT_SEEN + AVATAR_PARTS)} FROM agents")
        self.rows = {r["name"]: {k: r[k] for k in AGENT_SEEN} for r in rows}
        self.looks = {r["name"]: avatar_view(r) for r in rows}
        self.usage = {r["name"]: r["data"] for r in q("SELECT name, data FROM agent_usage")}
        self.chats, self.parsed = None, {}
        self.held, self.held_ends = limit_reads(q)
        self.limits = {agent: lim for (agent, route), lim in self.held.items() if route == "primary"}
        self.status = {r["agent"]: r for r in q("SELECT agent, data, reported FROM machine_status")}
        team = team_read()
        no_signin = {n for n, a in (team.get("agents") or {}).items() if lifecycle.model_account(team, a)}
        self.jobs = {}
        for r in q(
            "SELECT agent, runtime, kind, MAX(updated) t FROM server_jobs WHERE state='done' AND step='sign_in' AND "
            "kind IN ('install','prepare') AND agent IS NOT NULL AND runtime IS NOT NULL AND NOT (kind='install' AND "
            "EXISTS (SELECT 1 FROM mac_setups m WHERE m.server=server_jobs.server AND m.agent=server_jobs.agent AND "
            "(m.state IN ('add','waiting') OR server_jobs.created<=m.updated))) GROUP BY agent, runtime, kind"):
            if r["runtime"] in LOGIN_RUNTIMES and not (r["kind"] == "install" and r["agent"] in no_signin):
                key = (r["agent"], r["runtime"])
                if r["t"] is not None and (key not in self.jobs or r["t"] > self.jobs[key]):
                    self.jobs[key] = r["t"]
        # the newest done sign-in of each server account (T-13014): a sign-in is the one of each agent of its unit
        # (finished_sign_in). And of each agent and runtime, only from its rows that name no uid (login_match). One
        # read of the table for both, and for left_out.
        self.logins, self.unit_logins, self.left_out = {}, {}, {}
        for r in q("SELECT agent, runtime, unit, uid, server, MAX(CASE WHEN state='done' THEN updated END) t, "
                   "MAX(CASE WHEN signed_in=0 THEN updated END) gone FROM signin_jobs "
                   "WHERE state='done' OR signed_in=0 GROUP BY agent, runtime, unit, uid, server"):
            own = r["uid"] is None and r["server"] in (None, (agents().get(r["agent"]) or {}).get("machine") or "")
            for kept, key, at in ((self.logins, (r["agent"], r["runtime"]) if own else None, r["t"]),
                                  (self.unit_logins, r["unit"], r["t"]), (self.left_out, r["unit"], r["gone"])):
                if key is not None and at is not None and (key not in kept or at > kept[key]):
                    kept[key] = at
        self.keys = {r["agent"] for r in q("SELECT agent FROM agent_keys")}
        self.turns = {r["k"][len("turn_ended:"):]: r["v"]
                      for r in q("SELECT k, v FROM kv WHERE k >= 'turn_ended:' AND k < 'turn_ended;'")}
        self.undelivered = {r["k"][len("chat_undelivered:"):]: r["v"] for r in q(
            "SELECT k, v FROM kv WHERE k >= 'chat_undelivered:' AND k < 'chat_undelivered;'")}
        self.refused = {r["k"][len("account_refused:"):]: r["v"] for r in q(
            "SELECT k, v FROM kv WHERE k >= 'account_refused:' AND k < 'account_refused;'")}
        self.kpis = {r["agent"]: r["n"] for r in q(
            "SELECT agent, COUNT(*) n FROM standing WHERE kind='kpi' AND ended IS NULL GROUP BY agent")}
        self.stops = chat_stops_newest()
        self.waiting = chat_read_waiting(chat_stoppers(self))

    def data(self, agent):
        if agent not in self.parsed:
            self.parsed[agent] = json.loads(self.status[agent]["data"])
        return self.parsed[agent]

    def features(self, agent):
        """helper_features(agent)."""
        return (self.data(agent).get("features") or []) if agent in self.status else []

    def chat_ready(self, agent):
        """chat_session_ready(agent). The chat credentials are read at the first call, as chat_session_ready reads them
        only for an agent whose chat can be ready: session_credentials gets a row for each session."""
        if self.chats is None:
            # The order is chat_session_ready's own. The credential route revokes an agent's live chat credentials in
            # the same transaction in which it writes a new one (helper_session), so an agent has one live chat
            # credential at most, and this read has nothing to choose between.
            self.chats = {}
            for r in q("SELECT agent, ready FROM session_credentials WHERE kind='chat' AND generation=? AND "
                       "revoked IS NULL ORDER BY created DESC", (kv_get("db_id"),)):
                self.chats.setdefault(r["agent"], r["ready"])
        return bool(agent in self.chats and self.chats[agent] is not None)

    def turn_ended(self, agent):
        """turn_ended(agent)."""
        return float(self.turns[agent]) if agent in self.turns else 0.0


def agent_reads():
    return AgentReads()


def agent_view(name, config, reads=None):
    """One agent as the state shows it (GET /ui/state). reads: agent_reads(), so that a view of every agent reads each
    table once; without it, the agent reads its own rows."""
    if reads is None:
        row = q1(f"SELECT {','.join(AGENT_SEEN + AVATAR_PARTS)} FROM agents WHERE name=?", (name,))
        usage = q1("SELECT data FROM agent_usage WHERE name=?", (name,))
        seen, look = ({k: row[k] for k in AGENT_SEEN} if row else None), avatar_view(row)
        used, lim = (json.loads(usage["data"]) if usage else None), active_limit(name)
    else:
        seen, look = reads.rows.get(name), reads.looks.get(name)
        used = json.loads(reads.usage[name]) if name in reads.usage else None
        lim = reads.limits.get(name)
    turn = turn_ended_after(name, reads=reads)
    stop = chat_stoppable(name, reads, turn=turn)
    return dict(name=name, role=config["role"], runtime=config["runtime"],
                title=config.get("title"), active=agent_active(name),
                # owner feature agent_spelling: the name as the owner typed it, only where there is one (agent_spelling)
                **({"spelling": agent_spelling(name)} if agent_spelling(name) else {}),
                can=config.get("can", []), usage=used,
                reports_to=None if config["role"] == "manager" else
                (config["reports_to"] if config.get("reports_to") in agents() else manager_name()),
                direct_chat=owner_chat(config, name),
                local_model=local_model(config, team_read().get("accounts")),
                # owner API 1.186: the account with a kind that it runs on, and whether that account cannot work now
                model_account=agent_model_account(name), account_problem=account_problem(name),
                # What its machine last said about its own provider, so the app shows a signed-out agent its sign-in in
                # place of its chat: null when the reading is old or a local model needs none.
                signed_in=None if local_model(config, team_read().get("accounts")) else
                False if account_refused(name, reads=reads) else signed_in_now(name, config["runtime"], reads),
                # Owner feature chat_warm: whether its owner chat can answer now, so the app shows "Setting up" in place
                # of a chat that cannot yet (chat_ready_now).
                chat_ready=chat_ready_now(name, seen["alive"] if seen else None, reads),
                # Owner feature manager_server: false while it has no server of its own, so the app's setup of a new
                # fleet's manager starts with its server.
                placed=not unplaced(name),
                # When the owner sent the newest chat message that it had read at its last turn end: its turn that took
                # a message up to then is over, so the chat stops saying that it works on it (turn_ended_after).
                turn_ended_after=turn,
                # Owner feature chat_stop: the message whose turn a press of Stop stops now, only while there is one
                # (chat_stoppable). The app shows Stop in the place of Send only while its own line moves too.
                **({"chat_stop": stop} if stop else {}),
                # True while the owner's newest chat message to it is late: the chat says "Not answering" under it,
                # in place of "Thinking" (chat_late_sweep).
                chat_undelivered=bool(reads.undelivered.get(name) if reads is not None else read_row(
                    "SELECT v FROM kv WHERE k=?", (f"chat_undelivered:{name}",))),
                limit=limit_view(lim),
                # owner API 1.275: its active KPIs, one number, so the app shows its KPIs tab (GET /ui/kpis)
                kpis=reads.kpis.get(name, 0) if reads is not None else read_row(
                    "SELECT COUNT(*) n FROM standing WHERE kind='kpi' AND ended IS NULL AND agent=?", (name,))["n"],
                # owner API 1.426: its avatar's three parts, only once the hub holds them (avatar_view)
                **({"avatar": look} if look else {}),
                **(seen or dict.fromkeys(AGENT_SEEN)))


def not_acting(receiver, event_id):
    """True when `receiver` left the notice `event_id` unread and has ended a turn since it was told (plan C10): it had
    its turn and did not read it, so it is not acting on it. False before that turn, after a read, and for a notice
    that is gone. The manager's turn ends come from its helper (helper_turn); another receiver's from the session of
    the task its notice is filed under. A notice that waits for a later read is told when it wakes its receiver."""
    e = q1("SELECT agent, task, created, read_at, extra FROM events WHERE id=?", (event_id,)) if event_id else None
    if not e or e["read_at"] is not None or e["agent"] != receiver:
        return False
    try:
        told = e["created"] + float(json.loads(e["extra"] or "{}").get("wake_after") or 0)
    except (TypeError, ValueError):
        told = e["created"]
    if receiver == manager_name():
        return turn_ended(receiver) > told
    row = q1("SELECT attempt FROM tasks WHERE id=?", (e["task"],)) if e["task"] else None
    state = turn_state(e["task"], row["attempt"]) if row else None
    return bool(state) and not state.get("running") and (state.get("at") or 0) > told


def stuck_told(task_id, event_id):
    """The notice that told a task's requester the task is stuck (plan C10). A requester that is not the manager, and
    that had a turn after this notice and left it unread or cannot act on the task any more, makes lead_unread_sweep
    tell the manager, once."""
    kv_set(f"stuck_notice:{task_id}", event_id)


def turn_records(state, session, records, t0):
    """The attempt's turn state after these records (clean_record's (seq, ts, kind, data)). Every record counts
    once: the state keeps the newest seq of its session, and a new session of the attempt starts it again. A record of a subagent (parent) neither starts nor ends a turn of
    the main session, and its calls are open calls like any other."""
    if not state or state.get("session") != session:
        state = {"session": session, "seq": 0, "turns": 0, "running": False, "how": None, "at": None, "calls": {},
                 "said": None, "doing": None}
    state = json.loads(json.dumps(state))       # a new state: the caller compares it with the one it read
    for seq, ts, kind, data in records:
        if seq <= state["seq"]:
            continue
        state["seq"], at, main = seq, ts or t0, "parent" not in data
        if kind == "result" and main:
            limited = bool(state.get("limited") or state.pop("limit_ahead", None))
            state.update(turns=state["turns"] + 1, running=False, how=data["stop_reason"], at=at, doing=None,
                         limited=limited)
        # The end of a call is no start of a turn (owner API 1.240): a background command of a Codex session can end
        # after its turn's end, and the reader ends a session's open calls after its last turn (Translator.remaining),
        # each with no turn after it. As a start, it made the session look busy until a next turn that may never
        # come, and it ended a park with no message (helper_events).
        elif kind not in ("session", "model", "error", "result", "tool_call_update") and main and not state["running"]:
            state.update(running=True, how=None, at=at, limited=False)     # the first record of a new turn
            state.pop("limit_ahead", None)
        if kind == "tool_call":
            if data.get("status") not in ("completed", "failed"):   # Codex sends a call that already ended as one
                state["calls"][data["tool_call_id"]] = [data.get("title"), at, False]
            state["doing"] = doing_words(data) or state.get("doing")    # owner API 1.148: what the session does now
        elif kind == "tool_call_update" and data["status"] in ("completed", "failed"):
            state["calls"].pop(data["tool_call_id"], None)
        elif kind == "tool_call_update" and data.get("background"):
            title, started, _ = state["calls"].get(data["tool_call_id"]) or [None, at, False]
            state["calls"][data["tool_call_id"]] = [title, started, True]
        elif kind == "agent_message" and main:
            state["said"] = cut_whole(data["text"], TURN_SAID) or ("..." if data["text"] else "")
        elif kind == "error" and main and data.get("code") == "usage_limit":
            # this turn met its agent's usage limit, whatever its end says (session_rests). A limit with no turn
            # running counts for the turn whose end comes next with no start before it (an older Codex rollout can
            # give it as its turn's first record), and not for a session that rests (an account's rate-limit update)
            state["limited" if state["running"] else "limit_ahead"] = True
    if len(state["calls"]) > TURN_CALLS:
        state["calls"] = dict(sorted(state["calls"].items(), key=lambda c: c[1][1] or 0)[-TURN_CALLS:])
    return state


# ---- plan C9: the turn-end check. At each stored turn end of the current attempt of an open task, whatever its
# state, the hub looks for a live reason. The first empty turn end asks the agent once; the second in a row, with no
# message between them, tells the requester once with the agent's last words and sets the board's Stalled mark
# (nudge_level 2). Nothing repeats until an event: a turn end with a live reason, a message, a new attempt. No clock.
TURN_CONTINUE = ("[hub] {task} is open and nothing is waiting for it. Deliver it (deliver_result), ask your requester "
                 "(ask_my_requester, with default when you are only unsure), set_reminder for a time, or leave a "
                 "command running in the background.")
TURN_CONTINUE_UP = TURN_CONTINUE.replace(", with default when you are only unsure", "")     # question_up_task's form
# Support plan F1: the same for a session whose Shell box is off, with only the tools that it has
TURN_CONTINUE_CLOSED = ("[hub] {task} is open and nothing is waiting for it. Deliver it with deliver_result, in typed "
                        "fields, failed with a typed reason if you cannot finish it.")
# R7b: a browser step's, which has STEP_TOOLS only
TURN_CONTINUE_STEP = ("[hub] {task} is open and nothing is waiting for it. Deliver it with deliver_result, or failed "
                      "with a reason if you cannot finish it.")
# and, for a session that has a time (shell_tools), the other way: a task that must wait is no failed task
TURN_CLOSED_TIME = " When its work waits for something, come back at a time with set_reminder, and do as its answer says."
TURN_ACK = ("[hub] Your turn ended with {task} open. The hub counts {command} as work and will not ask again while it "
            "runs. If you are done, deliver.")
SHELL_TITLES = ("Bash", "Monitor")      # a Claude background command or monitor; an async subagent is the other kind


def told_from(created, extra):
    """From when an unread message, its event's `created` and `extra`, waits for a line of its session's helper: from
    when it came, or from the last read that had no place for it (t_read_messages, `held`). That read is newer than a
    helper's report that the session took no line, so the message wakes the session again."""
    held = extra.get("held")
    return max(created, held) if isinstance(held, (int, float)) else created


def unread_for(t, but=None):
    """True when a message for the task's session waits that its helper will type: not a quiet one, and not one
    whose line the helper reported as not taken (plan C5) since it came. but: an event that does not count, the hub's
    own continue line at a turn end after it (turn_end_check). The owner's answer to a take-over that the hub holds
    until the sharing of the agent's screen stopped (takeover_held) counts while that stop can still end, and not once
    its helper's tries did not end it (takeover_failed): then nothing types it, and the task's line hears of it from
    liveness (takeover_unheard)."""
    rows = q("SELECT id, created, extra FROM events WHERE agent=? AND task=? AND kind IN ('say','task') AND "
             "read_at IS NULL", (t["owner"], t["id"]))
    loud = [told_from(r["created"], event_extra(r)) for r in rows
            if not event_extra(r).get("quiet") and r["id"] != but and not takeover_failed(t["owner"], r["extra"])]
    untaken = float(kv_get(f"untaken:{t['owner']}:{tref(t['id'])}") or 0)
    return bool(loud) and max(loud) > untaken


def line_untaken(t):
    """The time of its helper's report that the window of task row `t` took neither of the two lines of its messages
    (Handler.helper_dialog, kind "untaken"), once its current attempt ran a turn; else 0. The poll answer holds that
    window's messages that wait since then or longer (Handler.events, told_from): the helper's memory that it typed
    them twice is its own, so a new helper, or the end of a release run whose hold hid them, typed the same two lines
    again, two model turns of a session that took none (the review of 20 November 2026: a session that never got its
    tools, told, was typed into at each release). A message that comes later goes out alone, so the helper that
    reported, whose line still holds the older ones, types a line for it (fleet.Helper.signal), and its session reads
    them all. A session that ran no turn yet gets its lines again from a new helper, as before: its first line can
    have met an input box that was not up. Reads only."""
    mark = float(kv_get(f"untaken:{t['owner']}:{tref(t['id'])}") or 0)
    return mark if mark and (turn_state(t["id"], t["attempt"]) or {}).get("turns") else 0


def untaken_since_read(t):
    """True when its helper reported that the window of task row `t`'s current attempt took neither line of its
    messages (helper_dialog) and its session read nothing since. A turn end after that report decides as the report
    did (turn_end_check's untaken): the report can come while the turn still runs, and that helper types no line of
    the hub's ask then either (Fable's validation of 20 November 2026). Reads only."""
    mark = float(kv_get(f"untaken:{t['owner']}:{tref(t['id'])}") or 0)
    if not mark:
        return False
    read = q1("SELECT MAX(read_at) m FROM events WHERE agent=? AND task=?", (t["owner"], t["id"]))["m"]
    up = q1("SELECT created FROM attempts WHERE task=? AND attempt=?", (t["id"], t["attempt"]))
    return mark > (read or 0) and mark > ((up["created"] if up else 0) or 0)


def start_told(t):
    """True when its helper can have typed a line into the window of task row `t`'s current attempt: a poll answer gave
    that attempt's start again after the one that handed it out (events.signalled), or its session read it. A report
    of an untaken line before that is of the window of an earlier attempt (Handler.helper_dialog)."""
    return bool(q1("SELECT 1 FROM events WHERE agent=? AND task=? AND kind='task' AND "
                   "COALESCE(json_extract(extra, '$.attempt'), 1)=? AND (signalled IS NOT NULL OR read_at IS NOT NULL) "
                   "LIMIT 1", (t["owner"], t["id"], t["attempt"])))


def live_reason(t, state, but=None):
    """The first live reason of open task row `t` at a turn end of its current attempt (plan C9): (kind, words), or
    None when nothing waits for it. Kind "shell" is a background command or monitor of a Claude session, which counts
    after one acknowledgment; a background subagent counts as it is; a Codex background command is data only."""
    tid, owner = t["id"], t["owner"]
    hold = active_hold(tid)
    if hold:
        return "hold", held_word(hold)
    lim = task_limit(t)                 # its agent's own limit, or for a screen task its screen route's
    if lim:
        return "limit", f"{owner}'s usage limit" if limit_route(lim) == "primary" else \
            f"the usage limit of {limit_words(lim)}"
    if os_user_held(owner):             # one OS user for each agent: the hub holds it, and it waits
        return "os_user", os_user_held_words(owner)
    if sign_in_waits(t):
        # It waits for its agent's sign-in, or for the machine's word after a turn that its provider refused for want
        # of it (the record asked for that word: status_now), or for its fresh start after it (liveness). Not a
        # decision: turn_end_check leaves the turn undecided, and decides it again once this is over.
        return "sign_in", f"{owner}'s sign-in"
    found = q1("SELECT id FROM reminders WHERE task=? AND done=0 ORDER BY id", (tid,))
    if found:
        return "reminder", f"R-{found['id']}"
    found = q1("SELECT id FROM questions WHERE task=? AND answer IS NULL AND assumed IS NULL ORDER BY id", (tid,))
    if found:
        return "question", f"Q-{found['id']}"
    found = q1("SELECT id FROM prompts WHERE task=? AND decision IS NULL ORDER BY id", (tid,))
    if found:
        return "prompt", f"P-{found['id']}"
    found = secret_wait(tid)            # owner feature secret_requests: the owner's secret, until it reaches the task
    if found:
        return "need", f"N-{found['id']}"
    found = browser_place_wait(t)       # build plan 04 (D10): its browser waits for a place of its server, as told
    if found:
        return "place", f"a browser place on {found}"
    if waits_on_parts(tid):
        return "parts", "its open subtasks"
    found = q1("SELECT id, checker FROM outcomes WHERE task=? AND state='unknown' AND checker<>'' ORDER BY id LIMIT 1",
               (tid,))
    if found and not own_check(t):      # the owner, 23 November 2026: its line, or the owner, checks what it did, and
        # the gate waits; a session that can record keeps its nudges, so that a resumed task never stalls in silence
        return "outcome", f"{holder(found['checker'])}'s check of O-{found['id']}"
    if unread_for(t, but):
        return "unread", "a message that its session has not read"
    found = waits_on_message(tid)
    if found:
        return "message", f"AM-{found['id']}"
    if open_job(tid):
        return "job", "a job of its machine"
    calls = [(call, c[0] or "a command") for call, c in ((state or {}).get("calls") or {}).items() if c[2]]
    agents_ = [c for c in calls if not str(c[1]).startswith(SHELL_TITLES)]
    if agents_:
        return "subagent", agents_[0][1]
    if calls:
        return "shell", calls[0]
    return None


def open_agents(t):
    """The titles of the subagents and workflows that run in the background of task row `t`'s current attempt, the
    first started first: each counts as work until its own end notice (plan C1, live_reason), and a delivery stops it
    with the session (AUTONOMY.md decision 41). A background command or monitor is none of them. Commits nothing."""
    calls = (turn_state(t["id"], t["attempt"]) or {}).get("calls") or {}
    return [c[0] or "a subagent" for c in sorted(calls.values(), key=lambda c: c[1] or 0)
            if c[2] and not str(c[0] or "").startswith(SHELL_TITLES)]


def turn_end_check(t, state, t0, force=False, untaken=False):
    """The decision at one stored turn end of task row `t`'s current attempt (plan C9), once for each (attempt, turn
    index) unless forced (a line that was not taken changes what waits). Returns what it did, for the log and tests.
    untaken: the decision at its helper's report that the session took neither line of its messages (helper_dialog).
    No line of the hub's own ask would reach it either (line_untaken), so with nothing waiting its requester hears at
    once (the review of 20 November 2026: a session with its tools that read nothing was asked, and nobody heard)."""
    tid, attempt = t["id"], t["attempt"]
    if t["state"] in TERMINAL or not state or state.get("running") or not state.get("turns"):
        return None
    if is_conversation_task(t):         # AUTONOMY.md P2: no turn-end chase; the person's next message is its event
        return None
    key = f"{attempt}:{state['turns']}"
    if not force and kv_get(f"turn_checked:{tid}") == key:
        return None
    if space_wake_held(t):              # its session is over: no line brings it on, and nobody is asked to decide
        return None
    if answer_question_of(tid) is not None:     # B5's way up: no line, and a rest with no answer declines
        done = answer_turn_end(t, state, t0)    # once for each stored turn, as below: a tick decides no old rest again
        if done != "busy":                      # a call in the background: the same turn is decided at its end
            kv_set(f"turn_checked:{tid}", key)
        return done
    reason = live_reason(t, state)
    if reason and reason[0] == "sign_in":
        # A wait for the agent's sign-in decides nothing yet: the turn stays undecided, and the tick decides it again
        # (turn_end_sweep) when the wait is over. A decision now would leave a turn that ended with nothing waiting
        # without its "nothing is waiting" for ever, after a sign-in as before it. Nothing is written meanwhile.
        return "sign_in"
    kv_set(f"turn_checked:{tid}", key)
    up = q1("SELECT started, created FROM attempts WHERE task=? AND attempt=?", (tid, attempt))
    if (not reason or reason[0] == "unread") and state["turns"] >= 2 and state.get("how") == "end_turn" and \
            not state.get("limited") and up is not None and not up["started"] and \
            float(kv_get(f"untaken:{t['owner']}:{tref(tid)}") or 0) > (up["created"] or 0) and \
            not any(c[2] for c in (state.get("calls") or {}).values()):
        # Two normal turns and not one call of the hub's tools on its own route, the helper's word that the session
        # did not take a line of the hub (plan C5: a session that works in its shell alone, as a Codex session that
        # got its task in its first prompt can, takes it), and nothing running in the background: the tools never
        # reached the session, which cannot read, ask or deliver, so an unread line waits for
        # nobody (T-1758 on 20 November 2026: its tools/list timed out in a slow minute of the hub, and its live
        # window was asked five times). A failed or stopped turn has its own way (a pause, a hold).
        kv_set(f"turn_empty:{tid}", None)
        return tools_never_came(t, t0)
    stretch = json.loads(kv_get(f"turn_empty:{tid}") or "null")
    if stretch and stretch.get("attempt") != attempt:
        stretch = None
    if reason and reason[0] == "unread" and stretch and state["turns"] > stretch["turn"]:
        # The hub's own continue line, unread after a turn of the session that ended after it, is no live reason:
        # the session did not read it, so this turn is the second empty one unless something else waits. A session
        # that could not call (T-1758 on 20 November 2026) was asked five times, and its requester never heard.
        reason = live_reason(t, state, but=stretch["event"])
    if reason and reason[0] == "shell":
        call, command = reason[1]
        if kv_get(f"turn_ack:{tid}") != f"{attempt}:{call}":         # once for each background command
            kv_set(f"turn_ack:{tid}", f"{attempt}:{call}")
            emit(t["owner"], "say", TURN_ACK.format(task=tref(tid), command=command), task=tid)
            emit(t["requester"], "say", f"[hub] {tref(tid)} ({t['title']}, owner {t['owner']}) ended a turn with "
                 f"{command} running in the background; the hub counts it as work.", task=tid, extra=QUIET_SAY)
            kv_set(f"turn_empty:{tid}", None)
            return "ack"
        kv_set(f"turn_empty:{tid}", None)
        return "background"
    if reason:
        kv_set(f"turn_empty:{tid}", None)       # a live reason ends the empty stretch
        return reason[0]
    if any(not kv_get(f"takeover_told:{r['id']}") for r in takeover_failed_rows(t)):
        # build plan 04, S6: the owner's answer that its session cannot get (takeover_failed) makes this no empty turn
        # of the agent's, which "nothing is waiting" would tell it: its line hears that cause first, once, from
        # liveness, now that the session is idle (takeover_unheard). After that notice an empty turn is one as any other
        kv_set(f"turn_empty:{tid}", None)
        return "takeover"
    if stretch and q1("SELECT 1 FROM events WHERE agent=? AND task=? AND kind='say' AND id>? LIMIT 1",
                      (t["owner"], tid, stretch["event"])):
        stretch = None                          # a message came between: a new stretch
    closed = shell_off(t["owner"])          # support plan F1, H7: its own tools, and no words of it go up
    step = browser_step(tid)                # R7b: STEP_TOOLS, and no word of the team's work
    untaken = untaken or untaken_since_read(t)      # the report came while this turn ran
    if not stretch and not untaken:
        chase = requester_chase(t["owner"], t0, task=t) if gives_subtasks(t["owner"]) and not closed and not step \
            else None
        if chase:           # a lead whose own team waits on it gets that, in place of the continue
            event = emit(t["owner"], "say", chase[0], task=tid)
            chased(t["owner"], chase[1], event)
        else:
            event = emit(t["owner"], "say", (TURN_CONTINUE_STEP if step else TURN_CONTINUE_CLOSED + (
                TURN_CLOSED_TIME if session_holds(t["owner"], tid, "set_reminder") else "") if closed else
                TURN_CONTINUE_UP if question_up_task(tid) else TURN_CONTINUE).format(task=tref(tid)), task=tid)
        kv_set(f"turn_empty:{tid}", json.dumps({"attempt": attempt, "turn": state["turns"], "event": event, "told": 0}))
        log("hub", f"{tref(tid)} ended a turn with nothing waiting; {t['owner']} was asked once")
        return "continue"
    if stretch and stretch.get("told"):
        # The requester knows; nothing more until an event. A turn of its own (the end of a background command) took
        # off its Stalled mark: it is as stuck as when the requester was told (Fable's validation, 20 November 2026).
        q("UPDATE tasks SET nudge_level=2, nudged_at=COALESCE(nudged_at, ?) WHERE id=? AND nudge_level<>2", (t0, tid))
        return "quiet"
    said = clip((state.get("said") or "").strip(), 600) or "nothing"
    if not untaken:
        ended = "two turns in a row with nothing waiting for it, and it was asked once"
    else:           # the untaken report, also of a session asked once that took that line neither
        ended = "its turns with nothing waiting for it, and it took none of the lines of its messages"
        stretch = stretch or {"attempt": attempt, "turn": state["turns"], "event": q1(    # its newest event stands for
            "SELECT COALESCE(MAX(id), 0) m FROM events WHERE agent=? AND task=?", (t["owner"], tid))["m"]}  # its own
        stretch["untaken"] = 1          # tasks_stuck's words
    stretch["told"] = 1
    kv_set(f"turn_empty:{tid}", json.dumps(stretch))
    q("UPDATE tasks SET nudge_level=2, nudged_at=? WHERE id=?", (t0, tid))
    words = (f"turns={state['turns']}, words=not_passed_on (its Shell box is off)." if closed else
             f"turns={state['turns']}, words=not_passed_on (work for one person: its words are that person's)."
             if w1_run_task(t) else f"Its last words: \"{said}\"")        # W1 2.3: its line reads its state
    stuck_told(tid, emit(t["requester"], "say", f"[hub] {tref(tid)} ({t['title']}, owner {t['owner']}) ended {ended}. "
                         f"{words} Decide what to do: answer it, steer it, restart_task, or cancel_task.", task=tid))
    log("hub", f"{tref(tid)} ended {'its turns, its lines untaken' if untaken else 'two empty turns in a row'}; "
        f"{t['requester']} was told")
    return "told"


NO_TOOLS_WHY = "its session's tools did not reach it, so it could not read, ask or deliver"


def tools_never_came(t, t0):
    """turn_end_check's step for a live session that never got its tools: restart_task's own stop and restart, in the
    name of the agent that acts for it (its requester, or the fleet manager for a lead that cannot: acts_for), so that
    the helper confirms the stop of the old window and its processes before the new attempt starts (plan C6). The hub
    restarts an attempt that it did not restart itself; when its own restart also gets no tools, that agent hears,
    once, and nothing more starts by itself (kv no_tools:<task>: the attempt that the hub restarted, or "told:<n>").
    Under LOCK, from a fresh read: the helper's untaken report and the turn's records can decide one turn together."""
    with LOCK:
        tid, checked = t["id"], t["attempt"]
        t = q1("SELECT * FROM tasks WHERE id=?", (tid,))
        if not t or t["state"] in TERMINAL or t["attempt"] != checked or active_hold(tid) or space_wake_held(t):
            return "held"           # ended, started again or held since the caller's check: nothing to decide
        mark, attempt = kv_get(f"no_tools:{tid}") or "", t["attempt"]
        by = manager_name() if lead_left(t["requester"], t) else t["requester"]    # who acts for it, as acts_for
        if mark == f"told:{attempt}":
            # A new turn took off its Stalled mark (a turn is an event): it is as stuck as it was when told.
            q("UPDATE tasks SET nudge_level=2, nudged_at=COALESCE(nudged_at, ?) WHERE id=? AND nudge_level<>2",
              (t0, tid))
            return "no_tools"
        if mark == str(attempt - 1):        # the hub's own restart of the attempt before, and again no tools
            kv_set(f"no_tools:{tid}", f"told:{attempt}")
            # The Stalled mark (nudged_at), as for two empty turns (the review of 20 November 2026). When a lead leaves
            # this notice unread, the hub passes it to the manager (lead_unread_sweep).
            q("UPDATE tasks SET nudge_level=2, nudged_at=? WHERE id=?", (t0, tid))
            said = clip((turn_state(tid, attempt) or {}).get("said") or "", 600).strip() or "nothing"
            words = ("words=not_passed_on (its Shell box is off)." if shell_off(t["owner"]) else
                     "words=not_passed_on (work for one person: its words are that person's)." if w1_run_task(t)
                     else f"Its last words: \"{said}\"")
            stuck_told(tid, emit(by, "say", f"[hub] {tref(tid)} ({t['title']}, owner {t['owner']}) was started again "
                                 f"once, and again {NO_TOOLS_WHY}. {words} The hub starts it no more by itself. Restart "
                                 f"it with restart_task when the cause is gone, or cancel it.", task=tid))
            log("hub", f"{tref(tid)} on {t['owner']}: its tools did not reach two sessions; {by} was told")
            return "no_tools"
        kv_set(f"no_tools:{tid}", str(attempt))
        extra = control_extra(t, 0, "stop")
        with transaction():
            hid = DB.execute("INSERT INTO holds(task,kind,by,note,state,created,attempt) VALUES(?,'stop',?,?,"
                             "'requested',?,?)", (tid, by, NO_TOOLS_WHY, t0, attempt)).lastrowid
            event_rows([(t["owner"], "control", tid, f"stop {tref(tid)}", dict(extra, hold=hid))], t0)
            DB.execute("INSERT OR REPLACE INTO restart_holds(hold,by,reason,created,state) VALUES(?,?,?,?,'pending')",
                       (hid, by, NO_TOOLS_WHY, t0))
        log("hub", f"{tref(tid)} on {t['owner']}: its tools did not reach its session; restart H-{hid} requested")
    restart_continue(hid)
    return "restart"


def turn_end_sweep(t0):
    """The tick's reconcile of the turn-end check (plan C9): each open task whose current attempt has a stored turn
    end that was not decided yet, as after a hub restart between the store and the decision."""
    for t in q(TASKS_OPEN):
        state = turn_state(t["id"], t["attempt"])
        if state and not state.get("running") and state.get("turns") and \
                kv_get(f"turn_checked:{t['id']}") != f"{t['attempt']}:{state['turns']}":
            turn_end_check(t, state, t0)


def requester_chase(agent, t0, task=None):
    """What `agent` read as a requester and left open (plan C9): each blocking question, permission prompt, result to
    check and report to decide, once each, in one message: (its text, the keys it names; chased keeps them once the
    message is written), or None when nothing new is left open. For the manager at its
    closing empty read, and for a lead at a turn end of its task session (task: that task, whose subtasks it is).

    A question is its holder's, the `requester` that answer pass_up moves: a lead's are the ones filed under the
    session's task, however far down their task is (questions_under). The manager's also hold what a lead can no
    longer act on (lead_left): its questions, prompts and results, as report_for_manager hands it the reports."""
    scope = (f"AND t.parent={task['id']}" if task else "")
    # what it read: an item from before its newest read, which is when the message that told it was in front of it
    # (an answer task's lines are no read of it: their session is its own, and the hub marks some read itself)
    read = q1(f"SELECT MAX(read_at) at FROM events WHERE agent=? AND read_at IS NOT NULL AND {EVENTS_NOT_ANSWER}",
              (agent,))["at"] or 0
    for_lead = not task and agent == manager_name()         # the manager acts for a lead that cannot
    items = []
    asked = questions_under(agent, task["id"]) if task else \
        q(f"SELECT q.* FROM questions q JOIN tasks t ON t.id=q.task WHERE q.answer IS NULL AND "
          f"q.answer_task IS NULL AND {OPEN_TASK.replace('state', 't.state')} ORDER BY q.id")     # not B5's way up's
    for r in asked:
        if r["requester"] == agent or (for_lead and lead_left(r["requester"], get_task(r["task"]))):
            if r["assumed"] is None and r["asked"] < read:
                items.append((f"Q-{r['id']}", f"Q-{r['id']} on {tref(r['task'])} waits for your answer: "
                                              f"{clip(r['text'], 160)}"))
    for r in q(f"SELECT p.id, p.task, p.tool, t.requester FROM prompts p JOIN tasks t ON t.id=p.task WHERE "
               f"(t.requester=? OR ?) AND p.decision IS NULL AND p.created<? {scope}", (agent, for_lead, read)):
        if r["requester"] == agent or lead_left(r["requester"], get_task(r["task"])):
            items.append((f"P-{r['id']}", f"P-{r['id']} on {tref(r['task'])} waits for decide_permission "
                                          f"({r['tool']})"))
    for r in q(f"SELECT t.* FROM tasks t WHERE (t.requester=? OR ?) AND t.state IN ('completed','failed','rejected') "
               f"AND t.accepted IS NULL AND t.delivered<? {scope}", (agent, for_lead, read)):
        if r["requester"] == agent or lead_left(r["requester"], r):
            items.append((tref(r["id"]), f"{tref(r['id'])} ({clip(r['title'], 80)}) ended {r['state']}: check_result"))
    # b5-privacy.md, R3: a session whose label is a person's decides no report (APART_REPORT), so none is chased there
    for r in [] if task and apart_task_person(task["id"]) is not None else open_reports(kinds=False):
        sub = q1("SELECT parent FROM tasks WHERE id=?", (r["from_task"],)) if task and r["from_task"] else None
        mine = (r["to_agent"] == agent and (not task or (sub and sub["parent"] == task["id"]))) or \
            (not task and agent == manager_name() and report_for_manager(r))     # a lead can no longer decide it
        if mine:            # a report is in the lists the receiver reads (see_team, its start), not in a message
            items.append((upref(r["id"]), f"{upref(r['id'])} [{r['kind']}] from {r['from_agent']} waits for "
                                          f"decide_report: {clip(r['text'], 120)}"))
    new = [(k, line) for k, line in items if not kv_get(f"chased:{agent}:{k}")]
    if not new:
        return None
    return ("[hub] You read these and left them open:\n" + "\n".join(f"  {line}" for _, line in new) +
            "\nSettle each one, or say why it waits.", [k for k, _ in new])


def chased(agent, keys, event_id):
    """The message that named each of these items to `agent` (requester_chase): each is named once. When a lead had a
    turn after this message and left it unread, the hub passes its reports to the manager (lead_unread_sweep, plan
    C10)."""
    for k in keys:
        kv_set(f"chased:{agent}:{k}", event_id)


def open_call(task_id, attempt):
    """The longest-running tool call of this attempt that the session has not finished, or None: (title, started).
    A background command, monitor or subagent counts until its own end notice (plan C1)."""
    calls = (turn_state(task_id, attempt) or {}).get("calls") or {}
    if not calls:
        return None
    title, started, _ = min(calls.values(), key=lambda c: c[1] or 0)
    return title or "a tool call", started


def holder(by, cap=False):
    """Who holds or resumes a task, in words: "the owner", "the hub", or an agent's name (not "the leo": the review of
    20 November 2026). cap: at the start of a sentence."""
    words = f"the {by}" if by in ("owner", "hub") else by
    return words[:1].upper() + words[1:] if cap else words


def held_word(hold):
    return f"{'paused' if hold['kind'] == 'pause' else 'stopped'} by {holder(hold['by'])}"


def lasting_hold(task_id):
    """The hold of a task that stands still until somebody resumes it, or None. The stop of a restart that still goes on
    is none: the hub starts the task's next session by itself (restart_continue)."""
    h = active_hold(task_id)
    return None if h is None or q1("SELECT 1 FROM restart_holds WHERE hold=? AND state='pending'", (h["id"],)) else h


def session_alive(agent, task_id):
    """True when the agent's helper listed this task's window at its latest check-in, and is online."""
    row = q1("SELECT alive, alive_ts, last_seen FROM agents WHERE name=?", (agent,))
    quiet = quiet_for(row["last_seen"], now()) if row else None
    return bool(listed(row) and quiet is not None and quiet < CFG.get("offline_after", 90) and
                tref(task_id) in (row["alive"] or "").split(","))


def attempt_event(t, note="", resume=True):
    """emit's row for the start of the next attempt of task row `t` (see event_rows). resume: True, or PARK_MESSAGE
    for the attempt that a message starts for a parked task, whose start does not say to go on with the task. For a
    conversation task, which gets no start (attempt_rows): the row with the words that its conversation reads."""
    if is_conversation_task(t):
        return t["owner"], "say", t["id"], "[hub] " + note, None
    opening = stable_opening(t["owner"], t["needs"])
    return (t["owner"], "task", t["id"],
            start_text(t["owner"], t["id"], resume=resume, note=note, row=t, opening=opening),
            dict({"needs": t["needs"], "resume": True, "attempt": t["attempt"] + 1, "generation": kv_get("db_id")},
                 **stable_extra(t["owner"], opening, t["needs"], task=t["id"]),
                 **closed_extra(t["owner"], t["responsibility"], (question_record(t["id"]) or {}).get("record"),
                                task=t["id"], trigger_id=t["trigger_id"], conversation=t["source_conversation"])))


def stable_extra(agent, opening, needs=None, task=None):
    """What a start event says to a helper that starts the session with its stable text first (plan P9.2): how the
    session gets its task, and the parts of the rules it reads. Nothing for a start as before, but the parts for a task
    of these needs that runs in the screen runner (lifecycle.app_server_task), on a helper that gives them to its
    runner (helper feature runner_rules): its thread has them after RULES.md as its developer instructions, which Codex
    builds again when it compacts the thread (20 November 2026, lanes/agent-context-size.md). Its task text still
    names their files to read, as a start as before has it, so a thread that lacks one reads it: an older runner
    ignores the parts. read_row: admit_task runs this inside the transaction that writes the task. task: the task
    whose start this is; an answer task of B5's way up reads ANSWER_RULES, never the holder's own parts."""
    answer = answer_question_of(task) is not None
    if opening:
        return {"opening": opening, "rules": list(ANSWER_RULES) if answer else rules_parts(agent)}
    if answer:
        return {}
    if not needs or not app_server_task(agents().get(agent) or {}, needs):
        return {}
    features = start_features(agent)
    return {"rules": rules_parts(agent)} if RUNNER_RULES in features else {}


def start_features(agent):
    """The helper features of the agent's last status report (lifecycle.FEATURES), as a start event reads them: by
    read_row, because admit_task writes that event inside the transaction of its task, where helper_features, which
    commits, may not run."""
    st = read_row("SELECT data FROM machine_status WHERE agent=?", (agent,))
    try:
        return (json.loads(st["data"]).get("features") or []) if st else []
    except (TypeError, ValueError):
        return []


def attempt_rows(t, reason, event, t0, counted=False):
    """Inside a transaction: the next attempt of task row `t` and its start event. A new attempt number without its
    start event would leave a task that no helper starts. Every new attempt of a task is made here (a restart, a
    fresh start, a reminder, a usage-limit reset, a resume), so the owner's unread steers move to it here too, and so
    here no task that came from a wake of a newer release gets one (space_wake_held), whoever asks.

    So the rule for a conversation task is here as well: it gets no start event. A start opens a window T-<id> with a
    task session's tools beside the conversation's own window, whatever that conversation may use now, and no reply of
    it reaches the person. Its conversation goes on instead (conversation_goes_on_rows), in the same attempt, or after
    a hold in the next one (conversation_attempt_rows)."""
    in_transaction("attempt_rows")
    if space_wake_held(t):
        return
    if is_conversation_task(t):
        conversation_goes_on_rows(t, event, t0)
        return conversation_attempt_rows(t, reason, t0) if reason == "resume" else None
    DB.execute("UPDATE tasks SET attempt=attempt+1, restarts=restarts+?, missing_since=?, started=?, nudge_level=0 "
               "WHERE id=?", (1 if counted else 0, t0 if counted else None, t0, t["id"]))
    # plan C10: a new attempt moves the task again, so what its stuck notice said is over (tasks_stuck), and a new
    # session has no frozen screen (C2), and no question or usage-limit menu on it yet (runtime gaps C1)
    DB.execute("DELETE FROM kv WHERE k IN (?,?,?,?)", (f"stuck_notice:{t['id']}", f"screen_frozen:{t['id']}",
                                                       f"screen_question:{t['id']}", f"screen_limit:{t['id']}"))
    # and what the old session had read is not what the new one reads: its start is the new base (SEEN_KEY)
    DB.execute("DELETE FROM kv WHERE k LIKE ?", (f"{SEEN_KEY}{t['id']}:%",))
    seen_start_row(t["id"])
    # So the task no longer waits on the old session's screen: it waits on the question that it asked, if one is open,
    # as when the question on its screen goes (helper_dialog). A question that the new session shows reaches the
    # requester again (screen_told); until the review of 29 October 2026 the wait stayed, and that one reached nobody.
    DB.execute("UPDATE tasks SET waiting_on=(SELECT 'Q-' || id FROM questions WHERE task=? AND answer IS NULL AND "
               "assumed IS NULL ORDER BY id LIMIT 1) WHERE id=? AND waiting_on='its screen'", (t["id"], t["id"]))
    DB.execute("UPDATE attempts SET ended=COALESCE(ended,?) WHERE task=? AND attempt=?", (t0, t["id"], t["attempt"]))
    DB.execute("INSERT INTO attempts(task,attempt,created,reason) VALUES(?,?,?,?)", (t["id"], t["attempt"] + 1, t0, reason))
    # The session that asked is gone, and a prompt never expires by itself (plan C7): it ends here, unanswered.
    DB.execute("UPDATE prompts SET decision='expired', decided=?, reason=? WHERE task=? AND decision IS NULL AND "
               "kind<>'code'", (t0, PROMPT_REPLACED, t["id"]))
    DB.execute("UPDATE tasks SET state='working', waiting_on=NULL WHERE id=? AND state='input-required' AND "
               "waiting_on LIKE 'P-%'", (t["id"],))
    secret_rewait(t["id"])          # the owner's secret holds it still (secret_requests)
    event_rows([event], t0)
    if answer_question_of(t["id"]) is None:     # B5's way up: as admit_task, an answer task's start shows none of them
        if event[1] == "task" and event[2] == t["id"]:
            memory_shown_rows(t["owner"], t["id"], t["attempt"] + 1, t0)
            seen_notes_row(t["owner"], t["id"], str(event[3]))
        waiting_say_rows(t["owner"], t["id"])
        if reason != PARK_MESSAGE:      # the start of the work says it too, after the sessions of messages
            feedback_rows(t["owner"], t0, t["id"])
    else:
        answer_attempt_rows(t, t0)
    carry_steers(t)


PROMPT_REPLACED = "The session that asked was replaced before a decision reached it, so it did not run."
HOOK_POLL = 25      # seconds one ask of a polling hook is held before its `pending` answer: a transport step (plan C7)
PROMPT_POLLS = "prompt_polls"       # the helper feature: its hooks and runners ask again until a decision


def conversation_attempt_rows(t, reason, t0):
    """Inside a transaction: the next attempt of conversation task row `t` after a hold (attempt_rows), with no start
    event. The vault sends no more request of an attempt that a hold stopped, and a second restart on the same facts is
    refused by the number (restart_task). A call that runs is fenced by it too, so what stops no attempt, as a reminder
    or a reset, gives none.

    The conversation's session goes on, so its turn state goes with it: with none, its open window counts as a turn that
    runs (running_turns), and an update waits for it. The hold ended the permission prompt that the task waits at. Its
    hook says so, but not when its machine stopped, so that wait ends here, as in attempt_rows."""
    in_transaction("conversation_attempt_rows")
    was = (t["id"], t["attempt"])
    DB.execute("UPDATE tasks SET attempt=attempt+1 WHERE id=?", was[:1])
    DB.execute("UPDATE tasks SET state='working', waiting_on=NULL WHERE id=? AND state='input-required' AND "
               "waiting_on LIKE 'P-%'", was[:1])
    DB.execute("UPDATE attempts SET ended=COALESCE(ended,?) WHERE task=? AND attempt=?", (t0, *was))
    DB.execute("INSERT INTO attempts(task,attempt,created,reason,turn) VALUES(?,?,?,?,(SELECT turn FROM attempts WHERE "
               "task=? AND attempt=?))", (t["id"], t["attempt"] + 1, t0, reason, *was))
    carry_steers(t)


def attempt_place(t):
    """Where the next attempt of task row `t` runs (attempt_rows), for the requester of a restart."""
    n = t["attempt"] + 1
    return f"in its conversation, as attempt {n}, as soon as that can run" if is_conversation_task(t) else \
        f"in a new session, as attempt {n}"


def new_attempt(t, reason, note="", counted=False):
    """Start the task again in a new fenced session. Earlier attempts can no longer report. The attempt and its start
    event are written together, or not at all."""
    event = attempt_event(t, note, PARK_MESSAGE if reason == PARK_MESSAGE else True)
    with transaction():
        attempt_rows(t, reason, event, now(), counted)


# Plan P9.10: a task's session that the session reuse rule finds cold, grown past its start or on another runtime,
# model or effort (lifecycle.session_reuse) is not told of its new message: the task starts fresh, in a new attempt
# with the hub's short brief, and that session reads the message. The helper asks with POST /helper/fresh (helper
# feature fresh_tasks); a lane whose message would wake an open session can call fresh_attempt the same way.
FRESH_REASON = "fresh"


def fresh_refusal(t, attempt):
    """Why the session of task row `t` at `attempt` may not start fresh now, or None: what that session holds open
    would be lost with it, or the hub already decides its next start."""
    if t["state"] in TERMINAL:
        return f"{tref(t['id'])} is {t['state']}"
    if space_wake_held(t):
        return space_wake_refusal(t["id"])
    if attempt != t["attempt"]:
        return f"{tref(t['id'])} is at attempt {t['attempt']}, not {attempt}"
    if active_hold(t["id"]):
        return f"{tref(t['id'])} is held"
    lim = task_limit(t)                 # its agent's own limit, or for a screen task its screen route's
    if lim:
        return f"{t['owner']} is at a usage limit" if limit_route(lim) == "primary" else limit_until_words(lim)
    if os_user_held(t["owner"]):
        return f"{t['owner']} {os_user_hold_reason(t['owner'])}, so the hub holds it"
    if waits_for_sign_in(t):
        return f"{t['owner']} is not signed in"
    if q1("SELECT 1 FROM prompts WHERE task=? AND decision IS NULL LIMIT 1", (t["id"],)):
        return "a permission prompt of its session waits for a decision"
    if open_job(t["id"]):
        return "a job of its machine runs for it"
    state = turn_state(t["id"], t["attempt"]) or {}
    if state.get("running"):
        return "a turn of its session runs"
    if any(call[2] for call in (state.get("calls") or {}).values()):
        return "a command of its session runs in the background"
    return None


def fresh_attempt(t, why):
    """Start the task of row `t` once more in a new session (plan P9.10): its start is the hub's short brief of what
    the attempt before it did (attempt_event), and its unread messages wait for it, the owner's steers included
    (carry_steers). Not a restart that counts, because nothing was lost. Check fresh_refusal first. why: what the
    reuse rule said of that session, a clause from lifecycle.session_reuse ("its cache is cold after ..."), or a state
    from an older helper or none ("cold"). Returns the new attempt."""
    why = why if why.split(" ", 1)[0] in ("it", "its") else f"it was {why}"
    new_attempt(t, FRESH_REASON, note=f"The session before this one was not used again, because {why}. This session "
                                      f"starts fresh, with what the attempt before it did.")
    log("hub", f"{tref(t['id'])} starts fresh in attempt {t['attempt'] + 1}, because {why}")
    return t["attempt"] + 1


# Runtime gaps C1 (29 October 2026): a question on a task session's own screen that no hook carries stopped every
# recovery. A line typed there could answer it, so nothing was typed, and the requester was told to have somebody look
# at that machine, where nobody sits. A helper with stuck_screens says, with the question, the attempt of the window
# that it read and whether the session stood still since the question showed: no record and no running turn on its
# screen. Then the hub starts the task once in a new attempt, whose start closes that window (Helper.handle), when
# nothing that the session holds open would be lost (fresh_refusal); the next such question of the task goes to its
# requester. A card in the middle of a turn is refused there, and the requester's restart_task is the backstop. The
# runtime's usage-limit menu is not such a question: the helper never answers it, because one of its choices buys
# usage, and the reset of the hold starts the task again (resume_held).
STUCK_SCREENS = "stuck_screens"     # the helper feature: it says whether a screen stood still, and names the limit menu
SCREEN_REASON = "screen question"   # the reason of the one new attempt that a question on its screen gives a task
LIMIT_RESET = "limit reset"         # the reason of the new attempt that a usage limit's reset starts


def screen_mark(task_id):
    """What its helper last said of a question on the screen of a task's session (runtime gaps C1): {attempt, at,
    still}, or None. A read that commits nothing."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"screen_question:{task_id}",))
    try:
        mark = json.loads(row["v"]) if row else None
    except (TypeError, ValueError):
        return None
    return mark if isinstance(mark, dict) else None


def screen_stuck(t):
    """True when the session of task row `t` stands at a question on its own screen (runtime gaps C1): its helper said
    that nothing moved since the question showed, and no record of the attempt reached the hub since that word. It
    runs nothing that a release could cut (running_turns). A session whose records move still counts, whatever its
    screen shows: a screen's class is a guess, and a diff on it can hold the words of a question."""
    mark = screen_mark(t["id"])
    if not mark or mark.get("attempt") != t["attempt"] or mark.get("still") is not True:
        return False
    return not read_row("SELECT 1 FROM thread_events WHERE task=? AND attempt=? AND created>? LIMIT 1",
                        (t["id"], t["attempt"], mark.get("at") or 0))


def screen_next(requester):
    """The requester's last step for a question on a session's own screen (runtime gaps A6). A lead has no
    raise_needs_you, so it passes it up to its own requester instead."""
    step = "raise a Needs-you item" if requester == manager_name() else "pass it up to your own requester"
    return f"{step} only if the same question comes back"


def screen_told(t, agent, why):
    """Tell the requester of task row `t`, once while it waits on its screen, that its session shows a question there
    (runtime gaps C1, A6): restart_task first. why: what follows the words "on its own screen"."""
    if answer_question_of(t["id"]) is not None:     # B5's way up: no agent may restart it, so the hub does
        if t["owner"] == agent:
            answer_again(t, "stands at a question on its screen", now())
        return
    if t["waiting_on"] == "its screen":
        return
    q("UPDATE tasks SET waiting_on='its screen' WHERE id=?", (t["id"],))
    emit(t["requester"], "say", f"[hub] {agent}'s session for {tref(t['id'])} ({t['title']}) shows a question on its "
         f"own screen{why}. Start it again with restart_task (expected_attempt {t['attempt']}); "
         f"{screen_next(t['requester'])}.", task=t["id"])
    log("hub", f"{tref(t['id'])} on {agent} is stuck at a question on its screen")


def screen_attempt(t, agent):
    """The one new attempt that a question on the screen of task row `t` gives it (runtime gaps C1). None when it
    started one; else why it did not, in the words that screen_told puts after the question."""
    if kv_get(f"screen_restart:{t['id']}"):
        return ", again: the hub already started it once more for such a question"
    refused = fresh_refusal(t, t["attempt"])
    if refused:
        return f", which no person reads, and the hub starts no new session while {refused}"
    event = attempt_event(t, "Its session showed a question on its own screen, which no person reads, so this session "
                             "starts fresh with what the attempt before it did. Ask with ask_my_requester when you "
                             "need an answer.")
    with transaction():
        attempt_rows(t, SCREEN_REASON, event, now())
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (f"screen_restart:{t['id']}", str(t["attempt"] + 1)))
    log("hub", f"{tref(t['id'])} on {agent} starts again in attempt {t['attempt'] + 1}: its session stood at a "
               f"question on its screen")
    return None


def limit_reset_text(t):
    return (f"Your usage limit has reset. Continue {tref(t['id'])}. First check what was already done (rule 9): never "
            f"repeat an outside action that already happened.")


def limit_menu_reset(t):
    """True when the usage limit behind the menu that the session of task row `t` shows is over (runtime gaps C1): no
    limit holds its agent, the last thing the attempt did is a usage limit, and the limit that its record started has
    ended, or the record's own reset is past. A menu whose record has not reached the hub yet waits for the hold that
    the record starts, whose reset starts the task again (resume_held). The holds and the ends that count are those
    of the task's own route (task_route) and of the task itself (own_limit), and the agent's own hold, which holds
    all of its work."""
    if task_limit(t):
        return False
    last = read_row("SELECT type, data, created FROM thread_events WHERE task=? AND attempt=? AND "
                    "type NOT IN ('session','model','result') ORDER BY id DESC LIMIT 1", (t["id"], t["attempt"]))
    data = json.loads(last["data"]) if last and last["type"] == "error" else {}
    if data.get("code") != "usage_limit":
        return False
    resets = data.get("resets_at")
    return bool(isinstance(resets, (int, float)) and resets <= now() or read_row(
        f"SELECT 1 FROM agent_limits WHERE agent=? AND ended IS NOT NULL AND ended>=? AND ({LIMIT_ROUTE_SQL}=? OR "
        f"route='task' AND task=?) LIMIT 1", (t["owner"], last["created"], task_route(t["id"]), t["id"])))


def carry_steers(t):
    """Inside the transaction that makes the next attempt of task row `t` (attempt_rows): the owner's steers that no
    session of it has read move to the new attempt, unread. A steer is bound to its attempt (owner API 1.4), and
    read_messages and the delivery give a later attempt none, so a steer written while its session was quiet, or
    gone, was never read (the review's R2 and the verifier's D2, 27 and 28 October 2026). It is the owner's word
    about the task, so it goes with the task; a steer that a session read stays with its attempt. The other events
    of an attempt need nothing: its start is replaced, and its hold, prompts and jobs end or wait as before."""
    in_transaction("carry_steers")
    for e in read_rows("SELECT id, extra FROM events WHERE task=? AND kind='say' AND read_at IS NULL AND "
                       "json_extract(extra, '$.steer')=1", (t["id"],)):
        extra = json.loads(e["extra"])
        if extra.get("attempt", 1) == t["attempt"]:
            DB.execute("UPDATE events SET extra=? WHERE id=?", (json.dumps(dict(extra, attempt=t["attempt"] + 1)),
                                                                 e["id"]))
            DB.execute("UPDATE steers SET attempt=? WHERE event_id=?", (t["attempt"] + 1, e["id"]))


def control_extra(t, hid, kind):
    """The `extra` of the control event that has the helper pause or stop the session of task row `t` for hold `hid`."""
    return {"hold": hid, "action": kind, "attempt": t["attempt"], "generation": kv_get("db_id"),
            **({"browser_step": True} if browser_step(t["id"]) else {}),    # R7b: the helper ends the step's Chrome
            # call_api: how many requests of the task are not finished. The helper then needs the vault's proof
            # that they ended before it confirms.
            "requests": q1("SELECT COUNT(*) n FROM jobs WHERE kind='request' AND task=? AND attempt=? "
                           "AND finished IS NULL", (t["id"], t["attempt"]))["n"]}


def request_hold(task_id, kind, by, note="", press=False):
    """Save the hold first, then ask the owner's helper to interrupt the session. Returns (hold, changed). A hold of
    a task takes over the stop hold of a restart (restart_task): the restart is over, the hold is now this caller's,
    and nothing continues by itself. press: the owner's own Pause or Stop of this task (task_control_act), which makes
    its hold his; a hold that his goal or a parent of the task makes (goal_state_change, hold_subtasks) keeps its
    holder."""
    t = q1("SELECT * FROM tasks WHERE id=?", (task_id,))
    if not t:
        raise ToolError(f"There is no task {tref(task_id)}.")
    if t["state"] in TERMINAL:
        raise ToolError(f"{tref(task_id)} is already {t['state']}.")
    h = active_hold(task_id)
    # The manager's own `admin` changes no hold of another (the Door area's read of F6, claim 11, and its validator):
    # a hold of the owner's, of the hub's or of a restart's requester stays as it was, before any takeover of it.
    if h and CALL.hand == MANAGER_HAND and (h["by"], h["hand"]) != (by, MANAGER_HAND):
        return h, False
    taken = q1("SELECT * FROM restart_holds WHERE hold=?", (h["id"],)) if h else None
    if taken:           # the end of the restart, the hold's new holder and the message go together
        told = [(taken["by"], "say", filed_about(taken["by"], "say", task_id),
                 f"[hub] {holder(by, cap=True)} {'paused' if kind == 'pause' else 'stopped'} {tref(task_id)} ({t['title']}, "
                 f"owner {t['owner']}) while its restart waited. The restart is over: {tref(task_id)} starts no new "
                 f"session by itself. Only {holder(by)} resumes it.", None)] if taken["state"] == "pending" and by != taken["by"] else []
        with transaction():
            DB.execute("UPDATE restart_holds SET state='canceled' WHERE hold=? AND state='pending'", (h["id"],))
            DB.execute("UPDATE holds SET by=?, note=?, hand=? WHERE id=?",
                       (by, note or h["note"], h["hand"] if by == h["by"] else None, h["id"]))
            event_rows(told, now())
        h = active_hold(task_id)
        if told:
            log(by, f"took over H-{h['id']} of {tref(task_id)}: its restart is over")
    # The owner's press makes the hold his, also one that holds already at least as firmly: only he resumes it then
    # (the Door area's read of F6, claim 11, and its validator: the owner's Stop or Pause on a hold in the manager's
    # name, the hub's pause after a session's error included, stayed in the manager's name, and the manager's resume
    # lifted it).
    if h and press and by == "owner" and h["by"] != "owner":
        q("UPDATE holds SET by='owner', hand=NULL WHERE id=?", (h["id"],))
        h = active_hold(task_id)
    if h and h["state"] != "not_confirmed" and (h["kind"] == "stop" or kind == "pause"):
        return h, bool(taken)           # already held at least this firmly
    kind = "stop" if h and h["kind"] == "stop" else kind
    hand = MANAGER_HAND if CALL.hand == MANAGER_HAND else None      # a hold of the manager's own `admin`
    if h:
        q("UPDATE holds SET kind=?, state='requested', confirmed=NULL, detail=NULL WHERE id=?", (kind, h["id"]))
        hid = h["id"]
    else:
        hid = ins("INSERT INTO holds(task,kind,by,note,state,created,attempt,hand) VALUES(?,?,?,?,'requested',?,?,?)",
                  (task_id, kind, by, note, now(), t["attempt"], hand))
    # a permission prompt that is waiting gets its answer now, so the session is not left at a question
    q("UPDATE prompts SET decision='deny', reason=?, decided=?, by='hub' WHERE task=? AND decision IS NULL "
      "AND kind<>'code'", (f"{tref(task_id)} is held.", now(), task_id))
    q("UPDATE tasks SET nudge_level=0 WHERE id=? AND nudge_level=2", (task_id,))      # plan C9: a hold is an event
    emit(t["owner"], "control", f"{kind} {tref(task_id)}", task=task_id, extra=control_extra(t, hid, kind))
    if by != t["requester"]:
        verb = "paused" if kind == "pause" else "stopped"
        emit(t["requester"], "say", f"[hub] {holder(by, cap=True)} {verb} {tref(task_id)} ({t['title']}, owner "
             f"{t['owner']}). The hub is interrupting its session. Only {holder(by)} resumes it. Do not cancel or replace "
             f"it unless {holder(by)} asks.", task=task_id)
    log(by, f"{kind} for {tref(task_id)} saved as H-{hid}")
    return q1("SELECT * FROM holds WHERE id=?", (hid,)), True


def record_outcome_rows(h, ran=False):
    """Inside a transaction: after a confirmed stop, each effectful tool call with no finish, or cut off by the stop,
    is unknown. A session that ran but left no records (a screen runner, or a session older than records) is unknown
    as a whole."""
    in_transaction("record_outcome_rows")
    if ran and not read_row("SELECT 1 FROM thread_events WHERE task=? AND attempt=? LIMIT 1", (h["task"], h["attempt"])):
        DB.execute("INSERT OR IGNORE INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) VALUES(?,?,?,?,?,?,'unknown',?)",
                   (h["task"], h["attempt"], h["id"], f"attempt-{h['attempt']}",
                    f"Attempt {h['attempt']}: its actions were not recorded. Check what it did before it stopped", "other", now()))
        return [f"attempt-{h['attempt']}"]
    calls = {}
    for r in read_rows("SELECT type, data, created FROM thread_events WHERE task=? AND attempt=? "
                       "AND type IN ('tool_call','tool_call_update') ORDER BY id", (h["task"], h["attempt"])):
        d = json.loads(r["data"])
        if r["type"] == "tool_call":
            calls[d["tool_call_id"]] = dict(d, interrupted=False, ended=r["created"])
        elif d["tool_call_id"] in calls:
            calls[d["tool_call_id"]].update(status=d["status"], interrupted=d.get("interrupted", False), ended=r["created"])
    found = []
    for call, c in calls.items():
        if c["kind"] not in EFFECTFUL or c.get("server") == "fleet":
            continue            # fleet tools have hub receipts; reads change nothing
        cut = c["interrupted"] or (c["status"] == "failed" and c["ended"] >= h["created"])
        if c["status"] in ("pending", "in_progress") or cut:
            DB.execute("INSERT OR IGNORE INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) "
                       "VALUES(?,?,?,?,?,?,'unknown',?)", (h["task"], h["attempt"], h["id"], call, c.get("title"), c["kind"], now()))
            found.append(call)
    return found


def record_outcomes(h, ran=False):
    """record_outcome_rows on its own, for a caller that has no transaction of its own."""
    with transaction():
        return record_outcome_rows(h, ran)


def settle_hold(h, confirmed, detail, ran=False, ended=0):
    """ended: how many processes of the task the helper had to end. When no outcome of this hold explains them (a
    background shell whose call ended at once), they become one unknown outcome, so Resume still needs a check.
    An open call that an earlier hold of the attempt recorded explains nothing: that hold ended its processes."""
    state = "stopped" if confirmed else "not_confirmed"
    t0 = now()
    if removed_task(h["task"]) and detail:      # a task of a removed person's conversation: the helper's words can
        detail = REMOVED_WORDS                  # name the commands that still ran (person_remove)
    # The hold's own state and the unknown outcomes are one write. The hold used to be marked `stopped` first and the
    # outcomes written after it, each with its own commit: a hub that died in between left a stopped hold with
    # nobody told to check whether a send, a post or a payment went out, which is the one thing rule 9 exists to
    # prevent. The helper's report is final, so there is no second report to write them.
    with transaction():
        DB.execute("UPDATE holds SET state=?, confirmed=?, detail=? WHERE id=?", (state, t0, detail, h["id"]))
        # A stop for a task that was canceled meanwhile (stop_for_cancel): its requests are settled also without the
        # vault's proof, because no later stop comes. One that the vault asked for stays unknown in both cases.
        over = read_row("SELECT state FROM tasks WHERE id=?", (h["task"],))["state"] in TERMINAL
        found = record_outcome_rows(h, ran) + stop_request_rows(h, over) if confirmed else \
            stop_request_rows(h, over) if over else []
        if confirmed and ended and not read_row("SELECT 1 FROM outcomes WHERE hold=? LIMIT 1", (h["id"],)):
            DB.execute("INSERT OR IGNORE INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) VALUES(?,?,?,?,?,?,'unknown',?)",
                       (h["task"], h["attempt"], h["id"], f"ended-{h['id']}",
                        f"The stop ended {ended} running command process(es); check what they did", "other", t0))
            found.append(f"ended-{h['id']}")
        log_row("hub", f"H-{h['id']} on {tref(h['task'])}: {state} ({detail}); {len(found)} unknown outcome(s)")
        if over:    # the hold ends with its task; the row keeps what the helper proved, or that it proved nothing
            DB.execute("UPDATE holds SET state='released', released=?, released_by='hub', resume_mode='task ended', detail=? WHERE id=?",
                       (t0, ("stop confirmed: " if confirmed else "stop not confirmed: ") + detail, h["id"]))
    return state


def outcome_text(task_id, closed=False, notes_of=None, notes=True):
    """Each outcome of the task and what is known of it. closed: for an agent of the line of a task whose owner's Shell
    box is off, each call named by its server and tool only (outcome_title). notes_of: only the notes of that agent
    (the task's owner, for a person's reader: b5-privacy.md P8). notes: False for no note at all (a browser step,
    R7b: a note is the words of another session)."""
    words = {"unknown": "unknown", "done": "done (it took effect)", "not_done": "not done"}
    return "; ".join(f"O-{o['id']} {outcome_title(o, True) if closed else o['title']}: {words[o['state']]}" +
                     (f" ({o['by']}: {o['note']})" if notes and o["note"] and notes_of in (None, o["by"]) else "")
                     for o in q("SELECT * FROM outcomes WHERE task=? ORDER BY id", (task_id,)))


def hold_resume_status(task_id, *, via=None, rows=None):
    """The checks of resume_plan without a session, event or write. A direct read masks the result here.
    The two callers with task and hold rows already in hand need the decision before masking. The list
    masks the complete row, and resume_plan uses the original reason and mode for the command.
    Unknown outcomes block a normal resume. A check is still possible when the owner has the findings."""
    if rows is None:
        with LOCK:
            task = read_row("SELECT state, goal_id FROM tasks WHERE id=?", (task_id,))
            status = hold_resume_status(task_id, via=via, rows=(task, active_hold(task_id)))
        return scrub(status)
    t, h = rows

    def decision(action, reason=None, scope="task", target=task_id, mode=None):
        return dict(scope=scope, can_resume=mode is not None, mode_required=mode, permitted_action=action,
                    target_id=target, blocking_reason=reason)

    if not t:
        return decision("none", f"There is no task {tref(task_id)}.", target=None)
    if t["state"] in TERMINAL or not h:
        return decision("none", f"{tref(task_id)} is not paused or stopped.", target=None)
    if space_wake_over((task_id,)):
        return decision("none", f"A newer release of Founderizer started {tref(task_id)}, and this one does not go on "
                                f"with it.", target=None)
    if h["state"] != "stopped":
        return decision("resend_stop", f"{tref(task_id)} is not confirmed as stopped: its hold is "
                        f"{h['state'].replace('_', ' ')}. Send Pause or Stop again, and resume after the stop is confirmed.")
    if via != "goal":
        g = read_row("SELECT id, state, paused_by FROM goals WHERE id=?", (t["goal_id"],)) if t["goal_id"] else None
        if g and g["state"] != "active":
            if g["paused_by"] == "budget":
                action, advice = "raise_goal_budget", "The task resumes when the owner raises the goal's limit."
            elif g["state"] == "paused":
                action, advice = "resume_goal", "Resume the goal, not the task."
            else:
                action, advice = "reopen_goal", "Reopen the goal to work on it again."
            state = f"paused by the {g['paused_by']}" if g["state"] == "paused" else g["state"]
            return decision(action, f"{tref(task_id)} belongs to G-{g['id']}, which is {state}. {advice}", "goal", g["id"])
        goal = read_row("SELECT goal FROM goal_holds WHERE hold=?", (h["id"],))
        if goal:
            return decision("resume_goal", f"{tref(task_id)} is held by its goal. Resume the goal, not the task.",
                            "goal", goal["goal"])
    if via != "parent":
        parent = read_row("SELECT parent FROM parent_holds WHERE hold=?", (h["id"],))
        if parent:
            return decision("resume_parent", f"{tref(task_id)} is held with its parent task. Resume the parent.",
                            "parent", parent["parent"])
    unknown = read_rows("SELECT id, title, checker FROM outcomes WHERE task=? AND state='unknown' ORDER BY id", (task_id,))
    if unknown:
        action = "settle_outcomes" if all(o["checker"] == "owner" for o in unknown) else "resume_check"
        reason = "First settle the unknown outcomes: " + "; ".join(f"O-{o['id']} {o['title']}" for o in unknown)
        return decision(action, reason + ". Confirm each one as done or not done, or resume with an agent check.",
                        mode="check")
    return decision("resume", mode="normal")


def resume_plan(task_id, mode, by, via=None, note="", why=""):
    """Every check of a resume, and what it will write: {task, hold, by, mode, how, attempt, events}. It writes
    nothing. Unknown outcomes need a recorded check first, or an agent check (mode "check"). Only a confirmed stop is
    resumed, and a task of a paused goal (or held with its parent) only through the goal's (or the parent's) own
    resume, which pass via="goal" or via="parent". note: more words for the session. why: more words for the
    requester, who hears of a resume that is not its own."""
    t = q1("SELECT * FROM tasks WHERE id=?", (task_id,))
    h = active_hold(task_id)
    status = hold_resume_status(task_id, via=via, rows=(t, h))
    unknown = status["mode_required"] == "check"
    if not status["can_resume"] or (unknown and mode != "check"):
        raise ToolError(status["blocking_reason"])
    # R7b: a step reads its outcomes' titles and states, and no note (another session's evidence); it has no
    # resolve_outcome either, so its line checks, as a Shell-off session's does. told, the requester's, keeps them
    step = browser_step(task_id)
    # b5-way-up-design.md, section 4, rule 4: a person's session reads only its own agent's notes of its outcomes
    checked = outcome_text(task_id, notes=not step, notes_of=t["owner"] if apart_task_person(task_id) is not None
                           else None)
    if unknown and (shell_off(t["owner"]) or step):     # no resolve_outcome in its sessions: its line checks
        finds = "the owner settles each one in the app" if status["permitted_action"] == "settle_outcomes" else \
            "your line finds out"
        text = (f"{tref(task_id)} is resumed by {holder(by)}. It is not known yet whether these actions took effect: "
                f"{checked}. Do not repeat any of them: {finds}, and this task takes a completed result after that. "
                f"Continue from where it stopped.")
    elif unknown:
        text = (f"{tref(task_id)} is resumed by {holder(by)}, with a check. Before anything else, find out whether each of these "
                f"actions took effect, without repeating any of them: {checked}. Record each finding with "
                f"resolve_outcome(task_id=\"{tref(task_id)}\", outcome_id=..., finding=\"done\" or \"not_done\", evidence=...). "
                f"Then continue the task.")
    else:
        text = (f"{tref(task_id)} is resumed by {holder(by)}. " +
                (f"These actions were checked while it was held: {checked}. Never repeat an action marked done. " if checked else "") +
                "Continue from where it stopped. First check what was already done (rule 9).")
    text += " " + note if note else ""
    # call_api: the pause can have made the vault refuse every later request of this attempt (the guard of its
    # cancel), also when the request ended a moment before the pause. The hub cannot see that guard. So an attempt
    # that asked for an API request goes on in a new attempt; its requests and their outcomes stay in the record.
    guarded = q1("SELECT 1 FROM jobs WHERE kind='request' AND task=? AND attempt=? LIMIT 1", (task_id, t["attempt"]))
    # A conversation task has no task session, only the window that an older hub may have opened for it: attempt_rows.
    talks = is_conversation_task(t)
    live = h["kind"] == "pause" and not talks and session_alive(t["owner"], task_id) and not guarded
    how = "message to its session" if live or talks else "new session"
    events = [(t["owner"], "say", filed_under(t["owner"], "say", task_id), "[hub] " + text, None)] if live else []
    # its requester hears of a resume that is not its own: never of a narrowed pair's task, which no other session may
    # learn of, and of the actions of a task whose owner's Shell box is off by their server and tool only (RULES.md)
    told = outcome_text(task_id, closed=shell_off(t["owner"]) or step) if checked and not outcome_private(t) else ""
    if by != t["requester"] and task_scope(t) is None:
        events.append((t["requester"], "say", filed_about(t["requester"], "say", task_id),
                       f"[hub] {holder(by, cap=True)} resumed {tref(task_id)} ({t['title']}) with a {how}." +
                       (f" {why}" if why else "") + (f" Outcomes: {told}." if told else ""), None))
    return {"task": t, "hold": h, "by": by, "mode": mode if unknown else "resume", "how": how,
            "attempt": None if live else attempt_event(t, text), "events": events}


def resume_rows(plan, t0):
    """Inside a transaction: the hold is released, and the session gets its message or the task its next attempt.
    A released hold without the one or the other would leave a task that nothing continues."""
    in_transaction("resume_rows")
    DB.execute("UPDATE holds SET state='released', released=?, released_by=?, resume_mode=? WHERE id=?",
               (t0, plan["by"], plan["mode"], plan["hold"]["id"]))
    if plan["attempt"]:
        attempt_rows(plan["task"], "resume", plan["attempt"], t0)
    event_rows(plan["events"], t0)


def release_hold(task_id, mode, by, via=None, note="", why=""):
    """Resume a held task once: resume_plan's checks, then all its writes together."""
    plan = resume_plan(task_id, mode, by, via, note, why)
    with transaction():
        resume_rows(plan, now())
    log(by, f"resumed {tref(task_id)} from H-{plan['hold']['id']} with a {plan['how']}")
    return q1("SELECT * FROM holds WHERE id=?", (plan["hold"]["id"],)), plan["how"]


# ---- restart_task: the requester's Stop and Resume with a check, in one step. It is for the two things a running
# ---- session cannot get: its browser connection back, and access that was settled after the session started.

# Three is a crash-loop brake and not a lifetime cap. A session that was lost after it had lived and worked for
# hours -- a machine rebooted, a runtime updated, a usage-limit episode that ended the session -- is recovered
# without spending anything, because a task that worked for 60 hours and is then restarted a fourth time is not a
# task the hub should give up on. What the budget counts is the loss that says the start itself is failing: a
# session lost within SESSION_YOUNG of starting. Three of those and the hub stops and reports, as before. These
# two are the rule for a helper without START_ONCE; one that names it is judged by facts and progress instead
# (session_lost, plan C6), and its requester gets a quiet note every LOST_NOTE losses.
SESSION_RESTARTS = 3        # the most new sessions that a task gets for a session that was lost young, or failed
SESSION_YOUNG = 600         # a session lost within this of its own start died young: that is the crash loop
RESTART_TABS = ("The browser tabs of the earlier session stay open and are not yours now: do not use them, do not close "
                "them, and do not open their pages again only to copy them. Open what you need in your own new tab, and "
                "say in your next progress report which pages you opened again.")
RESTART_ANSWER = ("[hub] This question ended when {by} restarted the session of {task}. This is no answer and no "
                  "permission. The new session asks again if it still needs to.")
PASS_UP = "pass it up (the manager raises a Needs-you item; a lead asks its requester)"


def level_at_least(kind, held, want):
    """True when `held` reaches `want`, in the levels of that kind (RESOURCE_LEVELS runs from the lowest to the
    highest). No want: any level is enough, which is every ask that names no level.

    This one test is what makes a higher level on a thing the agent already holds access that it does not have. An
    agent with repo:acme/web at write that needs deploy asks for the same id, and without this its ask would read as
    already satisfied: the hub would tell its requester to restart the task, and the new session would be refused by
    GitHub in exactly the same way."""
    if not held:
        return False
    levels = RESOURCE_LEVELS.get(kind) or ()
    if not want or want not in levels or held not in levels:
        return True
    return levels.index(held) >= levels.index(want)


def access_asks(t):
    """The asks for access that task row `t` waits at, with the level its agent holds at this moment:
    [{"question", "resource", "want", "held", "enough"}]. `questions.access` and `questions.access_level` are the
    thing and the level that the ask named (ask_my_requester) and team.json says who holds it now, so a restart for
    access follows the grant and never runs ahead of it."""
    asks = []
    for r in q("SELECT id, access, access_level FROM questions WHERE task=? AND answer IS NULL "
               "AND access IS NOT NULL ORDER BY id", (t["id"],)):
        kind, what = resource_parts(r["access"])
        if kind:
            held = next((h["level"] for h in resource_holders(kind, what) if h["agent"] == t["owner"]), None)
            asks.append({"question": r["id"], "resource": r["access"], "want": r["access_level"], "held": held,
                         "enough": level_at_least(kind, held, r["access_level"])})
    return asks


def ask_phrase(ask):
    """One ask for access named in a sentence: the thing, and the level when the ask named one."""
    return resource_phrase(*resource_parts(ask["resource"])) + (f" at {ask['want']}" if ask["want"] else "")


def restart_command(agent, a, tid):
    """(command, None) for a new restart_task call, or (None, its first answer) for an exact repeat of one. The same
    request_id with other fields, or for another task, is refused. Kept with tool_commands, as the wake-up writes."""
    try:
        rid, digest = wakeups.command_identity(agent, "restart_task", dict(a, target=tid))
        old = q1("SELECT * FROM tool_commands WHERE agent=? AND request_id=?", (agent, rid))
        if old:
            wakeups.same_command(dict(old), "restart_task", digest)
            return None, (json.loads(old["receipt"])["text"] + " This repeats an earlier request with the same "
                          "request_id, so nothing new was done.")
    except wakeups.Refused as e:
        raise ToolError(str(e)) from None
    return (agent, rid, "restart_task", digest), None


def t_restart_task(agent, a):
    """restart_task: the requester of an open task has the hub start it once more in a new session, whenever it judges
    that a new session helps (plan C6): a browser that lost its connection, access settled after the start, a frozen
    screen, automatic restarts that stopped, a start that failed. No count refuses it. It is the owner's Stop and
    Resume with a check in one step: the helper's confirmation, the unknown outcomes, the fenced new attempt and the
    desktop claim are the existing ones. Nothing continues without a confirmed stop. The first half is written
    together: the stop hold, its control event, the restart and the answer of this request_id are all there, or none
    of them is."""
    tid = parse_task(a.get("task_id"))
    if answer_question_of(tid) is not None:     # B5's way up: only the hub and the owner act on an answer task
        raise ToolError(ANSWER_HUBS.format(task=tref(tid)))
    command, replay = restart_command(agent, a, tid)
    if replay:
        return replay
    reason = " ".join(str(a.get("reason") or "").split())
    if not 1 <= len(reason) <= 300:
        raise ToolError("Give the reason in 1 to 300 characters: what the owner of the task reported.")
    guard(agent, reason)
    expected = a.get("expected_attempt")
    if isinstance(expected, bool) or not isinstance(expected, int) or expected < 1:
        raise ToolError("expected_attempt must be the attempt that failed: a whole number of 1 or more.")
    t = requested_task(agent, tid)          # the manager restarts for a lead that cannot (acts_for)
    in_scope(agent, t)
    if t["state"] in TERMINAL:
        raise ToolError(f"{tref(tid)} is already {t['state']}.")
    if space_wake_held(t):
        raise ToolError(space_wake_refusal(tid))
    allowed, why = restart_authority(agent, t)
    if not allowed:
        raise ToolError(why)
    unsettled = [x for x in access_asks(t) if not x["enough"]]
    if unsettled:           # the one thing a new session would lack as the old one did: settle it first
        raise ToolError(f"{tref(tid)} waits at Q-{unsettled[0]['question']} for {ask_phrase(unsettled[0])} "
                        f"({unsettled[0]['resource']}), and {t['owner']} " +
                        (f"holds it at {unsettled[0]['held']} only" if unsettled[0]["held"] else "does not hold it yet") +
                        f": a new session would lack it too. Settle the access first, and restart {tref(tid)} after "
                        f"that.")
    if t["attempt"] != expected:
        raise ToolError(f"{tref(tid)} is at attempt {t['attempt']} now, not {expected}: its session already changed. "
                        f"Read its newest messages before you decide again.")
    if is_conversation_task(t) and not conversation_left(t)["waits"]:
        raise ToolError(f"Each message of the conversation of {tref(tid)} has its answer, so a restart starts nothing.")
    h = active_hold(tid)
    # A hold of the manager's own `admin` under the owner's hold of a task above: his Stop of the parent left it as it
    # was, with no row of parent_holds, so a restart in the manager's name would let it go on under his Stop (the
    # Door area's read of F6, claim 11, my reader's round 4). Only his Resume of the task above lets it go on.
    above = owner_held_above(tid) if h is not None and h["hand"] == MANAGER_HAND else None
    if above:
        raise ToolError(f"The owner holds {tref(above)} above {tref(tid)}: {tref(tid)} goes on only after the owner "
                        f"resumes {tref(above)}.")
    # A hold in the requester's own name: the stop of its earlier restart, the hub's pause after a session's error
    # (screen_failed), or a hold of the manager's own `admin` (MANAGER_HAND).
    own = h is not None and h["by"] == agent
    if own and q1("SELECT 1 FROM restart_holds WHERE hold=? AND state='pending'", (h["id"],)):
        lacking = door_lacks(t["owner"], asked_repos(tid, t["attempt"])) if h["state"] == "stopped" else []
        raise ToolError(f"A restart of {tref(tid)} already waits for the owner's Mac's next door round, which gives the "
                        f"door {t['owner']}'s new grant of {named_few(lacking)} (H-{h['id']}; the Mac's app runs that "
                        f"round, and {door_round_seen()}): it starts by itself then."
                        if lacking else f"A restart of {tref(tid)} already waits for its stop (H-{h['id']}).")
    if h and not own:
        raise ToolError(f"{tref(tid)} is {held_word(h)}. Only {holder(h['by'])} resumes it.")
    waiting = q1("SELECT id FROM prompts WHERE task=? AND decision IS NULL AND kind<>'code' ORDER BY id", (tid,))
    if waiting:         # a stop would answer the prompt with no: the decision is the requester's, not the restart's
        raise ToolError(f"{tref(tid)} waits for the decision of permission prompt P-{waiting['id']}. Decide it first with "
                        f"decide_permission: a restart is no way around a permission decision.")
    g = q1("SELECT id, state FROM goals WHERE id=?", (t["goal_id"],)) if t["goal_id"] else None
    if g and g["state"] != "active":
        raise ToolError(f"{tref(tid)} belongs to G-{g['id']}, which is {g['state']}. It starts no new session now.")
    project_restart_refusal(agent, t)   # G-19 step 9 (T-13534): a retry of routed work is routed again, one case
    lim = task_limit(t)         # its agent's own limit, or for a screen task its screen route's
    if lim:
        raise ToolError((f"{t['owner']} waits for its usage limit to reset at {clock(lim['until'])}."
                         if limit_route(lim) == "primary" else limit_until_words(lim)) +
                        f" {tref(tid)} continues by itself then, so it is not restarted now.")
    if os_user_held(t["owner"]):
        raise ToolError(f"{t['owner']} {os_user_hold_reason(t['owner'])}, so the hub holds its work. "
                        f"{tref(tid)} continues by itself once it runs in a user account of its own, so it is not "
                        f"restarted now.")
    waits = door_lacks(t["owner"], asked_repos(tid, t["attempt"]))     # restart_continue holds the new session then
    kv_set(f"lost:{tid}", None)         # the requester acted: the losses since then count again from nothing
    # A count never refuses it, and it starts the count again. A task whose start failed goes the same way: its helper
    # confirms that no session runs, and only a confirmed stop starts the next attempt (plan C6).
    q("UPDATE tasks SET restarts=0 WHERE id=?", (tid,))
    # A stop that the helper reported late leaves nothing more to stop. A confirmed pause does: it keeps its session
    # open, so the restart asks for a stop (B-1619: the old session went on as "attempt 2").
    confirmed = own and h["kind"] == "stop" and h["state"] == "stopped"
    extra, t0 = control_extra(t, 0, "stop"), now()
    with transaction():
        if confirmed:
            hid = h["id"]
        else:
            # Each stop is a hold of its own, because the helper's report names only its hold: a late report of the
            # earlier pause or stop then finds a released hold and settles nothing of this one. The new hold takes
            # the earlier one's place as it was: whose hand made it, the time from which a failed call counts as cut
            # (record_outcome_rows), and the owner's hold of the task above.
            hid = DB.execute("INSERT INTO holds(task,kind,by,note,state,created,attempt,hand) "
                             "VALUES(?,'stop',?,?,'requested',?,?,?)",
                             (tid, agent, reason, h["created"] if own else t0, t["attempt"],
                              h["hand"] if own else None)).lastrowid
            if own:
                DB.execute("UPDATE holds SET state='released', released=?, released_by=?, resume_mode='restart' "
                           "WHERE id=?", (t0, agent, h["id"]))
                DB.execute("UPDATE parent_holds SET hold=? WHERE hold=?", (hid, h["id"]))
                if h["state"] != "stopped":
                    # The processes that the earlier hold ended reach nobody now, whatever its late report says, and
                    # the restart's own check comes only when it continues: the owner can take its stop over first
                    # (request_hold). So the outcome that settle_hold writes for them is written here, as unknown.
                    DB.execute("INSERT OR IGNORE INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) "
                               "VALUES(?,?,?,?,?,'other','unknown',?)",
                               (tid, h["attempt"], h["id"], f"ended-{h['id']}",
                                f"The {h['kind']} before the restart was not confirmed, so it can have ended commands "
                                f"that still ran; check what they did", t0))
            event_rows([(t["owner"], "control", tid, f"stop {tref(tid)}", dict(extra, hold=hid))], t0)
        DB.execute("INSERT OR REPLACE INTO restart_holds(hold,by,reason,created,state) VALUES(?,?,?,?,'pending')",
                   (hid, agent, reason, t0))
        after = (f"{tref(tid)} starts once more {attempt_place(t)}, and its owner first checks what its last actions "
                 f"did.")
        door = (f"the owner's Mac's next door round has given the door {t['owner']}'s new grant of {named_few(waits)} "
                f"(usually within 10 minutes while the Mac's app runs; {door_round_seen()})")
        text = (f"The stop of {tref(tid)} is already confirmed (H-{hid}), so its restart continues now: {after} If it "
                f"cannot start, you get a message." if confirmed and not waits else
                f"The stop of {tref(tid)} is already confirmed (H-{hid}). Its restart waits: when {door}, {after} A "
                f"session that started before that round would have no GitHub token for it." if confirmed else
                f"The restart of {tref(tid)} is requested (H-{hid}). The hub stops its session now. When {t['owner']}'s "
                f"helper confirms the stop" + (f" and {door}" if waits else "") + f", {after} Without a confirmed stop "
                f"it stays held, and you get a message.")
        keep_command(command, {"text": text}, t0)
    log(agent, f"restart of {tref(tid)} requested as H-{hid}")
    restart_continue(hid)
    return text


def restart_authority(agent, t):
    """(allowed, why) of a restart of task row `t` by `agent`: the one authority rule over its owner, or the manager
    for a task that it requested or for a lead that cannot (lead_left), because the manager is the authority over the
    whole fleet: a task of its own stays its own after the owner's line changed (a lead's Shell box back on)."""
    if not agent_active(t["owner"]):        # the true reason for every caller, before the manager's two branches
        return False, f"{t['owner']} is in setup. The owner activates it in Fleet."
    if agent != t["requester"] and acts_for(agent, t):
        return True, None
    if agent == t["requester"] == manager_name():
        return True, None
    allowed, reason = authority(agent, t["owner"], "task")
    return (True, None) if allowed or (agent == t["requester"] and t["peer"] and peers(agent, t["owner"])[0]) \
        else (False, reason)


def restart_continue(hold_id):
    """The second half of restart_task, once for each restart: after the helper confirmed the stop, one new attempt
    with a check. In every other case the task stays held, and the restart's requester gets the reason. The release
    of the hold, the new attempt, its start event and the end of the restart are written together, so a hub that
    stops at any point leaves either a restart that still waits or one that is complete. It runs with the helper's
    report, and again from the timers."""
    r = q1("SELECT * FROM restart_holds WHERE hold=? AND state='pending'", (hold_id,))
    h = q1("SELECT * FROM holds WHERE id=?", (hold_id,)) if r else None
    if not h or h["state"] == "requested":
        return
    t = q1("SELECT * FROM tasks WHERE id=?", (h["task"],))
    tid, name, t0 = t["id"], tref(t["id"]), now()
    if h["state"] == "released" or t["state"] in TERMINAL or space_wake_held(t):
        # resumed or ended by another way, or work of a wake that this release does not go on with: nothing to add
        q("UPDATE restart_holds SET state='canceled' WHERE hold=?", (hold_id,))
        return

    def held(why, stopped=True):
        """The restart is over and its requester knows why: one write."""
        told = (r["by"], "say", filed_about(r["by"], "say", tid),
                f"[hub] {name} ({t['title']}, owner {t['owner']}) was not restarted: {why} " +
                ("It stays stopped." if stopped else "It stays held, but the hub does not know whether its session stopped.") +
                f" It starts no new session by itself. Call restart_task again with a new request_id when the cause is "
                f"gone, or {PASS_UP}.", None)
        with transaction():
            DB.execute("UPDATE restart_holds SET state='canceled' WHERE hold=?", (hold_id,))
            event_rows([told], t0)
        log("hub", f"the restart of {name} (H-{hold_id}) did not continue: {why}")

    if h["state"] == "not_confirmed":
        return held(f"{t['owner']}'s helper did not confirm the stop ({h['detail']}).", stopped=False)
    allowed, why = restart_authority(r["by"], t)
    if not allowed:
        return held(why)
    lim = task_limit(t)         # its agent's own limit, or for a screen task its screen route's
    if lim:
        return held(f"{t['owner']} reached its usage limit, which resets at {clock(lim['until'])}."
                    if limit_route(lim) == "primary" else limit_until_words(lim))
    if os_user_held(t["owner"]):
        return held(f"{t['owner']} {os_user_hold_reason(t['owner'])}, so the hub holds its work.")
    if door_lacks(t["owner"], asked_repos(tid, t["attempt"])):
        return          # its new session would have no token for that grant yet: restart_sweep brings it back here
    # The records of the stop once more: a hub that stopped in the middle of the helper's report kept only a part of
    # them. Each of these is safe to repeat. Then one more unknown outcome for the attempt: a failed connection, and a
    # session that was interrupted at any other point, can have cut an action whose result never came back, so the new
    # session checks before it signs in, saves, sends or completes (the existing gate).
    record_outcomes(h)
    stop_requests(h)
    did = "browser actions" if t["needs"] == "browser" else "actions"
    # the requester's reason stays out of the title that the next attempt's start reads (unknown_start_text) for a
    # step (R7b) and, while people.apart is on, a person's session (R3): it is the words of another session; the hold
    # keeps it for the owner
    why = "" if browser_step(tid) or apart_task_person(tid) is not None else f" ({r['reason']})"
    q("INSERT OR IGNORE INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) "
      "VALUES(?,?,?,?,?,'other','unknown',?)", (tid, h["attempt"], hold_id, f"restart-{hold_id}",
       f"Attempt {h['attempt']} was stopped for a restart{why}: check what its last {did} did", t0))
    settled = [x for x in access_asks(t) if x["enough"]]    # the access it asked for, which the new session has
    asked = [x["id"] for x in q("SELECT id FROM questions WHERE task=? AND answer IS NULL ORDER BY id", (tid,))]
    # owner API 1.341: a question with a default on an open card of the owner's stays open, and the new session gets
    # the owner's answer (the validation of 25 November 2026, R2-S2: told to ask again, it raised a second card)
    kept = [x["id"] for x in q(f"SELECT DISTINCT qu.id FROM questions qu JOIN needs n ON (n.question=qu.id OR EXISTS "
                               f"(SELECT 1 FROM json_each({need_qs('n')}) j WHERE j.value=qu.id)) WHERE qu.task=? AND "
                               f"qu.answer IS NULL AND qu.assumed IS NOT NULL AND n.answer IS NULL ORDER BY qu.id",
                               (tid,))]
    asked = [x for x in asked if x not in kept]
    # A refused permission request stays refused: the new session is told, so that a restart is no way around it.
    refused = q("SELECT id, tool, input FROM prompts WHERE task=? AND kind<>'code' AND decision IN ('deny','expired') "
                "AND NOT (COALESCE(by,'')='hub' AND COALESCE(reason,'') LIKE '% is held.') ORDER BY id DESC LIMIT 8", (tid,))
    parts = [RESTART_TABS] if t["needs"] == "browser" else []
    if settled:
        parts.append("The access that you asked for is settled, and this session has it: " +
                     "; ".join(f"Q-{x['question']} asked for {ask_phrase(x)}, which {t['owner']} holds at "
                               f"{x['held']} now" for x in settled) +
                     ". Go on with the task and do not ask for it again.")
    if asked:
        parts.append(f"Your question{'s' if len(asked) > 1 else ''} {', '.join(f'Q-{x}' for x in asked)} ended with "
                     f"the earlier session: ask again if you still need an answer.")
    for x in kept:          # the new session never read the raise's notice (the validation, round 3, R3-S2)
        held = q1("SELECT assumed FROM questions WHERE id=?", (x,))["assumed"]
        parts.append(f"Your question Q-{x} stays on the owner's card: do not ask again. The owner's answer comes to "
                     f"this session. " + default_hold(held, "the earlier session's"))
    if refused:
        parts.append("These permission requests of this task were refused, and each refusal still holds in this "
                     "session: " +
                     "; ".join(f"P-{x['id']} {x['tool']}: " + mask_secrets(cut_whole(" ".join(str(x["input"] or "").split()), 100))
                               for x in reversed(refused)) +
                     ". Do not ask for them in another form. Ask your requester if you cannot work without one.")
    note = " ".join(parts)
    try:
        plan = resume_plan(tid, "check", r["by"], note=note)
    except ToolError as e:
        return held(str(e))
    again = (r["by"], "say", filed_about(r["by"], "say", tid),
             f"[hub] {name} ({t['title']}) runs again {attempt_place(t)}. " +
             (f"{t['owner']} does not repeat them, and its line checks: " if shell_off(t["owner"]) or browser_step(tid)
              else f"{t['owner']} first checks: ") +
             (f"{outcome_text(tid, closed=shell_off(t['owner']) or browser_step(tid))}."      # R7b: a step's titles
              if not outcome_private(t) else "its actions."),
             None)
    if is_conversation_task(t) and not conversation_left(t)["waits"]:       # answered since the request
        again = again[:3] + (f"[hub] {name} ({t['title']}) starts nothing: each message of its conversation has its "
                             f"answer now.", None)
    with transaction():
        resume_rows(plan, t0)
        # The questions of the earlier session end here, with no message to any session: an answer now would reach
        # the new session as if it had asked. This is no answer of the requester and no permission.
        for x in asked:
            DB.execute("UPDATE questions SET answer=?, answered=?, waiting=0 WHERE id=?",
                       (RESTART_ANSWER.format(by=r["by"], task=name), t0, x))
        if asked:           # and a Needs-you item raised for one of them asks the owner nothing any more
            question_needs_close(f"id IN ({','.join('?' * len(asked))})", asked,
                                 f"Closed: {shown_role(r['by'])} started that work again, and its question ended with "
                                 f"the session that asked it.", t0)
            answer_asker_ended_rows(asked, t0)      # B5's way up: and its answer task ends with it
        # The requester acted: its restart counts no loss, and the losses in a row count again from nothing (plan C6).
        DB.execute("UPDATE tasks SET restarts=0 WHERE id=?", (tid,))
        if asked:
            DB.execute("UPDATE tasks SET state='working', waiting_on=NULL WHERE id=? AND state='input-required'", (tid,))
        secret_rewait(tid)          # a restart answers no secret request: the new session waits on it too
        DB.execute("UPDATE restart_holds SET state='done' WHERE hold=?", (hold_id,))
        event_rows([again], t0)
    log("hub", f"restarted {name} for {r['by']} from H-{hold_id}: attempt {t['attempt'] + 1}")


RESTARTS_PENDING = "SELECT * FROM restart_holds WHERE state='pending' ORDER BY hold"   # restart_sweep's rows


def restart_sweep(t0):
    """The restarts that wait. One whose stop is confirmed continues (also after a hub restart). One whose stop the
    helper did not report waits for that report with no cut (plan C6): a helper that cannot complete the stop
    reports it, and an offline helper is told at its offline notice. A helper without START_ONCE keeps the old cut
    at the hub's silence time."""
    for r in q(RESTARTS_PENDING):
        h = q1("SELECT h.*, t.owner, t.title FROM holds h JOIN tasks t ON t.id=h.task WHERE h.id=?", (r["hold"],))
        if h and space_wake_over((h["task"],)):     # restart_task refuses such work, so nobody is told to ask again
            q("UPDATE restart_holds SET state='canceled' WHERE hold=?", (r["hold"],))
            continue
        if h and h["state"] == "requested":
            if START_ONCE not in helper_features(h["owner"]) and t0 - r["created"] > CFG["silence"]:
                told = (r["by"], "say", filed_about(r["by"], "say", h["task"]),
                        f"[hub] The stop of {tref(h['task'])} ({h['title']}, owner {h['owner']}) for its restart has no "
                        f"report from {h['owner']}'s helper after {span(t0 - r['created'])}. It stays held, but the hub "
                        f"does not know whether its session stopped. It starts no new session by itself. Call "
                        f"restart_task again with a new request_id when the helper is back, or {PASS_UP}.", None)
                with transaction():
                    DB.execute("UPDATE restart_holds SET state='canceled' WHERE hold=?", (r["hold"],))
                    event_rows([told], now())
                log("hub", f"the restart of {tref(h['task'])} (H-{r['hold']}) is over: no report of its stop")
            continue
        restart_continue(r["hold"])


def outcome_settle_rows(o, finding, by, note, t0, found=None, known=True):
    """Inside the caller's transaction: unknown outcome row `o` is settled, by an agent, the owner or the hub. For the
    email of a Needs-you card, its card, its receipt and its two agents get the end in the same write
    (need_draft_look_rows). found: its Gmail ID, when the hub saw it in Sent; known: False when the hub could not find
    out whether it went."""
    in_transaction("outcome_settle_rows")
    DB.execute("DELETE FROM kv WHERE k=?", (f"w1_sent:{o['id']}",))     # the count of the hub's looks in Sent
    if DB.execute("UPDATE outcomes SET state=?, resolved=?, by=?, note=? WHERE id=? AND state='unknown'",
                  (finding, t0, by, note, o["id"])).rowcount and need_draft_outcome(o):
        need_draft_look_rows(o, finding, by, found, known, t0)


def settle_outcome(outcome_id, finding, by, note="", task_id=None):
    o = q1("SELECT * FROM outcomes WHERE id=?", (outcome_id,))
    if not o or (task_id is not None and o["task"] != task_id):
        raise ToolError(f"There is no outcome O-{outcome_id}" + (f" on {tref(task_id)}." if task_id else "."))
    if finding not in ("done", "not_done"):
        raise ToolError("finding must be done or not_done.")
    if o["state"] != "unknown":
        raise ToolError(f"O-{outcome_id} is already settled as {o['state']}.")
    with transaction():
        outcome_settle_rows(o, finding, by, note or None, now())
    if o["asked"] and not q1("SELECT 1 FROM outcomes WHERE asked=? AND state='unknown' LIMIT 1", (o["asked"],)):
        kv_set(f"outcome_seen:{o['asked']}", None)      # the mark of its question goes with the last row that it asked
    log(by, f"O-{outcome_id} on {tref(o['task'])}: {finding}")
    return q1("SELECT * FROM outcomes WHERE id=?", (outcome_id,))


def outcomes_settled_line(t, by):
    """After `by` (the owner, or an agent above the task) recorded the last unknown outcome of open task row `t`: one
    line to the task's own agent, so that a session that the outcome gate stopped goes on now (a Shell-off session
    waits until its time otherwise), and none checks again what is known."""
    if t["state"] in TERMINAL or by in (t["owner"], "hub") or \
            q1("SELECT 1 FROM outcomes WHERE task=? AND state='unknown' LIMIT 1", (t["id"],)):
        return
    emit(t["owner"], "say", f"[hub] {holder(by, cap=True)} recorded what the earlier actions of {tref(t['id'])} did: "
                            f"{outcome_text(t['id'], notes=not browser_step(t['id']))}. Never repeat one marked done.",
         task=t["id"])          # R7b: a step reads the title and the state, not the evidence of another session


# ---- Who checks an unknown outcome. The owner, 23 November 2026, of the cards "Outcome not known: check it": "why do
# ---- we have this? this sohuld be automatically reattempted or reviewed by the agents!"
# A check goes to the lowest level of the chain that can make it (RULES.md, "Who answers to whom"): a session of the
# task's own agent while one comes, else the agent that decides as the task's requester (acts_for), and one level up
# from there (outcome_up: the lead above a lead, the manager, the owner) only when that agent can no longer act on the
# task, cannot have a turn by a fact that lasts, passes it up (resolve_outcome pass_up), or lets a turn end after its
# line, and another after it read the hub's one question, with nothing done (as need_wait_sweep waits for
# the manager); never while a look at the task (a task that follows it) runs, or while the task's own session checks.
# The owner checks only what no agent may learn of (a narrowed pair's task, or a task that the hub no longer has) and
# what the manager cannot make or leaves. outcomes.checker keeps who has the
# check: '' its own agent, an agent's name, or 'owner'; told is the line that gave it, asked the hub's question. The
# owner's count and the apps read only 'owner' (owner_count; FleetCore's TaskOutcome.waitsOnOwner, while the hub
# serves OUTCOME_CHECKS). No clock moves a check: a record ends it, and an event moves it up.
OUTCOME_CHECKS = "outcome_checks"       # the feature name: this hub gives each unknown outcome its checker
OUTCOME_RUNS = ("restart-", "ended-", "attempt-")   # the rows of a whole attempt: its last actions name what it did
OUTCOME_HUB_ROWS = OUTCOME_RUNS + ("request-", "gmail-", "job-")     # rows whose titles are the hub's own words


def own_check(t):
    """True while a session of task row `t`'s own agent comes to check its unknown outcomes and can record them: the
    task is open, its agent is an active agent of the team whose Shell box is on (a Shell-off session has no
    resolve_outcome), and no hold holds it, or the hold is the stop of a restart that still goes on, whose new session
    checks first (restart_continue). Never a browser step (R7b), which has no resolve_outcome either: its line checks.
    """
    if t is None or t["state"] in TERMINAL or t["owner"] not in agents() or not agent_active(t["owner"]) or \
            shell_off(t["owner"]) or browser_step(t["id"]):
        return False
    return lasting_hold(t["id"]) is None


def outcome_private(t):
    """True for a task that no agent above its own may learn of (narrowed_from): a narrowed pair's task (task_scope),
    and a task with a call of a narrowed session (calls.scope_person), whose list the owner set back to All after it:
    its rows keep the locked window's titles. Its check stays with its own session or the owner."""
    return task_scope(t) is not None or bool(read_row("SELECT 1 FROM calls WHERE task=? AND scope_person IS NOT NULL "
                                                      "LIMIT 1", (t["id"],)))


def outcome_no_turn(agent, t0):
    """True when `agent` cannot have a turn, by a fact that lasts until the owner or the team changes it, so that a
    check waits for nothing there: the manager's account refused or its runtime signed out, no server of its own, or a
    helper that reports no turn end at all; a worker or a lead that left the team, is in setup, has no server of its
    own, or whose runtime is signed out or its account refused (runtime_signed_out). A helper that is away for a while, a usage limit or a hub
    that starts again is no such fact: the check waits for its turn, and moves only by the agent's own turns."""
    if agent == manager_name():
        return bool(unplaced(agent) or not turn_ended(agent) or account_refused(agent) is not None or
                    signed_in_now(agent, (agents().get(agent) or {}).get("runtime")) is False)
    return agent not in agents() or not agent_active(agent) or bool(unplaced(agent) or runtime_signed_out(agent))


def outcome_line_passed(agent, event_id, read=False):
    """True when a turn of `agent` ended after the line `event_id` with nothing done: after its read, or, while it is
    unread, after it came (read: after its read, as need_wait_sweep waits for its ask, or, while it stays unread,
    after two turn ends that came after it); and for a line that is gone. A worker's or a lead's turn is the one of
    the session that the line is filed under; one that runs now has not ended."""
    e = q1("SELECT agent, task, created, read_at FROM events WHERE id=?", (event_id,)) if event_id else None
    if not e or e["agent"] != agent:
        return True
    if agent == manager_name():
        ended = turn_ended(agent)
    else:
        row = q1("SELECT attempt FROM tasks WHERE id=?", (e["task"],)) if e["task"] else None
        state = turn_state(e["task"], row["attempt"]) if row else None
        if not state or state.get("running"):
            return False
        ended = state.get("at") or 0
    if read and e["read_at"] is None:
        # unread: two turn ends after it came, so that a turn that ran when it came is never enough; the first end
        # that the sweep saw is kept (kv outcome_seen:<line>)
        if ended <= e["created"]:
            return False
        seen = kv_get(f"outcome_seen:{event_id}")
        if seen is None:
            kv_set(f"outcome_seen:{event_id}", ended)
            return False
        return ended > float(seen)
    return ended > (e["read_at"] or e["created"])


def outcome_manager(t0):
    """The manager for a check, or the owner when the manager cannot have a turn (outcome_no_turn)."""
    mgr = manager_name()
    return "owner" if outcome_no_turn(mgr, t0) else mgr


def outcome_up(agent, t, t0):
    """The level above `agent` for a check of task row `t`, as a question goes up (pass_question): the requester of
    the agent's own task above, when it can act on it (a lead above a lead), else the manager, and the owner above the
    manager or above a manager that cannot have a turn."""
    mgr = manager_name()
    if agent == mgr:
        return "owner"
    link = chain_link(agent, t) if t is not None else None
    up = read_row("SELECT * FROM tasks WHERE id=?", (link["parent"],)) if link and link["parent"] else None
    r = up["requester"] if up else None
    if r and r != mgr and r in agents() and up["state"] not in TERMINAL and not lead_left(r, up) and \
            not outcome_no_turn(r, t0):
        return r
    return outcome_manager(t0)


def outcome_first(t, t0):
    """(who gets the check that task row `t`'s own agent cannot make, why): the agent that decides as its requester,
    the manager in place of a requester that can no longer act on it (lead_left) or that is no agent of the team, and
    the manager in place of one that cannot have a turn."""
    mgr, r = manager_name(), t["requester"]
    if not r or r == mgr or r not in agents() or lead_left(r, t):
        first, why = mgr, (", as its requester" if r == mgr else
                           f", in place of its requester {r}, which can no longer act on it" if r else "")
    else:
        first, why = r, ", as its requester"
    if outcome_no_turn(first, t0):
        return outcome_manager(t0) if first != mgr else "owner", f", in place of {first}, which cannot have a turn now"
    return first, why


def outcome_looked(t):
    """True while an open task follows task row `t` (create_task follows): a look at what its actions did, which the
    line asks for, runs, and its end is the next event of the check."""
    return bool(read_row(f"SELECT 1 FROM tasks WHERE follows=? AND state NOT IN {ENDED_STATES} LIMIT 1", (t["id"],)))


def outcome_step(o, t, t0):
    """(who checks unknown outcome row `o` of task row `t` now, why it moved, whether the hub asks once): '' its own
    agent (own_check), an agent's name, or 'owner'. t is None for a task that the hub no longer has. A check never
    moves down. An agent that got its line keeps it, with no question and no move, while a session of the task's own
    agent comes to check (the first record wins: settle_outcome) and while a task that looks follows the task."""
    stored, mgr = o["checker"] or "", manager_name()
    if stored == "owner" or t is None:
        return "owner", "", False
    if stored == "":
        if own_check(t):
            return "", "", False
        if outcome_private(t):              # no other session may learn of it
            return "owner", "", False
        return (*outcome_first(t, t0), False)
    if own_check(t):
        return stored, "", False
    if outcome_private(t):                  # a pair narrowed after the line: no question names it to that agent
        return "owner", "", False
    if stored != mgr and lead_left(stored, t):          # the owner's rule of 29 October: the manager acts for it
        return outcome_manager(t0), f", in place of {stored}, which can no longer act on it", False
    if outcome_no_turn(stored, t0):
        return (outcome_manager(t0) if stored != mgr else "owner"), \
            f", in place of {stored}, which cannot have a turn now", False
    if outcome_looked(t):
        return stored, "", False
    if not o["asked"]:
        return stored, "", outcome_line_passed(stored, o["told"])
    if outcome_line_passed(stored, o["asked"], read=True):
        read = (q1("SELECT read_at FROM events WHERE id=?", (o["asked"],)) or {"read_at": None})["read_at"]
        return outcome_up(stored, t, t0), (f": {stored} read the hub's line and its question and recorded nothing"
                                           if read is not None else f": {stored} let two turns end with the hub's "
                                           f"question unread, and recorded nothing"), False
    return stored, "", False


def outcome_title(o, closed):
    """An unknown outcome's title for an agent of the line, masked and cut. closed: for a task whose owner's Shell box
    is off, a call by its server and tool only ("crm: send_reply"): Claude Code ends an MCP call's title with the
    first words of its first argument, and such a session's text reaches a session with a shell only as ids and short
    words (RULES.md). The hub's own rows (OUTCOME_HUB_ROWS) keep their words."""
    title = mask_secrets(clip(o["title"])) or "an action with no name"
    if closed and not str(o["tool_call_id"]).startswith(OUTCOME_HUB_ROWS):
        title = ": ".join(title.split(": ")[:2])
    return title


def outcome_actions(t, rows):
    """The unknown outcome rows `rows` of task row `t` in a line's words (outcome_title), each with its attempt, and
    for a row of a whole attempt (OUTCOME_RUNS) what that attempt's own tools changed (tool_work_line; for a task whose
    owner's Shell box is off, the counts alone). A browser step's too (R7b): its titles can hold its person's words
    and a stranger's page text, which its line does not read."""
    closed = shell_off(t["owner"]) or browser_step(t["id"])
    named = "; ".join(f"O-{o['id']} {outcome_title(o, closed)} (attempt {o['attempt']})" for o in rows)
    runs = sorted({o["attempt"] for o in rows if str(o["tool_call_id"]).startswith(OUTCOME_RUNS)})
    work = [f"Attempt {a}: {mask_secrets(line)}" for a in runs
            if (line := tool_work_line(t["id"], a, titles=not closed))]
    return named + "." + ("".join(f" {w}" for w in work))


def outcome_route(t):
    """The way to find out that a line names: the service, or a task of the task's own agent, which holds its access,
    while that agent is in the team and active. Not for a browser step (R7b): such a task would have none of the
    step's browser, and it would carry the step's person's label."""
    owner = t["owner"]
    return ("read the service if you hold its access" +
            (f", or give {owner}, which holds it, a task to look: create_task(follows=\"{tref(t['id'])}\"); the check "
             f"stays yours while that task is open" if owner in agents() and agent_active(owner) and
             not browser_step(t["id"]) else ""))


def outcome_check_text(agent, t, rows, why, t0):
    """The line that gives `agent` the check of unknown outcome rows `rows` of task row `t`. why: how it came to it."""
    owner, ref, h = t["owner"], tref(t["id"]), active_hold(t["id"])
    state = ("the task has ended" if t["state"] in TERMINAL else f"{owner} is no longer in the team"
             if owner not in agents() else f"{owner} is in setup" if not agent_active(owner) else
             f"it is {held_word(h)}" if h else "it is a browser step, whose session records no finding"
             if browser_step(t["id"]) else "its Shell box is off, so its sessions record no finding"
             if shell_off(owner) else "it passed them up")
    up = outcome_up(agent, t, t0)
    return (f"[hub] It is not known whether these actions of {ref} ({t['title']}, owner {owner}) took effect: "
            f"{outcome_actions(t, rows)} {owner} cannot check them: {state}. The check is yours{why}. Find out "
            f"without repeating any of them: {outcome_route(t)}. Record each finding with resolve_outcome(task_id="
            f'"{ref}", outcome_id=..., finding="done" or "not_done", evidence=...). When you cannot find out, use '
            f'finding="pass_up" with why in evidence: the check goes to {holder(up)}. If one was not done and its '
            f"work is still needed, give that work again.")


def outcome_ask_text(agent, t, rows, t0):
    """The hub's one question to `agent`, whose turn ended after its line with the check still open."""
    up, ids = outcome_up(agent, t, t0), ", ".join("O-" + str(o["id"]) for o in rows)
    return (f"[hub] The check of {ids} of {tref(t['id'])} ({t['title']}) is still yours, and still open. Record each "
            f'one with resolve_outcome, pass it up with finding="pass_up" and why in evidence, or find out: '
            f"{outcome_route(t)}. If your next turn after you read this ends with none of these, the check goes to "
            f"{holder(up)}.")


def outcome_move(t, rows, want, why, before, t0):
    """The rows `rows` of task row `t` go to `want` (an agent: with one line, filed for it as filed_about files a line
    about a task; 'owner': the write alone, also for a task that the hub no longer has, t None), only if they are
    still with `before` and unknown. The line and the rows that name it are one write."""
    ids, tid = [o["id"] for o in rows], rows[0]["task"]
    marks = ",".join("?" * len(ids))
    line = None if want == "owner" else (filed_about(want, "say", tid), outcome_check_text(want, t, rows, why, t0))
    with transaction():
        told = DB.execute(*event_row(want, "say", line[0][0], line[1], t0, "{}", line[0][1])).lastrowid \
            if line else None
        DB.execute(f"UPDATE outcomes SET checker=?, told=?, asked=NULL WHERE id IN ({marks}) AND state='unknown' AND "
                   f"checker=?", (want, told, *ids, before))
        for asked in {o["asked"] for o in rows if o["asked"]}:      # the question's mark goes with it
            DB.execute("DELETE FROM kv WHERE k=?", (f"outcome_seen:{asked}",))
    log("hub", f"{', '.join(f'O-{i}' for i in ids)} of {tref(tid)}: " +
        ("the owner checks it, as no agent can" if want == "owner" else f"{want} checks it{why}"))


def outcome_check_sweep(t0):
    """From the hub tick: each unknown outcome goes to the one who checks it now (outcome_step), decided once for each
    task and each holder, and a holder whose turn ended after its line with nothing done gets the hub's one question
    first. A task whose decision raises gives its rows to the owner, with a log line, so that no row reaches nobody and
    no other task waits for it. The first pass after the release of this rule moved the owner's open cards to the
    chain at once, as the owner asked (one line for each task: a person's removal finds a line by its task)."""
    groups = {}
    for o in q("SELECT * FROM outcomes WHERE state='unknown' AND resolved IS NULL AND checker NOT IN ('owner', ?) "
               "ORDER BY task, id", (W1_CHECKER,)):       # W1 4: the hub looks in Sent itself (w1_sent_sweep)
        groups.setdefault((o["task"], o["checker"] or "", o["told"], o["asked"]), []).append(o)
    for (tid, before, _told, _asked), rows in groups.items():
        t = q1("SELECT * FROM tasks WHERE id=?", (tid,))
        try:
            want, why, ask = outcome_step(rows[0], t, t0)
            if ask:
                filed, about = filed_about(before, "say", tid)
                text = outcome_ask_text(before, t, rows, t0)
                with transaction():
                    asked = DB.execute(*event_row(before, "say", filed, text, t0, "{}", about)).lastrowid
                    DB.execute(f"UPDATE outcomes SET asked=? WHERE id IN ({','.join('?' * len(rows))}) AND "
                               f"state='unknown'", (asked, *(o["id"] for o in rows)))
            elif want != before:
                outcome_move(t, rows, want, why, before, t0)
        except Exception:
            print_fault()
            q(f"UPDATE outcomes SET checker='owner' WHERE id IN ({','.join('?' * len(rows))}) AND state='unknown'",
              tuple(o["id"] for o in rows))
            log("hub", f"the check of the unknown outcomes of {tref(tid)} raised: the owner checks them")


def outcome_wait_words(o, t):
    """A wake-up rule's words for the unknown outcome row `o` of its last task, row `t`: who checks it."""
    c = o["checker"] or ""
    return (f"O-{o['id']} of {tref(t['id'])} is unknown, and " +
            ("the owner checks it" if c == "owner" else "the hub looks for it in Sent" if c == W1_CHECKER else
             f"{c} checks it" if c else "its check comes first") + ".")


# The hub's own word about a usage limit is the one `say` that reaches a limited agent. Every other message waits
# for the reset, deliberately: nothing is typed into a session that cannot answer. This one is the message that says
# WHY the session is about to go quiet, so held until the reset it is stale and useless -- the review of 20 October
# called it inert. Writing it before the hold row does not help: the delivery filter reads active_limit when the
# helper polls, not when the event is written, so by then the row is there whatever order wrote it. The filter has
# to let this one kind through, and this flag is how it knows it.
LIMIT_SAY = {"limit": True}
LIMIT_HOUR, LIMIT_MOST = 3600, 6 * 3600     # the hold of a usage limit that gave no reset time: its first, its longest
LIMIT_FREE_EVERY = 86400    # seconds: readings end one hold of an account before its reset in this time (limit_reading)
LIMIT_APART = 240           # seconds between the two reads that end it, at least: a helper reads every 300


def no_reset(seconds):
    """The words for a hold that ends at the hub's own time, because its report gave no reset."""
    hours = round(seconds / 3600)
    return f", {'one hour' if hours == 1 else f'{hours} hours'} from now, because no reset time was given"


def limit_floor(agent, task_id, route, account, t0):
    """(seconds, alone): how long the hub holds a usage limit that this session reported at `t0` with no reset time.
    One hour. When it came less than an hour after the end of such a hold on this account (of this agent's route,
    where no account is known), twice the hours of that one, 6 at most.

    `alone`: the last such report of the day on this account came from this same task too, or the hub held this task
    alone in that day (hold_task). That says something of the task and nothing new of the account, so it holds no
    other work: one task that fails each time must not keep the others waiting (the reviews of #356 and #476).

    The reported rows (no cause) are the memory, so a restart of the hub forgets nothing. A row whose hold was still
    open at the time of a later report is of the same hour as that report, and counts for nothing."""
    rows = q("SELECT agent, task, route, since, ended FROM agent_limits WHERE cause IS NULL AND reset_known=0 AND "
             f"since>? AND (account=? OR (? IS NULL AND account IS NULL AND agent=? AND {LIMIT_ROUTE_SQL} IN (?,'task'))) "
             "AND (route IS NOT 'task' OR (agent=? AND task=?)) ORDER BY id DESC",
             (t0 - 86400, account, account, agent, route, agent, task_id))
    own = [r for r in rows if (r["agent"], r["task"]) == (agent, task_id)]
    if own and (own[0] is rows[0] or any(r["route"] == "task" for r in own)):
        return LIMIT_HOUR, True
    start, hours = t0, LIMIT_HOUR
    for r in rows:
        if r["ended"] is None or r["ended"] > start:
            continue
        if start - r["ended"] >= LIMIT_HOUR:
            break
        start, hours = r["since"], hours * 2
    return min(hours, LIMIT_MOST), False


def limit_said(agent, task_id, until, known, t0):
    """Tell the session that reported a usage limit, while it probably still has one turn. Until this was there only
    the manager was told, so an agent never learned that it had been limited: the next session was told only that the
    limit had reset, which is why nothing paced itself and no result said where the allowance ran out. end_limits
    already writes to the worker at the other end of the hold, so this is the same pattern.

    Not for a conversation task: the person reads its reply and nobody its report_progress, and while this line waits
    unread in the window of the conversation, the helper types no line of the person's next message there."""
    if is_conversation_task(q1("SELECT * FROM tasks WHERE id=?", (task_id,))):
        return
    emit(agent, "say", f"[hub] You reached your usage limit. The hub holds your work on {tref(task_id)} until "
         f"{clock(until)}" + ("" if known else no_reset(until - t0)) + "." +
         ("" if browser_step(task_id) else       # R7b: a step has no report_progress
          f" Your session can stop at any moment, so the best thing you can do with this turn is one "
          f"report_progress on {tref(task_id)} saying where you got to and what is left: the session that "
          f"resumes this task reads it, and whatever else you start now is lost. Say in your result where the "
          f"allowance ran out.") +
         " After the reset, check what was already done before you repeat anything (rule 9).",
         task=task_id, extra=LIMIT_SAY)


def hold_task(agent, task_id, account, t0):
    """Hold one task for an hour, and nothing else: its usage limit came back and no other work met it (limit_floor
    `alone`). Its row has the route "task", which is no route of the agent's: only task_limit reads it, so the agent's
    other tasks, its chats and every other agent go on, and what the hub wrote for them reaches them. It ends as every
    hold does (end_limits). The manager reads it once in a day, because the task can go on so for long."""
    t, until = q1("SELECT title FROM tasks WHERE id=?", (task_id,)), t0 + LIMIT_HOUR
    told = q1("SELECT 1 FROM agent_limits WHERE agent=? AND task=? AND route='task' AND since>?",
              (agent, task_id, t0 - 86400))
    ins("INSERT INTO agent_limits(agent,since,until,reset_known,task,route,account) VALUES(?,?,?,0,?,'task',?)",
        (agent, t0, until, task_id, account))
    limit_said(agent, task_id, until, 0, t0)
    if agent != manager_name() and not told:
        emit(manager_name(), "say", f"[hub] {tref(task_id)} ({t['title']}, owner {agent}) reached a usage limit with no "
             f"reset time again, and no other work on its account did. So the hub holds only this task until "
             f"{clock(until)}, tries it again then, and does the same each time that it comes back, without a message "
             f"to you. Everything else on that account goes on. The cause can be in the task itself: read its "
             f"session's error, and cancel it if it does not get further.", extra=LATER_SAY)
    log("hub", f"{tref(task_id)} on {agent} alone waits until {clock(until)}: its usage limit came back")


def spread_limit(agent, route, cause, until, known, t0, group=None):
    """One account, one allowance: hold the other routes that spend it, with the same reset and this report as their
    cause. Returns (the rows that it wrote, the words for why it wrote none).

    **A route is held, not an agent** (the owner, 24 November 2026): the hold of another agent's screen route on this
    account holds only that agent's screen tasks (needs_limit), and a hold of its own route holds all of its work, as
    before. So an agent whose screen tasks spend this account and whose own route does not goes on with its own work,
    and no app shows it at its usage limit. The reporting agent's other route on the same account is held too: its
    desktop tasks and its own work spend one allowance. Its own route's hold holds its screen tasks already, so no
    screen row is written for an agent whose own route this episode holds.

    The manager is never held this way. A wrong spread onto a worker delays that worker until a reset; a wrong one
    onto the manager stops the fleet, and the hub would be deriving it from a report it cannot attribute to a window
    (one_allowance). The manager reads its own account in see_capacity and in allowance_sweep's message, and its own
    session reports its own limit when it reaches it.

    `group`: the account (account_groups) of a limit that is not of the one that the route spends now (left_limit)."""
    g = group or account_group(agent, route)
    if not g:
        return [], "its runtime names no provider account, so the hub knows of no other agent on that allowance"
    others = [(name, r) for name, r in g["routes"] if (name, r) != (agent, route) and name != manager_name()]
    if not others:
        return [], "no other agent spends this allowance"
    # an account with a kind is one allowance (spec 3.1); every other account says so by its reading alone
    shared, why = (True, None) if g["key"].startswith(ACCOUNT_GROUP) else one_allowance(g["reading"])
    if not shared:
        return [], why
    held, whole = [], {agent} if route == "primary" else set()     # whole: its own route is held in this episode
    told = q1("SELECT task FROM agent_limits WHERE id=?", (cause,))
    told = told["task"] if told else None       # the reporting session, which start_limit tells itself
    for name, r in others:          # sorted: an agent's primary route comes before its screen route
        if r == "screen" and (name in whole or needs_route(name, "screen") == "primary"):
            continue            # the hold of its own route in this episode holds its screen tasks too, or its screen
                                # tasks run on its own runtime, so a hold of that route would hold no work
        if active_limit(name, r):
            continue            # already held, by its own report or by an earlier one of this account
        if (route_reading(name, r) or {}).get("error") == IDENTITY_CHANGED and route_account(name, r) is None:
            continue            # its own runtime named another account since: account_groups still files that
                                # reading under the key of the account it left, which is not the agent's now
        lim = q1("SELECT * FROM agent_limits WHERE id=?", (ins(
            "INSERT INTO agent_limits(agent,since,until,reset_known,cause,route,account) VALUES(?,?,?,?,?,?,?)",
            (name, t0, until, known, cause, r, g["key"])),))
        held.append(lim)
        if r == "primary":
            whole.add(name)
        for t in q("SELECT id FROM tasks WHERE owner=? AND state='working' AND (?='primary' OR needs='screen') "
                   "ORDER BY id", (name, r)):
            if t["id"] == told or not session_alive(name, t["id"]):
                continue        # no session to tell; its next one reads allowance_start_text
            # b5-privacy.md, R3 and R7b: a person's session and a browser step read no other agent's name, and a step
            # has no report_progress
            step = browser_step(t["id"])
            neutral = step or apart_task_person(t["id"]) is not None
            emit(name, "say", ("[hub] Another session on the provider account that you share reached its usage "
                               "limit" if name != agent and neutral else
                               f"[hub] A session of {agent} on the provider account you share with it reached its "
                               f"usage limit" if name != agent else
                               "[hub] Another session of yours on the same provider account reached its usage limit") +
                 f", so the allowance you were spending is gone too. The hub holds your work on "
                 f"{tref(t['id'])} until {clock(until)}" + ("" if known else no_reset(until - t0)) + "." +
                 ("" if step else f" The best thing you can do with this turn is one report_progress on "
                                  f"{tref(t['id'])} saying where you got to and what is left: the session that resumes "
                                  f"this task reads it.") +
                 " After the reset, check what was already done before you repeat anything (rule 9).",
                 task=t["id"], extra=LIMIT_SAY)
    return held, None


def held_sentence(rows):
    """The words that name the other routes that one report held (spread_limit), for the manager: " vps spends the
    same provider allowance, so the hub holds its work until then too." A screen route's row is its agent's desktop
    tasks (limit_words)."""
    if not rows:
        return ""
    many = len(rows) > 1 or limit_route(rows[0]) == "screen"
    what = "them" if len(rows) == 1 and limit_route(rows[0]) == "screen" else "their work" if many else "its work"
    return (f" {' and '.join(limit_words(r) for r in rows)} {'spend' if many else 'spends'} the same provider "
            f"allowance, so the hub holds {what} until then too.")


def start_limit(agent, resets_at, task_id=None, at=None, attempt=None, session=None, account=None):
    """A session reported a usage limit. Hold the work of the route that it ran on until the reset, or without one
    for the hub's own time (limit_floor), and with it the other routes that spend the same provider allowance
    (spread_limit). In the hour after readings ended a hold of this account before its reset, a limit of the agent's
    own route with no reset says that they were wrong, and the hold goes on until that reset (limit_reading). The hub
    does not know that reset from this report, so a later reading or refusal that gives one corrects it, also to a
    nearer one (`reset_known` 2). A refusal that names that old reset itself, or one up to READING_AHEAD seconds off,
    says nothing new: a session gives the last reset that it read, which can be from before the early end. So the hold
    stays one that a later word corrects. `until` itself is compared exactly: a reading can have moved the hold to a
    reset some seconds before the true one, and the refusal that names the true one must count. A hold that ends those
    seconds early costs a refused turn, which holds the account again. One up to READING_AHEAD seconds off the nearer
    reset moves the hold to it, and a later reading still corrects that one.
    A desktop's limit waits its hour, because no reading ends its hold. The hold of the
    agent's own route holds all of its work; the hold of its screen route only its screen tasks (needs_limit). When a
    hold ends, all the work that it held goes on: no task is tried before the others, because one that fails for a
    reason of its own would then keep them waiting. And a task whose limit comes back while no other work meets it
    waits alone (hold_task).

    `at`: the time of the session's record. One from before readings ended a hold of this account is of that hold,
    however late it comes (its machine was offline, or its helper started again), and starts none (late_limit), also
    when its own reset has passed. Nor does one from before a later word corrected the reset that was brought back, when
    it names a reset that the hold gave up then (limit_late): it makes no hold longer either. The two clocks are
    compared as they are, though a helper's can be a minute off. One that is some seconds slow drops each refusal of
    that many seconds after the end, and the first one after them holds the account again; time added for it would drop
    those refusals for a clock that is right too.
    The manager's own limit is shown to the owner by the manager flag, because the manager cannot act on it.

    `attempt`, `session`: the task's attempt and the session whose record it is. `account`: the account that a session
    with no task started on, when its helper says it. True for the limit of an account that the agent left, which that
    session still spends (account_left): it holds nothing of the account that the agent uses now (left_limit)."""
    t0 = now()
    route = task_route(task_id)
    left = account_left(agent, at or t0, session, task_id, attempt, account, resets_at=resets_at) \
        if route == "primary" else None
    if left:
        left_limit(agent, left, resets_at, task_id, at or t0, t0)
        return True
    account = route_account(agent, route)
    if account is None and task_id is None and (agents().get(agent) or {}).get("runtime") in RENEW_RUNTIMES:
        # a reading that failed names the account of before a sign-in (account_unread). No task says later when this
        # session began (left_limits), so the hold is of that account, and a reading that names another one ends it
        account = (route_reading(agent, route) or {}).get("account_key")
    freed = limit_freed(account)
    if limit_late(freed, resets_at, at):
        return late_limit(agent, task_id, at, t0)
    if resets_at is not None and resets_at <= t0:
        return
    lim = active_limit(agent, route)
    # its account can be a new one that the hub has not read, and a reset can be of an account that the agent left: only
    # this agent waits, until that reading (limit_account)
    unread = route == "primary" and not has_reset(route_reading(agent, route), resets_at) and (
        account_unread(agent) or any(has_reset(e, resets_at) for e in accounts_left(agent) if e["key"] != account))
    if lim and unread:
        return
    if lim:
        if lim["reset_known"] == 2:
            # the reset that was brought back, also when a reading has moved the hold to a nearer one since
            old = limit_freed(lim["account"]) or (0, lim["until"])
            new = resets_at and abs(resets_at - old[1]) > READING_AHEAD and resets_at != lim["until"]
        else:
            new = resets_at and resets_at > lim["until"]
        if new:
            # Every agent this episode holds waits for one reset, so a later reset time moves all of them: the
            # reported row and each row derived from it, whichever of the two this report came in on. An earlier one
            # changes nothing: a second report never makes a hold shorter. The one exception is a hold that has the
            # reset of the hold before it (`reset_known` 2): the first report that gives another one says when it ends.
            root = lim["cause"] or lim["id"]
            known = 2 if lim["reset_known"] == 2 and abs(resets_at - lim["until"]) <= READING_AHEAD else 1
            limit_corrected(lim, resets_at, known, t0)
            q("UPDATE agent_limits SET until=?, reset_known=?, span=? WHERE ended IS NULL AND (id=? OR cause=?)",
              (resets_at, known, limit_span(route_reading(agent, route), resets_at), root, root))
        return
    until, known, alone = resets_at, 1, False
    if not resets_at:
        if task_id and own_limit(task_id):
            return          # it waits already
        if route == "primary" and freed and t0 - freed[0] < LIMIT_HOUR and freed[1] > t0:
            until, known = freed[1], 2
        else:
            floor, alone = limit_floor(agent, task_id, route, account, t0)
            if alone and task_id:
                return hold_task(agent, task_id, account, t0)
            until, known = t0 + floor, 0
    # A new hold replaces the old resume of a hold that ended: of this route, and for the agent's own route, which
    # holds all of its work, of every route. A hold of the other route that is still open keeps its own resume.
    q(f"UPDATE agent_limits SET resumed=? WHERE agent=? AND resumed IS NULL AND ended IS NOT NULL AND "
      f"(?='primary' OR {LIMIT_ROUTE_SQL}=?)", (t0, agent, route, route))
    cause = ins("INSERT INTO agent_limits(agent,since,until,reset_known,task,route,account,span) "
                "VALUES(?,?,?,?,?,?,?,?)", (agent, t0, until, known, task_id, route, account,
                                            limit_span(route_reading(agent, route), until) if known else None))
    if task_id:
        limit_said(agent, task_id, until, known, t0)
    also, why_not = ([], "no usage reading says yet that the limit is of the account that it uses now") if unread else \
        spread_limit(agent, route, cause, until, known, t0) if not alone else \
        ([], "the last limit with no reset time on this account came from the same session, which has no task")
    # its desktop tasks spend the account of its own route: the spread held its own route, and so all of its work
    screen = route == "screen" and not any(r["agent"] == agent for r in also)
    also = [r for r in also if r["agent"] != agent]
    names = [limit_words(r) for r in also]
    who = f"{agent}'s desktop tasks" if screen else agent
    if agent == manager_name():
        log("hub", f"the manager{'s desktop tasks are' if screen else ' is'} limited until {clock(until)}" +
            (f"; so are {', '.join(names)}, on the same account" if also else ""))
        return
    held = [tref(r["id"]) for r in q("SELECT id FROM tasks WHERE owner=? AND state NOT IN "
                                    "('completed','failed','rejected','canceled') AND (? OR needs='screen') "
                                    "ORDER BY id", (agent, int(not screen)))]
    source = f"the session of {tref(task_id)}" if task_id else "its helper"
    # One allowance, said where the manager chooses who works. Without this the manager read "vps is limited",
    # created the next task for worker4 on the same account, and learned the rest from a session that failed on
    # its first call. With it, the line names every agent the allowance holds -- or says why it holds only one.
    shared = held_sentence(also) if also else f" The hub holds no other agent for it: {why_not}." if why_not else ""
    if screen:
        # A hold of the screen route is no limit of the agent's own (needs_limit): its other work goes on.
        said = (f"[hub] {who} reached the usage limit of their provider account (reported by {source}). The hub "
                f"holds them until {clock(until)}" + ("" if known else no_reset(until - t0)) +
                f": {', '.join(held) or 'no open desktop tasks'}.{shared} New desktop tasks for {agent} wait too; its "
                f"other work {'waits for its own usage limit' if active_limit(agent) else 'goes on'}. There are no "
                f"nudges or restarts of them until then, and the hub resumes them "
                f"one time after the reset. To move an urgent one, cancel it and create it for another worker -- one "
                f"whose desktop tasks do not spend this allowance.")
    else:
        said = (f"[hub] {agent} reached its usage limit (reported by {source}). "
                f"The hub holds its work until {clock(until)}" + ("" if known else no_reset(until - t0)) +
                f": {', '.join(held) or 'no open tasks'}.{shared} New tasks for {agent} wait too. There are no nudges "
                f"or restarts until then, and the hub resumes the held work one time after the reset. To move an "
                f"urgent task, cancel it and create it for another worker -- one that does not spend this allowance.")
    emit(manager_name(), "say", said, extra=LATER_SAY)
    log("hub", f"{who} {'are' if screen else 'is'} limited until {clock(until)}" +
        (f"; so are {', '.join(names)}, on the same account" if also else ""))


def late_limit(agent, task_id, at, t0, text=None):
    """A refusal of `at` that is late (limit_late) starts no hold (start_limit), so no reset resumes what it cut. The
    turn-end check lets a task's session go on. A conversation has no such check, so the message that the refusal cut
    goes on here as at a reset. One that a hold holds now waits for its end, and one whose turn still runs for the end
    of that turn (resume_held, late_limit_end)."""
    t = q1("SELECT * FROM tasks WHERE id=?", (task_id,)) if task_id else None
    # One time: a session read the message before the refusal, by a helper's clock that can be READING_AHEAD slow. One
    # that this resume or the end of a hold brought back is unread, or was read again after that.
    if is_conversation_task(t) and q1("SELECT 1 FROM conversation_messages WHERE id=? AND read_at<=?",
                                      (conversation_left(t)["message"], at + READING_AHEAD)):
        with transaction():
            resume_held({"agent": agent, "route": "task", "task": task_id}, t0, text=text)


def late_limit_end(agent, task_id, session, t0):
    """A turn of this conversation task ended, and its refusal came in an earlier request, while the turn still ran. If
    that refusal is late now, no hold's end resumes the message that it cut: a hold that stood then ended while the
    turn ran. So the message goes on here (late_limit). So does one that met the limit of an account that the agent
    left, which held nothing (left_limit)."""
    refused = q1("SELECT ts, json_extract(data, '$.resets_at') resets_at FROM thread_events WHERE task=? AND session=? "
                 "AND type='error' AND json_extract(data, '$.code')='usage_limit' ORDER BY seq DESC LIMIT 1",
                 (task_id, session))
    if refused and limit_late(limit_freed(route_account(agent, task_route(task_id))),
                              refused["resets_at"], refused["ts"]):
        late_limit(agent, task_id, refused["ts"], t0)
    elif refused and account_left(agent, refused["ts"] or t0, session, task_id, resets_at=refused["resets_at"]):
        late_limit(agent, task_id, refused["ts"] or t0, t0, text=limit_left_text)


# A session that runs while its agent's account is changed ("Switch account" with the helper feature signin_switch ends
# none) can go on on the account that the agent left. On a Mac a task's session got its access at its start and keeps
# it, up to some 8 hours (fleet.mac_sign_in). On Linux a running process takes the new sign-in by itself (16 seconds
# after it was written, measured on 23 November 2026). What such a session says of its account -- a usage limit with its
# reset, the tokens that it spends, a refusal of the account -- is of the account that the agent left. Kept for the one
# that the agent uses now, it would hold every agent of that one until a reset of the other.
ACCOUNTS_LEFT = "accounts_left:"    # kv, with an agent's name after it: account_change's list
LEFT_FOR = 86400                    # seconds: how long the hub knows an account that an agent left
LEFT_ROOM = 300                     # seconds after the change in which a session can still be on the account before it


def accounts_left(agent):
    """The accounts of its runtime that this agent left in the last LEFT_FOR seconds, oldest first (account_change)."""
    raw, t0 = kv_get(ACCOUNTS_LEFT + agent), now()
    runtime = (agents().get(agent) or {}).get("runtime")
    return [e for e in json.loads(raw) if e["runtime"] == runtime and t0 - e["until"] < LEFT_FOR] if raw else []


def account_change(agent, prior, reading, t0):
    """The agent's own usage reading, before it is stored in the place of `prior`: when it names another account, the
    hub keeps the one that the agent left: {"key", "runtime", "from" and "until": when the agent left it, at the
    earliest and at the latest, "windows": the last ones that it read of it, "went": account_went}. The change was at
    the end of the sign-in that made it, or up to LEFT_ROOM before the hub knew that end. One that the hub did not
    start was between the last reading of the earlier account and this one."""
    runtime = (agents().get(agent) or {}).get("runtime")
    key, old, read = reading_account(reading), (prior or {}).get("account_key"), (prior or {}).get("collected_at") or 0
    if runtime not in RENEW_RUNTIMES or model_group(agent) or not key or not old or key == old or \
            key.split(":")[0] != old.split(":")[0] or (reading.get("collected_at") or 0) < read:
        return
    signed = max(finished_sign_in(name, runtime, renewals=False) or 0 for name in sign_in_agents(agent))
    by_hub = read < signed <= t0
    until = signed if by_hub else min(reading["collected_at"], t0)
    first = max(read, signed - LEFT_ROOM) if by_hub else min(read, until)
    # a stop of the hub before the reading was stored gives the same change again
    left = [e for e in accounts_left(agent) if e["key"] != old or e["until"] <= read]
    left.append({"key": old, "runtime": runtime, "from": first, "until": until,
                 "windows": prior.get("windows") or [], "went": {}})
    kv_set(ACCOUNTS_LEFT + agent, json.dumps(left[-20:]))
    log("hub", f"{agent} uses another account now; what its sessions from before say of a limit is of the earlier one")


def account_unread(agent):
    """True while the newest usage reading of this agent can still name the account of before its last sign-in: a limit
    that a session reports then can be of the new one, and the hub would keep it for the agents of the earlier one."""
    runtime, reading = (agents().get(agent) or {}).get("runtime"), route_reading(agent, "primary")
    if runtime not in RENEW_RUNTIMES or model_group(agent) or not reading:
        return False
    signed = max(finished_sign_in(name, runtime, renewals=False) or 0 for name in sign_in_agents(agent))
    return reading.get("error") == IDENTITY_CHANGED or (reading.get("collected_at") or 0) <= signed


def has_reset(reading, resets_at):
    """True when a window of this usage reading has this reset, up to READING_AHEAD seconds off."""
    return resets_at is not None and any(abs((w.get("resets_at") or 0) - resets_at) <= READING_AHEAD
                                         for w in (reading or {}).get("windows") or [])


def can_have(reading, resets_at, at):
    """False when a limit met at `at` with this reset is of no window of this usage reading: each one still ran then,
    and none has it. One that had ended by then has a new reset, which the reading does not know."""
    windows = (reading or {}).get("windows") or []
    return resets_at is None or not windows or has_reset(reading, resets_at) or \
        any((w.get("resets_at") or 0) <= at for w in windows)


def account_left(agent, at, session=None, task_id=None, attempt=None, account=None, current=None, resets_at=None):
    """The account that this agent left and that a session of it still spent at the time `at` (one of accounts_left), or
    None: it spent the one that the agent uses now (`current`, by default by the newest reading).

    An attempt that the hub started after the change is on the new account: its session began after it. So is a session
    whose first record is more than LEFT_ROOM after it. One from before it spends the earlier account to its end on a
    Mac, and on Linux only up to LEFT_ROOM after the change. A mistake here costs one start: the hub starts the task
    again (left_limit), and that attempt is from after the change.

    The times come first: a session never spent an account that its agent began to use later, and that was at the
    "from" of the account before it, at the earliest. For a task's own session on a Mac its first record counts here,
    because it keeps the access of its start, and for each other one `at`, which can be long ago in a batch that comes
    late.

    After two changes that lead back to the first account (A, B, A) that one is in the list and is the current one too.
    A session from before the first change is on it. In the minutes of a change a session can be on either, and is taken
    for the one that the agent left.

    `resets_at`: the reset of the limit that the session met. It decides between the accounts that the times leave. For
    a task's own session on a Mac that is one, but for the minutes of a change, and there it is the earliest one that
    can have this reset (can_have): an earlier account can have a new window since the change, which the hub does not
    know, with the reset of a later one. The account that the agent uses again is it only with a window of its own
    reading, because a mistake there holds every agent of it. For each other session, when the reset is one of the
    windows of the account that the agent uses now, or of one that it left, and not of both, it says which account that
    was, better than `account`: a window that began between a sign-in and the first reading after it has the name of
    the earlier one.

    A session with no records at the hub is judged by `account`, the account that it is known to have started on or to
    have spent. A conversation and a standing session go on in a new window after the change, so what one says after the
    hub had it go on (account_went) is of the new account."""
    left = accounts_left(agent)
    if not left:
        return None
    current = current or route_account(agent)
    seen = read_rows("SELECT task, attempt, MIN(COALESCE(ts, created), created) began FROM thread_events WHERE "
                     "type='session' AND json_extract(data, '$.session_id')=? ORDER BY id", (session,)) \
        if session else []
    began = min((r["began"] for r in seen), default=None)
    if task_id is None and seen:
        task_id, attempt = seen[-1]["task"], seen[-1]["attempt"]
    if began is None and session and task_id:       # its first record gave no session id
        row = read_row("SELECT MIN(COALESCE(ts, created), created) began FROM thread_events WHERE task=? AND attempt=? "
                       "AND session=? ORDER BY seq LIMIT 1", (task_id, attempt, session))
        began = row["began"] if row else None
    t = read_row("SELECT * FROM tasks WHERE id=?", (task_id,)) if task_id else None
    who = went_key(t)
    started = None if t is None or is_conversation_task(t) else read_row(
        "SELECT created FROM attempts WHERE task=? AND attempt=?", (task_id, attempt or t["attempt"]))
    named = t is None and account in [e["key"] for e in left]
    if t is None and account is not None and account == current and not named:
        return None
    row = read_row("SELECT data FROM machine_status WHERE agent=?", (agent,))
    stays = bool(row) and server_kind(json.loads(row["data"])) == "mac" and (
        began is not None or started is not None or named)
    first = began if stays and began is not None else at        # it was on the account of this time
    of_task = stays and started is not None                     # and stays on it to its end
    last = max(first, started["created"]) if of_task else at    # it took its account at this time at the latest
    since = [0] + [e["from"] for e in left]     # when the agent can have begun to use each of them, and then `current`
    reading = route_reading(agent, "primary")
    of_current = last >= since[-1] and has_reset(reading, resets_at)
    left = [e for e, use in zip(left, since) if last >= use and not (
        started is not None and started["created"] >= e["until"] or
        began is not None and began > e["until"] + LEFT_ROOM or at > e["went"].get(who, at))]
    if of_task:
        others = [e for e in left if e["key"] != current]
        for e in left:
            if e["key"] != current and can_have(e, resets_at, at):
                return e
            if e["key"] == current and (resets_at is None or has_reset(reading, resets_at)):
                return None
        return others[0] if others else None
    of_reset = [e for e in left if e["key"] != current and has_reset(e, resets_at)]
    if of_reset and not of_current:
        return of_reset[-1]
    if of_current and not of_reset:
        return None
    for e in left:
        if stays and named and e["key"] != account or not stays and at > e["until"] + LEFT_ROOM:
            continue
        if e["key"] != current:
            return e
        if first < e["until"]:
            return None             # the agent uses it again, and the session is on it since before it was left
    return None


def went_key(t):
    """The name in account_change's "went" of a session that goes on with no new attempt: the conversation of its task
    row `t`, or the agent's standing one, with no task. A task's own session has none, because its attempt says it."""
    return "standing" if t is None else f"C-{t['source_conversation']}" if is_conversation_task(t) else ""


def account_went(agent, left, who, t0):
    """The hub had the session `who` (went_key) go on after the limit of the account that the agent left. True the first
    time (account_left)."""
    rows = accounts_left(agent)
    first = [e["went"].setdefault(who, t0) for e in rows if e["until"] == left["until"]] == [t0]
    kv_set(ACCOUNTS_LEFT + agent, json.dumps(rows))
    return first


def left_limit(agent, left, resets_at, task_id, at, t0):
    """A session from before a change of the agent's account reached the usage limit of the account that the agent left
    (`left`, account_left). Nothing of it is written to the account that the agent uses now: no hold, no reset, and no
    word that its work waits. A task starts again, one time, in a new session, which is on the new account
    (sign_in_refusal_note, liveness); while that one is at its own limit the task waits for it, as every task. A
    conversation goes on in its next window, and a standing session reads one line.

    The account that reached the limit keeps it: one row with that account, which ends at once for this agent, as
    leave_limit ends it, and a hold of each other agent that still uses that account (spread_limit). That one only when
    the reset is of a window of that account, and of none of the new one's: a wrong word here would hold an agent that
    has room."""
    t = q1("SELECT * FROM tasks WHERE id=?", (task_id,)) if task_id else None
    also = []
    if resets_at is not None and resets_at > t0 and not q1(
            "SELECT 1 FROM agent_limits WHERE agent=? AND account=? AND reset_known=1 AND abs(until-?)<=?",
            (agent, left["key"], resets_at, READING_AHEAD)):
        cause = ins("INSERT INTO agent_limits(agent,since,until,reset_known,task,route,account,span,ended,resumed) "
                    "VALUES(?,?,?,1,?,'primary',?,?,?,?)", (agent, t0, resets_at, task_id, left["key"],
                                                            limit_span(left, resets_at), t0, t0))
        group = account_groups().get(left["key"])
        if group and (has_reset(left, resets_at) or has_reset(group["reading"], resets_at)) and \
                not has_reset(route_reading(agent, "primary"), resets_at):
            also, _ = spread_limit(agent, "primary", cause, resets_at, 1, t0, group=group)
    if also:
        many, names = len(also) > 1, " and ".join(limit_words(r) for r in also)
        emit(manager_name(), "say", f"[hub] {agent} uses another provider account now, and a session of it from before "
             f"that change reached the usage limit of the earlier account. {agent} goes on. {names} still "
             f"{'use' if many else 'uses'} that account, so the hub holds {'their' if many else 'its'} work until "
             f"{clock(resets_at)}.", extra=LATER_SAY)
    log("hub", f"a session of {agent}{f' ({tref(task_id)})' if task_id else ''} reached the usage limit of the account "
        f"that {agent} left; its new account is not held" +
        (f"; {', '.join(limit_words(r) for r in also)} on the earlier one until {clock(resets_at)}" if also else ""))
    if t is None:
        if account_went(agent, left, went_key(t), t0):
            emit(agent, "say", "[hub] Your last turn stopped at the usage limit of the provider account that you used "
                 "before. You use another account now, and nothing holds your work: go on. First check what was "
                 "already done (rule 9): never repeat an outside action that already happened.")
    elif is_conversation_task(t):
        account_went(agent, left, went_key(t), t0)
        late_limit(agent, task_id, at, t0, text=limit_left_text)


def left_records(agent, records, session, task_id=None, attempt=None):
    """`records` (seq, time, type, data) of a session without those that speak of an account that the agent left
    (account_left): its refusals, and its turns that worked."""
    if not accounts_left(agent):
        return records
    return [r for r in records if r[2] not in ("error", "result") or
            not account_left(agent, r[1] or now(), session, task_id, attempt)]


def left_reading(agent, prior, reading, t0):
    """The agent's own usage reading, or, when its numbers are those of an account that the agent left, the last one of
    its account (`prior`), else its account with no windows. Claude Code keeps the usage in one file of the home, under
    the account that the home is signed in to (usage.claude_cache), and a session that still runs on the earlier account
    can write its numbers there after the change. They show by the reset of the longest window, which two accounts
    seldom share, with a use that is not below the last one of the account that the agent left."""
    key = reading_account(reading)
    whole = lambda windows: main_window({"windows": windows, "collected_at": t0}, t0)
    window = whole(reading.get("windows") or []) if key else None
    for e in accounts_left(agent) if window else []:
        old = whole(e["windows"]) if e["key"] != key else None
        if old and abs(old["resets_at"] - window["resets_at"]) <= READING_AHEAD and \
                window["used_percent"] >= old["used_percent"] and (reading.get("collected_at") or 0) >= e["until"]:
            return kept_reading("limits", prior) if reading_account(prior) == key else \
                dict(reading, windows=[], error="Account limits could not be refreshed.")
    return reading


def limit_freed(account):
    """(when, the reset that it had, `day`, `corrected`, `gave`) of the last hold of this account that readings ended
    before its reset, or None. `day`: when they ended the first of the holds that they ended within LIMIT_FREE_EVERY
    seconds from then (limit_reading). An earlier release kept no `day`, because it ended one. `corrected`: when a later
    word last corrected a hold since then that had this reset again, or 0, and `gave`: the resets that it gave up then
    (limit_corrected)."""
    freed = json.loads(kv_get(f"limit_freed:{account}") or "null") if account else None
    return (*freed, *(freed[0], 0, [])[len(freed) - 2:]) if freed else None


def limit_corrected(lim, until, known, t0):
    """Before hold `lim` takes the reset `until`. With `known` 1 that corrects one that was brought back (`reset_known`
    2), and the account keeps the time and the resets that the hold gives up: the old one, and the nearer one of an
    early reading. One up to READING_AHEAD seconds off `until` is none of them."""
    freed = limit_freed(lim["account"])
    if freed and lim["reset_known"] == 2 and known == 1:
        gave = [r for r in (freed[1], lim["until"]) if abs(r - until) > READING_AHEAD]
        kv_set(f"limit_freed:{lim['account']}", json.dumps([*freed[:3], t0, gave]))


def limit_late(freed, resets_at, at):
    """True when a refusal of `at` that gives `resets_at` says nothing of the account of `freed` (limit_freed) now: it
    is from before readings ended a hold, or from before a correction and names a reset that was given up then."""
    return bool(freed) and at is not None and (at <= freed[0] or at <= freed[3] and resets_at is not None and
                                               any(abs(resets_at - r) <= READING_AHEAD for r in freed[4]))


def limit_span(reading, until):
    """The seconds of the window that ran out, by the account's reading at that time: the longest one that resets at
    `until`. None when it names none, or gives no length."""
    return max((60 * w["window_minutes"] for w in (reading or {}).get("windows") or [] if w.get("window_minutes")
                and abs((w.get("resets_at") or 0) - until) <= READING_AHEAD), default=None)


def limit_open(lim, reading):
    """True when this usage reading says that the allowance of hold `lim`, whose reset is still to come, is there
    again. It is a reading of the account that reached the limit, from after the hold began (limit_reading says why
    READING_AHEAD), with every window under 100%, and one of them shows it: the window that the hold waits for, or a
    window that began after the account first met this limit and lasts past that reset. A window with no use and no
    reset begins at its next use. So a part of the account's windows says nothing: a new window of 5 hours is no word
    about a week, and a week that began before the hold is no word about the 5 hours that ran out in it. Nor is a
    window that is shorter than the one that ran out (limit_span; where the hub does not know that one, it lasts from
    the limit to the reset at least), or one with no length, which does not say when it began.

    The account first met this limit at the start of its first hold with this reset, or with one up to READING_AHEAD
    seconds off: two readings of one window can differ by some seconds."""
    if not lim["account"] or not reading or reading.get("error") or reading.get("account_key") != lim["account"]:
        return False
    windows, collected = reading.get("windows") or [], reading.get("collected_at") or 0
    if collected <= lim["since"] + READING_AHEAD or any(w.get("used_percent", 100) >= 100 for w in windows):
        return False
    first = q1("SELECT MIN(since) met, MAX(span) span FROM agent_limits WHERE account=? AND abs(until-?)<=? AND "
               "reset_known>0", (lim["account"], lim["until"], READING_AHEAD))
    began, least = first["met"] - READING_AHEAD, first["span"] or lim["until"] - first["met"] - READING_AHEAD
    for w in windows:
        length = (w.get("window_minutes") or 0) * 60
        reset = w.get("resets_at") or (0 if w.get("used_percent", 100) else collected + length)
        same = abs(reset - lim["until"]) <= READING_AHEAD
        if not length:
            if same and not first["span"]:
                return True
        elif length >= least and (same or reset > lim["until"] and reset - length >= began):
            return True
    return False


def limit_reading(agent, reading, t0, prior=None):
    """True when this reading ended a hold before its reset: the caller resumes the held work in the same LOCK
    (end_limits), or a step of the pass that runs between the two (liveness) sees held work with no hold.

    A usage limit that came with no reset time ends at the first usage reading that says more (plan C9): one that
    gives a reset sets it, and one that shows every window open ends the hold now. Without a reading it keeps
    its time. The whole episode moves together, as in start_limit. Open windows end only a hold of the first hour: when
    the limit came back for another task (limit_floor), they were open and the work met it all the same, so that
    longer hold keeps its time.

    What a reading can say is narrower than that. `reading` is the one of the agent's primary runtime, so it says
    nothing of a hold on the account of its screen runtime (limit_route). A reset counts only while it is still to
    come: one that has passed would end the hold at the next pass of end_limits. And open windows end the hold only
    in a reading that was collected after the hold began. The helper sends its last reading again with each report,
    every 30 seconds, and reads a new one every 300: a reading from just before the limit shows the windows open as
    they were then. It ended each new hold at once, the session started and met the limit again, and so on until the
    next reading. `collected_at` is the time of the helper's clock, which the hub takes up to READING_AHEAD seconds
    ahead of its own (validate_usage): a reading from just before the limit, of a clock that is ahead, has a time
    after the hold began. So a reading is from after the hold only when its time is that much after it. And a reading
    of another account says nothing of this one: limit_account ends this agent's own hold for it. The reset that a
    refusal with none brought back (`reset_known` 2) is corrected by a full reading from after that refusal. One that
    can be from before it, and so of the hold that ended, only moves the hold to a nearer reset, and `reset_known`
    stays 2, so a later word still corrects it. It can be the only reading that shows the window that ran out: when
    that one opens some minutes later, the next reading shows open windows, which end no hold under the brake. Nearer
    is more than READING_AHEAD seconds before `until`, because the old reset can come back some seconds off, and also
    before the brake ends (below). From then on good readings end the hold with the old reset, but not one that moved:
    limit_open finds no earlier hold with its reset, and a new week that began before this one says nothing of it. With
    no later reading the old reset stays.

    **A hold with a known reset ends before it when two readings in a row show room (limit_open)**: `reading` and
    `prior`, the one that the hub kept before it. A provider can give an account a new week early, and on 28 December
    2026 a hold of six days stayed when every Codex account read 0%, 14 minutes after it began. One such reading is
    not enough. Nobody works on an account while it is held, so its new window begins at each read: that is how a new
    week with no use looks, and also how an answer looks that knows nothing of the use. The second read, five minutes
    later, costs little against days, and it drops an answer that was wrong once. It is LIMIT_APART after the first
    at least, because a helper that starts again reads at once. An answer that stays wrong shows itself only at the
    first turn: that one is refused, and its report holds the account again.

    The brake: a hold that began after such an end keeps its time for LIMIT_FREE_EVERY seconds from that end
    (limit_freed, which a restart keeps), also one that came with no reset. The other holds of the account began
    before it, where each refused agent has its own (one_allowance), and as the manager's always is: they end at the
    same readings. Those seconds run from the first of these ends. If a later one moved them, two such agents would
    free each other's new holds in turn, for ever. And a refusal with no reset in the hour after an end, as a provider
    gives whose readings are wrong, brings back the reset that the hold had (start_limit). So "free, held" is one
    refused turn for each held task in a day, and no loop. The edge of that day is fixed, so an account can see two
    early ends inside 24 hours, one on each side of it. `until` stays as it was, because helper_limit knows an episode
    by it."""
    lim = active_limit(agent)
    if not lim or not reading or reading.get("error") or limit_route(lim) != "primary":
        return
    windows, collected = reading.get("windows") or [], reading.get("collected_at") or 0
    if not windows or t0 - collected > USAGE_STALE:
        return
    if lim["account"] and (reading.get("account_key") or lim["account"]) != lim["account"]:
        return
    freed = limit_freed(lim["account"])
    brake = freed[2] + LIMIT_FREE_EVERY if freed else 0         # when it ends
    day = freed[2] if t0 < brake else t0
    braked = lim["since"] >= day
    resets = [w["resets_at"] for w in windows if w.get("used_percent", 0) >= 100 and (w.get("resets_at") or 0) > t0]
    root, later = lim["cause"] or lim["id"], collected > lim["since"] + READING_AHEAD
    if lim["reset_known"] and not (lim["reset_known"] == 2 and resets and (
            later or max(resets) < min(lim["until"] - READING_AHEAD, brake))):
        if not braked and limit_open(lim, prior) and limit_open(lim, reading) and \
                collected - prior["collected_at"] >= LIMIT_APART:
            with transaction():
                kv_set_rows(f"limit_freed:{lim['account']}", json.dumps([t0, lim["until"], day]))
                q("UPDATE agent_limits SET ended=? WHERE ended IS NULL AND (id=? OR cause=?)", (t0, root, root))
            log("hub", f"{agent}'s usage limit ends before its reset at {clock(lim['until'])}: two readings show room")
            return True
        return
    if resets:
        known = 2 if lim["reset_known"] and not later else 1
        limit_corrected(lim, max(resets), known, t0)
        q("UPDATE agent_limits SET until=?, reset_known=?, span=? WHERE ended IS NULL AND (id=? OR cause=?)",
          (max(resets), known, limit_span(reading, max(resets)), root, root))
        log("hub", f"{agent}'s usage limit resets at {clock(max(resets))}, as its reading says")
    elif not braked and later and all(w.get("used_percent", 0) < 100 for w in windows):
        if lim["until"] - lim["since"] > LIMIT_HOUR + 1:
            return
        q("UPDATE agent_limits SET until=? WHERE ended IS NULL AND (id=? OR cause=?)", (t0, root, root))
        log("hub", f"{agent}'s usage reading shows its windows open; its limit ends now")


def limit_account(agent, t0):
    """**A hold is the allowance of one account, and an agent that now uses another account leaves it.** The usual
    reason to change an agent's account is that its allowance is spent, and the hub's own advice says so ("Sign the
    manager in to another account"). Before this, nothing ended a hold before the reset of the account that reached
    the limit: a reading that gave a reset time made limit_reading pass by, and a finished sign-in ended no hold. So
    the agent's work waited for a reset of an account it no longer used, days away for a weekly window.

    The event is the agent's own usage reading (POST /helper/usage): when it names another account than the one the
    hold recorded (`account`, route_account), the hold of this agent ends at once (leave_limit). An owner's change of
    an agent's account with a kind is no such event: account_change_refusal refuses it before it is saved. Every way of changing the account counts: Use another account,
    a sign-in typed by hand on its server, and a sign-in of another agent of the same OS user, which keeps one sign-in
    for all of them. A reading that says signed out, or that its identity is changing, names no account and ends
    nothing; the finished sign-in alone does not either, because it does not say which account it was.

    A row with no account is one from before this release, or one whose reading named none at its start: it takes
    the account that the reading names now, unless a sign-in of that route's runtime ended on its machine since the
    hold began, which made that account a new one. A new account whose allowance is spent too is not predicted: its
    first turn reports it, and start_limit holds the agent again, on that account. Each route's hold is read on its
    own: the reading of each route names the account of that route (route_account). Where one reading ends both, they
    end in one transaction and resume a task once: a Codex agent's screen task runs on its own route when both readings
    name one account (needs_route), so the end of the first hold resumes it, and the second one held it too.

    So does a hold of the agent that ended, and whose work a stop of the hub or a fault kept from resuming: it held
    some of the same tasks. It ends here with these, or these end with it in the next pass of end_limits,
    whichever comes first (resume_agent)."""
    if not left_limits(agent):
        return
    due = q("SELECT * FROM agent_limits WHERE +agent=? AND ended IS NOT NULL AND resumed IS NULL ORDER BY id", (agent,))
    with transaction():
        done = resume_agent(agent, due, t0)
        for r in due:
            limit_reset_said([r], done)


def left_reset(agent, lim, signed):
    """True when the open hold `lim`, whose reset is in no window of the account that the agent uses now, is of an
    account that it left, and so ends. Its reset is of a window of that one, or it began up to LEFT_ROOM after the last
    sign-in (`signed`, its time or 0): the account before that one can be one that no reading ever named.

    The reading that says so has windows and is from after the hold began, because the helper sends its last reading
    again every 30 seconds and reads a new one every 300. And it ends one hold with this reset, not the next one: two
    accounts can have the same reset, and the one in use can be the full one, or the agent can be on the earlier one
    again with no reading that says so. Then each end would start the held task again for one more refusal."""
    reading = route_reading(agent, "primary") or {}
    return bool(reading.get("windows")) and (reading.get("collected_at") or 0) > lim["since"] and (
        lim["since"] <= signed + LEFT_ROOM or
        any(has_reset(e, lim["until"]) for e in accounts_left(agent) if e["key"] != lim["account"])) and not q1(
            "SELECT 1 FROM agent_limits WHERE agent=? AND account=? AND id<>? AND ended IS NOT NULL AND reset_known=1 "
            "AND abs(until-?)<=?", (agent, lim["account"], lim["id"], lim["until"], READING_AHEAD))


def left_limits(agent):
    """The open holds of this agent whose account it no longer uses, by the newest reading of each route
    (limit_account)."""
    left = []
    for route in ("primary", "screen"):
        lim = active_limit(agent, route)
        if not lim:
            continue
        key = route_account(agent, route)
        if key is None:
            continue
        runtime = next((r[1] for r in usage_routes(agent) if r[0] == route), None)
        # a renewal keeps the account, so its limit goes on
        last = max((finished_sign_in(n, runtime, renewals=False) or 0 for n in sign_in_agents(agent)), default=0)
        signed = last > lim["since"]
        if key == lim["account"]:
            # A limit that the agent met before a reading named its account (account_unread) can be of one that it left
            # again since then: no window of the account that it uses has its reset, and there was a sign-in since, or
            # left_reset says so. A mistake costs one refused start.
            if route != "primary" or runtime not in RENEW_RUNTIMES or lim["cause"] or lim["reset_known"] != 1 or \
                    account_unread(agent) or has_reset(route_reading(agent, route), lim["until"]) or \
                    not signed and not left_reset(agent, lim, last):
                continue
        elif lim["account"] is None:
            # a session from before the change met the limit of the other one
            if not signed and not (
                    route == "primary" and lim["task"] and account_left(
                        agent, lim["since"], task_id=lim["task"],
                        resets_at=lim["until"] if lim["reset_known"] == 1 else None)):
                q("UPDATE agent_limits SET account=? WHERE id=?", (key, lim["id"]))
                continue
        left.append(lim)
    return left


def limit_left_text(t):
    return (f"The usage limit that held your work no longer applies: you now use another provider account. "
            f"Continue {tref(t['id'])}. First check what was already done (rule 9): never repeat an outside action "
            f"that already happened.")


def leave_limit(lim, t0, taken=None):
    """This agent's hold ends before the reset, because it now uses another account (limit_account). Only its own row:
    the other agents of the episode still spend the account that reached the limit, and their rows keep their reset
    and their cause. `until` stays as it was, because helper_limit knows an episode that it already held by its reset.
    Its held work resumes one time, each task in a new session where its session may go (resume_held `fresh`), and
    the manager reads one message, but none about its own answer tasks (B5's way up), which resume as any other's.
    The end, the resumes and their mark land together or not at all, as at the reset (end_limits): after a stop of the
    hub between them the hold still stands, and the agent's next reading ends it. `taken`: resume_held's, for two holds
    of the agent that end together (limit_account)."""
    agent = lim["agent"]
    with transaction():
        q("UPDATE agent_limits SET ended=? WHERE id=?", (t0, lim["id"]))
        done = resume_held(lim, t0, text=limit_left_text, fresh=True, taken=taken)
        q("UPDATE agent_limits SET resumed=? WHERE id=?", (t0, lim["id"]))
    root = lim["cause"] or lim["id"]
    rows = [r for r in q("SELECT * FROM agent_limits WHERE ended IS NULL AND (id=? OR cause=?) ORDER BY id",
                         (root, root)) if r["agent"] != manager_name()]
    stay, many = [limit_words(r) for r in rows], len(rows) > 1 or any(limit_route(r) == "screen" for r in rows)
    if agent != manager_name():
        emit(manager_name(), "say", (f"[hub] {agent} now uses another provider account, so the hold of its usage limit "
                                     if limit_route(lim) == "primary" else
                                     f"[hub] {limit_words(lim)} now use another provider account, so their hold ") +
             f"ended before the reset. The hub resumed its held work one time: {', '.join(done) or 'nothing was waiting'}."
             + (f" {' and '.join(stay)} {'spend' if many else 'spends'} the account that reached the limit, so "
                f"the hub holds {'their' if many else 'its'} work until {clock(lim['until'])}, as long as "
                f"{'they use' if many else 'it uses'} that account." if stay else ""), extra=QUIET_SAY)
    log("hub", f"{limit_words(lim)}: the usage limit ended, the account changed; resumed {len(done)} task(s)")


def session_failed_note(needs):
    """The note of the pause that screen_failed makes, by which sign_in_resumes knows that hold again."""
    return f"its {'screen session' if needs == 'screen' else 'session'} ended with an error"


def screen_failed(key, seq, error):
    """A turn of a session in the runner failed (app_server_task: every screen task, and each task of a Codex agent
    with the app-server start policy): its records have a result with the stop reason "error" (a tool call that
    failed is no result; a Claude terminal session's error turn has this result too, and is not the runner's, so the
    gate below leaves it alone). `key`: (task, attempt, session); `seq`: the
    result's number; `error`: the turn's error record, or None when it is not in the batch of the result. A usage
    limit is start_limit's. For every other error the runner starts no other turn, and a new session would fail in the
    same way. So the hub starts none and types nothing: the existing pause hold, in the requester's name, and one
    message to the requester. The helper's answer to the pause is the proof that nothing of the session runs. The
    owner's Resume starts a new attempt, as from every hold, and so does the end of a sign-in of that runtime on the
    agent's machine (sign_in_resumes)."""
    t = q1("SELECT * FROM tasks WHERE id=?", (key[0],))
    if answer_question_of(t["id"]) is not None:
        return      # B5's way up: no agent may end a pause of it, so its turn's end decides this one (answer_turn_end)
    owner = agents().get(t["owner"]) or {}
    # The AI providers build (spec 3.11 item 7): a task of driver acp too. Its runner ends a failed prompt with the
    # stop reason error and stays for the next line; a new session would fail in the same way.
    if not (app_server_task(owner, t["needs"]) or runtime_fact(owner.get("runtime"), "driver") == "acp") or \
            t["state"] in TERMINAL or t["attempt"] != key[1] or active_hold(t["id"]):
        return
    if error is None:       # the newest record of the turn: its error from an earlier batch, or it has none
        before = q1("SELECT type, data FROM thread_events WHERE task=? AND attempt=? AND session=? AND "
                    "type IN ('error','result') AND seq<? ORDER BY seq DESC LIMIT 1", (*key, seq))
        error = json.loads(before["data"]) if before and before["type"] == "error" else {}
    if error.get("code") == "usage_limit":
        return
    said = " ".join(str(error.get("message") or "").split())
    why = cut_whole(said, 300) or ("..." if said else "The session gave no error text.")
    session = "screen session" if t["needs"] == "screen" else "session"
    request_hold(t["id"], "pause", t["requester"], session_failed_note(t["needs"]))
    emit(t["requester"], "say", f"[hub] The hub paused {tref(t['id'])} ({t['title']}, owner {t['owner']}): its {session} "
         f"ended with an error that a new session does not correct by itself. The error: {why} "
         f"{tref(t['id'])} starts no new session and gets no messages. Decide what to do: cancel it, or {PASS_UP}. "
         f"The owner's Resume starts a new session when the cause is gone" +
         (", and so does the hub when a sign-in of that AI program ends on its server."
          if session_runtime(owner, t["needs"]) in LOGIN_RUNTIMES else "."), task=t["id"])
    log("hub", f"{tref(t['id'])} on {t['owner']} is paused: its {session} failed ({error.get('code') or 'no error record'})")


def limit_cut_start(t):
    """True when a usage limit cut the start of submitted task row `t`: by its records, the session of its attempt met
    one, and it made no fleet call, which makes a task working. Its start does not wake that session at the reset when
    it took neither line that its helper typed meanwhile: the delivery holds the start back for good (line_untaken).
    So the reset resumes the task as a working one (resume_held).

    False for an attempt that met none: one that never started waits in the hub, which hands its start out at the
    reset. False for an agent in setup, which gets no work. False for an attempt that the hub gave up on (session_lost):
    its requester was told that the hub starts it no more, and this reset is of a later limit. The count of losses alone
    does not say that, because the owner's Resume keeps it for the attempt that it starts; the notice to the requester
    (stuck_told) goes with each new attempt (attempt_rows)."""
    if t["restarts"] >= LOST_IN_A_ROW and kv_get(f"stuck_notice:{t['id']}"):
        return False
    return t["state"] == "submitted" and agent_active(t["owner"]) and read_row(
        "SELECT 1 FROM thread_events WHERE task=? AND attempt=? AND type='error' AND "
        "json_extract(data, '$.code')='usage_limit' LIMIT 1", (t["id"], t["attempt"])) is not None


def resume_held(lim, t0, text=None, fresh=False, taken=None):
    """One held agent's working tasks that this hold held, each resumed one time: a message when its session still
    runs, a new attempt when it does not, or when its window still shows its runtime's usage-limit menu, where no line
    can be typed (runtime gaps C1). The new attempt is not counted, so a reset never spends one of the three session
    restarts. `text(t)`: the words of each resume, the reset's by default. `fresh`: after a change of account
    (leave_limit), a new attempt also where the session still runs, because a session that started on the old account
    keeps what its runtime read at its start. Only for a task of the route that the hold was on, and only where
    fresh_refusal lets its session go: one with a command in the background, a job or a permission prompt open keeps
    its session and gets the message, as at a reset.

    A submitted task whose start a usage limit cut (limit_cut_start) resumes as a working one.

    A conversation task goes on in its conversation (attempt_rows). One whose session works, or ended its turn by
    itself, or whose messages all have their answer gets nothing (conversation_left): the limit cut nothing of it.

    An answer task of B5's way up that owes the owner a reply under its card (answer_owes) starts in a new attempt too,
    which reads their message again. So does one whose start a usage limit cut: emit writes its session nothing before
    its first fleet call (answer_go_on), and that session did nothing that a new one would lose.

    A hold of the screen route held only the agent's screen tasks, one of a task (hold_task) only that task, and a
    task that another hold still holds (task_limit) waits for the end of that one, which resumes it. `taken`: the
    tasks that the same transaction resumed already (resume_agents, limit_account), which this one adds to: two holds
    of one agent that end together resume a task once."""
    done, screen = [], limit_route(lim) == "screen"
    taken = set() if taken is None else taken
    for t in q("SELECT * FROM tasks WHERE owner=? AND state IN ('submitted','working','input-required') ORDER BY id",
               (lim["agent"],)):
        if is_conversation_task(t):
            # An earlier release filed the notice of the limit under it (start_limit). While that one is unread, the
            # helper types no line of a later message into the window of its conversation.
            q("UPDATE events SET read_at=? WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
              "json_extract(extra, '$.limit')=1", (t0, t["owner"], t["id"]))
        owes = t["state"] == "input-required" and answer_owes(answer_card(answer_question_of(t["id"])))
        cut = limit_cut_start(t)
        if t["state"] != "working" and not owes and not cut:
            continue
        if (screen and t["needs"] != "screen") or (limit_route(lim) == "task" and t["id"] != lim["task"]) or \
                t["id"] in taken or task_limit(t):
            continue            # this hold did not hold it, it resumed already, or another hold holds it still
        own = not is_conversation_task(t)
        if own:
            busy = (turn_state(t["id"], t["attempt"]) or {}).get("running")
        else:
            left = conversation_left(t)
            busy = left["turn"] or not left["waits"]
        if active_hold(t["id"]) or parked(t["id"]) or busy or \
                space_wake_held(t):     # a parked task comes back at its own time (reminder_sweep)
            continue                    # a running turn needs nothing, and nothing starts a wake of a newer release
        taken.add(t["id"])
        text_t = (text or limit_reset_text)(t)
        again = owes or not own or cut and answer_question_of(t["id"]) is not None or \
            fresh and needs_route(lim["agent"], t["needs"]) == limit_route(lim) and \
            fresh_refusal(t, t["attempt"]) is None
        if not again and session_alive(lim["agent"], t["id"]) and kv_get(f"screen_limit:{t['id']}") != str(t["attempt"]):
            emit(lim["agent"], "say", "[hub] " + text_t, task=t["id"])
            done.append(f"{tref(t['id'])} (message)")
        else:
            new_attempt(t, LIMIT_RESET, text_t)
            done.append(f"{tref(t['id'])} ({'new session' if own else 'its conversation'})")
    return done


# kv: when the first pass of end_limits in the release that resumes a held row whose reported row a delete took (17
# November 2026) settled the rows of that kind that had ended before it.
LIMIT_ORPHANS_SETTLED = "limit_orphans_settled"


def resume_agent(agent, rows, t0):
    """Ends all that held this agent and no longer does, in one transaction, with each task resumed once: its ended
    rows `rows`, which resume and get their mark `resumed`, and its open holds whose account it left (left_limits).
    Returns {row id: what resume_held did} for `rows`."""
    taken, done = set(), {}
    with transaction():
        for r in rows:                  # the manager's too: its answer tasks (B5's way up)
            done[r["id"]] = resume_held(r, t0, taken=taken)
            q("UPDATE agent_limits SET resumed=? WHERE id=?", (t0, r["id"]))
        for lim in left_limits(agent):
            leave_limit(lim, t0, taken)
    return done


def resume_agents(episodes, t0):
    """Resumes the work that the ended rows of these episodes held (end_limits: each a list of agent_limits rows) and
    marks them `resumed`: all rows of one agent, across its routes and episodes, in one transaction. Yields (episode,
    {row id: what resume_held did}) once every row of the episode is marked, and before the next agent's transaction:
    a fault there takes no word about an episode that is done."""
    due, done = {}, {}
    for r in (r for episode in episodes for r in episode):
        due.setdefault(r["agent"], []).append(r)
    for agent, rows in due.items():
        now_done = resume_agent(agent, rows, t0)
        done.update(now_done)
        for episode in episodes:
            if any(r["id"] in now_done for r in episode) and all(r["id"] in done for r in episode):
                yield episode, done


def limit_reset_said(episode, resumed):
    """The manager's one message about the rows of one episode that a reset ended (end_limits), and the log's line.
    `resumed`: {row id: what resume_held did}. One that readings ended before the reset (limit_reading) says so: only
    its first turn proves them."""
    lim, told, count = episode[0], [], 0
    early = " This is before the reset that the limit gave, because two usage readings in a row show room. If they " \
            "are wrong, the first turn meets the limit and the hub holds the work again." \
        if lim["ended"] < lim["until"] else ""
    for r in episode:
        done = resumed[r["id"]]
        count += len(done)
        if r["agent"] != manager_name() and limit_route(r) != "task":       # hold_task said that it tries it again
            told.append((limit_words(r), done))
    if len(told) == 1 and not lim["cause"]:
        agent, done = told[0]
        emit(manager_name(), "say", (f"[hub] {agent}'s usage limit has reset. The hub resumed its held work one "
                                     if limit_route(lim) == "primary" else
                                     f"[hub] The usage limit of the account of {agent} has reset. The hub resumed "
                                     f"them one ") +
             f"time: {', '.join(done) or 'nothing was waiting'}.{early}", extra=QUIET_SAY)
    elif told:
        names = " and ".join(a for a, _ in told)
        many = len(told) > 1 or any(limit_route(r) == "screen" for r in episode)
        emit(manager_name(), "say", f"[hub] The usage limit of the provider account that {names} "
             f"{'share' if many else 'shares'} has reset. The hub resumed "
             f"{'their' if many else 'its'} held work one time -- "
             + "; ".join(f"{a}: {', '.join(d) or 'nothing was waiting'}" for a, d in told) + "." + early,
             extra=QUIET_SAY)
    log("hub", f"{lim['agent']}'s usage limit ended; resumed {count} task(s) of {len(episode)} agent(s)")


def end_limits(t0):
    """At the reset, held messages flow again, and each held task is read at once (plan C9): a turn that runs needs
    nothing, an idle session gets the resume message, and a lost session gets a new attempt.

    One episode of one account is one reported row and a row for each other agent it holds (account_limits), and it
    ends as one thing: every agent's work resumes exactly once, and the manager reads one message for the episode
    and not one for each agent. The rows of an episode carry one `until`, which start_limit moves together. An episode
    that readings ended before its reset (limit_reading) resumes here too, in the request of the reading that ended it.

    The resumes of one held agent and the marks `resumed` of all its rows that this pass ends are one transaction
    (resume_agents). A stop of the hub, or a fault at one of its tasks, came between them before, and the next pass
    resumed the same tasks again: a second message to each live session, a second new session for each lost one."""
    if not kv_get(LIMIT_ORPHANS_SETTLED):
        # The second loop below resumes a held row whose reported row a delete took, since 17 November 2026. One that
        # ended before this release ended at a reset long past, and never resumed: to resume it now would act on that
        # agent's work of today. So the first pass of this release settles those one time, as resumed when they
        # ended, and resumes nothing. Quiet: no app shows a row that has ended.
        with area("quiet"):
            q("UPDATE agent_limits SET resumed=ended WHERE ended IS NOT NULL AND resumed IS NULL AND cause IS NOT NULL "
              "AND cause NOT IN (SELECT id FROM agent_limits)")
            kv_set(LIMIT_ORPHANS_SETTLED, t0)
    for lim in q("SELECT * FROM agent_limits WHERE ended IS NULL AND until<=?", (t0,)):
        q("UPDATE agent_limits SET ended=? WHERE id=?", (t0, lim["id"]))
        log("hub", f"{lim['agent']}'s usage limit reset")
    # The reported row of each episode, and a derived row whose reported row is already resumed: a second report by
    # the agent that caused this one closes its own rows and leaves that one behind, and the work it holds still has
    # to resume exactly once. So does a derived row whose reported row is gone: the owner deleted the agent that
    # reported it (REMOVED_OWN), and a row that is gone never resumes. So does a derived row whose reported row left
    # the episode before the reset (leave_limit: that agent uses another account now). The derived rows of one cause
    # resume together, so the manager reads one message for the rest of that episode, in the pass that ends it or,
    # after a fault in that pass, in the next.
    taken, episodes = set(), []
    for lim in q("SELECT l.* FROM agent_limits l LEFT JOIN agent_limits c ON c.id=l.cause "
                 "WHERE l.ended IS NOT NULL AND l.resumed IS NULL "
                 "AND (l.cause IS NULL OR c.id IS NULL OR c.resumed IS NOT NULL) ORDER BY l.id"):
        if lim["id"] in taken:
            continue            # it resumed in this pass with the first row of its cause
        episode = [lim] + [r for r in q("SELECT * FROM agent_limits WHERE cause=? AND resumed IS NULL AND ended IS NOT "
                                        "NULL ORDER BY id", (lim["cause"] or lim["id"],)) if r["id"] != lim["id"]]
        taken.update(r["id"] for r in episode)
        episodes.append(episode)
    for episode, resumed in resume_agents(episodes, t0):
        limit_reset_said(episode, resumed)


# A task carried a pointer to its own reason that its owner could not follow. "Goal: G-1" is an id; no worker and no
# lead tool opens a goal, and `details` has no description and no prompt that asks the manager to copy the owner's
# words into it. So whatever the owner said, and whatever the manager understood of it, stopped at the task's title
# and its done-when line, and the one route left was ask_my_requester, which pauses the task.
# That bites hardest under the owner's own rule that the grant is the authorization: an agent that holds a
# repository or a mailbox does what the access allows, and the goal's words are the only limit that belongs to this
# piece of work. Nothing new is stored for this. The goal is already one row, written by the manager at the moment
# the owner spoke; the hub reads it back in the answer of the call that every start text orders in the first minute.
GOAL_WHY_CHARS = 1200   # the goal's own words in a task's description: about 300 tokens, the warm start's own cap
GOAL_STEP_CHARS = 300   # the step of the plan that this task carries


def goal_why_lines(t):
    """Why this task exists, in the words the manager wrote down: the goal, the step of its plan that this task
    carries, and the limits the goal itself sets. Empty for a task with no goal.

    The framing is part of it, and it comes before the words: the goal says why the work exists, and the done-when
    line is still the work. A worker that reads a whole goal and takes it for its task does more than it was given.
    """
    g = goal_row(t["goal_id"]) if t["goal_id"] else None
    if not g:
        return []
    said = " ".join((g["text"] or "").split())
    cut = len(said) > GOAL_WHY_CHARS
    out = [f'  Why this task exists: it belongs to {gref(g["id"])} "{g["title"]}". That goal is not your task -- '
           f'your task is what Done when says -- and these are the owner\'s words as the manager wrote them down: '
           + (cut_whole(said, GOAL_WHY_CHARS).rstrip() + "..." if cut else said or "nothing was written.")]
    if cut:
        out.append("    The goal says more than this. Ask your requester for the rest if your work turns on it.")
    s = q1("SELECT n, text FROM goal_steps WHERE id=?", (t["step"],)) if t["step"] else \
        q1("SELECT n, text FROM goal_steps WHERE goal=? AND task=?", (g["id"], t["id"]))
    if s:
        out.append(f'    Step {s["n"]} of its plan, which this task is for: {clip(s["text"], GOAL_STEP_CHARS)}')
    # The goal's own limits, which hold for every task of it. Money is named because a "never" about money is a
    # limit like any other; it is not an allowance, because record_spend is the manager's tool and not yours.
    out.append("    " + limits_text(json.loads(g["limits"])) + " These are the goal's limits and they hold for your "
               "task too. Spending is recorded by your requester, so ask it before anything is spent.")
    return out


def went_on_with(task_id):
    """The questions of this task that its agent asked without stopping and that nobody answered, or "". That is the
    record of what was decided by the agent's own reading rather than by its requester, and it is the thing the owner
    must be able to see afterwards -- so it goes in the result the requester checks, not only in a table."""
    rows = read_rows("SELECT id, assumed FROM questions WHERE task=? AND assumed IS NOT NULL AND answer IS NULL "
                     "ORDER BY id", (task_id,))
    if not rows:
        return ""
    return ("DECIDED BY ITS OWN READING, with no answer from you: "
            + "; ".join(f"Q-{r['id']} \"{clip(r['assumed'], 200)}\"" for r in rows) + ". ")


def describe_task(t, details=None):
    """One task as list_my_tasks gives it. details: what stands on its Details line in place of the details, which
    t_list_my_tasks masks on their own, so that their first line, after the prefix here, is masked as a JSON line
    too."""
    step = browser_step(t["id"])        # R7b: a step has neither tool, and reads no outcome's note (another session's)
    closed = shell_off(t["owner"]) or step      # its session has no see_earlier_work and no resolve_outcome
    lines = [f"{tref(t['id'])} [{t['state']}] {t['title']}",
             f"  Requester: {t['requester']}",
             f"  Needs: {t['needs']}",
             f"  Done when: {t['done_when']}"]
    if t["goal"]:
        lines.append(f"  Goal: {t['goal']}")
    lines += goal_why_lines(t)
    if t["details"]:
        lines.append(f"  Details: {t['details'] if details is None else details}")
    said = report_said_text(t["id"])        # a report's task: its reporter's summary and the customer's email, as data
    if said:
        lines += [f"  {x}" for x in said.split("\n")]
    lines += [f"  {x}" for x in report_answer_lines("m.sender_task=?", (t["id"],))]    # and the answers that it asked for
    if t["follows"]:
        p = q1("SELECT * FROM tasks WHERE id=?", (t["follows"],))
        if p and follows_hidden(t["owner"], p):
            lines.append(f"  Follows: {tref(p['id'])}, which {p['owner']} did.")    # gate step 7: no word of it
        elif p and w1_run_task(p) and not w1_follow_reads(p, t["id"], t["owner"]):
            lines.append(f"  Follows: {w1_sealed_line(p)}")     # W1 2.3: a run, as its title and state alone
        elif p and not narrowed_from(p, task_scope(t), t["owner"]):     # a narrowed pair's is no other task's
            what = apart_what(p, apart_task_person(t["id"]))     # b5-privacy.md, R3: no cancel reason for a person
            lines.append(f"  Follows: {tref(p['id'])} ({p['state']}, by {p['owner']}). "
                         f"What was done: {what or '-'}. Output: {p['where_'] or '-'}.")
            if p["check_note"] and apart_task_person(t["id"]) is None:     # b5-privacy.md, R3: not in a person's
                lines.append(f"  Why a follow-up: {p['check_note']}")          # session (warm_follows)
            if not closed:
                lines.append(f'  Read {tref(p["id"])} in full with see_earlier_work(task="{tref(p["id"])}").')
    for qu in q("SELECT * FROM questions WHERE task=? ORDER BY id", (t["id"],)):
        ans = f'answered: "{qu["answer"]}"' if qu["answer"] is not None else "not answered yet"
        # the files of the owner's answer that this task's session opens (owner_file_refused), for a session after
        # the one that read his answer, as warm_attempt names a steer's; a file that the sweep took is left out. The
        # line stays whole: this is no start text with a cap, and a cut would lose the ids of the last files.
        answer = question_answer_request(qu)
        files = [f for f in read_rows("SELECT * FROM attachments WHERE message=? ORDER BY id", (answer,))
                 if attachment_on_disk(f)] if answer else []
        lines.append(f'  Question Q-{qu["id"]}: "{qu["text"]}" -> {ans}'
                     + (f' (you went on with: "{qu["assumed"]}")' if qu["assumed"] else "")
                     + (" " + " ".join(attachment_words(files).split()) if files else ""))
    park = parked(t["id"])
    if park:
        lines.append(f"  WAITING {park_said(park)} (R-{park['id']}: {park['note']}). Nothing nudges this "
                     f"task until then, and the hub brings it back to you itself.")
    asked = waits_on_message(t["id"])
    if asked:       # plan C8
        lines.append(f"  WAITING for {asked['recipient']}'s answer to AM-{asked['id']} (sent {clock(asked['created'])}): "
                     f"it comes as a message, and the hub tells you if it will not come.")
    hold = active_hold(t["id"])
    if hold:
        lines.append(f"  HELD: {held_word(hold)}. Do not work on it until a message says that it resumes.")
    for o in q("SELECT * FROM outcomes WHERE task=? ORDER BY id", (t["id"],)):
        state = (("UNKNOWN: do not repeat it; " + ("the owner settles in the app" if o["checker"] == "owner" else
                                                    "your line finds out") + " whether it took effect" if closed else
                  "UNKNOWN: find out whether it took effect, without repeating it, then call resolve_outcome")
                 if o["state"] == "unknown" else {"done": "done (it took effect)", "not_done": "not done"}[o["state"]])
        lines.append(f"  Outcome O-{o['id']} {o['title']}: {state}" +
                     (f" ({o['by']}: {o['note']})" if o["note"] and not step else ""))
    return "\n".join(lines)




# ---------------------------------------------------------------- review verdicts (review plan R1, 20 December 2026)
#
# A review task reads one PR of one repository at one exact head (review_task_open: R2's rota opens them; a test does
# until then). Its session alone has review_verdict (tools_for), which stores one verdict for the task, and one for
# each agent of a head. A verdict counts only from an agent that holds no write or deploy on the PR's repository: the
# hub cannot see who pushed a commit, since all agents push as one App, so a write holder's verdict is kept as
# advisory. The builder (the build task's owner, who wrote the change), the agent that the branch names, and the lead
# who gave the build task are refused. A pair stays hidden from each reviewer until both are in: in the tool's answer,
# in the calls record, and in read_output of the other review task's files (review_files_hidden). The setting
# reviews.required (team.json settings, read at each decision; not in SETTINGS, so no owner route shows it until the
# owner chooses) says how many counting verdicts a PR needs; a value that its check refuses, an empty one included,
# reads as two on every PR, each with a second model family, and says why in its reason, and validate_team refuses it
# where it is written (reviews_check); no value at all is the default. Each point of a verdict is kept with its class
# (REVIEW_POINT_CLASSES), and an agree of a counting reader that carries an open before_activation point is held, never
# a pass, under any rule (review_held).
# by_kind is the rule by what the change is, and its size plays no part: one agree of either model family when every
# changed path stands in the list routine of the setting (review_two_why has the whole test), and else two, one of
# each family. It fails to two: a word of the PR or of a reader, a list or a CODEOWNERS that was not read, a file that
# holds this rule (REVIEW_RULE_FILES) and a place of REVIEW_ALWAYS_TWO raise it, and nothing lowers it.
# second_family names the PRs that need an agree from an agent whose runtime has a known maker other than Anthropic,
# as the verdict kept it when it was given
# (review_verdicts.maker): path globs, and "@two_read" for every PR that needs two reads; it has no wait cap and no
# fallback. counting, when set, narrows whose agree counts to the agents that it lists now (and that held no write),
# for the verdicts already given too; what a reader found before it left the list still holds the head. Each review task
# of a head adds its files and lines (review_head). The excluded agents
# come from the task record (review_excluded), and a review task with no build task that the hub holds takes no verdict,
# unless every author of it stands in the setting reviews.authors. The trial (review_trial) keeps, for each PR and head,
# what each rule would give, with each review's minutes and tokens. review_ok is the poster's one read (True only on a
# pass); review_passes gives the same outcome with its reason.
#
# Independence: a verdict is taken, and counts at each read of the pass, only from a reader who is independent of the
# change, and the branch name alone never says who wrote it. Each review task carries the author evidence of its head
# (review_task_open: the base, the commits of the range and who could have pushed to the branch), and review_evidence
# reads the evidence of every review task of the head together. Not independent: an author, a committer or a
# Co-authored-by of any commit, an agent that could have pushed, each agent that the branch names, and everyone that the
# task record refuses (review_excluded). Missing or uncertain evidence (none handed over, commits that do not lead from
# the head to the base, an email or a pusher that is no agent of the team now, a review task with no build task) gives
# no verdict and no pass. The setting reviews.authors lists the mails of people and sessions outside the team, which
# write and never read: a commit of theirs is no doubt and bars nobody. A verdict belongs to the base that its review
# task read: after another base of the same head its agree counts no more, and its reader may read again. What a reader
# found is not lost with the base (review_votes): a point to fix before activation holds the head on every base, also
# when its reader agrees again without it, so only a new head ends it; changes hold until their reader reads the base in
# force; and a base that comes back brings back what each reader said of it, until that reader reads it again. A verdict
# whose review task was canceled, failed or rejected is withdrawn: its agree counts no more and answers no changes of
# its reader (review_votes), and the changes and the points that it asked still hold the head. All of it is read again
# at each count (review_outcome), so evidence that comes after a verdict takes its pass away.
#
# The opener (review_rota_pass, hub/triggers.py) opens the review tasks by itself. It asks these same functions, so
# there is one rule of who wrote a change and not two: what it hands over goes through review_task_fields, and
# review_evidence and review_head take that row beside the kept ones, before anybody is asked to read. What it cannot
# open it holds, with one line that says why (review_hold_key), and while the opener is on a held head has no pass
# (review_outcome). The setting reviews.opener switches it on and names its readers (review_opener_check).

REVIEW_RULES = ("one_small_two_rest", "two_all", "by_kind")
REVIEWS_DEFAULT = {"rule": "one_small_two_rest", "small_lines": 150,
                   "boundary": ["fleet.py", "owner_mcp.py", "hub/*", "api/owner_*"], "second_family": [],
                   "counting": None, "routine": []}
# The files that hold this rule: they always take two reads, whatever the setting says, and no entry of routine may
# cover one. hub/triggers.py starts the opener of the reviews, and review_poster.py posts what review_ok says.
REVIEW_RULE_FILES = ("hub/tasks.py", "hub/db.py", "hub/settings.py", "hub/github.py", "hub/triggers.py",
                     "review_poster.py")
# The other places that always take two reads, whatever the setting says, one on each line as review_owned_globs reads
# them. review_always_two finds the place of a path, and review_routine_check refuses a new entry of routine that shares
# a path with one.
REVIEW_ALWAYS_TWO = """
/publish/
/test_context_size.py
/lifecycle.py
/ship.py
/ship_facts.py
/app/public-copy/
/app/Installer/
/app/Sources/FleetCore/OwnerAccess*.swift
/app/Sources/FleetCore/KeyLook*.swift
/app/Sources/Founderizer/OwnerAccessSweep.swift
/app/Tests/FleetCoreTests/OwnerAccess*.swift
/app/Tests/FleetCoreTests/KeyLook*.swift
/app/Tests/FounderizerViewTests/AccessKeyRowTests.swift
/app/ios/FleetMobile.xcodeproj/
/app/windows/**/*.csproj
/hubsetup.py
/ports.py
/cloud_gate.py
/claude_runner.py
/hub/vault_sync.py
"""
REVIEW_OPENER_DEFAULT = {"readers": [], "from": 1, "open_each": 2}
REVIEW_KINDS = ("routine", "sensitive")
REVIEW_KIND_LINE = re.compile(r"\bkind\b[^:\n]*:([^\n]*)", re.I)       # "Kind: sensitive" in a PR's text
REVIEW_PLAIN = (".md", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf")    # every other file counts as a program file
REVIEW_TEST_FILE = "test_*.py"
REVIEW_OWNER_PATTERN = re.compile(r"(?:\\.|[^\s\\])+")     # of a line of CODEOWNERS; "\ " is a space of the path
REVIEW_TWO_READ = "@two_read"       # second_family's word for every PR that needs two reads
REVIEW_REPO = "founderizer-gate/founderizer-source"
REVIEW_HEAD = re.compile(r"[0-9a-f]{40}")
REVIEW_FINDINGS_MAX = 50
# The class of each point that a reader gives: blocking (the PR may not merge),
# before_activation (it may merge only once this is fixed, so an agree that carries one is held, never a pass) and
# small (it holds nothing). A point with no class is blocking; a class outside these is refused, and a kept point of
# no known class holds.
REVIEW_POINT_CLASSES = ("blocking", "before_activation", "small")
REVIEW_FINDING_CHARS = 4000
REVIEW_AGENT_MAIL = "@fleet.invalid"        # the helper writes a commit of an agent as <agent>@fleet.invalid
# A runtime's own Co-Authored-By line, by its mail: the runtime, and the names that the line gives the model
# (lifecycle.RUNTIMES, "coauthor"). It is no author and no doubt, unless an agent has that name; review_runtime_agents
# says whom it bars.
REVIEW_RUNTIME_LINES = {line["mail"]: (name, re.compile(rf"{re.escape(line['name'])}(\s.*)?", re.I))
                        for name, line in ((n, e.get("coauthor")) for n, e in RUNTIMES.items()) if line}
REVIEW_WEB_MAIL = "noreply@github.com"      # GitHub's own committer of a commit made on its website: nobody, no doubt
REVIEW_MAIL = re.compile(r"[^@\s<>]+@[^@\s<>]+")
REVIEW_COAUTHOR = re.compile(r"co-authored-by\s*:", re.I)
REVIEW_COAUTHOR_LINE = re.compile(r"co-authored-by\s*:[^<>]*<([^<>\s]+)>", re.I)
REVIEW_COAUTHOR_NAME = re.compile(r"co-authored-by\s*:\s*([^<>]*?)\s*<", re.I)
REVIEW_WITHDRAWN = ("canceled", "failed", "rejected")       # a review task in one of these: its agree counts no more
REVIEW_COMMITS_MAX = 2000
REVIEW_MESSAGE_CHARS = 20000


def reviews_check(value):
    """A value of reviews.required as the whole setting over the default, or ValueError that names what is wrong: a
    rule's name alone, or an object with any of the keys of REVIEWS_DEFAULT. An unknown or misspelt key is refused, never
    read as the default, so that a typing error never loosens the check."""
    out = json.loads(json.dumps(REVIEWS_DEFAULT))
    if value in (None, {}, []) or isinstance(value, str) and not value.strip():
        raise ValueError(f"is empty: it names a rule ({', '.join(REVIEW_RULES)}) or an object of "
                         f"{', '.join(REVIEWS_DEFAULT)}, and an empty value is never read as the default")
    if isinstance(value, str):
        value = {"rule": value}
    if not isinstance(value, dict):
        raise ValueError(f"must be a rule ({', '.join(REVIEW_RULES)}) or an object of {', '.join(REVIEWS_DEFAULT)}")
    unknown = sorted(str(k) for k in set(value) - set(REVIEWS_DEFAULT))
    if unknown:
        raise ValueError(f"has the unknown key {', '.join(repr(k[:40]) for k in unknown)}; its keys are "
                         f"{', '.join(REVIEWS_DEFAULT)}")
    out.update(value)
    if out["rule"] not in REVIEW_RULES:
        raise ValueError(f"rule must be one of {', '.join(REVIEW_RULES)}")
    lines = out["small_lines"]
    if isinstance(lines, bool) or not isinstance(lines, int) or lines < 0:
        raise ValueError("small_lines must be a whole number from 0")
    for key in ("boundary", "second_family", "routine"):
        words = key == "second_family"
        if not isinstance(out[key], list) or not all(isinstance(g, str) and g for g in out[key]):
            raise ValueError(f"{key} must be a list of path globs" +
                             (f", or {REVIEW_TWO_READ} for every PR that needs two reads" if words else ""))
        for g in out[key]:          # a glob that matches no path that git lists would switch the rule off in silence
            if g != g.strip() or g.startswith(("/", "./")) or g.endswith("/") or \
                    (g.startswith("@") and not (words and g == REVIEW_TWO_READ)):
                raise ValueError(f"{key} has {g[:60]!r}, which can match no changed file: a glob is a path from the "
                                 f"top folder of the code as git lists it, with no outer spaces, no leading / or ./ and "
                                 f"no trailing /" + (f"; {REVIEW_TWO_READ} is the one word that starts with @"
                                                     if words else "; it has no word that starts with @"))
    for g in out["routine"]:
        held = next((f for f in REVIEW_RULE_FILES if fnmatch.fnmatchcase(f, g)), None)
        if held:
            raise ValueError(f"routine has {g[:60]!r}, which covers {held}: a file that holds the review rule itself "
                             f"always takes two reads")
    if out["counting"] is not None and (not isinstance(out["counting"], list) or
                                        not all(isinstance(a, str) and a for a in out["counting"])):
        raise ValueError("counting must be a list of the names of reviewer agents")
    return dict(out, boundary=list(out["boundary"]), second_family=list(out["second_family"]),
                routine=list(out["routine"]), counting=None if out["counting"] is None else list(out["counting"]))


def reviews_setting():
    """reviews.required now, as the keys of REVIEWS_DEFAULT with "refused" and "problem". No value at all is the
    default. A value that reviews_check refuses, an empty one included, fails closed: two_all with the second model
    family on every PR, refused True, and the check's words in problem, which review_passes says, so that a broken
    setting never asks fewer verdicts and never falls back in silence."""
    team = team_read()
    stored = team.get("settings", {})
    if isinstance(stored, dict) and "reviews.required" not in stored:
        return dict(json.loads(json.dumps(REVIEWS_DEFAULT)), refused=False, problem=None)
    try:
        if not isinstance(stored, dict):
            raise ValueError("cannot be read: settings is not an object of the names of settings and their values")
        return dict(reviews_check(stored["reviews.required"]), refused=False, problem=None)
    except ValueError as e:
        return dict(json.loads(json.dumps(REVIEWS_DEFAULT)), rule="two_all", second_family=[REVIEW_TWO_READ],
                    refused=True, problem=str(e))


def review_authors_check(value, names):
    """A value of reviews.authors, the mails of people and sessions outside the team that write commits and never give
    a review, as a set in small letters, or ValueError that names the entry by its number (a mail is personal data). No
    entry may stand for a reader: none that names an agent of `names`, a runtime that writes a co-author line of its
    own (REVIEW_RUNTIME_LINES), an app's bot (every agent pushes as one), or that is a noreply mail or the helper's own
    form."""
    if not isinstance(value, list) or not all(isinstance(m, str) and REVIEW_MAIL.fullmatch(m) for m in value):
        raise ValueError("must be a list of the mails of people and sessions outside the team")
    for n, mail in enumerate(value, 1):
        local = mail.lower().rpartition("@")[0]
        named = next((w for w in review_mail_names(mail) if w in names), None)
        words = set(re.split(r"[^a-z0-9]+", local))
        runtime = next((r for r, _ in REVIEW_RUNTIME_LINES.values() if r in words), None)
        why = f"names the agent {named}" if named else f"names the runtime {runtime}" if runtime else \
            "is the mail of an app" if local.endswith("[bot]") else \
            "is a noreply mail" if {"noreply", "no-reply"} & set(review_mail_names(mail)) else \
            "is of the form in which the fleet writes its agents" if mail.lower().endswith(REVIEW_AGENT_MAIL) else None
        if why:
            raise ValueError(f"entry {n} {why}: only a mail of one person or one session outside the team may stand "
                             f"there, because its commits bar no reader")
    return frozenset(m.lower() for m in value)


def review_opener_check(value):
    """A value of reviews.opener, the switch of the opener of the reviews (review_rota_pass, hub/triggers.py), over
    REVIEW_OPENER_DEFAULT, or ValueError that names what is wrong. readers: the agents that it asks to read, in that
    order; an empty list is off. from: the first pull request number that it looks at. open_each: as many open review
    tasks as it gives one reader. A name that is no agent of the team is only never asked, as in counting, so that a
    rename or a removal of an agent is never refused for it."""
    if not isinstance(value, dict):
        raise ValueError(f"must be an object of {', '.join(REVIEW_OPENER_DEFAULT)}")
    unknown = sorted(str(k) for k in set(value) - set(REVIEW_OPENER_DEFAULT))
    if unknown:
        raise ValueError(f"has the unknown key {', '.join(repr(k[:40]) for k in unknown)}; its keys are "
                         f"{', '.join(REVIEW_OPENER_DEFAULT)}")
    out = dict(REVIEW_OPENER_DEFAULT, **value)
    if not isinstance(out["readers"], list) or not all(isinstance(a, str) and a for a in out["readers"]):
        raise ValueError("readers must be a list of the names of reviewer agents")
    if type(out["from"]) is not int or out["from"] < 1:
        raise ValueError("from must be the number of a pull request")
    if type(out["open_each"]) is not int or not 1 <= out["open_each"] <= 10:
        raise ValueError("open_each must be a whole number from 1 to 10")
    return dict(out, readers=list(out["readers"]))


def review_routine_check(routine):
    """ValueError for an entry of `routine` that the running team does not have yet and that shares a path with a place
    that always takes two reads (review_always_two) or with CODEOWNERS, or that cannot be told, because the hub was
    handed no CODEOWNERS yet (the newest of review_tasks.owners). A pattern of CODEOWNERS that fits at any depth
    (AGENTS.md) shares one with nearly every folder: it refuses only the entry that it covers whole. And an entry that
    the team has already is not refused, so that a later place or CODEOWNERS never stops the owner's other changes. In
    each case review_two_why still asks two reads for each path that the list or CODEOWNERS covers."""
    if DB is None:
        return              # no hub runs here: an installer reads a file whose entries the hub took when they were new
    stored = (team_read().get("settings") or {}).get("reviews.required")
    had = stored.get("routine") if isinstance(stored, dict) else None
    new = [g for g in routine if not isinstance(had, list) or g not in had]
    for g in new:
        held = review_always_two(g, review_globs_meet)
        if held:
            raise ValueError(f"routine has {g[:60]!r}, which shares a path with {held}: that place always takes two "
                             f"reads")
    if not new:
        return
    row = read_row("SELECT owners FROM review_tasks WHERE repo=? AND owners IS NOT NULL "
                   "ORDER BY created DESC, task DESC LIMIT 1", (REVIEW_REPO,))
    if row is None:
        raise ValueError("routine cannot be checked yet: Founderizer reads CODEOWNERS with a pull request's first "
                         "review")
    owned = next((g for g in new for o in review_owned_globs(row["owners"])
                  if (fnmatch.fnmatchcase(g, o) if o.startswith("*") else review_globs_meet(g, o))), None)
    if owned:
        raise ValueError(f"routine has {owned[:60]!r}, and CODEOWNERS covers a path of it too: such a place always "
                         f"takes two reads")


@functools.lru_cache(maxsize=64)
def review_owned_globs(text):
    """The patterns of the CODEOWNERS `text` as fnmatch globs, wider than GitHub where unsure: an entry with no owner
    counts too, and * also crosses a slash. A leading or inner slash anchors at the top folder, a pattern with none
    fits at any depth, a folder holds all that is in it, and `**/` fits no folder too. One with more than five `**/`
    covers all that is under its beginning, the text before the first of them."""
    out = {}
    for line in text.splitlines():
        m = REVIEW_OWNER_PATTERN.match(line.strip())
        if m is None or m.group(0).startswith("#"):
            continue
        raw = re.sub(r"\\(.)", r"\1", m.group(0))
        cut = raw.strip("/").replace("[", "[[]").split("**/")      # a [ is itself there, and a class in an fnmatch glob
        if cut == [""]:
            continue
        if len(cut) > 6:            # too many ways to write it out
            out[cut[0] + "*"] = None
            continue
        for keep in itertools.product(("**/", ""), repeat=len(cut) - 1):        # each `**/` kept, or gone
            glob = "".join(x + y for x, y in zip(cut, (*keep, "")))
            for start in ("",) if "/" in raw.rstrip("/") else ("", "*/"):
                out.update(dict.fromkeys((start + glob + "/*",) if raw.endswith("/") else
                                         (start + glob, start + glob + "/*")))
    return tuple(out)


def review_codeowned(path, text):
    """True when an entry of the CODEOWNERS `text` covers `path`."""
    return any(fnmatch.fnmatchcase(path, g) for g in review_owned_globs(text))


def review_always_two(text, same=fnmatch.fnmatchcase):
    """The first place of REVIEW_ALWAYS_TWO or REVIEW_RULE_FILES that holds the path `text`, or with review_globs_meet
    as `same` the first that shares a path with the glob `text`, or None. Small and capital letters are the same, as on
    a Mac's disk, and a listed .py file of the top folder holds the folder (or link) of its name too, which Python takes
    before the file."""
    for place in (*review_owned_globs(REVIEW_ALWAYS_TWO), *REVIEW_RULE_FILES):
        name = place[:-3] if place.endswith(".py") and "/" not in place else place
        if any(same(text.casefold(), g.casefold()) for g in (place, name, name + "/*")):
            return place
    return None


def review_glob_marks(glob):
    """An fnmatch glob as its marks: "*" (any run), None (any one character; a [class] counts as that) and
    characters."""
    out, i = [], 0
    while i < len(glob):
        c, i = glob[i], i + 1
        if c == "[":
            end = glob.find("]", i + (2 if glob[i:i + 1] == "!" else 1))
            if end > 0:
                inner, i = glob[i:end], end + 1
                out.append(("c", inner) if len(inner) == 1 else ("any",))
                continue
        out.append(("run",) if c == "*" else ("any",) if c == "?" else ("c", c))
    return out


def review_globs_meet(one, two):
    """True when some path could match both fnmatch globs."""
    a, b = review_glob_marks(one), review_glob_marks(two)
    for x, y in zip(a, b):          # most pairs part before the first wildcard
        if x[0] != "c" or y[0] != "c":
            break
        if x != y:
            return False
    row = [False] * (len(b) + 1)    # row[j]: what is left of `one` and b[j:] can match one text
    for i in range(len(a), -1, -1):
        old, row = row, [False] * (len(b) + 1)
        for j in range(len(b), -1, -1):
            if i == len(a) and j == len(b):
                row[j] = True
            elif i < len(a) and a[i] == ("run",):
                row[j] = old[j] or j < len(b) and row[j + 1]
            elif j < len(b) and b[j] == ("run",):
                row[j] = row[j + 1] or i < len(a) and old[j]
            elif i < len(a) and j < len(b):
                row[j] = (("any",) in (a[i], b[j]) or a[i] == b[j]) and old[j + 1]
    return row[0]


def review_maker(agent):
    """The maker of `agent`'s runtime now (team.json), or None: a runtime of several makers' models, or none. The verdict
    keeps it (review_verdicts.maker), so that a later change of the agent's runtime never changes a verdict given. A
    switch waits only for a running turn, so t_review_verdict keeps None when the review attempt was made at or before
    the agent's last switch (runtime_since), or has no time: that session may still run the runtime it began with."""
    return (RUNTIMES.get((agents().get(agent) or {}).get("runtime")) or {}).get("maker")


def review_other_family(maker):
    """True when `maker`, as a verdict keeps it, is known and is not Anthropic: a second model family. None (a runtime
    of several makers' models, none, or a verdict of before the column) is not."""
    return bool(maker) and maker != "Anthropic"


def review_excluded(task):
    """The agents that the task record of review row `task` refuses, read now: the builder and lead of the row, and the
    owners and requesters of every task of the PR's build. The build is the build task; the tasks that it follows, up
    the chain; their subtasks, those subtasks' own, and every task that follows any of them; and, through each review
    task of the PR or of the build task, the task that the review follows, the tasks that follow that review (a fix of
    what it found) and the build task that it read. Each task of the build also gives the owners and requesters of the
    tasks above it by parent, up to the top job, but not their other subtasks: an author of a sibling task with no link
    to the build is not seen, so the rota links each author's task to the build task. A review task passes the walk on
    and gives nobody: its owner and requester are the reviewer and the rota, and its subtasks, whose requester is the
    reviewer, are not walked."""
    out = {a for a in (task["builder"], task["lead"]) if a}
    if task["build_task"] is None:
        return out
    seeds = [r["task"] for r in read_rows("SELECT task FROM review_tasks WHERE build_task=? OR (repo=? AND pr=?)",
                                          (task["build_task"], task["repo"], task["pr"]))]
    todo, seen = [task["build_task"], *seeds], set()
    while todo:
        tid = todo.pop()
        if tid is None or tid in seen:
            continue
        seen.add(tid)
        row = read_row("SELECT t.owner, t.requester, t.follows, t.parent, rt.task review, rt.build_task read FROM "
                       "tasks t LEFT JOIN review_tasks rt ON rt.task=t.id WHERE t.id=?", (tid,))
        if row is None:
            continue
        if row["review"] is None:
            out.update(a for a in (row["owner"], row["requester"]) if a)
            up, above = row["parent"], set()
            while up is not None and up not in above:         # the jobs above it, without their other subtasks
                above.add(up)
                p = read_row("SELECT owner, requester, parent FROM tasks WHERE id=?", (up,))
                if p is None:
                    break
                if review_task_row(up) is None:
                    out.update(a for a in (p["owner"], p["requester"]) if a)
                up = p["parent"]
            todo.append(row["follows"])
            todo.extend(r["id"] for r in read_rows("SELECT id FROM tasks WHERE parent=? OR follows=?", (tid, tid)))
        else:
            todo.append(row["read"])
            todo.append(row["follows"])
            todo.extend(r["id"] for r in read_rows("SELECT id FROM tasks WHERE follows=?", (tid,)))
    return out


def review_agent_of(word):
    """The agent of the team now that `word` names, or None: an agent's name, or the email that the helper writes its
    commits with (<agent>@fleet.invalid), in any case of letters."""
    word = str(word or "").strip().lower()
    if word.endswith(REVIEW_AGENT_MAIL):
        word = word[:-len(REVIEW_AGENT_MAIL)]
    return word if word and word in agents() else None


def review_mail_names(mail):
    """The words of `mail` that can name an agent: the part before the @, and each +-part of it, in small letters."""
    local = str(mail or "").strip().lower().rsplit("@", 1)[0]
    return tuple(w for w in dict.fromkeys((local, *local.split("+"))) if w)


def review_authors_of(mail):
    """Every agent of the team now that a commit's `mail` names: by the helper's own form, and by the part before the @
    and each +-part of that at any domain. It only ever bars readers more."""
    team = agents()
    return {w for w in (review_agent_of(mail), *review_mail_names(mail)) if w in team}


def review_mail_known(mail):
    """True when `mail` is of a domain that nobody can own: the helper's own, or another of the reserved names (RFC
    2606)."""
    domain = str(mail or "").strip().lower().rpartition("@")[2]
    return domain.endswith((".invalid", ".test", ".example")) or domain in ("example.com", "example.net", "example.org")


def review_branch_agents(branch):
    """Every agent of the team whose name begins a part of the branch's name, whatever the prefix: ci/<agent>-<slug>,
    feat/<agent>/<slug>. A name goes to its end: "adam" in a branch does not name "ada"."""
    return {a for a in agents() for part in str(branch or "").lower().split("/")
            if part.startswith(a) and not part[len(a):len(a) + 1].isalnum()}


def review_runtime_agents(mail, authors):
    """The agents that a runtime's own co-author line can stand for, when one of the commit's `authors` (the agents that
    its author's mail names) is an agent of another runtime: every agent of the line's runtime, because one of them may
    have written it. On a commit of agents of the same runtime, or of a listed outside author, it is the author's own
    line."""
    runtime, team = REVIEW_RUNTIME_LINES[mail][0], agents()
    if all((team.get(a) or {}).get("runtime") == runtime for a in authors):
        return set()
    return {a for a, x in team.items() if x.get("runtime") == runtime}


def review_outsiders():
    """The mails of the setting reviews.authors now (review_authors_check). A value that the check refuses is as none:
    then their commits are a doubt again."""
    stored = team_read().get("settings")
    try:
        return review_authors_check(stored["reviews.authors"], agents())
    except (KeyError, TypeError, ValueError):
        return frozenset()


def review_opener():
    """(the setting reviews.opener now, None) while the opener of the reviews is on, else (None, why it is off): None
    without the setting or with no reader in it, and the check's words when review_opener_check refuses the value."""
    stored = team_read().get("settings")
    if not isinstance(stored, dict) or "reviews.opener" not in stored:
        return None, None
    try:
        found = review_opener_check(stored["reviews.opener"])
    except ValueError as e:
        return None, str(e)
    return (found if found["readers"] else None), None


def review_agents_in(name):
    """The agents of the team now that the display name `name` holds among its words, in any case of letters: "Claude
    and <agent>", "<Agent> Smith", or an agent's name of two words with a space for its hyphen. A part of a longer
    word is no name."""
    words = "-" + re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-") + "-"
    return {a for a in agents() if f"-{a}-" in words}


def review_coauthors(message):
    """(name, mail in small letters) of every Co-authored-by line of a commit's `message`; "" for a part that cannot be
    read."""
    out = []
    for line in map(str.strip, message.splitlines()):
        if REVIEW_COAUTHOR.match(line):
            mail, name = REVIEW_COAUTHOR_LINE.fullmatch(line), REVIEW_COAUTHOR_NAME.match(line)
            out.append((name.group(1) if name else "", mail.group(1).lower() if mail else ""))
    return out


def review_evidence_check(commits, pushers):
    """ValueError when the author evidence handed to review_task_open has the wrong shape. None is "not handed over",
    which is kept and gives no pass. commits: a list of {"sha": 40 hex, "author" and "committer": their emails,
    "message": the whole commit message, "parents": the SHAs of its parents}, those five keys and no other; pushers: a
    list of names or emails."""
    if commits is not None:
        if not isinstance(commits, list) or len(commits) > REVIEW_COMMITS_MAX or not all(
                isinstance(c, dict) and set(c) == {"sha", "author", "committer", "message", "parents"} and
                all(isinstance(c[k], str) for k in ("sha", "author", "committer", "message")) and
                REVIEW_HEAD.fullmatch(c["sha"]) and len(c["message"]) <= REVIEW_MESSAGE_CHARS and
                review_shas(c["parents"]) for c in commits):
            raise ValueError("commits is a list of the commits of the PR's range, each {sha (40 characters), author "
                             "and committer (their emails), message, parents (the 40-character SHAs)} and nothing else")
    if pushers is not None:
        if not isinstance(pushers, list) or not all(isinstance(p, str) for p in pushers):
            raise ValueError("pushers is a list of the names or emails of those that pushed to the PR's branch")


def review_shas(value):
    """True when `value` is a list of full commit SHAs."""
    return isinstance(value, list) and all(isinstance(s, str) and REVIEW_HEAD.fullmatch(s) for s in value)


def review_commits_whole(commits, head, base, older=()):
    """Why `commits` (review_evidence_check has their shape) are no whole evidence of `head` over `base`, or None when
    they are: no commit twice, `head` among them, and git's own chain with no gap: each parent of each commit is in the
    list, or is `base`, or is one of `older` (commits below the base that a merge of the base branch left as parents),
    and from the head the parents lead to every commit of the list and to the base. The one check of a range, for the
    store (review_evidence, on every row as stored) and for the opener before it opens a review task."""
    head, base = str(head or "").lower(), str(base or "")
    if not REVIEW_HEAD.fullmatch(base):
        return "the base that it was read against was not handed over"
    held = {c["sha"]: c["parents"] for c in commits or ()}
    if len(held) != len(commits or ()):
        return "a commit of it is handed over twice"
    if head not in held:
        return f"the commits handed over do not hold its head {head[:12]}"
    edge = {base, *older}
    if edge & set(held):
        return "a commit of it is its own base"
    for sha, parents in held.items():
        gap = next((p for p in parents if p not in held and p not in edge), None)
        if not parents:
            return f"commit {sha[:12]} follows no commit"
        if gap:
            return f"commit {sha[:12]} follows {gap[:12]}, which was not handed over: the list has a gap"
    seen, todo = set(), [head]
    while todo:
        sha = todo.pop()
        if sha not in seen:
            seen.add(sha)
            todo.extend(held.get(sha, ()))
    if set(held) - seen:
        return "the list holds a commit that does not lead to its head"
    if base not in seen:
        return f"the commits handed over do not lead to its base {base[:12]}"
    return None


def review_all_outside(commits, outside):
    """True when everyone who wrote `commits` stands in reviews.authors: each author, each committer but GitHub's own,
    and no co-author who is an agent. Such a change has no build task."""
    return bool(commits) and all(
        c["author"].strip().lower() in outside and c["committer"].strip().lower() in outside | {REVIEW_WEB_MAIL} and
        not any(review_agents_in(name) or review_authors_of(mail) for name, mail in review_coauthors(c["message"]))
        for c in commits)


def review_rows(repo, pr, head, new=None):
    """The review tasks of PR `pr` of `repo` at `head`, the oldest first, and last `new` (review_task_fields), the row
    of one that is not open yet."""
    return read_rows("SELECT * FROM review_tasks WHERE repo=? AND pr=? AND head=? ORDER BY task", (repo, pr, head)) + \
        ([] if new is None else [dict(new, task=math.inf)])


def review_evidence(repo, pr, head, new=None):
    """Who wrote PR `pr` of `repo` at `head`, from the evidence of every review task of that head together, and of `new`
    (review_rows) when the opener asks before it opens one, read now:
    {"doubt": why the hub cannot tell who wrote the change, or None; "authors" (committers among them), "coauthors",
    "pushers", "named": sets of agents; "excluded": the agents that the task record refuses; "base": the base of the
    newest review task, which is the one in force}. A doubt is: a review task with no build task that the hub holds,
    unless every author is a listed outside author; no commits or no pushers handed over (None or empty); commits that
    are not whole over their base (review_commits_whole); an author, a committer or a Co-authored-by that is neither an
    agent of the team now nor in reviews.authors, or that has an agent's name at a domain that a stranger can own; a
    pusher that is no agent of the team now, also one whose mail stands in reviews.authors; and a Co-authored-by whose
    name and email are two different agents. A mail that names two agents excludes both (review_authors_of). A branch
    that names nobody is none: its commits say who wrote them. The name of every Co-authored-by line is read, and each
    agent among its words (review_agents_in) is excluded whatever the mail. A runtime's own co-author line
    (REVIEW_RUNTIME_LINES) that names no agent bars every agent of that runtime when the commit's author is an agent of
    another one (review_runtime_agents), and any other name in that mail must hold a name of the team. A canceled review
    task's evidence stays: evidence is never withdrawn."""
    out = {"doubt": None, "authors": set(), "coauthors": set(), "pushers": set(), "named": set(), "excluded": set(),
           "base": None}
    doubts = []
    rows = review_rows(repo, pr, head, new)
    outside = review_outsiders()

    def wrote(kind, sha, mail, what):
        """The agents that `mail` names, put into out[kind]; what cannot be told is a doubt."""
        who = review_authors_of(mail)
        out[kind] |= who
        if not who and mail.strip().lower() not in outside:
            doubts.append(f"commit {sha[:12]} has {what} that is no agent of the team")
        elif who and not review_mail_known(mail):
            doubts.append(f"commit {sha[:12]} has {what} with an agent's name at a domain that a stranger can own")
        return who

    for task in rows:
        out["named"] |= review_branch_agents(task["branch"])
        out["excluded"] |= review_excluded(task)
        try:
            commits = json.loads(task["commits"]) if task["commits"] is not None else None
            pushers = json.loads(task["pushers"]) if task["pushers"] is not None else None
            older = json.loads(task["older"]) if task["older"] is not None else []
            if not review_shas(older):
                raise ValueError("older")
            review_evidence_check(commits, pushers)
        except ValueError:
            doubts.append("its author evidence cannot be read")
            continue
        if (task["build_task"] is None or not read_row("SELECT 1 FROM tasks WHERE id=?", (task["build_task"],))) and \
                not review_all_outside(commits, outside):
            doubts.append("a review task of it names no build task that the hub holds")
        whole = review_commits_whole(commits, head, task["base"], older) if commits else \
            "no commits of it were handed over"
        if whole:
            doubts.append(whole)
        if not pushers:
            doubts.append("nobody is named who could have pushed it")
        for c in commits or []:
            sha, who = c["sha"], wrote("authors", c["sha"], c["author"], "an author")
            if c["committer"].strip().lower() != REVIEW_WEB_MAIL:
                wrote("authors", sha, c["committer"], "a committer")
            for name, mail in review_coauthors(c["message"]):
                # the team first: every agent among the words of the name is excluded, whatever the mail, also one that
                # is named like the runtime
                by_name = review_agents_in(name)
                out["coauthors"] |= by_name
                if mail in REVIEW_RUNTIME_LINES:
                    if not by_name:
                        out["coauthors"] |= review_runtime_agents(mail, who)
                        if not REVIEW_RUNTIME_LINES[mail][1].fullmatch(name):
                            doubts.append(f"commit {sha[:12]} has a Co-authored-by that is no agent of the team")
                    continue
                by_mail = wrote("coauthors", sha, mail, "a Co-authored-by")
                if by_mail and by_name - by_mail:
                    doubts.append(f"commit {sha[:12]} has a Co-authored-by whose name and email are two different "
                                  f"agents of the team")
        for p in pushers or []:
            who = review_agent_of(p)
            if who is None:
                doubts.append("a name that could have pushed it is no agent of the team")
            else:
                out["pushers"].add(who)
    if not rows:
        doubts.append("it has no review task")
    else:
        out["base"] = max(rows, key=lambda r: (r["created"], r["task"]))["base"]
    out["doubt"] = doubts[0] if doubts else None
    return out


def review_dependent(agent, found):
    """Why `agent` is not independent of the change that `found` (review_evidence) describes, in words that go on
    after "you" or a name, or None when the evidence shows no part of the agent's in it."""
    if agent in found["authors"]:
        return "wrote or committed a commit of this PR"
    if agent in found["coauthors"]:
        return "are named in a Co-authored-by line of a commit of this PR, or run the program that one names"
    if agent in found["pushers"]:
        return "could have pushed to the branch of this PR"
    if agent in found["named"]:
        return "are named by the branch of this PR as its builder"
    if agent in found["excluded"]:
        return "hold or gave a part of the build task of this PR"
    return None


def review_changes_check(changes):
    """ValueError when the changed paths handed to review_task_open have the wrong shape: a list of what `git diff
    --raw` says of each, {"path", "old": the path before a rename or a copy, else None, "status": A, M, D, R, C or T,
    "modes": [before, after], six digits each, 000000 where there is no file}."""
    if not isinstance(changes, list) or not all(
            isinstance(c, dict) and set(c) == {"path", "old", "status", "modes"} and
            isinstance(c["path"], str) and c["path"] and c["status"] in tuple("AMDRCT") and
            (isinstance(c["old"], str) and bool(c["old"]) if c["status"] in ("R", "C") else c["old"] is None) and
            isinstance(c["modes"], list) and len(c["modes"]) == 2 and
            all(isinstance(m, str) and re.fullmatch(r"[0-7]{6}", m) for m in c["modes"]) and
            (c["modes"][0] == "000000") is (c["status"] == "A") and (c["modes"][1] == "000000") is (c["status"] == "D")
            for c in changes):
        raise ValueError("changes is a list of the changed paths as git diff --raw gives them, each {path, old, "
                         "status, modes} and nothing else")


def review_said_kind(text):
    """What a PR's `text` says of its kind: "sensitive" when a line "Kind: ..." holds that word, "routine" when one
    holds that and none the other, "" when it says neither, and None when no text was read."""
    if text is None:
        return None
    said = {w for m in REVIEW_KIND_LINE.finditer(text) for w in re.findall(r"[a-z]+", m.group(1).lower())}
    return next((k for k in ("sensitive", "routine") if k in said), "")


def review_task_fields(pr, head, branch, lines, files, protected=False, build_task=None, lead=None, repo=REVIEW_REPO,
                       commits=None, pushers=None, base=None, older=None, changes=None, owners=None, text=None):
    """The row of review_tasks, but its task, for a review of PR `pr` of `repo` at `head`; ValueError for what has the
    wrong shape. It holds the PR's branch, its changed lines and files, whether it touches a CODEOWNERS path
    (`protected`, which the opener reads), and the build task, whose owner (the builder) and requester (the lead, or
    `lead`) may not give its verdict. `files` is what the globs of reviews.required are matched with, and nothing else:
    a renamed file goes in it with its old path and its new one, so that a move out of hub/ still needs what hub/* asks.
    `commits` and `pushers` are the author evidence of the head (review_evidence_check has their shape): `pushers` is
    everyone who could have pushed to the branch, not who did, which nobody records. `base` is the commit of the base
    branch that the range starts from (git merge-base), and `older` the commits below that base which a commit of the
    range has as a parent (git rev-list --boundary), where the base branch was merged into the PR: without them the head
    takes no verdict and has no pass. The rule by_kind also reads `changes`, every changed path (review_changes_check;
    None unless all of them were read), `owners`, the whole CODEOWNERS of the base, and `text`, the PR's title and
    description: without one of them the change needs two reads."""
    head = str(head or "").lower()
    if isinstance(pr, bool) or not isinstance(pr, int) or pr < 1 or not REVIEW_HEAD.fullmatch(head) or \
            isinstance(lines, bool) or not isinstance(lines, int) or lines < 0 or \
            not isinstance(files, list) or not all(isinstance(f, str) for f in files) or \
            not isinstance(repo, str) or not repo:
        raise ValueError("a review task needs a repository, a PR number, a 40-character head, its changed lines and "
                         "its files")
    review_evidence_check(commits, pushers)
    if base is not None and not review_shas([base]) or older is not None and not review_shas(older):
        raise ValueError("base is the 40-character SHA that the PR's range starts from, and older a list of such SHAs")
    if changes is not None:
        review_changes_check(changes)
    if not all(t is None or isinstance(t, str) for t in (owners, text)):
        raise ValueError("owners is the text of CODEOWNERS and text the title and description of the PR")
    row = read_row("SELECT owner, requester FROM tasks WHERE id=?", (build_task,)) if build_task is not None else None

    def kept(value):
        return None if value is None else json.dumps(value)

    return {"repo": repo, "pr": pr, "head": head, "branch": str(branch or ""), "lines": lines,
            "files": json.dumps(files), "protected": 1 if protected else 0, "build_task": build_task,
            "lead": lead if lead is not None else (row["requester"] if row else None),
            "builder": row["owner"] if row else None, "created": now(), "commits": kept(commits),
            "pushers": kept(pushers), "base": base, "older": kept(older), "changes": kept(changes), "owners": owners,
            "said": review_said_kind(text)}


def review_task_open(tid, *args, **fields):
    """Mark task `tid` as the review of the PR and head that `args` and `fields` give, as review_task_fields takes them,
    and bring the trial row and the round of that head up to date."""
    row = review_task_fields(*args, **fields)
    repo, pr, head = row["repo"], row["pr"], row["head"]
    with transaction():
        q("INSERT INTO review_tasks(task, repo, pr, head, branch, lines, files, protected, build_task, lead, builder, "
          "created, commits, pushers, base, older, changes, owners, said) VALUES(:task, :repo, :pr, :head, :branch, "
          ":lines, :files, :protected, :build_task, :lead, :builder, :created, :commits, :pushers, :base, :older, "
          ":changes, :owners, :said)", dict(row, task=tid))
        review_trial_update(pr, head, repo)
        review_round_note(repo, pr, head, "new_head")


def review_task_row(tid):
    return read_row("SELECT * FROM review_tasks WHERE task=?", (tid,)) if tid else None


def review_head(repo, pr, head, new=None):
    """What the review tasks of PR `pr` of `repo` at `head`, and `new` (review_rows), say of it together, or None before
    the first: the union of their files, the largest count of lines, and protected when any of them is, so that no one
    task's narrower list decides the rule. For by_kind also: the union of their changes, each CODEOWNERS that one was
    judged with, and what the PR's text says of its kind, each None when one task lacks it; and the readers that called
    it sensitive, on any base."""
    rows = review_rows(repo, pr, head, new)
    if not rows:
        return None
    files = []
    for r in rows:
        files += [f for f in json.loads(r["files"]) if f not in files]
    said = {r["said"] for r in rows}
    return {"lines": max(r["lines"] for r in rows), "files": files, "protected": any(r["protected"] for r in rows),
            "changes": None if any(r["changes"] is None for r in rows) else
            [c for r in rows for c in json.loads(r["changes"])],
            "owners": None if any(not review_owned_globs(r["owners"] or "") for r in rows) else
            sorted({r["owners"] for r in rows}),
            "said": None if None in said else next((k for k in ("sensitive", "routine") if k in said), ""),
            "sensitive": [r["agent"] for r in read_rows(
                "SELECT DISTINCT v.agent FROM review_verdicts v JOIN review_tasks rt ON rt.task=v.task WHERE rt.repo=? "
                "AND rt.pr=? AND rt.head=? AND v.kind='sensitive' ORDER BY v.agent", (repo, pr, head))]}


def review_two_why(conf, what):
    """Why the change `what` (review_head) needs two reads under by_kind, or None when it is routine and one is enough:
    every changed path, old and new, stands in conf's routine, none in its boundary, in CODEOWNERS, in
    REVIEW_RULE_FILES or in REVIEW_ALWAYS_TWO, no program file is new, renamed, copied or gone, no file changed its
    mode, and neither the PR's text nor a reader calls it sensitive. What was not read counts as a yes to each."""
    if what["sensitive"]:
        return f"{', '.join(what['sensitive'])} called it sensitive"
    if what["said"] is None:
        return "its text was not read"
    if what["said"] == "sensitive":
        return 'its text says "Kind: sensitive"'
    if what["owners"] is None:
        return "CODEOWNERS was not read"
    changes = what["changes"]
    paths = {p for c in changes or () for p in (c["path"], c["old"]) if p}
    if not paths or set(what["files"]) - paths:
        return "the list of its changed files was not read whole"
    routine = conf["routine"]

    def fits(path, globs):
        return any(fnmatch.fnmatchcase(path, g) for g in globs)

    for p in sorted(paths):
        if p in REVIEW_RULE_FILES:
            return f"{p} holds the review rule itself"
        if review_always_two(p):
            return f"{p} is in a place that always takes two reads"
        if not fits(p, routine):
            return f"{p} is in no routine place"
        if fits(p, conf["boundary"]):
            return f"{p} is in a place of boundary"
        if any(review_codeowned(p, text) for text in what["owners"]):
            return f"CODEOWNERS covers {p}"
    if what["protected"]:
        return "CODEOWNERS covers a file of it"
    for c in changes:
        path, (before, after) = c["path"], c["modes"]
        if c["status"] == "T" or "000000" not in (before, after) and before != after:
            return f"the mode of {path} changed"
        if {before, after} - {"000000", "100644", "100755"}:
            return f"{path} is no plain file"
        if c["status"] == "M" or all(p.lower().endswith(REVIEW_PLAIN) for p in (path, c["old"] or path)) and \
                after != "100755":
            continue
        # a glob of routine is one for test files when it says so itself, by the name that it asks
        if c["status"] == "A" and fits(path.rsplit("/", 1)[-1], [REVIEW_TEST_FILE]) and \
                fits(path, [g for g in routine if g.rsplit("/", 1)[-1].startswith("test_")]):
            continue
        return f"{path} is a program file that is new, renamed, copied or gone"
    return None


def review_needed(conf, rule, lines, files, protected, routine=False):
    """(count, second) for a PR of these lines and files under `rule`: count is how many counting verdicts it needs
    (two_all two; one_small_two_rest one under conf's small_lines with no boundary file, no CODEOWNERS path and no file
    of REVIEW_RULE_FILES or REVIEW_ALWAYS_TWO, else two; by_kind one when the change is `routine`, which is
    review_two_why's None, else two), and second whether one of its counting agrees must come from a second model family
    (conf's second_family: a file that one of its globs names, or "@two_read" and a count of two; and by_kind with a
    count of two, where review_outcome asks one of each family)."""
    if rule == "two_all":
        need = 2
    elif rule == "by_kind":
        need = 1 if routine is True else 2
    else:
        small = lines < conf["small_lines"] and not protected and not set(files) & set(REVIEW_RULE_FILES) and \
            not any(review_always_two(f) for f in files) and \
            not any(fnmatch.fnmatchcase(f, g) for f in files for g in conf["boundary"])
        need = 1 if small else 2
    globs = conf.get("second_family") or []
    second = need >= 2 and (REVIEW_TWO_READ in globs or rule == "by_kind") or \
        any(fnmatch.fnmatchcase(f, g) for f in files for g in globs if g != REVIEW_TWO_READ)
    return need, second


def review_votes(conf, repo, pr, head, found):
    """Every kept verdict of PR `pr` of `repo` at `head`, on any base, that counted when given, the oldest first, each
    a dict of id, task, agent, verdict, maker, findings, base, stands and vote. A reader's newer verdict on one base
    takes the place of its older one there. stands is True for one verdict of each reader, what it says of the change
    now: its newest of those on the base in force (the base of `found`, review_evidence) and those that ask for changes
    on another, and without one its newest. A withdrawn agree, whose review task was taken back (REVIEW_WITHDRAWN),
    answers nothing: it stands only for a reader that said nothing else. vote is True while that verdict stands and its
    agree may count towards a pass: its reader is in conf's counting list now, its review task is not withdrawn and read
    the base in force, `found` leaves no doubt who wrote the change, and it shows no part of the reader's in it. The one
    rule of who votes now, for the pass (review_outcome), for whom the opener asks (review_rota_seats) and for the
    trial's report (review_trial)."""
    # by the head of the review task: a verdict's own `head` is another word once its reader gave a newer one
    kept = read_rows("SELECT v.id, v.task, v.agent, v.verdict, v.maker, v.findings, t.state, rt.base FROM review_tasks "
                     "rt JOIN review_verdicts v ON v.task=rt.task LEFT JOIN tasks t ON t.id=v.task WHERE rt.repo=? AND "
                     "rt.pr=? AND rt.head=? AND v.counts=1 ORDER BY v.id", (repo, pr, head))

    def listed(v):                              # by the list of now, also for a verdict that is given already
        return conf["counting"] is None or v["agent"] in conf["counting"]

    def withdrawn(v):
        return v["state"] is None or v["state"] in REVIEW_WITHDRAWN

    def in_force(v):
        return v["base"] is not None and v["base"] == found["base"]

    said = {v["id"] for v in kept if v["verdict"] == "changes" or not withdrawn(v)}
    newest = {(v["agent"], v["base"]): v["id"] for v in kept if v["id"] in said}    # of each agent on each base

    def weight(v):
        return (v["id"] in said,
                in_force(v) or v["verdict"] == "changes" and v["id"] == newest[v["agent"], v["base"]], v["id"])

    stands = {v["agent"]: v["id"] for v in sorted(kept, key=weight)}            # and of each agent
    return [dict(v, stands=v["id"] == stands[v["agent"]],
                 vote=v["id"] == stands[v["agent"]] and listed(v) and in_force(v) and not withdrawn(v) and
                 not found["doubt"] and review_dependent(v["agent"], found) is None) for v in kept]


def review_hold_key(repo, pr, head):
    """The kv name of the opener's hold of PR `pr` of `repo` at `head`: one line, which says what is missing and who can
    give it (review_rota_hold). There is none when the opener has nothing to hold."""
    return f"review_rota_hold:{repo}#{pr}@{head}"


def review_outcome(pr, head, rule, conf=None, repo=REVIEW_REPO):
    """(passes, reason) of PR `pr` of `repo` at `head` under `rule`: no hold of the opener (review_hold_key), no
    counting 'changes', and counting agrees from as many different agents as the rule needs. A hold counts only while
    the opener is on and looks at this PR: once it does not, nobody would ever end it. An agree counts only while
    its reader has a vote now (review_votes). A changes that stands, and a point to fix before activation of any agree,
    hold the head also after their reader lost its vote: what ends a vote never answers what the reader found. A head
    whose author evidence is missing or uncertain has no pass at all."""
    conf = conf or reviews_setting()
    hold, opener = kv_get(review_hold_key(repo, pr, head)), review_opener()[0]
    if hold is not None and opener and pr >= opener["from"]:
        return False, f"PR {pr} at {head[:12]}: held: {hold}"
    task = review_head(repo, pr, head)
    if task is None:
        return False, f"PR {pr} has no review task at head {head[:12]}."
    found = review_evidence(repo, pr, head)
    if found["doubt"]:
        return False, (f"PR {pr} at {head[:12]}: the hub cannot tell who wrote the change ({found['doubt']}), so it "
                       f"has no pass.")
    two = review_two_why(conf, task) if rule == "by_kind" else None
    need, second = review_needed(conf, rule, task["lines"], task["files"], task["protected"], two is None)
    counting = review_votes(conf, repo, pr, head, found)
    asked = sorted({v["agent"] for v in counting if v["stands"] and v["verdict"] == "changes"})
    if asked:
        return False, f"PR {pr} at {head[:12]}: changes asked by {', '.join(asked)}."
    held = review_held(counting)            # of every agree, not only of the one that stands
    if held:
        return False, (f"PR {pr} at {head[:12]}: held: {len(held)} point{'s' if len(held) != 1 else ''} to fix "
                       f"before activation {'are' if len(held) != 1 else 'is'} open, so an agree does not pass it, "
                       f"under any rule; a person decides it. " + " ".join(held))
    agreed = {v["agent"]: v["maker"] for v in counting if v["verdict"] == "agree" and v["vote"]}
    agree = len(agreed)
    said = f"PR {pr} at {head[:12]}: {min(agree, need)} of {need} counting verdicts agree ({rule})."
    if two:
        said += f" It needs one of each model family: {two}." + \
            (' Its text says "Kind: routine", which lowers nothing.' if task["said"] == "routine" else "")
    if any(v["stands"] and v["verdict"] == "agree" and v["base"] != found["base"] for v in counting):
        said += " An agree of another base counts no more: the change needs a new read on its base of now."
    if second and not any(review_other_family(m) for m in agreed.values()):
        return False, said + " It waits for a counting agree from a second model family (not Claude)."
    if two and "Anthropic" not in agreed.values():
        return False, said + " It waits for a counting agree from a reader on Claude."
    return agree >= need, said


def review_points(findings):
    """The points of a kept verdict (its findings column, JSON) as a list of dicts, or one point of no known class
    when the column cannot be read, so that a broken row holds and never passes."""
    try:
        points = json.loads(findings)
    except (TypeError, ValueError):
        points = None
    if not isinstance(points, list) or not all(isinstance(p, dict) for p in points):
        return [{"where": "", "what": "the points of this verdict cannot be read", "class": None}]
    return points


def review_held(verdicts):
    """The open points of `verdicts` (rows with agent, verdict, findings) that hold a PR, each as one line that names
    its reader, place, class and words: every point of an agree whose class is not small, a point of no known class
    included. A point that one reader wrote twice, in the same words, is there once."""
    out = []
    for v in verdicts:
        for p in review_points(v["findings"]) if v["verdict"] == "agree" else ():
            cls = p.get("class")
            point = (v["agent"], cls if cls in REVIEW_POINT_CLASSES else "of no known class",
                     str(p.get("where") or "-"), str(p.get("what") or ""))
            if cls != "small" and point not in out:
                out.append(point)
    return [f"{n}. {who}, {kind}, at {where[:200]}: {what[:300]}" for n, (who, kind, where, what) in enumerate(out, 1)]


def review_passes(pr, head, repo=REVIEW_REPO):
    """(True or False, reason) for PR `pr` of `repo` at `head` under reviews.required now."""
    conf = reviews_setting()
    passed, said = review_outcome(pr, str(head or "").lower(), conf["rule"], conf, repo)
    if conf["refused"]:
        said += (f" The setting reviews.required is not valid ({conf['problem']}), so two verdicts, one of them from a "
                 f"second model family, are needed on every PR.")
    return passed, said


def review_ok(pr, head, base=None, repo=REVIEW_REPO):
    """The poster's verdict source (R4): True only when PR `pr` of `repo` passes at `head` now, and False otherwise,
    never anything else. The poster names the `base` too, and then no other base than the one in force passes.
    review_passes gives the reason."""
    try:
        return review_passes(pr, head, repo)[0] is True and base in (None, review_evidence(repo, pr, head)["base"])
    except Exception:
        return False


# The poster's one road to the verdicts (plan T-12848, D4): the poster runs as its own OS user, REVIEW_USER, and never
# opens the records. The hub's TCP API cannot tell an OS user, so the hub answers it on a Unix socket of its own in
# REVIEW_SOCKET_DIR, a folder that setup makes (the hub's user owns it, REVIEW_USER's group reads it, nobody else may
# write it). The socket opens only when that user and that folder are there, so a hub without them opens nothing and
# says nothing. Each connection: the peer's uid first (SO_PEERCRED), before a byte of it is read: only REVIEW_USER's
# uid, looked up at each connection, gets an answer, and every other caller (an agent's user, the hub's own, root)
# gets {"refused"}. Then one line, {"pr": N, "head": "<40 hex>", "base": "<40 hex>"} and nothing else, and one line
# back: {"pr", "head", "base", "pass"} with pass True only when review_passes says so for exactly that head and the base
# is the one in force (review_evidence), or {"error"} when the records could not be read, which the poster reads as no
# answer. The base is the one commit that main and the head share in the poster's own clone at that moment: a change
# that was read on another branch and is then pointed at main, with the same head, has commits that nobody read. It
# reads in a moment of the records (state_moment, through a query_only reader where the records have one) and writes
# nothing.
REVIEW_USER = "founderizer-review"
REVIEW_SOCKET_DIR = "/var/lib/founderizer-review-verdicts"
REVIEW_SOCKET_NAME = "hub.sock"
REVIEW_LINE_MAX = 256
REVIEW_SOCKET = {"server": None, "thread": None}


def review_user_uid():
    """The uid of REVIEW_USER on this machine now, or None when it has none."""
    try:
        return pwd.getpwnam(REVIEW_USER).pw_uid
    except (KeyError, OSError):
        return None


def review_verdict_answer(uid, line):
    """The answer of the verdict socket to a caller of `uid` that sent `line` (bytes, without its newline)."""
    want = review_user_uid()
    if uid is None or want is None or uid != want:
        return {"refused": f"only the review poster's user ({REVIEW_USER}) reads verdicts here"}
    try:
        asked = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"refused": "send one line of JSON: {\"pr\": N, \"head\": \"<40 hex>\", \"base\": \"<40 hex>\"}"}
    if not isinstance(asked, dict) or set(asked) != {"pr", "head", "base"}:
        return {"refused": "send exactly the keys pr, head and base"}
    pr, head, base = asked["pr"], asked["head"], asked["base"]
    if type(pr) is not int or not 0 < pr < 10 ** 10 or not review_shas([head, base]):
        return {"refused": "pr is a PR number, and head and base are full commit ids in lower case"}
    try:
        with state_moment(quiet=True):                   # a reader that does not start writes no log line either
            passed = review_passes(pr, head)[0] is True and review_evidence(REVIEW_REPO, pr, head)["base"] == base
    except Exception as e:
        return {"error": f"the verdicts could not be read: {type(e).__name__}"}
    return {"pr": pr, "head": head, "base": base, "pass": passed}


class ReviewVerdictHandler(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        answer = None
        uid = cloud_hub.peer_uid(self.connection)
        if uid is None or uid != review_user_uid():
            answer = review_verdict_answer(uid, b"")        # refused before a byte of the caller's is read
        else:
            try:
                line = self.rfile.readline(REVIEW_LINE_MAX + 1)
            except OSError:
                return
            if len(line) > REVIEW_LINE_MAX or not line.endswith(b"\n"):
                answer = {"refused": "send one line of at most 256 bytes"}
            else:
                answer = review_verdict_answer(uid, line[:-1])
        with contextlib.suppress(OSError):
            self.wfile.write((json.dumps(answer) + "\n").encode())


def review_socket_open(folder=None):
    """Open the verdict socket in `folder` (REVIEW_SOCKET_DIR) when REVIEW_USER and that folder are there, the folder
    is the hub's user's and no group or other may write it. Returns the server, or None: then nothing is opened and
    nothing is said, so a hub without the poster's setup starts as before. A fault of the bind is logged."""
    folder = folder or REVIEW_SOCKET_DIR
    if REVIEW_SOCKET["server"] is not None or review_user_uid() is None:
        return REVIEW_SOCKET["server"]
    try:
        st = os.lstat(folder)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        return None
    try:
        server = cloud_hub.create_cloud_socket(os.path.join(folder, REVIEW_SOCKET_NAME), ReviewVerdictHandler,
                                               mode=0o660)
    except (OSError, ValueError) as e:
        log("hub", f"the review poster's verdict socket did not open: {type(e).__name__}: {e}")
        return None
    try:
        st = os.lstat(server.server_address)
        server.review_file = (st.st_dev, st.st_ino)        # the file that this server bound, for review_socket_close
    except OSError:
        server.review_file = None
    thread = threading.Thread(target=server.serve_forever, name="review-verdicts", daemon=True)
    thread.start()
    REVIEW_SOCKET.update(server=server, thread=thread)
    return server


def review_socket_close():
    """Close the verdict socket, and remove its file: only the file that it bound itself, and while it still listens,
    so that no other hub can have taken the path yet (create_cloud_socket takes no live socket's path). A file that is
    not that one stays, and the next start removes it when it is stale."""
    server, REVIEW_SOCKET["server"], REVIEW_SOCKET["thread"] = REVIEW_SOCKET["server"], None, None
    if server is None:
        return
    server.shutdown()
    with contextlib.suppress(OSError):
        st = os.lstat(server.server_address)
        if stat.S_ISSOCK(st.st_mode) and getattr(server, "review_file", None) == (st.st_dev, st.st_ino):
            os.unlink(server.server_address)
    server.server_close()


def review_trial_update(pr, head, repo=REVIEW_REPO):
    """The trial row of PR `pr` of `repo` at `head`: what each rule would give now ('pass' or 'wait'), the rule in
    force, and the PR's lines and whether it is small."""
    conf = reviews_setting()
    task = review_head(repo, pr, head)
    if task is None:
        return
    small = review_needed(conf, "one_small_two_rest", task["lines"], task["files"], task["protected"])[0] == 1
    given = ("pass" if review_outcome(pr, head, rule, conf, repo)[0] else "wait" for rule in REVIEW_RULES)
    q("INSERT INTO review_trial(repo, pr, head, rule, one_small_two_rest, two_all, by_kind, lines, small, updated) "
      "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(repo, pr, head) DO UPDATE SET rule=excluded.rule, "
      "one_small_two_rest=excluded.one_small_two_rest, two_all=excluded.two_all, by_kind=excluded.by_kind, "
      "lines=excluded.lines, small=excluded.small, updated=excluded.updated",
      (repo, pr, head, conf["rule"], *given, task["lines"], 1 if small else 0, now()))


def review_task_ended(tid):
    """Task `tid` ended: when it is a review task, the trial row of its head follows, since a withdrawn task's agree
    counts no more (REVIEW_WITHDRAWN). Nothing for any other task."""
    row = read_row("SELECT repo, pr, head FROM review_tasks WHERE task=?", (tid,))
    if row is not None:
        review_trial_update(row["pr"], row["head"], row["repo"])


def review_tokens(tid, agent):
    """The tokens of task `tid`'s sessions, from the hub's own usage record (session_tokens, by each session that the
    task's record names), or None when it holds none."""
    row = read_row("SELECT SUM(st.total) total FROM session_tokens st JOIN (SELECT DISTINCT "
                   "json_extract(data, '$.session_id') sid FROM thread_events WHERE task=? AND type='session') s "
                   "ON st.agent=? AND st.session_id=s.sid", (tid, agent))
    return int(row["total"]) if row and row["total"] is not None else None


def review_trial(pr, head, repo=REVIEW_REPO):
    """The trial of PR `pr` of `repo` at `head` for the owner's cards: the kept row (each rule's 'pass' or 'wait', the
    rule in force, lines, small) and each review: agent, verdict, counts (whether its reader has a vote now, by the
    pass's own rule, review_votes: False once its review task is withdrawn or later evidence names its reader, also for
    a changes, which holds the head all the same), minutes from its task's start to its verdict, and its tokens now
    (None: no usage record of its sessions). None before any review task."""
    head = str(head or "").lower()
    row = read_row("SELECT * FROM review_trial WHERE repo=? AND pr=? AND head=?", (repo, pr, head))
    if row is None:
        return None
    votes = {v["task"] for v in review_votes(reviews_setting(), repo, pr, head, review_evidence(repo, pr, head))
             if v["vote"]}
    reviews = []
    for t in read_rows("SELECT rt.task, t.owner, t.started, t.created FROM review_tasks rt JOIN tasks t ON t.id=rt.task "
                       "WHERE rt.repo=? AND rt.pr=? AND rt.head=? ORDER BY rt.task", (repo, pr, head)):
        v = read_row("SELECT * FROM review_verdicts WHERE task=?", (t["task"],))
        tokens = review_tokens(t["task"], t["owner"])
        reviews.append({"task": tref(t["task"]), "agent": t["owner"], "started": t["started"] or t["created"],
                        "verdict": v["verdict"] if v else None, "counts": t["task"] in votes if v else None,
                        "at": v["at"] if v else None,
                        "minutes": round((v["at"] - v["started"]) / 60, 1) if v and v["started"] else None,
                        "tokens": tokens if tokens is not None else (v["tokens"] if v else None)})
    return dict(dict(row), small=bool(row["small"]), reviews=reviews)


def review_all_in(repo, pr, head):
    """True when every review task of PR `pr` of `repo` at `head` has its verdict."""
    return read_row("SELECT COUNT(*) n FROM review_tasks rt WHERE repo=? AND pr=? AND head=? AND NOT EXISTS "
                    "(SELECT 1 FROM review_verdicts v WHERE v.task=rt.task)", (repo, pr, head))["n"] == 0


def review_verdicts_seen(agent, pr, head, repo=REVIEW_REPO):
    """The verdicts of PR `pr` of `repo` at `head` that `agent` may read: all of them once every review task of that
    head has its verdict, and until then its own alone, so that a pair stays hidden from each reviewer until both are
    in."""
    rows = [dict(r, findings=json.loads(r["findings"])) for r in read_rows(
        "SELECT * FROM review_verdicts WHERE repo=? AND pr=? AND head=? ORDER BY id", (repo, pr, head))]
    return rows if review_all_in(repo, pr, head) else [r for r in rows if r["agent"] == agent]


def review_files_hidden(agent, tid):
    """True when task `tid` is a review task whose files and words `agent` may not read yet: the agent holds another
    review task of the same PR and head, and not every verdict of that head is in (read_output, the helper's blobs)."""
    task = review_task_row(tid)
    if task is None:
        return False
    other = read_row("SELECT 1 FROM review_tasks rt JOIN tasks t ON t.id=rt.task WHERE rt.repo=? AND rt.pr=? AND "
                     "rt.head=? AND rt.task<>? AND t.owner=?", (task["repo"], task["pr"], task["head"], tid, agent))
    return other is not None and not review_all_in(task["repo"], task["pr"], task["head"])


def review_findings(value, verdict):
    """The findings of a verdict as [{"where", "what", "class"}], or ToolError. A point with no class is blocking, a
    class outside REVIEW_POINT_CLASSES is refused, and an agree carries no blocking point."""
    if value is None:
        value = []
    if not isinstance(value, list) or len(value) > REVIEW_FINDINGS_MAX or not all(
            isinstance(f, dict) and not set(f) - {"where", "what", "class"} and isinstance(f.get("what"), str) and
            f["what"].strip() and isinstance(f.get("where", ""), str) and
            len(f["what"]) + len(f.get("where", "")) <= REVIEW_FINDING_CHARS for f in value):
        raise ToolError(f"findings is a list of at most {REVIEW_FINDINGS_MAX} objects, each with what (the fault) and "
                        f"where (file:line), at most {REVIEW_FINDING_CHARS} characters together.")
    if verdict == "changes" and not value:
        raise ToolError("A verdict of changes names at least one finding: what must change, and where.")
    classes = [f.get("class", "blocking") for f in value]
    bad = [c for c in classes if c not in REVIEW_POINT_CLASSES]
    if bad:
        bad = bad[0]
        raise ToolError(f"A finding's class is one of {', '.join(REVIEW_POINT_CLASSES)}, and {str(bad)[:40]!r} is "
                        f"none of them: nothing is kept.")
    if verdict == "agree" and "blocking" in classes:
        raise ToolError("An agree carries no blocking point (a finding with no class is blocking): give changes, or "
                        "name the class of each point, before_activation or small.")
    return [{"where": f.get("where", "").strip(), "what": f["what"].strip(), "class": c}
            for f, c in zip(value, classes)]


def t_review_verdict(agent, a):
    tid = parse_task(a.get("task_id"))
    task = review_task_row(tid)
    t = get_task(tid)
    if task is None or t is None or t["owner"] != agent:
        raise ToolError(f"{tref(tid)} is no review task of yours: only the session of a review task gives a verdict.")
    repo, pr, head, verdict = task["repo"], a.get("pr"), str(a.get("head_sha") or "").strip().lower(), a.get("verdict")
    if pr != task["pr"] or head != task["head"]:
        raise ToolError(f"{tref(tid)} reviews PR {task['pr']} at head {task['head']}, and only that: a verdict for "
                        f"another PR or head is refused. A new head needs a new review task.")
    if verdict not in ("agree", "changes"):
        raise ToolError("verdict is agree or changes.")
    if a.get("kind") not in (None, *REVIEW_KINDS):
        raise ToolError(f"kind is {' or '.join(REVIEW_KINDS)}, or left out: nothing is kept.")
    if task["builder"] and agent == task["builder"]:
        raise ToolError("You hold the build task of this PR: you wrote the change, so your verdict on it is refused.")
    if task["lead"] and agent == task["lead"]:
        raise ToolError("You gave the build task of this PR, so your verdict on it is refused.")
    if agent in review_excluded(task):
        raise ToolError("You hold or gave a part of the build task of this PR (a subtask or a follow-up of it), so "
                        "your verdict on it is refused.")
    found = review_evidence(repo, task["pr"], task["head"])
    if found["doubt"]:
        raise ToolError(f"The hub cannot tell who wrote this change ({found['doubt']}), so no verdict on it is taken.")
    part = review_dependent(agent, found)
    if part:
        raise ToolError(f"You {part}, so you are not independent of it and your verdict on it is refused.")
    if task["base"] != found["base"]:
        raise ToolError(f"{tref(tid)} reads this head on the base {task['base'][:12]}, and its base is "
                        f"{found['base'][:12]} now: that needs a new review task.")
    if read_row("SELECT 1 FROM review_verdicts WHERE task=?", (tid,)):
        raise ToolError(f"{tref(tid)} has its verdict already: one verdict for each review task.")
    last = read_row("SELECT v.at FROM review_verdicts v JOIN review_tasks rt ON rt.task=v.task WHERE rt.repo=? AND "
                    "rt.pr=? AND rt.head=? AND rt.base=? AND v.agent=? ORDER BY v.id DESC LIMIT 1",
                    (repo, pr, head, task["base"], agent))
    # a review of another base since then: that base was in force, and this one came back, so it is read again
    if last and not read_row("SELECT 1 FROM review_tasks WHERE repo=? AND pr=? AND head=? AND base<>? AND created>?",
                             (repo, pr, head, task["base"], last["at"])):
        raise ToolError(f"You gave a verdict on PR {pr} at {head[:12]} already: one verdict for each agent of a head "
                        f"on one base.")
    findings = review_findings(a.get("findings"), verdict)
    # The session's start is when the hub made its attempt (attempts.created), before the session runs: its first call
    # (attempts.started) can come after a switch that did not wait for it while it sat idle. No time: maker unknown.
    made = read_row("SELECT created FROM attempts WHERE task=? AND attempt=?", (tid, t["attempt"]))
    began = made["created"] if made else None
    since = float(kv_get("runtime_since:" + agent) or 0)
    switched = bool(since) and (began is None or began <= since)   # begun on the runtime before the switch: unknown
    maker = None if switched else review_maker(agent)
    level = ((agents().get(agent) or {}).get("repos") or {}).get(repo)
    conf = reviews_setting()
    listed = conf["counting"] is None or agent in conf["counting"]
    counts = level not in ("write", "deploy") and listed
    why = "counts" if counts else (f"advisory: {agent} holds {level} on {repo}" if listed else
                                   f"advisory: {agent} is not in the counting list of reviews.required")
    old = read_row("SELECT id, task FROM review_verdicts WHERE repo=? AND pr=? AND head=? AND agent=?",
                   (repo, pr, head, agent))
    with transaction():
        if old:         # the table holds one verdict of an agent under `head`: its older one stays, and still tells
            q("UPDATE review_verdicts SET head=? WHERE id=?", (f"{head}@{old['task']}", old["id"]))
        q("INSERT INTO review_verdicts(task, repo, pr, head, agent, verdict, findings, counts, why, started, at, "
          "tokens, maker, kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (tid, repo, pr, head, agent, verdict, json.dumps(findings), 1 if counts else 0, why,
           t["started"] or t["created"], now(), review_tokens(tid, agent), maker, a.get("kind")))
        review_trial_update(pr, head, repo)
        if verdict == "changes":
            review_round_note(repo, pr, head, "changes", key=f"changes@{head}:{agent}")
    if a.get("kind") == "sensitive":
        REVIEW_ROTA_STATE["soon"] = True        # the opener looks at once: the change may need a second reader now
    said = f"Your verdict on PR {pr} at {head[:12]} is kept: {verdict}" + \
        ("." if counts else f". It is advisory and does not count: you hold {level} on {repo}." if listed else
         ". It is advisory and does not count: you are not in the counting list of the setting reviews.required.")
    whole = review_head(repo, pr, head)
    routine = conf["rule"] == "by_kind" and review_two_why(conf, whole) is None
    if counts and review_needed(conf, conf["rule"], whole["lines"], whole["files"], whole["protected"], routine)[1] \
            and not review_other_family(maker):
        runtime = (agents().get(agent) or {}).get("runtime") or "none"
        said += (f" This PR needs an agree from a second model family, and this session began before your switch to "
                 f"{runtime}, so its maker is not known and your verdict does not complete it alone." if switched else
                 f" This PR needs an agree from a second model family, and your runtime, {runtime}, is not of one (a "
                 f"known maker other than Anthropic), so your verdict does not complete it alone.")
    early = sum(1 for f in findings if f["class"] == "before_activation")
    if early:
        said += (f" Your agree carries {early} point{'s' if early != 1 else ''} to fix before activation, so the PR is "
                 f"held: your agree does not pass it, and a person decides it." if counts and verdict == "agree" else
                 f" Its {early} point{'s' if early != 1 else ''} to fix before activation "
                 f"{'are' if early != 1 else 'is'} kept and shown.")
    seen = [v for v in review_verdicts_seen(agent, pr, head, repo) if v["task"] != tid]
    if seen:
        said += "\n\nThe other verdicts of this head:" + "".join(
            f"\n- {v['agent']}: {v['verdict']}" + "".join(
                f"\n  {f['where'] or '-'} ({f.get('class') or 'of no known class'}): {f['what']}"
                for f in v["findings"]) for v in seen)
    elif read_row("SELECT COUNT(*) n FROM review_tasks WHERE repo=? AND pr=? AND head=?", (repo, pr, head))["n"] > 1:
        said += " Its pair stays hidden from you until both verdicts are in."
    return said


# ---------------------------------------------------------------- review rounds (kit item W1-6, 21 December 2026)
#
# Two counters for each PR, internal telemetry that no owner route and no app reads: redone_count, each new head
# that follows a head that was sent back (a 'changes' verdict, advisory or counting, or a CI failure), and
# dead_end_blocks, each terminal stop (NO_VERDICT, a merge-queue checks_timed_out eviction, a cancel or a manual
# unstick). review_round_note takes each event once, by its key (default kind@head; an eviction gives its run as the
# key, so a second eviction of the same head counts again). An event for a head that the PR had before its newest
# moves nothing; an event for a head never seen first makes it the newest, as a new head does. review_task_open and
# review_verdict note their own events; the rota (R2a) and the verdict guard note the rest.

REVIEW_ROUND_BACK = ("changes", "ci_failed")
REVIEW_ROUND_DEAD = ("no_verdict", "checks_timed_out", "cancelled", "unstuck")
REVIEW_ROUND_KINDS = ("new_head",) + REVIEW_ROUND_BACK + REVIEW_ROUND_DEAD


def review_round_note(repo, pr, head, kind, key=None):
    """Note one event of PR `pr` of `repo` at `head`: kind is one of REVIEW_ROUND_KINDS; `key` names the event (default
    kind@head), and a key already noted changes nothing. Raises ValueError, with nothing written, for an unknown kind,
    a malformed repository, PR, head or key."""
    head = head.lower() if isinstance(head, str) else ""
    key = f"{kind}@{head}" if key is None else key
    if kind not in REVIEW_ROUND_KINDS or not isinstance(repo, str) or not repo or isinstance(pr, bool) or \
            not isinstance(pr, int) or pr < 1 or not REVIEW_HEAD.fullmatch(head) or not isinstance(key, str) or \
            not key:
        raise ValueError("a review round event needs an owner/name, a PR number, a 40-character head, a kind of "
                         f"{', '.join(REVIEW_ROUND_KINDS)} and a key")
    with transaction():
        if read_row("SELECT 1 FROM review_round_events WHERE repo=? AND pr=? AND key=?", (repo, pr, key)):
            return
        known = read_row("SELECT 1 FROM review_round_events WHERE repo=? AND pr=? AND head=? LIMIT 1",
                         (repo, pr, head)) is not None
        q("INSERT INTO review_round_events(repo, pr, head, kind, key, at) VALUES(?,?,?,?,?,?)",
          (repo, pr, head, kind, key, now()))
        row = read_row("SELECT * FROM review_rounds WHERE repo=? AND pr=?", (repo, pr))
        if row is None:
            q("INSERT INTO review_rounds(repo, pr, head, updated) VALUES(?,?,?,?)", (repo, pr, head, now()))
        elif head != row["head"]:
            if known:
                return          # an older head of this PR: a late event moves nothing
            q("UPDATE review_rounds SET head=?, sent_back='', redone_count=redone_count+?, updated=? "
              "WHERE repo=? AND pr=?", (head, 1 if row["sent_back"] == row["head"] else 0, now(), repo, pr))
        if kind in REVIEW_ROUND_BACK:
            q("UPDATE review_rounds SET sent_back=?, updated=? WHERE repo=? AND pr=?", (head, now(), repo, pr))
        elif kind in REVIEW_ROUND_DEAD:
            q("UPDATE review_rounds SET dead_end_blocks=dead_end_blocks+1, updated=? WHERE repo=? AND pr=?",
              (now(), repo, pr))


def review_rounds(pr, repo=REVIEW_REPO):
    """The counters of PR `pr` of `repo`: {"redone_count", "dead_end_blocks", "head"} (zeros and None before any
    event)."""
    row = read_row("SELECT * FROM review_rounds WHERE repo=? AND pr=?", (repo, pr))
    if row is None:
        return {"redone_count": 0, "dead_end_blocks": 0, "head": None}
    return {"redone_count": row["redone_count"], "dead_end_blocks": row["dead_end_blocks"], "head": row["head"]}
