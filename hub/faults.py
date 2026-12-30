# hub/faults.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the agents' browsers
# on Linux servers; the hub's own faults (print_fault, the lane "Bug reports").

import diagnostics, errorreports, json, lifecycle, math, re, refusal_words, releases, sqlite3, subprocess, threading
import time, traceback


# ---------------------------------------------------------------- the agents' browsers on Linux servers (plan 04, S3)
# The owner's "Every agent with shell" of 17 November 2026 (~/dev/founderizer-plans/superbot-ideas/04-linux-browser-
# build-plan.md): an agent on a Linux server runs its browser tasks in a Chrome of its own (fleet.Helper.browser_start),
# one at a time (D9), while its server has a free place (D6). A place is a Chrome that runs at one time, not an agent.
# The hub counts a server's places from the room that its service reads (lifecycle.room_reading). A browser task that
# the hub admits takes a place (BROWSER_HOLD) and keeps it while it is open and after its end until its session is
# confirmed closed. A wait for the owner or for a usage limit gives it back once the helper says that it closed the
# task's Chrome (browser_waits, D10), and its end takes a free place again or waits for one.
GIB = 1 << 30
BROWSER_PLACE = 5 * GIB // 4        # D6: the unit's cap of 1 GiB, and the DevTools MCP server of its session
# D6 after S4 (19 November 2026, the owner's "Follow the plan"): on worker-1 a lead's sessions and builds of its largest
# Node repository, beside its browser tasks, filled user.slice to its limit and stalled it 9.1 s in 288 s (3.2 s in
# 138 s with the builds alone); the lead's user held 2.4 GiB, page cache in it, and the slice 0.6 GiB more in swap.
# Probe 2's 1.5 GiB (sessions of 0.6 GiB and one Node build) was too small. Whether one agent with a shell and one
# browser fit a cx23 is the next live check (S4 on a server with one agent).
BROWSER_NEED_SHELL = 11 * GIB // 4  # D6: an agent with a shell, the manager too: its sessions and its builds
BROWSER_NEED_CLOSED = 3 * GIB // 5  # D6: an agent without one: its sessions
BROWSER_MARGIN = GIB // 2           # D6: what stays free of the room
BROWSER_STALL = 5_000_000           # D6: microseconds of `full` stall in 300 s of readings that is a real shortage
BROWSER_QUIET = 6                   # D6: calm windows in a row that give back one place a shortage took (at first)
BROWSER_WINDOW = 240                # D6: seconds of readings that a stall is judged over (REPORT_EVERY is 300)
BROWSER_CALM = BROWSER_STALL // 5   # D6: microseconds of `full` stall in 300 s under which a window is calm
BROWSER_SWAP_FREE = 256 << 20       # D6: at most so many bytes free, or an eighth: a full swap (browser_swap_full)
BROWSER_ROOM = "browser_room:"      # kv + server: its counts at its last reading, its stall window, the places that
#                                     real shortages took and the calm windows toward one's way back (browser_room_seen)
BROWSER_HOLD = "browser_place:"     # kv + task id: this browser task holds a place of {server} since {since}
BROWSER_WAIT_TOLD = "browser_place_told:"   # kv + task id: its session knows that its browser waits for a place
BROWSER_WAKE_HELD = "browser_wake_held:"    # kv + need id: its saved secret waits only for a browser place now
BROWSER_REFUSED = "browser_refused:"        # kv + server: {requester: its own task or null} that found no free place
BROWSER_CLOSED_TOLD = "browser_closed_told:"    # kv + agent: the manager knows of its kept breach of D2


def browser_kv(k, v):
    """kv_set of a key of this region, quiet: the hub's own rule reads them, and no app does. A place that a shortage
    took (BROWSER_ROOM) reaches the owner's page only as an idle Browser box of a team read (owner_boxes), which his
    page reads again by itself."""
    with area("quiet"):
        kv_set(k, v)


def browser_kv_rows(prefix):
    """The kv rows whose keys begin with `prefix`, by a range of the primary key. read_rows only."""
    return read_rows("SELECT k, v FROM kv WHERE k >= ? AND k < ?", (prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)))


def linux_agent(name, team=None):
    """True for an agent on a server that joined as Linux (team.json alone, so that a transaction may read it)."""
    team = team or team_read()
    a = (team.get("agents") or {}).get(name) or {}
    return ((team.get("servers") or {}).get(a.get("machine")) or {}).get("kind") == "linux"


def browser_server(name, team=None):
    """The Linux server on which this agent's browser runs, or None: one that joined as Linux and is not the hub's own,
    whose slice holds the hub and the central vault (D6). An agent with no server yet has none."""
    team = team or TEAM
    a = (team.get("agents") or {}).get(name) or {}
    if a.get("placed") is False or a.get("machine") == (team.get("hub") or {}).get("machine"):
        return None
    return a.get("machine") if linux_agent(name, team) else None


def browser_room_seen(server, reading, t0):
    """At each reading of a server's service (Handler.server_status): the places that a real shortage takes away
    (D6), and the ones that come back. A new `oom` count of user.slice (an end at its own limit; a browser's end at its
    own cap is not counted there), a new `fail` count of its swap while that swap is full (browser_swap_full), or more
    than BROWSER_STALL microseconds of `full` stall for each 300 seconds of a window is a sign, and each reading with a
    sign takes one place. A boot of the server (its boot id, when both counters start again at 0) or a change of its
    limits or its swap gives all back.

    **A `fail` count alone is no shortage** (26 December 2026): the kernel adds one also for each huge page that it
    splits, because a swap file takes none whole, and for each request of one account that is at a swap limit of its
    own, both with most of the slice's swap free. A swap that was full only for a short time between two readings
    counts by the other two signs alone.

    **Calm windows give one back** (21 November 2026: one stall of an agent's own work took the only place of
    worker-4, and every browser task of its agent was refused for hours, because only a boot or new limits gave it
    back; two Opus reviews, then Fable's). A stall is judged over a window of at least BROWSER_WINDOW seconds of
    readings, so the short readings of a job, an update or a restart neither hide a stall in pieces nor count as calm.
    A window under BROWSER_CALM is calm, and `need` calm windows in a row give back one place; a window between the two
    bounds does not count, and three of them in a row start the count again; a window with a sign at any of its
    readings (`window_sign`) is no calm window.

    **The wait doubles only for a browser that brings the shortage back** (Fable's review): a sign within BROWSER_QUIET
    calm windows of a place that came back doubles `need`, up to eight times BROWSER_QUIET, only when a browser task
    held a place on this server since it came back (`ran`); a build's stall with no browser keeps the wait at
    BROWSER_QUIET. 2 · `need` calm windows since the last sign (`steady`) set it back. These are counts of readings'
    windows, never a clock.

    **A reading that could not read a counter changes nothing of it**: a counter that the server had and this reading
    lacks (a read that failed) keeps its last value, closes no window and makes no window calm; a limit that it could
    not read (memory.max, memory.swap.max, SwapTotal) is no new limit, and the reading is skipped. Only a kernel that
    never gave a stall counter closes its windows on their length, calm while no sign came. A reading whose counters
    went down within a window of the last one (an older one that came late) changes nothing; later, its counters are the
    new base (a boot with no boot id). `less` never passes the places that the room gives, nor goes under one while a
    shortage holds one (an agent more can leave the room no place for a while, and the shortage stays). Three readings
    in a row with a limit unread, over a window at least, are a limit that is gone (the kernel's "max" reads as none); a
    counter lost for three windows' time is gone. A browser task that takes a place while one has come back sets `ran`
    at once (browser_room_ran_rows, browser_room_ran), also when it ends before the next reading, and only when the
    browsers then hold all the places (browser_uses_all): a browser that held another place all along brought no
    shortage. 2 · `need` calm windows in any order since the last sign or give-back (`loose`) also give one back, so
    calm that comes only in short runs still brings it. A reading with no room changes nothing. One reading at a time
    (LOCK): two posts at once could each drop the other's sign. BROWSER_CALM: worker-4's `full` stall was 0.33 s for
    each 300 s over 30 hours of its agent's work, and a build's burst about 7 s (21 November 2026)."""
    room = reading.get("room")
    if not isinstance(room, dict):
        return
    number = lambda v: v if type(v) is int else None       # noqa: E731
    now_ = {k: number(room.get(k)) for k in ("memory_max", "swap_max", "swap_total", "oom", "swap_fail", "full_us")}
    now_["boot"] = (reading.get("os") or {}).get("boot")
    counters = ("oom", "swap_fail", "full_us")
    with LOCK:
        try:
            old = json.loads(kv_get(BROWSER_ROOM + server) or "null")
        except ValueError:
            old = None
        if isinstance(old, dict) and old.get("boot") == now_["boot"] and any(
                type(old.get(k)) is int and now_[k] is None for k in ("memory_max", "swap_max", "swap_total")):
            unread = (old.get("unread") if type(old.get("unread")) is int else 0) + 1
            span = t0 - old["at"] if isinstance(old.get("at"), (int, float)) else 0
            if unread < 3 or span < BROWSER_WINDOW:      # a limit that this reading could not read: no new limit
                browser_kv(BROWSER_ROOM + server, json.dumps(dict(old, unread=unread), sort_keys=True))
                return
            # the third reading in a row with no such limit: it is gone (the kernel's "max"), and that is a new limit
        same = isinstance(old, dict) and all(old.get(k) == now_[k] for k in ("boot", "memory_max", "swap_max",
                                                                               "swap_total"))
        if not same:
            state = dict(now_, at=t0, less=0, quiet=0, need=BROWSER_QUIET, since_back=None, steady=0, between=0,
                         ran=False, base_at=t0, base_full=now_["full_us"], window_sign=False)
            browser_kv(BROWSER_ROOM + server, json.dumps(state, sort_keys=True))
            return
        state = dict(old)
        lost_at = dict(old.get("lost_at")) if isinstance(old.get("lost_at"), dict) else {}
        for k in counters:
            if now_[k] is not None or type(old.get(k)) is not int:
                lost_at.pop(k, None)
            elif not isinstance(lost_at.get(k), (int, float)):
                lost_at[k] = t0
            elif t0 - lost_at[k] >= 3 * BROWSER_WINDOW:  # lost for three windows' time: the counter is gone
                old = dict(old, **{k: None}, **({"base_full": None} if k == "full_us" else {}))
                lost_at.pop(k)
        lost = [k for k in counters if now_[k] is None and type(old.get(k)) is int]
        down = any(now_[k] is not None and type(old.get(k)) is int and now_[k] < old[k] for k in counters)
        if down and isinstance(old.get("at"), (int, float)) and t0 - old["at"] < BROWSER_WINDOW:
            return                                       # an older reading that came late: the counters only grow
        if down:                                         # counters that started again with no new boot id: a new base
            old = dict(old, oom=now_["oom"], swap_fail=now_["swap_fail"], full_us=now_["full_us"], base_at=t0,
                       base_full=now_["full_us"])
        grew = lambda k: now_[k] is not None and type(old.get(k)) is int and now_[k] > old[k]     # noqa: E731
        whole = lambda k: old.get(k) if type(old.get(k)) is int else 0                            # noqa: E731
        room_places = browser_room_places(server, room)
        top = max(room_places, 1)
        less = min(whole("less"), top)
        quiet, need = whole("quiet"), max(whole("need"), BROWSER_QUIET)
        steady, between, loose = whole("steady"), whole("between"), whole("loose")
        since = old.get("since_back") if type(old.get("since_back")) is int else None
        ran = old.get("ran") is True or (since is not None and browser_uses_all(server))
        sign = grew("oom") or (grew("swap_fail") and browser_swap_full(room))
        held = old.get("window_sign") is True             # a sign at a short reading of this window: no calm window
        calm = closed = False
        base_at = old.get("base_at") if isinstance(old.get("base_at"), (int, float)) else old.get("at")
        base_full = old.get("base_full") if type(old.get("base_full")) is int else old.get("full_us")
        if isinstance(base_at, (int, float)) and t0 - base_at >= BROWSER_WINDOW and "full_us" not in lost:
            if now_["full_us"] is not None and type(base_full) is int:
                stall = (now_["full_us"] - base_full) * 300 / (t0 - base_at)
                sign, calm = sign or stall > BROWSER_STALL, stall <= BROWSER_CALM
            elif now_["full_us"] is None and base_full is None:      # a kernel that never gave a stall counter
                calm = True
            closed, calm = True, calm and not held and not sign and not lost
            base_at, base_full, held = t0, now_["full_us"], False
        held = held or (sign and not closed)
        if sign:
            if since is not None and since < BROWSER_QUIET and ran:
                need = min(2 * need, 8 * BROWSER_QUIET)      # the browser came back, and so did the shortage
            less, quiet, since, steady, between, ran, loose = min(less + 1, top), 0, None, 0, 0, False, 0
        elif closed and calm:
            steady, between = steady + 1, 0
            if steady >= 2 * need:
                need = BROWSER_QUIET                     # a long calm since the last sign
            if since is not None:
                since += 1
            if less > 0:
                quiet, loose = quiet + 1, loose + 1
                # `need` in a row, or twice as many in any order: a server whose calm comes in short runs still gets it
                if quiet >= need or loose >= 2 * need:
                    less, quiet, since, ran, loose = less - 1, 0, 0, False, 0
        elif closed:                                     # a window between the bounds, or one with an unknown count
            between += 1
            if between >= 3:
                quiet, between = 0, 0
        kept = {k: now_[k] if now_[k] is not None else old.get(k) for k in counters}
        state.update(now_, **kept, at=t0, less=less, quiet=quiet, need=need, since_back=since, steady=steady,
                     between=between, ran=ran, base_at=base_at, base_full=base_full, window_sign=held, unread=0,
                     loose=loose, lost_at=lost_at)
        browser_kv(BROWSER_ROOM + server, json.dumps(state, sort_keys=True))


def browser_swap_full(room):
    """True when this reading's swap of user.slice is full (D6): of what the slice can have, min(memory.swap.max,
    SwapTotal), at most an eighth is free, or BROWSER_SWAP_FREE. So a swap file that is full reads as full here too
    while the programs outside the slice hold no more of it than that (182 to 212 MB on five servers, 26 December
    2026). True as well for a reading that lacks its use or both limits, so that a failed read hides no shortage."""
    used, limits = room.get("swap_current"), [room.get(k) for k in ("swap_max", "swap_total")]
    limit = min((v for v in limits if type(v) is int), default=None)
    return type(used) is not int or limit is None or limit - used <= max(limit // 8, BROWSER_SWAP_FREE)


def browser_room_places(server, room, team=None):
    """The places that the room of this server's user.slice gives (D6), before what shortages took: of its MemoryMax
    and its swap, min(memory.swap.max, SwapTotal), the need of every agent on it and the margin, in places of
    BROWSER_PLACE, never more than its workers and leads with a shell (one browser task each, D9; only they can have a
    browser, D2). 0 without a limit of the slice."""
    team = team or TEAM
    memory, swap = room.get("memory_max"), room.get("swap_total")
    if type(memory) is not int:
        return 0
    swap = swap if type(swap) is int else 0
    swap = min(swap, room["swap_max"]) if type(room.get("swap_max")) is int else swap
    here = [a for a in (team.get("agents") or {}).values() if a.get("machine") == server and a.get("placed") is not False]
    shell = lambda a: a.get("role") == "manager" or "shell" in (a.get("can") or [])       # noqa: E731
    need = sum(BROWSER_NEED_SHELL if shell(a) else BROWSER_NEED_CLOSED for a in here)
    takers = sum(1 for a in here if a.get("role") in ("worker", "lead") and shell(a))
    return max(0, min((memory + swap - need - BROWSER_MARGIN) // BROWSER_PLACE, takers))


def browser_room(server):
    """The room of user.slice in this server's last reading (`room`, lifecycle.room_reading), or {} with no reading,
    with a reading of an older server service that has none, or with a faulty one (a `room` that is no object).
    read_row only: an admission reads it inside a transaction."""
    row = read_row("SELECT data FROM server_status WHERE server=?", (server,))
    try:
        room = (json.loads(row["data"]) if row else {}).get("room")
    except (ValueError, TypeError, AttributeError):
        room = None
    return room if isinstance(room, dict) else {}


def browser_room_known(server, room=None):
    """True where this server's reading says the room of its user.slice (an int `memory_max`). False: browser_places
    is 0 there because nothing is known, not because the room is full, and no words say "no room" for it. `room`: a
    reading that the caller made already (browser_room), so that it and browser_places decide by the same one."""
    return type((browser_room(server) if room is None else room).get("memory_max")) is int


def browser_places(server, team=None, room=None):
    """How many browsers can run at one time on this Linux server (D6): of the room of user.slice (its MemoryMax and
    its swap, min(memory.swap.max, SwapTotal)), the need of every agent on it and the margin, in places of BROWSER_PLACE,
    never more than its workers and leads with a shell (one browser task each, D9; only they can have a browser, D2),
    less what real shortages took (browser_room_seen). 0 without a reading of its room or a limit of the slice: no
    browser runs before part 1 of the memory route is on a server. `room`: a reading that the caller made already
    (browser_room). read_row only: an admission reads it inside a transaction."""
    room = browser_room(server) if room is None else room
    return max(0, browser_room_places(server, room, team) - browser_room_less(server))


def browser_room_less(server):
    """The places of this server that shortages took now (browser_room_seen). read_row only."""
    try:
        less = json.loads(kv_read(BROWSER_ROOM + server) or "{}").get("less")
    except (ValueError, TypeError, AttributeError):
        less = 0
    return less if type(less) is int else 0


def browser_active(owner, alive=None):
    """The one browser task of this agent that may hold or take a place now (D9, by the helper's own rule,
    fleet.Helper.browser_start: a browser task starts only while no other open browser task of the agent has a
    window): its open browser task whose window is alive (`alive`, the poll's list, else the hub's last one), else its
    oldest open browser task that waits for no secret and no usage limit, the next that can start, else its oldest. None
    with none. read_rows only."""
    rows = read_rows(f"SELECT id, state, waiting_on FROM tasks WHERE owner=? AND needs='browser' AND {OPEN_TASK} "
                     f"ORDER BY id", (owner,))
    if not rows:
        return None
    if alive is None:
        row = read_row("SELECT alive FROM agents WHERE name=?", (owner,))
        alive = set(((row["alive"] if row else None) or "").split(","))
    windowed = [r["id"] for r in rows if tref(r["id"]) in alive]
    if windowed:
        return windowed[0]
    if read_row(f"SELECT 1 FROM agent_limits WHERE +agent=? AND {AGENT_HOLD_SQL}", (owner,)):     # its own route's
        return rows[0]["id"]
    free = [r["id"] for r in rows if not (r["state"] == "input-required" and str(r["waiting_on"] or "").startswith("N-"))]
    return free[0] if free else rows[0]["id"]


def browser_holds():
    """{task id: {server, since}} of every place mark (BROWSER_HOLD). read_rows only."""
    out = {}
    for row in browser_kv_rows(BROWSER_HOLD):
        try:
            hold = json.loads(row["v"])
            tid = int(row["k"][len(BROWSER_HOLD):])
        except (ValueError, TypeError):
            continue
        if isinstance(hold, dict) and isinstance(hold.get("server"), str):
            out[tid] = hold
    return out


def browser_holding(tid, hold):
    """True while this task's mark holds its place (D6): while its agent is still in the team on the server of the mark
    (a move, a delete or an unplaced agent ends it), and while the task is open, or after its end until its session is
    confirmed closed as for a busy desktop (desktop_busy: its helper acknowledged its stop event, which it does only
    after it closed the task's Chrome, and then reported its windows without it). read_row only."""
    t = read_row("SELECT t.id, t.owner, t.state, a.alive, a.alive_ts, (SELECT MAX(e.helper_ack) FROM events e WHERE e.task=t.id "
                 "AND e.kind='stop') AS closed FROM tasks t LEFT JOIN agents a ON a.name=t.owner WHERE t.id=?", (tid,))
    return bool(t) and browser_server(t["owner"]) == hold["server"] and (
        t["state"] not in TERMINAL or not t["closed"] or not t["alive_ts"] or t["alive_ts"] <= t["closed"]
        or tref(t["id"]) in (t["alive"] or "").split(","))


def browser_holders(server):
    """The browser tasks that hold a place of this server now, the oldest first. read_rows only."""
    return [tid for tid, hold in sorted(browser_holds().items(), key=lambda kv: (kv[1].get("since") or 0, kv[0]))
            if hold["server"] == server and browser_holding(tid, hold)]


def browser_pending(server, team=None):
    """The open browser tasks of this server's agents that have no place and take the next ones before a new task
    (D10): each whose usage limit ended and that found no free place, and each whose wait for a secret waits now only
    for a place (secret_wakes marks it). Only the agent's one task that may start now (browser_active), and none of an
    agent whose other browser task holds a place: an agent runs one at a time (D9). read_rows only."""
    team = team or TEAM
    names = [n for n in (team.get("agents") or {}) if browser_server(n, team) == server]
    if not names:
        return []
    holders = browser_holders(server)
    holders = [tid for tid in holders if not browser_step(tid)]     # a step's place is no place of its agent's (R7b)
    holding = {r["owner"] for r in read_rows(f"SELECT owner FROM tasks WHERE id IN ({','.join('?' * len(holders)) or 'NULL'})",
                                             holders)}
    held = {int(r["k"][len(BROWSER_WAKE_HELD):]) for r in browser_kv_rows(BROWSER_WAKE_HELD)
            if r["k"][len(BROWSER_WAKE_HELD):].isdigit()}
    limited = {r["agent"] for r in read_rows(f"SELECT agent FROM agent_limits WHERE {AGENT_HOLD_SQL}")}   # own route
    out = []
    for r in read_rows(f"SELECT id, owner, state, waiting_on FROM tasks WHERE needs='browser' AND {OPEN_TASK} AND owner "
                       f"IN ({','.join('?' * len(names))}) ORDER BY id", names):
        if r["owner"] in holding or r["owner"] in limited or r["id"] != browser_active(r["owner"]):
            continue
        secret = r["state"] == "input-required" and str(r["waiting_on"] or "").startswith("N-")
        if not secret or (str(r["waiting_on"])[2:].isdigit() and int(str(r["waiting_on"])[2:]) in held):
            out.append(r["id"])
    return out


def browser_free(server, team=None):
    """The places of this server that a new browser task can take now (D6, D10): its places less the tasks that hold
    one and those that take the next ones (browser_pending). read_rows only."""
    return browser_places(server, team) - len(browser_holders(server)) - len(browser_pending(server, team))


def browser_not_ready(owner, server, reading=None):
    """Why the helper of `owner` would not start its browser on `server` now, by the server's own reading, or None:
    the parts are not `ready` there (missing, a table that the live proof found gone, a system of another kind, or no
    reading of them), its server service cannot keep its live proof (`proof_kept`), the agent runs as the server
    service's own user, or the ports file gives its user no port (the owner's Mac writes both). The hub admits no browser task that its helper refuses (fleet.Helper.browser_start)."""
    reading = (server_reading(server, []) if reading is None else reading) or {}     # `reading`: one read already
    browser = reading.get("browser") if isinstance(reading.get("browser"), dict) else {}
    if browser.get("state") != "ready":
        return {"unsupported": "its system runs no browser for an agent",
                "table_missing": "the table of its browser ports is not loaded now"}.get(
            browser.get("state"), "its browser parts are not in place yet: the owner's Mac puts them there")
    if browser.get("proof_kept") is False:
        return "its server service cannot keep the live proof of the browser ports now, so no helper starts one there"
    user = ((reading.get("agents") or {}).get(owner) or {}).get("user") if isinstance(reading.get("agents"), dict) else None
    if service_user_agents([owner]) or not user or user == (((TEAM.get("servers") or {}).get(server) or {}).get("user")):
        return "this agent does not run as an OS user of its own there yet"
    if not any(isinstance(p, dict) and p.get("user") == user for p in browser.get("ports") or []):
        return "this agent has no browser port there yet: the owner's Mac gives it one"
    return None


def browser_refusal(owner, caller, keep=False, exact=False):
    """Why a new browser task of `owner`, an agent on a Linux server, must not start now (build plan 04, S3), or None.
    Its session would get no browser (lifecycle.linux_browser_refusal: its runtime, its Shell box, Codex's app-server
    start), the hub's own server runs none (D6), or its helper would not start it there now (browser_not_ready); another
    browser task of its own is open (D9: two sessions on one Chrome share its tabs); or its server has no free place
    (D6). `keep` (create_task's own refusal, which only an agent reads): its exact words, and the hub keeps the
    requester and tells it when a place is free there (browser_place_sweep), a refusal and an event with no queue. A
    run of a wake-up rule or of a duty records its refusal as the run's reason, which the owner's apps show: the busy
    desktop's words where a task holds the place, else BROWSER_RUN_NOT_NOW (the owner's yes to it waits). Only the
    fleet manager sees another task's ID. `exact` (start_task, whose agent tells the owner why no task opened): the same
    words as `keep`'s, without its promise and its record, because nobody waits for that task: with the run's words an
    agent told the owner on 21 November 2026 to turn its browser on in its settings, where it was on."""
    a, server = agents()[owner], browser_server(owner)
    machine = a.get("machine")
    why = (lifecycle.linux_browser_refusal(a) or browser_not_ready(owner, server)) if server else \
        "a browser of an agent runs on a Linux server that joined, and not on the hub's own"
    if why:
        if exact:
            return f"You get no browser on {machine}: {why}."
        return f"{owner} gets no browser on {machine}: {why}." if keep else BROWSER_RUN_NOT_NOW.format(
            agent=shown_role(owner), server=machine)
    busy = desktop_busy(owner, "browser")
    other = "another browser task" if keep or exact else "another browser or screen task"   # a run's: the known words
    if busy is not None:
        which = tref(busy["id"]) if caller == manager_name() else other
        return f"The desktop of {machine} is busy with {which}; wait until it ends."
    if browser_free(server) > 0:
        return None
    if keep:
        try:
            refused = json.loads(kv_get(BROWSER_REFUSED + server) or "{}")
        except ValueError:
            refused = {}
        refused = refused if isinstance(refused, dict) else {}
        if caller not in refused:
            browser_kv(BROWSER_REFUSED + server, json.dumps(dict(refused, **{caller: lead_task(caller)}), sort_keys=True))
    holders = browser_holders(server)
    which = tref(holders[0]) if caller == manager_name() and holders else other
    if not keep and not exact:  # a run's reason, which the owner's apps show: a busy desktop's, else that it cannot now
        return f"The desktop of {machine} is busy with {which}; wait until it ends." if holders else \
            BROWSER_RUN_NOT_NOW.format(agent=shown_role(owner), server=machine)
    if exact:
        # the agent tells the owner: the cause, and whether the place comes back by itself (two reviews, 21 November)
        room = browser_room(server)
        if not room:
            return f"{machine} has no place for a browser now: the hub has no reading of its memory yet."
        if type(room.get("memory_max")) is not int:
            return f"{machine} has no place for a browser now: the memory limit of its agents is not in place there yet."
        if not browser_room_places(server, room):
            return (f"{machine} has no place for a browser now: its memory does not hold a browser beside its agents' "
                    f"work; it needs more memory, or an agent fewer.")
        if not browser_places(server):
            return (f"{machine} has no place for a browser now: a shortage of memory there took it, and it comes back "
                    f"by itself once its memory is calm again.")
        return (f"{machine} has no free place for a browser now: other browser tasks there hold its places or wait "
                f"for them.")
    if not browser_places(server):
        return (f"{machine} has no place for a browser now: the memory of its agents, or a shortage of it, leaves none. "
                f"The hub tells you when a browser place is free there.")
    return f"The desktop of {machine} is busy with {which}; wait until it ends. The hub tells you when a browser place " \
           f"is free there."


def browser_hold_rows(tid, server, t0):
    """Inside the caller's transaction: this browser task takes a place of its server now."""
    in_transaction("browser_hold_rows")
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (BROWSER_HOLD + str(tid), json.dumps({"server": server, "since": t0}, sort_keys=True)))
    browser_room_ran_rows(server)


def browser_uses_all(server):
    """Whether the browser tasks of this server hold all its places now, the one that came back too (`ran`: a browser
    that held another place all along brings no shortage of the place that came back). read_rows only."""
    holders = browser_holders(server)
    return bool(holders) and len(holders) >= browser_places(server)


def browser_room_ran_value(server):
    """The room's record of this server with `ran` set, or None where nothing changes: a browser task took a place of
    this server (browser_hold_rows, browser_places_turn) while a place that a shortage took has come back
    (`since_back`) and the browsers now hold all its places, so a quick sign doubles the wait (browser_room_seen), also
    for a task that starts and ends between two readings (Fable's review of 21 November 2026). read_rows only."""
    try:
        room = json.loads(kv_read(BROWSER_ROOM + server) or "null")
    except ValueError:
        return None
    if not isinstance(room, dict) or type(room.get("since_back")) is not int or room.get("ran") is True \
            or not browser_uses_all(server):
        return None
    return json.dumps(dict(room, ran=True), sort_keys=True)


def browser_room_ran_rows(server):
    """browser_room_ran_value, inside the caller's transaction."""
    in_transaction("browser_room_ran_rows")
    value = browser_room_ran_value(server)
    if value is not None:
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (BROWSER_ROOM + server, value))


def browser_room_ran(server):
    """browser_room_ran_value, outside a transaction, one record at a time with the readings (LOCK)."""
    with LOCK:
        value = browser_room_ran_value(server)
        if value is not None:
            browser_kv(BROWSER_ROOM + server, value)


def browser_admit_rows(tid, owner, t0):
    """Inside admit_task's transaction (build plan 04, D6): a Linux agent's new browser task takes its place now,
    before its helper reads the task and starts its Chrome, unless another browser task of its agent is open (a duty's
    run admits up to three at once, and the helper runs one at a time, D9): each later one takes a place when it is the
    agent's next (browser_active, browser_places_turn). The admission said that a place is free (browser_refusal); two
    admissions that raced for the last one both run: each Chrome's cap holds the browser itself, and part 1's limit of
    user.slice the rest, at the cost of a real shortage, which takes a place at the next reading."""
    server = browser_server(owner)
    if server and not read_row(f"SELECT 1 FROM tasks WHERE owner=? AND needs='browser' AND {OPEN_TASK} AND id<>?",
                               (owner, tid)):
        browser_hold_rows(tid, server, t0)


def browser_wake_late(task_ids):
    """True when the end of a secret's wait would give one of these tasks its browser with no free place (D10): each
    open browser task of a Linux agent without a place needs one, if it is its agent's active one (browser_active,
    D9): another starts after it. The wait then stays until one is free (secret_wakes). read_rows only."""
    want, holds = {}, browser_holds()
    for tid in task_ids:
        r = read_row(f"SELECT owner FROM tasks WHERE id=? AND needs='browser' AND {OPEN_TASK}", (tid,))
        server = browser_server(r["owner"]) if r and browser_active(r["owner"]) == tid else None
        if server and not (tid in holds and browser_holding(tid, holds[tid])):
            want[server] = want.get(server, 0) + 1
    return any(browser_places(s) - len(browser_holders(s)) < n for s, n in want.items())


def browser_wake_rows(need_id, task_ids, late, t0):
    """Inside secret_wakes's transaction, at each pass over a saved secret: its mark while it waits only for a browser
    place (`late`: browser_pending counts its task), and at its wake each open browser task of a Linux agent takes its
    place; a session that read that its browser waits for a place reads that it runs again."""
    in_transaction("browser_wake_rows")
    key = BROWSER_WAKE_HELD + str(need_id)
    if late:
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING", (key, str(t0)))
        return
    DB.execute("DELETE FROM kv WHERE k=?", (key,))
    holds = browser_holds()
    for tid in task_ids:
        r = read_row(f"SELECT owner FROM tasks WHERE id=? AND needs='browser' AND {OPEN_TASK}", (tid,))
        server = browser_server(r["owner"]) if r and browser_active(r["owner"]) == tid else None
        if not server or (tid in holds and browser_holding(tid, holds[tid])):
            continue
        browser_hold_rows(tid, server, t0)
        if read_row("SELECT 1 FROM kv WHERE k=?", (BROWSER_WAIT_TOLD + str(tid),)):
            DB.execute("DELETE FROM kv WHERE k=?", (BROWSER_WAIT_TOLD + str(tid),))
            event_rows([(r["owner"], "say", tid, BROWSER_RUNS_AGAIN.format(server=server), {})], t0)


BROWSER_RUNS_AGAIN = "[hub] Your browser on {server} runs again: a place is free there now."
BROWSER_RUN_NOT_NOW = "{agent} cannot run a browser task on {server} now."      # a run's reason (S3)
BROWSER_CLOSED_NOW = ("[hub] Your browser on {server} is closed until a browser place is free there. Do not use the "
                      "browser until the hub says that it runs again.")


def browser_places_turn(agent, rows, waits, closed, alive=None):
    """At each poll of a Linux agent's helper (browser_waits): its browser tasks and their places. A task that waits
    gives its place back once the helper says that it closed the task's Chrome (`closed`, its poll's `browser_closed`:
    the tasks whose Chrome it closed or never started, and each of its tasks while its unit is not active; a helper
    that does not say gives it back at once), D10. Only the agent's one task that may start now holds or takes a place
    (browser_active, with `alive`, the poll's windows; D9): the mark of another goes, and another with no window is
    `place` where it could take no place (its agent's active task holds none and none is free), so that a session of
    it that starts gets no Chrome; where it could, it starts with its Chrome and takes the agent's place at the next
    poll. The active one, when it does not wait and has no place, takes a free one, or waits for one as `place`; its
    session hears both once. Under LOCK from the
    read to the write: two helpers of one server poll at the same time."""
    server = browser_server(agent)
    if not server:
        return
    with LOCK:
        holds, t0 = browser_holds(), now()
        valid = lambda tid: tid in holds and browser_holding(tid, holds[tid])       # noqa: E731
        active = browser_active(agent, alive)
        # the tasks that are open now, under LOCK: one that ended since `rows` holds its place until its session is
        # confirmed closed (browser_holding, the sweep), and has no turn here
        still = {r["id"] for r in read_rows(f"SELECT id FROM tasks WHERE owner=? AND needs='browser' AND {OPEN_TASK}",
                                            (agent,))}
        mine = [r for r in rows if r["needs"] == "browser" and r["id"] in still]
        for r in mine:          # first the marks that hold nothing for this agent now, so that the active one sees
            tid = r["id"]       # its agent's own place as free
            if tid in holds and (holds[tid]["server"] != server or tid != active):
                browser_kv(BROWSER_HOLD + str(tid), None)   # a mark of the server that it left, or of a task that waits
                del holds[tid]                              # for the agent's other browser task (D9)
        for r in sorted(mine, key=lambda r: r["id"] != active):     # then the active one, then the others
            ref, tid = tref(r["id"]), r["id"]
            if tid != active:
                if (alive is None or ref not in alive) and not valid(active) and \
                        browser_places(server) - len(browser_holders(server)) <= 0:
                    waits.setdefault(ref, "place")      # a session of it that starts now gets no Chrome either
                continue
            if ref in waits:
                if tid in holds and (closed is None or ref in closed):
                    browser_kv(BROWSER_HOLD + str(tid), None)
                    del holds[tid]
                continue
            if valid(tid):
                continue
            if browser_places(server) - len(browser_holders(server)) > 0:
                browser_kv(BROWSER_HOLD + str(tid), json.dumps({"server": server, "since": t0}, sort_keys=True))
                browser_room_ran(server)
                holds[tid] = {"server": server, "since": t0}
                if kv_get(BROWSER_WAIT_TOLD + str(tid)):
                    browser_kv(BROWSER_WAIT_TOLD + str(tid), None)
                    emit(agent, "say", BROWSER_RUNS_AGAIN.format(server=server), task=tid)
                continue
            waits[ref] = "place"
            if not kv_get(BROWSER_WAIT_TOLD + str(tid)):
                browser_kv(BROWSER_WAIT_TOLD + str(tid), t0)
                emit(agent, "say", BROWSER_CLOSED_NOW.format(server=server), task=tid)


def browser_place_wait(t):
    """The server whose browser place this open task waits for (browser_places_turn's `place`), or None: a browser
    task of a Linux agent with no place, whose wait is not one of the hub's own (a usage limit, a secret). A reason of
    live_reason: its session waits on purpose, as the hub's line told it."""
    try:
        server = browser_server(t["owner"]) if t["needs"] == "browser" else None
    except (KeyError, IndexError):          # a row with no needs (a test's stand-in) waits for no browser
        return None
    if not server or not kv_get(BROWSER_WAIT_TOLD + str(t["id"])):
        return None
    hold = browser_holds().get(t["id"])
    return None if hold and browser_holding(t["id"], hold) else server


def browser_place_sweep(t0):
    """Each pass of the tick (build plan 04, S3): a place mark goes once it holds nothing (its task's session confirmed
    closed, its task gone, its agent moved or deleted), and so do the marks of a session told and of a secret held for
    a task that ended; each requester that found no free place on a server hears once that one is free there, in the
    task session that asked (a worker's or a lead's), else as the manager; and the manager hears once of each agent
    whose Browser box stays on a Linux server with its Shell box off, a breach of D2 from before it, which validate_team
    keeps and the helper never serves."""
    for tid, hold in browser_holds().items():
        if not browser_holding(tid, hold):
            browser_kv(BROWSER_HOLD + str(tid), None)
    for prefix in (BROWSER_WAIT_TOLD, BROWSER_WAKE_HELD):
        for row in browser_kv_rows(prefix):
            ref = row["k"][len(prefix):]
            alive = q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (ref,)) if prefix == BROWSER_WAIT_TOLD else \
                q1(f"SELECT 1 FROM needs n, json_each(n.secret, '$.tasks') j, tasks t WHERE n.id=? AND "
                   f"json_extract(n.secret, '$.woken') IS NULL AND t.id=j.value AND t.{OPEN_TASK}", (ref,))
            if not alive:
                browser_kv(row["k"], None)
    for row in browser_kv_rows(BROWSER_REFUSED):
        server = row["k"][len(BROWSER_REFUSED):]
        if not any(browser_server(n) == server for n in agents()):
            browser_kv(row["k"], None)
            continue
        if browser_free(server) <= 0:
            continue
        browser_kv(row["k"], None)
        try:
            requesters = json.loads(row["v"])
        except ValueError:
            requesters = {}
        for requester, tid in (requesters.items() if isinstance(requesters, dict) else ()):
            if requester not in agents() or (tid and not q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (tid,))):
                continue
            emit(requester, "say", f"[hub] A browser place is free on {server} now. If you still need the browser task "
                                   f"that the hub refused for want of one, create it again.", task=tid or None)
    breaches = {name for kind, name in browser_breaches(TEAM) if kind == "closed"
                and not kv_get(BROWSER_DEFAULT + name)}     # S3b: the default sweep takes a default browser away
    for name in sorted(breaches):
        if not kv_get(BROWSER_CLOSED_TOLD + name):
            browser_kv(BROWSER_CLOSED_TOLD + name, t0)
            emit(manager_name(), "say", f"[hub] {shown_role(name)} has its Browser box on {agents()[name].get('machine')} "
                                        f"with its Shell box off, so it gets no browser there: a browser on a Linux "
                                        f"server needs the Shell box. Tell the owner, who can turn its Shell box on or "
                                        f"its Browser box off.")
    for row in browser_kv_rows(BROWSER_CLOSED_TOLD):
        if row["k"][len(BROWSER_CLOSED_TOLD):] not in breaches:
            browser_kv(row["k"], None)


# ---- the vault's sign-ins in an agent's own browser on a Linux server (plan 04, S5)
SIGNIN_RECORD_WINDOW = 3600     # seconds after the broker opened a sign-in's login in which it may keep its record
SIGNIN_CLEAR_EVERY = 60         # seconds between two passes of signin_clear_sweep
SIGNIN_CLEAR = {"at": 0.0}
SIGNIN_TOLD = set()             # the rows and profiles whose read failed, each told once (signin_clear_sweep)


def signin_record_keep(agent, login, task, clear):
    """One sign-in's record (lifecycle.browser_clear_valid) merged into the one that the agent's use of that login
    keeps, the newest entries first, within the rule's limits (50 origins, 200 cookies). The agent can also post
    records for its job. The hub names the login in the clear event. The Linux broker uses its own private record
    for that login to choose what it clears. Called with LOCK held."""
    row = q1("SELECT origins, cookies FROM signin_records WHERE agent=? AND login=?", (agent, login))
    origins, cookies = (json.loads(row["origins"]), json.loads(row["cookies"])) if row else ([], [])
    origins = (clear["origins"] + [o for o in origins if o not in clear["origins"]])[:50]
    cookies = (clear["cookies"] + [c for c in cookies if c not in clear["cookies"]])[:200]
    q("INSERT INTO signin_records(agent,login,task,origins,cookies,at) VALUES(?,?,?,?,?,?) ON CONFLICT(agent,login) "
      "DO UPDATE SET task=excluded.task, origins=excluded.origins, cookies=excluded.cookies, at=excluded.at",
      (agent, login, task, json.dumps(origins), json.dumps(cookies), now()))


PROFILE_LOGINS = re.compile(r"bws://[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def signin_grants(agent, rev):
    """granted_logins at this revision of the owner's files, or None where the agent's profile could not be read now
    (a git call that failed or ran out of time): then its records wait for a later pass. A profile that the revision
    does not have gives no logins: git says so in its own words, which it never translates under LC_ALL=C. The same
    sources as granted_logins (test_vault_signin keeps the two equal)."""
    try:
        r = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "show", f"{rev}:profiles/{agent}.md"], capture_output=True,
                           timeout=30, stdin=subprocess.DEVNULL, env=dict(git_who_env(), LC_ALL="C", LANGUAGE="C"))
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 and not re.search(rb"does not exist|exists on disk, but not in", r.stderr):
        return None
    text = r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""
    section = next((x["text"] for x in parse_profile(text) if x["key"] == "logins"), "")
    return {m.lower() for m in PROFILE_LOGINS.findall(section)} | set(secret_grants(agent))


def signin_ended(agent, login, task, granted):
    """Whether the agent can no longer use this login (login_refusal's rule): it has no vault broker any more; or the
    login is not among the owner's grants (`granted`, read once for the agent in a pass), and no task of its own still
    gives it: a login that the task of its last sign-in made in its current attempt (made_here), or a sealed copy of a
    handover, whose use is that task's. So an owner's grant that ends clears at once, also while that task runs."""
    if (agents().get(agent) or {}).get("vault") != "broker":
        return True
    login = str(login).lower()
    if login in granted:
        return False
    t = q1("SELECT * FROM tasks WHERE id=?", (task,)) if task else None
    if not t or t["state"] in TERMINAL:
        return True
    return not (login.startswith("sealed:") or made_here(agent, t, login))


def signin_clear_sweep(t0):
    """**A grant's end clears its sign-ins** (plan 04, S5): for each record of an agent whose use of the login has
    ended (signin_ended), its helper gets the event `browser_clear` with the record, and S2's clear takes those
    sites' data out of the agent's own browser; the record goes. A record of an agent that left team.json goes with
    no event: its user and its browser went with it. The owner's revision is read once in a pass, and only for an
    agent with a vault broker: where it cannot be read, such an agent's records wait for a later pass, and the records
    of an agent with no broker still clear. Every SIGNIN_CLEAR_EVERY seconds."""
    if t0 - SIGNIN_CLEAR["at"] < SIGNIN_CLEAR_EVERY:
        return
    SIGNIN_CLEAR["at"] = t0
    grants, rev = {}, False
    for row in q("SELECT * FROM signin_records ORDER BY at"):
        agent, login = row["agent"], row["login"]
        if agent in agents():
            try:
                if (agents()[agent] or {}).get("vault") == "broker":    # an agent with no broker needs no profile
                    if agent not in grants:
                        if rev is False:
                            rev = kit_revision(fresh=True)
                        grants[agent] = signin_grants(agent, rev) if rev else None
                    if grants[agent] is None:
                        if ("profile", agent) not in SIGNIN_TOLD:
                            SIGNIN_TOLD.add(("profile", agent))
                            log(agent, "the clear of sign-ins could not read its profile: its records wait")
                        continue
                    SIGNIN_TOLD.discard(("profile", agent))
                ended = signin_ended(agent, login, row["task"], grants.get(agent, set()))
                SIGNIN_TOLD.discard(("row", agent, login))     # decided: a later failure of this row is told again
                if not ended:
                    continue                # still in use
            except Exception as e:          # one row that the hub's own reads stop waits alone, and the others go on
                if ("row", agent, login) not in SIGNIN_TOLD:
                    SIGNIN_TOLD.add(("row", agent, login))
                    log(agent, f"the clear of {login} could not be decided ({type(e).__name__}): it waits")
                continue
            try:
                clear = lifecycle.browser_clear_valid({"origins": json.loads(row["origins"]),
                                                       "cookies": json.loads(row["cookies"])})
            except (ValueError, TypeError):     # a stored record that does not read stops no other row
                clear = None
            if clear:
                emit(agent, "browser_clear", f"the use of {login} ended: its sites' sign-ins leave your browser",
                     extra=dict(clear, login=login))
                log(agent, f"the use of {login} ended: its browser clears {len(clear['origins'])} site(s) and "
                           f"{len(clear['cookies'])} cookie(s) of other sites")
            else:
                log(agent, f"the use of {login} ended, and its record names nothing that a clear can take")
        q("DELETE FROM signin_records WHERE agent=? AND login=?", (agent, login))


def browser_rename_rows(old, new):
    """Inside rename_machine_rows's transaction: a server's browser records under its new name: its room's counts, its
    refused requesters and the server of each place mark."""
    in_transaction("browser_rename_rows")
    for prefix in (BROWSER_ROOM, BROWSER_REFUSED):
        DB.execute("DELETE FROM kv WHERE k=?", (prefix + new,))
        DB.execute("UPDATE kv SET k=? WHERE k=?", (prefix + new, prefix + old))
    DB.execute("UPDATE kv SET v=json_set(v, '$.server', ?) WHERE k >= ? AND k < ? AND json_valid(v) AND "
               "json_extract(v, '$.server')=?", (new, BROWSER_HOLD, BROWSER_HOLD[:-1] + ";", old))


def browser_breaches(team):
    """What team.json alone says against a browser on a Linux server, as a set of (kind, name): ("closed", a) for a
    worker or a lead with the Browser box and its Shell box off on a server that joined as Linux (build plan 04, D2: a
    closed session could open file:// pages and read its own session files, and a Browser box removes an agent's host
    list), and ("hub", a) for a worker or a lead with the Browser box on the hub's own server where it joined as Linux
    (D6: the hub's slice holds the hub and the central vault; the manager runs no browser task, so its box there harms
    nothing)."""
    if not team_shaped(team):
        return set()
    servers, hub_machine = team.get("servers") or {}, (team.get("hub") or {}).get("machine")
    out = set()
    for n, a in team["agents"].items():
        can = a.get("can") if isinstance(a.get("can"), list) else []
        if "browser" not in can or (servers.get(a.get("machine")) or {}).get("kind") != "linux":
            continue
        if a.get("role") in ("worker", "lead") and "shell" not in can:
            out.add(("closed", n))
        if a.get("machine") == hub_machine and a.get("role") in ("worker", "lead"):
            out.add(("hub", n))
    return out


def browser_rule(team, kept):
    """Raise refusal_words.Coded for a breach (browser_breaches) that `kept` does not hold, by the pattern of
    os_user_rule: validate_team passes the breaches of its reference team, so a write may keep or end one and never add
    one. D2 refuses a tick of the Browser box with the Shell box off, a Shell box that goes off under it, and a move of
    such an agent to Linux. A browser that the default gives goes with the Shell box (D1, S3b), so it meets only one
    that the owner ticked."""
    order = list(team["agents"])
    new = sorted(browser_breaches(team) - set(kept), key=lambda b: (order.index(b[1]), b[0]))
    if new and new[0][0] == "closed":
        raise refusal_words.Coded("browser_shell_off", agent=shown_role(new[0][1]))
    if new:
        raise refusal_words.Coded("browser_server", server=team["agents"][new[0][1]].get("machine"))


def browser_box_refusal(team, agent, server):
    """The refusal of a Browser box of `agent` on `server` that the owner adds now, by the server's reading (D8, D6), or
    None: the hub's own server runs no agent's browser, and a server whose service says `unsupported` (any system but
    x86 Ubuntu 24.04 and 26.04) none either. Only the save and move routes have the readings; validate_team refuses the
    hub's own server only where it joined as Linux."""
    if server_kind_of(team, server) != "linux":
        return None
    reading = server_reading(server, server_agents(server, team)) or {}
    if server == (team.get("hub") or {}).get("machine") or (reading.get("browser") or {}).get("state") == "unsupported":
        return Refusal(409, code="browser_server", names={"server": server})
    return None

def know(agent):
    """Make sure the hub has a row for this agent."""
    q("INSERT OR IGNORE INTO agents(name) VALUES(?)", (agent,))


def touch(agent):
    """The agent's helper just checked in. Quiet: an agent going online or offline is counted by the tick."""
    know(agent)
    with area("quiet"):
        q("UPDATE agents SET last_seen=? WHERE name=?", (now(), agent))


def arrival(came):
    """When a request came, from its Handler.came: the hub's clock then, and the monotonic clock then. The clock can
    move while the request waits. After a step back, its time then is later than the time that something newer gets
    now; after a step forward, its age alone gives a time later than what came before the step. The earlier of the two
    is before everything that came after the request, and with no step it is the time at which it came."""
    at, mono = came
    age = time.monotonic() - mono       # read before the clock, as Handler.came reads it after: a pause between is none
    return min(at, now() - age)


LISTS_CAME = {}                 # agent -> when the request with the window list that the hub holds came, by the
#                                 monotonic clock, in memory only, under LOCK (window_list_write)


def window_list_write(agent, alive, came):
    """A helper's window list (a poll or a presence ping) and its time, in one transaction: a pass of the tick
    between two commits read the new time with the old list, and could take a window that had just opened for one
    that had closed (session_end_sweep, Tess's read T-12918, order C). The time alone is quiet; a list that changed
    counts as the caller's change, and the manager's banner follows it. Returns whether the list changed.

    Its time is when the request with the list came (arrival), and not when the hub writes it: a list that waited for
    LOCK while a window of its helper opened looked newer than that window's start, and the hub took a session that
    had just started for a lost one and started its task again (liveness, December 2026). Two requests can take LOCK in
    another order than they came in, a ping and the poll after it, so a list that came before the one that the hub
    holds changes nothing. That order is the monotonic clock's (LISTS_CAME) and never the held time's: once the
    server's clock went back, a newer list has the earlier time, and the hub kept a list from before a start that had
    its window by now. After a start of the hub no request from before it is left: the first list that comes counts."""
    with LOCK:
        if came[1] < LISTS_CAME.get(agent, came[1]):
            return 0
        t0 = arrival(came)
        row = q1("SELECT alive IS ? AS same FROM agents WHERE name=?", (alive, agent))
        with area("quiet" if row and row["same"] else getattr(AREA, "name", "state")), write_tx():
            moved = DB.execute("UPDATE agents SET alive=? WHERE name=? AND alive IS NOT ?",
                               (alive, agent, alive)).rowcount
            DB.execute("UPDATE agents SET alive_ts=? WHERE name=?", (t0, agent))
        LISTS_CAME[agent] = came[1]     # after the commit: a list that the hub could not write holds back none
    return moved


def quiet_for(last_seen, t0):
    """How long a helper has been silent, counted from its last check-in (a poll or a presence ping) or from the hub's
    own start, whichever is later (plan C2): a hub that was down for longer than offline_after judges nobody silent
    for the time it could not hear them. None for a helper that never checked in."""
    return t0 - max(last_seen, STARTED) if last_seen else None


# ---- each agent's avatar (UI-API.md 1.426; the supervisor's decision AV-S2)
#
# The apps draw an agent's avatar from three parts: its shape, its colour and the personality of its eyes. Before this,
# each app chose them from the agent's name and its place in the hub's list of agents (avatar_team). So the removal of
# one agent could change the faces of the agents after it, and a rename changed the agent's own face. Now the hub keeps
# the three parts in the agent's row of `agents` (AVATAR_PARTS): the first start gives them to the whole team by that
# same rule, in the order of GET /ui/state (settle_avatars), so that no face changes; a new agent gets the next free
# combination against the parts that the team holds (avatar_rows), at its team write or at the next start; a rename
# moves the row (rename_rows), and with it the parts.
#
# The parts are numbers, never a colour value. The palette only grows at its end, so a colour's number always means
# the same colour. When it grows, AVATAR_COLOURS changes the choices that come after (avatar_parts), and a stored look
# never moves: a new colour gives new combinations, and no agent moves. test_agent_avatar holds these numbers and the
# rule to the apps' vectors (app/vectors/agent-avatars.json).
AVATAR_SHAPES = 26          # the shapes
AVATAR_COLOURS = 11         # the colours of the palette (orange, green, violet, ...), which grows only at its end
AVATAR_PERSONALITIES = 24   # the personalities of the eyes
AVATAR_ATTEMPTS = 400       # the hashes of a name that its choice tries (avatar_next)
AVATAR_PREFIX = "fleet-avatar:"         # the text before the name that the apps hash (avatar_hash)
AVATAR_PARTS = ("avatar_shape", "avatar_colour", "avatar_personality")     # its columns of `agents`, in this order
AVATAR_KEYS = ("shape", "colour", "personality")        # and its keys in GET /ui/state and GET /ui/mobile
AVATAR_SEEDED = "avatar_seeded"         # kv: the id of the rule that gave the team its avatars (settle_avatars)
# The id of this rule (the probe rule of 400 attempts): a whole number, written in digits, that only grows. A later
# release never writes another form (such as "v2" or "2.1"), which this code reads as older. It changes only for a
# change after which every team must be seeded again; a palette that grows (colours added at its end) keeps it. A
# start never seeds again under a newer id.
AVATAR_RULE = "1"


def avatar_hash(name, attempt=0):
    """FNV-1a (64 bits) of the UTF-8 of AVATAR_PREFIX, the name in small letters and, after the first attempt,
    "#<attempt>", as the apps hash it."""
    value = 0xcbf29ce484222325
    for byte in (AVATAR_PREFIX + name.lower() + (f"#{attempt}" if attempt else "")).encode("utf-8"):
        value = ((value ^ byte) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return value


def avatar_parts(value):
    """(shape, colour, personality) of a hash: its combination is the hash modulo the number of combinations of the
    three parts, and the combination gives the shape, then the colour, then the personality."""
    combination = value % (AVATAR_SHAPES * AVATAR_COLOURS * AVATAR_PERSONALITIES)
    return (combination % AVATAR_SHAPES, combination // AVATAR_SHAPES % AVATAR_COLOURS,
            combination // (AVATAR_SHAPES * AVATAR_COLOURS))


def avatar_used(looks):
    """The shapes, the colours and the personalities that the next agent finds used, after the agents of these parts
    in the team's order: each of the three starts again once the team used all of it."""
    used = (set(), set(), set())
    for look in list(looks) + [None]:
        used = tuple(set() if len(part) == most else part
                     for part, most in zip(used, (AVATAR_SHAPES, AVATAR_COLOURS, AVATAR_PERSONALITIES)))
        if look is not None:
            for part, value in zip(used, look):
                part.add(value)
    return used


def avatar_next(name, looks):
    """The parts of the avatar of the agent of this name after the agents of these parts (in the team's order): those
    of its first attempt (avatar_hash) whose shape, colour and personality no earlier agent has, or else of its first
    attempt that shares the fewest."""
    used = avatar_used(looks)
    best = None
    for attempt in range(AVATAR_ATTEMPTS):
        parts = avatar_parts(avatar_hash(name, attempt))
        shared = sum(value in part for part, value in zip(used, parts))
        if best is None or shared < best[0]:
            best = shared, parts
            if not shared:
                break
    return best[1]


def avatar_team(names):
    """{name: (shape, colour, personality)} of a team in its order, each agent's against the agents before it: the
    apps' own rule for a hub that holds no parts, and the start's seed (settle_avatars)."""
    looks = {}
    for name in names:
        if name not in looks:
            looks[name] = avatar_next(name, list(looks.values()))
    return looks


def avatar_view(row):
    """UI-API.md 1.426: {"shape", "colour", "personality"} of an agent's row of `agents`, or None while it has none."""
    parts = [row[column] for column in AVATAR_PARTS] if row is not None else [None]
    return None if None in parts else dict(zip(AVATAR_KEYS, parts))


def avatar_rows():
    """Inside a transaction: the parts of each agent of the team whose row holds none, each against the parts that the
    other agents of the team hold, in the team's order (avatar_next), and then the parts that it gave. It reads every
    row of `agents` at each call: at each start and at each change of the team (apply_team). Only an agent of the team
    counts: an agent that left team.json (forget_removed_agents) frees its parts at once. Its row keeps them, so an
    agent that a reload of team.json brings back keeps its own look, which a newer agent may share. Returns the agents
    that it gave parts to."""
    in_transaction("avatar_rows")
    team = list(agents())
    held = {r["name"]: tuple(r[column] for column in AVATAR_PARTS)
            for r in read_rows(f"SELECT name, {', '.join(AVATAR_PARTS)} FROM agents")}
    looks = [held[name] for name in team if None not in held.get(name, (None,))]
    given = []
    for name in team:
        if None in held.get(name, (None,)):
            look = avatar_next(name, looks)
            DB.execute("INSERT OR IGNORE INTO agents(name) VALUES(?)", (name,))
            DB.execute(f"UPDATE agents SET {'=?, '.join(AVATAR_PARTS)}=? WHERE name=?", (*look, name))
            looks.append(look)
            given.append(name)
    return given


def settle_avatars():
    """At each start of the hub: each agent of the team that has no avatar gets its parts (avatar_rows), under LOCK, in
    one transaction with the mark AVATAR_SEEDED, which holds the id of the rule (AVATAR_RULE). At the first start no
    agent has parts, so each agent gets the look of the apps' own rule over the order of the agents of GET /ui/state
    (avatar_team), and no face that the apps draw changes. At a later start an agent that came with no team write
    (team.json edited by hand, a restore, a rollback, or a fault at its team write) gets its parts against those of
    the others. At a start with an older rule id (or one that is not a number), every stored look goes and the team
    is seeded again by this rule, in the same transaction. A newer id (a rollback from a later release) stays, and so
    does each stored look. That is safe only while no app reads `avatar`: a change of the rule after the apps read it
    needs its own decision, because each face then changes. A stop or a fault in the transaction changes no look and
    no mark, and the next start does it again. It raises nothing. The known limit: a fault at every start gives no
    agent parts, with only a line in the log, and the apps then draw by their own rule. Returns the agents that it
    gave parts to."""
    try:
        with transaction():
            mark = read_row("SELECT v FROM kv WHERE k=?", (AVATAR_SEEDED,))
            held = str(mark["v"] or "") if mark else None
            older = held is not None and not (re.fullmatch("[0-9]+", held) and int(held) >= int(AVATAR_RULE))
            if older:
                DB.execute(f"UPDATE agents SET {'=NULL, '.join(AVATAR_PARTS)}=NULL")
            given = avatar_rows()
            if held is None or older:           # never a lower id over a higher one
                kv_set_rows(AVATAR_SEEDED, AVATAR_RULE)
        return given
    except Exception as e:
        log("hub", f"gave the agents no avatar at this start ({type(e).__name__}: {e})")
        return []


def listed(row):
    """True when the hub holds the agent's window list from its helper's latest list (plan C2): every poll sends one,
    and a presence ping sends one when tmux answered and unsets it when tmux did not, so a list is never read after
    a check-in that could not see the windows. The caller asks whether the helper is online."""
    return bool(row and row["alive_ts"])


def when(ts):
    return f"{ago(ts)} ago" if ts else "never"


EVENT = "INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,?,?,?,?,?)"
# ... with the task that the message is about, for one that is filed under another task (filed_about)
EVENT_ABOUT = "INSERT INTO events(agent,kind,task,text,created,extra,about) VALUES(?,?,?,?,?,?,?)"


def filed_under(agent, kind, task):
    """The task that a message for this agent is filed under: a lead reads its subtasks' news in the session of the
    parent task, and a question that a lead under it passed up (answer pass_up) in the session of its own task above
    that lead's: the walk goes up the parent chain to the task this lead requested. read_row only, so it is safe
    inside a transaction (owner_message_rows answers a question there)."""
    if task and kind == "say" and gives_subtasks(agent):
        t = read_row("SELECT * FROM tasks WHERE id=?", (task,))
        link = chain_link(agent, t) if t and t["owner"] != agent else None
        if link and link["parent"]:
            return link["parent"]
    return task


def filed_about(agent, kind, task):
    """(the task that a message for this agent is filed under, the task that it is about when that is another one,
    else None). A lead reads the news of a task of its team in a task of its own (filed_under), and nothing else of
    that row says which task the news is about: person_remove clears a lead's lines about a removed person's tasks by
    this key (events.about). The line of a report (t_report_up) has no such key and needs none: the report's own
    record names it (reports.event_id), and a removal clears the line by that, while the report stays as its agent's
    own record. read_row only, as filed_under."""
    filed = filed_under(agent, kind, task)
    return filed, (task if task and filed != task else None)


def event_row(agent, kind, filed, text, t0, extra, about):
    """(the statement, its values) of one message: EVENT, as every message was written before events.about, or
    EVENT_ABOUT for a message that is filed under another task than the one that it is about."""
    row = (agent, kind, filed, text, t0, extra)
    return (EVENT, row) if about is None else (EVENT_ABOUT, row + (about,))


CHAIN_MAX = 12          # tasks of one parent chain that a walk reads: a lead's lead's lead is far less


def task_chain(t):
    """Task row `t` and the tasks above it, nearest first. read_row only."""
    out, seen = [], set()
    while t is not None and t["id"] not in seen and len(out) < CHAIN_MAX:
        seen.add(t["id"])
        out.append(t)
        t = read_row("SELECT * FROM tasks WHERE id=?", (t["parent"],)) if t["parent"] else None
    return out


def chain_link(agent, t):
    """The task in task row `t`'s chain that `agent` requested: `t` itself for its own requester, the subtask of a
    lead's lead for that lead's lead, and so on. None when `agent` requested none of them."""
    return next((x for x in task_chain(t) if x["requester"] == agent), None)


def questions_under(lead, task_id):
    """The open questions that `lead` reads in the session of its task `task_id`: the ones it holds and the ones it
    passed up (answer pass_up), about the tasks below that one. The holder is the questions' `requester`, which
    pass_up moves, so see_team, requester_chase, waits_on_parts and answer all read the one column. A person's
    question of B5's way up is its answer task's work and not the lead's, and its text is the asker's alone
    (b5-way-up-design.md, section 10): it is not here. read_rows only."""
    rows = read_rows(f"SELECT q.* FROM questions q JOIN tasks t ON t.id=q.task WHERE q.answer IS NULL AND "
                     f"q.answer_task IS NULL AND {OPEN_TASK.replace('state', 't.state')} ORDER BY q.id")
    return [r for r in rows if (r["requester"] == lead or lead in question_passers(r)) and
            filed_under(lead, "say", r["task"]) == task_id]


def emit(agent, kind, text, task=None, extra=None):
    """Queue a message for one agent's helper. Kinds: task, say, chat, stop, control, signin, handover, create,
    capture, request, deposit, withdraw, notify, mcp_program, manager_start, outputs, forget, chat_stop (written by
    chat_stop_act in its transaction, with event_row). Returns the event's id, or None.

    About an answer task of B5's way up no say of a caller goes out, whatever it says and to whom: its requester is its
    own holder, whose other sessions know nothing of it. In its place the answer session gets the hub's one fixed line,
    and only when that session stands idle with its question (answer_go_on). So no caller has to know which lines are
    news for a requester and which ones wake the session: none can send news to a session that must not have it, and
    none can leave a question waiting. Written apart, and to the answer session alone, are the owner's message under its
    card (need_talk_said) and the lines of the owner's Resume (resume_rows)."""
    if kind == "say" and task and answer_question_of(task) is not None:
        return answer_go_on(task)
    filed, about = filed_about(agent, kind, task)
    return ins(*event_row(agent, kind, filed, str(text), now(), json.dumps(extra or {}), about))


def event_rows(rows, t0):
    """Inside a transaction: emit's rows, each (agent, kind, task, text, extra). The task is the one from
    filed_under, which the caller reads before its transaction starts, or the pair of filed_about for a line about a
    task that its requester reads: the row then keeps the task that it is about (events.about)."""
    in_transaction("event_rows")
    for agent, kind, task, text, extra in rows:
        filed, about = task if isinstance(task, tuple) else (task, None)
        DB.execute(*event_row(agent, kind, filed, str(text), t0, json.dumps(extra or {}), about))


def waiting_say_rows(agent, task_id):
    """Inside the transaction that starts a task session of `agent`: the notice of a duty that waits for it, filed
    under that task, so that the session reads it with its first read_messages.

    A worker or a lead reads only in a task session, and only the messages of that task: the delivery and
    read_messages both filter by task. So the notice that gives one of them a duty (duty_save), which belongs to no
    task, was never read. It is not typed into a session already running another task; it waits for the next one,
    and a notice whose task ended before its read waits again. Its words are the duty's as it stands now, and a duty
    that this agent no longer holds, or that was retired, needs no notice at all.

    Only a duty's notice, a KPI's change that an agent above its parent made (KPIs version 2, 4.4; kpi_change_row), as
    written, while the agent is still that KPI's parent, and the end of a team item that this agent kept for another
    one alone, which was deleted, for a session that reads it (standing_left_reads): any other message written under
    no task was written for nobody's task, and a task session must not read it -- the board's answer to a person's
    question was one. While people.apart is on, a session whose label is a person's (apart_task_person) reads
    neither of the first two: both hold words of the owner's work or of the line's, and both wait for a session
    that is no person's, such as a task that the duty's watch starts (b5-privacy.md; the way-up design's open point
    4). A notice filed under a person's task before the switch went on stays there."""
    in_transaction("waiting_say_rows")
    if role_of(agent) not in ("worker", "lead"):
        return
    t0, personal, apart = now(), None, None
    # Under no task only: a task that ends before its session read the notice gives it back (unfile_notices), so
    # this is one read of the event_task index and not a look at every ended task's messages at each session start.
    for e in read_rows("SELECT id, extra FROM events WHERE task IS NULL AND kind='say' AND agent=? AND "
                       "read_at IS NULL AND (json_extract(extra, '$.duty') IS NOT NULL OR "
                       "json_extract(extra, '$.kpi_note') IS NOT NULL OR "
                       "json_extract(extra, '$.standing_left') IS NOT NULL)", (agent,)):
        x = json.loads(e["extra"])
        if apart is None:           # read once, and only when a notice waits; a browser step (R7b) reads none either,
            apart = apart_task_person(task_id) is not None or browser_step(task_id)     # whatever the switch says
        if "standing_left" in x:
            r = read_row("SELECT * FROM standing WHERE id=?", (x["standing"],))
            if not r or r["agent"] != agent:
                DB.execute("UPDATE events SET read_at=? WHERE id=?", (t0, e["id"]))
            elif standing_left_reads(r, task_id):
                DB.execute("UPDATE events SET task=? WHERE id=?", (task_id, e["id"]))
            continue
        if "kpi_note" in x:         # KPIs version 2 (4.4): a change from above, as written, while it is the parent
            if personal is None:    # spec 7.4: no KPI where a person's words drive: it waits for another task
                personal = apart or conversation_opened(task_id, lambda tid: read_row(
                    "SELECT source_conversation, parent FROM tasks WHERE id=?", (tid,))) or task_scope(read_row(
                        "SELECT id, owner, scope_person, source_conversation FROM tasks WHERE id=?", (task_id,))) \
                    is not None
            k = read_row("SELECT agent FROM standing WHERE id=?", (x["kpi_note"],))
            if not (k and k["agent"] in agents() and kpi_parent(k["agent"]) == agent):
                DB.execute("UPDATE events SET read_at=? WHERE id=?", (t0, e["id"]))
            elif not personal:
                DB.execute("UPDATE events SET task=? WHERE id=?", (task_id, e["id"]))
            continue
        r = read_row("SELECT * FROM responsibilities WHERE id=?", (x["duty"],))
        if not r or r["agent"] != agent or r["state"] == "retired":
            DB.execute("UPDATE events SET read_at=? WHERE id=?", (t0, e["id"]))       # nothing to tell any more
            continue
        if apart:
            continue                # a person's session: it waits for the next session that is no person's
        text = new_duty_text(r, x.get("by") or manager_name(),
                             {"agent": x["from"]} if x.get("from") else None) + DUTY_NOTICE_HOLDER
        DB.execute("UPDATE events SET task=?, text=? WHERE id=?", (task_id, text, e["id"]))


# A "say" that wakes nobody. Every signal is one more turn of a standing session over its whole context, so a message
# that asks nothing of its reader at once must not cost one. A quiet message ("quiet" in its extra) is left out of the
# delivery to the helper, so nothing is typed for it, and it comes with its reader's next read: a release, the
# manager's own allowance, a usage limit that has reset. LATER_SAY is for the hub's own reminders of something to
# decide that will keep for a while (its lists of goals, duties, reports and circles, a goal's budget warning, another
# agent's usage limit): it comes with the next read too, and wakes its reader itself only when nothing else has for
# LATER_WAIT. What needs the manager now still wakes it: the owner's words, results, questions, permission prompts.
QUIET_SAY = {"quiet": True}
LATER_WAIT = 3600               # seconds
LATER_SAY = {"quiet": True, "wake_after": LATER_WAIT}


def quiet_waits(created, extra, t0):
    """Whether the delivery to the helper still leaves this "say" out: a quiet one, unless it carries a wake_after
    and has waited that long unread."""
    if not extra.get("quiet"):
        return False
    wait = extra.get("wake_after")
    return not isinstance(wait, (int, float)) or t0 - created < wait


def sweep_news(key, items):
    """Whether a sweep's set of items has one that it did not have the last time, and keep the new set under `key`.
    A set that only shrank is the manager's own work getting done: each sweep used to say the rest of it again when
    the set changed at all, so every decision woke the manager to read the list it was working through. An item
    that leaves and comes back is news again."""
    old = set(filter(None, (kv_get(key) or "").split(",")))
    kv_set(key, ",".join(items) or None)
    return bool(set(items) - old)


CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")      # typed into a terminal, these would act as keys


def tref(task_id):
    return f"T-{task_id}"


PARSE_QUOTE = 40       # characters of a value that is no id, which parse_task's and parse_id's refusals quote


def parse_task(value):
    m = re.search(r"\d+", str(value))
    if not m:
        raise ToolError(f"'{clip(str(value), PARSE_QUOTE)}' is not a task id. Use the form T-7.")
    return int(m.group(0))


def parse_id(value, what):
    m = re.search(r"\d+", str(value))
    if not m:
        raise ToolError(f"'{clip(str(value), PARSE_QUOTE)}' is not a {what} id.")
    return int(m.group(0))


class ToolError(Exception):
    pass


DESKTOP_READY = {}              # agent -> (its Linux server, when, ready): Handler.desktop_task, in memory only
DESKTOP_READY_KEEP = 5          # seconds that a look at a server's reading for the live view holds


class DesktopWaits(ToolError):
    """A task's live view has no frames now and may have them again (Handler.desktop_task): its Linux server's reading
    says that the agent's browser is not ready there."""


# ---------------------------------------------------------------- the hub's own faults (the lane "Bug reports")

# The owner, 14 November 2026: "Pictures first (Recommended)" and, to the pictures C0, E1, E2 and E3 of Report a
# problem and System status, "ok yes, make sure we include all relevant inforamtion that is SAFE to send". The
# plan is ~/dev/founderizer-plans/feedback-diagnostics-plan.md. diagnostics.py keeps a fault as its class, its
# files and lines in the code tree, numbers and times, and never as its words; the table faults keeps the counts.
FAULT_DAYS = 30         # a row of faults ends after this many days, or with the code that wrote it
FAULT_WARN_HOURS = 24   # System status says "The hub hit an error" while a fault of this code is this recent, and
                        # no error report can go (health_view, error_reports_go)
FAULT_EARLY_MOST = 2    # a fault asks for an early report only while fewer early reports than this went in a DAY...
FAULT_EARLY_GAP = 3600  # ...and none in this many seconds before (fault_flush)
CLOCK_WRONG = 3600      # a wall clock behind the last take or stamp by more than this many seconds was ahead by error
                        # and came back: the error reports' times move back to it (fault_pass_time); by less, it
                        # stepped back, and the passes go on after them


def print_fault():
    """The journal's traceback of the exception being handled, as before, and its class and its places for
    diagnostics.py, never its words. It raises nothing: the handler that calls it goes on as it did."""
    traceback.print_exc()
    diagnostics.record("hub")


def known_tool(name):
    """A refused call's name as diagnostics.py keeps it: a name of the hub's own tool list, else "other",
    because an agent writes the name of the tool that it calls."""
    try:
        return name if isinstance(name, str) and any(tool[1] == name for tool in TOOLS) else "other"
    except Exception:       # a refusal must stay a refusal: this name is only a count's
        return "other"


def fault_flush(t0):
    """Once a pass of the tick (under LOCK): write what diagnostics.py counted since the pass before, and end the rows
    of other code or older than FAULT_DAYS. A count that a refused write loses is one pass of counts, never a handler.

    While an error report can go (error_reports_go), a fault (kind "fault", as the warning hub_fault counts them; no
    stall and no refused call) that our side has not received asks for an early report (error_report_early), which
    carries it. The owner, 25 November 2026, of the card "The hub hit an error": "if telemetry is ON, we need to share
    it automatically and the user sholdn't even see anything!" (health_view shows no card then). A report holds a
    fault whose last time is after the report before it and after his yes (error_report_since), so our side has not
    received a fault whose row had no count after his yes before this write, and the next report holds its count
    when that count is after the report's `since`. So its first count after his yes asks once, and the same fault
    counted again (a thread that fails at each pass) asks for nothing more. No second record of what went is kept:
    the row's last time and the report's own `since` say it.

    Each count is stored with a last time after the take of the pass before and not after t0. t0 is the stamp of the
    report that this pass may send (error_report_sweep, error_report_before_restart), which the next report takes as
    its `since`, so each count goes in exactly one report. A count after t0 (made after the pass read t0 and before
    this take) is dated t0: with its own time, the next report held it again. A count whose thread read the clock
    before the take of the pass before and counted only after it is dated just after that take: with its own time, it
    was before the stamp of a report that went then, and went in no report; so is a count of a wall clock that stepped
    back behind that take. The callers take t0 from fault_pass_time: under LOCK, after each bound that a holder of
    LOCK wrote (the owner's yes, the stamp of a report), so a count after such a bound keeps a time after it, and
    after the take before, also when the wall clock stepped back. A report that left out what came after its stamp,
    in place of these dates, would hold no fault that a step of the tick raises at each pass, because that fault's row
    always ends after the pass began (the review of 27 November 2026). Only such counts get a time other than their
    own, and such a count moves as a whole, its first time with its last: a stall's row says how long it lasted
    (UI-API 1.284).

    A fault asks only while fewer than FAULT_EARLY_MOST early reports of any cause went in the last DAY, and none in
    the last FAULT_EARLY_GAP, both read from the early reports that went (error_report_earlies): so the faults' own
    asks take at most two of the errorreports.EARLY_MOST, and a burst of faults asks once. The report before each
    restart onto new code has its own rule (error_report_before_restart): it goes for a fault of the code that runs as
    one of the four, and past them only for a new kind of fault, at most RESTART_PAST_MOST times in a DAY. So on a
    fleet that releases often, the faults of each code can still use the four, and the early report of a failed
    restart, a release that does not start or timers that stop then waits until the oldest is a DAY old. A fault that
    comes while the faults' gate holds asks for nothing and goes in the next report that goes: an early report of
    another cause, the report before a restart, or the day's report. A restart onto new code before that report loses
    it when the report before the restart does not go (our side's hold, or the four went and its faults are of kinds
    that a report of the day held, or RESTART_PAST_MOST went past them), because fault_rows reads only the code that
    runs. An ask that waits (our side's hold, a failed try) goes when that ends, with the same limit at a restart.
    A read of the switch or of these records that the database refuses asks for nothing, and the counts are still
    stored; a write that the database refused asks for nothing, because it stored nothing that a report could
    carry."""
    taken = diagnostics.pending()
    before, _error_report["flushed"] = _error_report["flushed"], t0     # the take before, and this one: also when empty
    if not taken:
        return
    code = diagnostics.code_id()
    yes = since = None          # read before the transaction: kv_get commits at once
    try:
        earlies = error_report_earlies() if error_reports_go() else None
        if earlies is not None and len(earlies) < FAULT_EARLY_MOST and \
                all(t0 - t >= FAULT_EARLY_GAP for t in earlies):
            on_at = kv_time("error_reports_on_at")
            yes = min(on_at, t0) if on_at else 0
            since = error_report_since(kv_time("error_reports_sent"), t0)
    except sqlite3.Error:       # no ask: the counts below are still stored
        yes = since = None
    new = 0
    # just after the take before; the t0 of fault_pass_time is always after it, and only a test's second pass at the
    # same time gives none
    after = math.nextafter(before, math.inf) if before is not None and before < t0 else None
    # Quiet: no app waits for this. System status reads health on its own clock, and a refusal that comes back every
    # pass must not wake every app and the phone's badge each time (the review of 14 November 2026).
    try:
        with area("quiet"), transaction():
            DB.execute("DELETE FROM faults WHERE code != ? OR last < ?", (code, t0 - FAULT_DAYS * 86400))
            for f in taken:
                last = min(f["last"], t0) if after is None else max(min(f["last"], t0), after)     # (above)
                f["first"], f["last"] = min(f["first"] + (last - f["last"]), last), last      # moved as a whole
                sig = diagnostics.signature(f["kind"], f["program"], f["name"], f["frames"])
                if yes is not None and f["kind"] == "fault" and f["last"] > since:
                    old = DB.execute("SELECT last FROM faults WHERE sig=?", (sig,)).fetchone()     # its primary key
                    if old is None or old["last"] <= yes:
                        new += 1
                DB.execute(
                    "INSERT INTO faults(sig,kind,program,name,frames,errno,http,count,first,last,code) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(sig) DO UPDATE SET count=count+excluded.count, "
                    "first=MIN(first,excluded.first), last=MAX(last,excluded.last), "
                    "errno=COALESCE(excluded.errno,errno), http=COALESCE(excluded.http,http)",
                    (sig, f["kind"], f["program"], f["name"], json.dumps(f["frames"], separators=(",", ":")),
                     f["errno"], f["http"], f["count"], f["first"], f["last"], code))
            if any(f["kind"] == "stall" for f in taken):      # a stall's places vary: its rows are kept the newest
                DB.execute("DELETE FROM faults WHERE kind='stall' AND sig NOT IN (SELECT sig FROM faults "
                           "WHERE kind='stall' ORDER BY last DESC LIMIT ?)", (diagnostics.STALL_ROWS,))
    except sqlite3.Error:       # a database that refuses the write: this pass's counts go, and no new fault comes
        return
    if new:
        error_report_early(f"{new} fault(s) of the hub that our side has not received")


def fault_pass_time():
    """Under LOCK: the t0 of a pass of fault_flush, which is also the stamp of the report of that pass (tick,
    error_report_before_restart) or the owner's yes (set_error_reports). Read under LOCK, it comes after each bound
    that a holder of LOCK wrote: the owner's yes, the stamp of a report. It comes after the take before too, so that
    the takes and the stamps only go forward, also when the wall clock steps back: a count of the step dates after the
    take before (fault_flush), and a stamp of the step after the stamp before. Then the day's report, and each wait
    that compares a stamp with this time, comes later by the size of the step.

    The take before is this process's (_error_report["flushed"]), else the newest time that the records keep: the
    last stamp and try (error_reports_sent, error_reports_tried), the owner's yes and the newest last time of a fault
    row. So a process that starts while the clock is still behind them goes on after them too: one that took the clock
    dated a count of that time before the stamp, and the next report left it out; and with reports off, a process that
    stopped during a wrong jump keeps no row of the jump ahead, which a later yes would have sent (the validator's
    R6-2, 27 November 2026). A wall clock behind them by more than CLOCK_WRONG was ahead by error and came back: then
    each time that the error reports wrote ahead moves back to now (error_reports_clock_back), and the passes go on
    from now. Without that, they went on from the wrong time, and each wait that compares a stamp with it waited until
    the real clock reached it: a year for a wrong jump of a year. A clock before the code that runs was made
    (code_time), or before the times that a report may carry (errorreports.EPOCH), is itself the wrong one (a clock
    reset to an old time): then nothing moves, and the passes go on after the stamps until the clock is set right. A
    move back to such a time dated the rows that no report held before the FAULT_DAYS that the hub reads and keeps, or
    before EPOCH, which a report leaves out, and once the clock was set right they went in no report. One such case
    stays: a clock reset behind, but after the time of the code, by more than FAULT_DAYS (code older than the reset)
    moves back, and the rows that no report held then go in no report."""
    t = now()
    try:
        try:
            newest = read_rows("SELECT MAX(last) AS t FROM faults")[0]["t"]
        except sqlite3.Error:   # a database that refused the table at the start (build_schema): none, as health_view
            newest = None
        before = max(_error_report["flushed"] or 0, kv_time("error_reports_tried") or 0,
                     kv_time("error_reports_sent") or 0, kv_time("error_reports_on_at") or 0,
                     newest if finite(newest) else 0) or None
        if before is not None and before - t > CLOCK_WRONG and t > errorreports.EPOCH[0] and t > code_time():
            error_reports_clock_back(t, before)
            before = t
        _error_report["flushed"] = before       # fault_flush's take before, also of a process before this one
    except Exception:           # the times that were ahead stay: the passes go on after them, as before
        print_fault()
        before = _error_report["flushed"]
    return t if before is None or t > before else math.nextafter(before, math.inf)


_code_time = {}


def read_code_time():
    """At the start of the process (main), outside LOCK, once: the time of the code that runs, kept for the process
    (code_time): the committer time of the release revision that the signed manifest at the checkout's HEAD names
    (version_at reads its version). The machine that made the release wrote it, never this hub's clock: git writes a
    release's files at the hub's own clock when it takes the release, and the commits of the configuration ref are
    this fleet's own (version_at), so a release taken during a wrong jump put a time from either ahead, and the clock
    that came back moved nothing (the validator's R6-7, 27 November 2026). The manifest itself holds no time
    (revision, version, notes, minimum, hold and the signature). The committer time is the clock of the machine that
    ran ship.py and pushed the release: a move back waits for this time only when that clock was ahead as well, two
    wrong clocks at once, and then until the real clock reaches it. math.inf when it cannot be read, kept too: then
    nothing moves back. Read at the start, as diagnostics.code_id is, it is the time of the code that this process
    runs, also after a restart onto new code that began or failed has put HEAD at the new release; and no pass of the
    tick runs git under LOCK for it, which a slow disk could hold up to a minute at each pass."""
    at = math.inf
    code, out, _ = git_kit("cat-file", "blob", f"HEAD:{errorreports.MANIFEST}")
    try:
        said = json.loads(out) if code == 0 else None
    except ValueError:
        said = None
    revision = said.get("revision") if isinstance(said, dict) else None
    if isinstance(revision, str) and errorreports.COMMIT.fullmatch(revision):
        code, out, _ = git_kit("log", "-1", "--format=%ct", revision)
        try:
            read = float(out) if code == 0 else None
        except ValueError:
            read = None
        if finite(read):
            at = read
    _code_time["at"] = at
    return at


def code_time():
    """The time of the code that runs, as main read it at the start (read_code_time): a clock before it is wrong
    (fault_pass_time). math.inf before that read: then nothing moves back."""
    return _code_time.get("at", math.inf)


def error_reports_clock_back(t, ahead):
    """Under LOCK (fault_pass_time): the wall clock was ahead by error, up to `ahead`, and came back to `t`. Each time
    that the error reports wrote after `t` moves back to it, in the order that a report's window needs. A fault row
    that a report held, or that came before the owner's yes (its last time not after the stamp of the last report or
    his yes), gets `t`, which the next report leaves out, because its `since` is now `t`; one that no report held gets
    the moment after `t`, which the next report holds. A row of the wrong time alone moves as a whole (fault_flush);
    one that began before it keeps its first time, so that a stall keeps the length that it had. The stamp, the try,
    the early ask and the yes get `t`; the times of the early reports and of what our side took get `t`, so they count
    a DAY from now; a hold keeps what was left of it at `ahead`. With no move, the next report took the stamp for one
    ahead of the clock and held again all that came since the yes, and each row of the wrong time went in every report
    until the clock reached it. All of it is one transaction, so a hub that stops in it moves all or nothing, and the
    next pass moves what is still ahead. The health block's own records keep their times (UI-API 1.340)."""
    times = {key: kv_time(key) for key in ("error_reports_sent", "error_reports_tried", "error_reports_early_at",
                                           "error_reports_on_at", "error_reports_hold", "error_reports_health_hold",
                                           "error_reports_funnel_hold")}
    earlies, took = kv_json("error_reports_earlies", list), kv_json("error_reports_took", list)
    held, later = max(times["error_reports_sent"] or 0, times["error_reports_on_at"] or 0), math.nextafter(t, math.inf)
    with area("quiet"), transaction():
        for key, value in times.items():
            if value is not None and value > t:
                kv_set_rows(key, repr(t) if not key.endswith("_hold") else
                            repr(t + value - ahead) if value > ahead else None)
        if earlies:
            kv_set_rows("error_reports_earlies", json.dumps([min(e, t) if finite(e) else e for e in earlies]))
        if took:
            kv_set_rows("error_reports_took", json.dumps([dict(r, at=min(r["at"], t)) if isinstance(r, dict) and
                                                          finite(r.get("at")) else r for r in took]))
        for new, low, high in ((t, t, held), (later, max(t, held), None)):
            DB.execute("UPDATE faults SET first=CASE WHEN first>? THEN MIN(first-(last-?),?) ELSE first END, last=? "
                       "WHERE last>?" + ("" if high is None else " AND last<=?"),
                       (t, new, new, new, low) + (() if high is None else (high,)))
    log("hub", f"the clock was {round(ahead - t)} s ahead and came back: the error reports go on from now")


def thread_fault(args, default=threading.excepthook):
    """threading.excepthook of the hub (main): a thread that ends on an error is counted as a fault, then the default
    prints it as before. A thread that ends with SystemExit is no fault."""
    if args.exc_type is not SystemExit:
        diagnostics.record("hub", info=(args.exc_type, args.exc_value, args.exc_traceback))
    default(args)


def fault_rows():
    """The stored faults and refused calls of the code that runs now, of the last FAULT_DAYS: a row that no write has
    ended yet is as gone as one that a write ended."""
    return q("SELECT * FROM faults WHERE code=? AND last>=?", (diagnostics.code_id(), now() - FAULT_DAYS * 86400))


# ---- the lane "Error reports": the day's report of those faults, while the owner has turned it on
#
# The owner, 16 November 2026, to the picture of Settings › General with a section "Error reports" and one switch, "Send
# to Founderizer's developers", off until he turns it on: "Yes, as drawn" (feedback-diagnostics-plan.md, Phase 3). The
# switch is now Settings › Help › Help improve Founderizer, and the first page of the setup turns it on too (Send
# anonymous usage data). What goes is errorreports.report: the faults and refused calls of diagnostics.view that came
# after the report before it and after the owner turned reports on, and the fleet's id, the release's version, the
# code's id, the system and two counts. Only the owner turns it on: the route is an owner route of the app, and no tool
# of the owner's MCP server (owner_mcp.NOT_TOOLS) and no fleet tool reaches it.
#
# Since W15 of the reliability plan (21 November 2026, inside the owner's yes to "codes, versions and counts"), the
# report carries the fleet's health too (error_report_health): the newest release and how this hub stays behind it,
# the server watch's checks, and the size of the hub's own server. And it goes sooner than a day when something breaks
# (error_report_early), and before the hub restarts onto new code when it holds a fault of the code that runs now
# (error_report_before_restart).
# the one send that may run at a time; the last error_report_look; after a restart onto new code that did not
# start, the code that this process still runs: {"revision", "version", "at"} (error_report_runs_old); and, once a
# restart onto new code began, the version of the code that this process runs until it ends (error_report_restarting);
# and the t0 of the last take of fault_flush
_error_report = {"thread": None, "looked": None, "runs": None, "code": None, "flushed": None}
RESTART_REPORT_WAIT = 10        # seconds that the restart onto new code waits for the report before it
# Past the day's errorreports.EARLY_MOST early reports, the reports before a restart onto new code that may still go in
# a DAY, each only for a new kind of fault (error_report_before_restart). As many as the early reports: with them, at
# most eight reports of a hub's faults in a day besides the day's report, far below the 20 an hour that our side takes
# from one fleet. Most faults come back in each code, so a new kind after the first codes of a day is rare: four leave
# room for a bad day of releases, and a hub whose new code faults in a new place at each release still sends at most
# four.
RESTART_PAST_MOST = 4
TOOK_MOST = 16                  # reports kept in error_reports_took: a DAY holds about ten (error_report_took)


def error_reports_on():
    """Off unless the owner turned it on: nothing is stored until then, and "0" is off too."""
    return kv_get("error_reports") == "1"


def error_reports_go():
    """Whether an error report can go: the owner turned reports on, and the fleet's release channel is our site
    (errorreports.endpoint). On a channel that is not ours no report ever goes, so the hub's faults are as with
    reports off: System status shows their card (health_view), and none asks for an early report (fault_flush)."""
    if not error_reports_on():
        return False
    try:
        errorreports.endpoint(release_channel())
    except errorreports.ReportError:
        return False
    return True


def set_error_reports(on):
    """The owner's switch, under LOCK. Turning it on keeps the moment (error_reports_on_at): a report holds only what
    came after it, as the Mac drops a crash that came while it was off. The moment is a pass of its own, which stores
    what was counted before it (fault_pass_time, fault_flush): so each count before it is dated before it, and each
    one after it after it, also while the wall clock is behind the takes, when each count is dated just after the take
    before; a yes at the wall clock's time came before both. The counts and records of the health block start at
    that moment too (error_reports_counts_start)."""
    if on and not error_reports_on():
        t = fault_pass_time()
        try:
            fault_flush(t)
        except Exception:       # as a step of the tick: the switch turns on all the same
            print_fault()
        kv_set("error_reports_on_at", repr(t))
        error_reports_counts_start()
    kv_set("error_reports", "1" if on else "0")
    log("owner", f"error reports are {'on' if on else 'off'}")
    return {"send": bool(on)}


def kv_time(key):
    """A time that the hub keeps in kv, or None."""
    try:
        return float(kv_get(key) or 0) or None
    except ValueError:
        return None


def kv_count(key):
    """A whole count that the hub keeps in kv, or 0."""
    try:
        return max(int(kv_get(key) or 0), 0)
    except ValueError:
        return 0


def kv_json(key, kind):
    """A value that the hub keeps in kv as JSON, when it is of `kind` (dict or list), else None."""
    try:
        value = json.loads(kv_get(key) or "null")
    except ValueError:
        return None
    return value if isinstance(value, kind) else None


def version_at(revision):
    """The version of the release at `revision` of the configuration ref, from its signed manifest there
    (lifecycle.RELEASE_FILE), else "unknown". Never a commit of the configuration ref: that one is this fleet's own,
    and it changes with each delivery (the review of 16 November 2026)."""
    code, out, _ = git_kit("cat-file", "blob", f"{revision}:{errorreports.MANIFEST}")
    return errorreports.version_of(out) if code == 0 else "unknown"


def running_version():
    """The version of the release that this checkout runs: the one at its HEAD (version_at)."""
    return version_at("HEAD")


def error_report_body(since, version=None, taken=None, restarting=False):
    """The day's report (errorreports.report), from the faults of the code that runs now whose last time is after
    `since`, with the fleet's health where it can go (error_report_health). `version`: the release of the code that
    runs now, where it is not the one at HEAD (the report before a restart onto new code); with none, after a restart
    that did not start the one that this process still runs (error_report_runs_old), and once a restart onto new code
    began the one of the code that runs until it ends (error_report_restarting); `taken`: a dict that gets what the
    block counts, for error_report_send; `restarting`: in the report before a restart onto new code, the version of
    the release that it goes to (error_health_release). A fault of the health block is a fault of the hub, and the
    report goes without the block. Under LOCK."""
    try:
        rows = fault_rows()
    except sqlite3.Error:       # a database that refused the table at the start: the facts go alone
        rows = []
    # After `since` as the times are stored, the comparison of fault_flush, and not in errorreports.report: view rounds
    # each time to the millisecond, and a rounded time against the whole stamp of the report before held a fault of
    # that report's own last moment again about one time in two (a rounding up), and left out one of the half
    # millisecond after it (a rounding down): the flaky test of 27 November 2026.
    rows = [r for r in rows if isinstance(r["last"], (int, float)) and r["last"] > (since or 0)]
    view = diagnostics.view(rows, tools={tool[1] for tool in TOOLS})
    version = version or (_error_report["runs"]["version"] if _error_report["runs"] else
                          _error_report.get("code") or running_version())
    try:
        health = error_report_health(now(), version, taken, restarting)
    except Exception:
        print_fault()
        health = None
    try:
        funnel = error_report_funnel(now(), taken)
    except Exception:           # a fault of the funnel is a fault of the hub, and the report goes without it
        print_fault()
        funnel = None
    return errorreports.report(fleet_id(), version, errorreports.system_words(), diagnostics.code_id(),
                               len(TEAM.get("agents") or {}), len(server_names()), view, 0, health=health,
                               funnel=funnel)       # 0: the rows are already those after `since`


# ---- the funnel in the report (the SMB audit's Q8, the owner's "Go ahead" of 25 November 2026: "Five funnel counts
# under the existing usage switch: first page, servers built, first message, first finished job, second person")
#
# The hub's four steps, each the UTC day of its first time, read from the records that the hub keeps anyway, so the
# days of steps from before the owner's yes go once after it, and nothing new is kept while reports are off. The Mac's
# report carries the first page. Design: ~/dev/founderizer-plans/smb-x100-audit-2026-11-25/q8-funnel-design.md.

# The first time of three steps, from the hub's own records, each by an index (ui_request_owner_message,
# task_delivered), at or after 00:00 UTC of our side's first day (errorreports.FUNNEL_FIRST_TIME): one record of a
# wrong clock from before it keeps no step out for good (the validator's N1). The owner's first message is one of his
# own words (OWNER_FORCE_HANDS: an app's screen, an enrolled device, a chat app), with no Needs-you item: never a
# connected app's (ChatGPT that tells the manager something), an AI session's or a program's (the validator of 26
# November 2026, M2). A row of before the hand was kept (21 November 2026) is his by the marks that request_hand reads
# for those hands (a chat app's origin, the labels of his devices' apps).
FIRST_STEPS = {"message": "SELECT MIN(created) AS t FROM ui_requests WHERE kind='message' AND need_id IS NULL AND "
                          f"created >= {errorreports.FUNNEL_FIRST_TIME} AND "
                          f"(hand IN ({', '.join(repr(hand) for hand in OWNER_FORCE_HANDS)}) OR (hand IS NULL AND "
                          "(origin != '' OR "
                          + " OR ".join(f"client GLOB '{label}*'" for label in OWNER_DEVICE_LABELS) + ")))",
               "job": "SELECT MIN(delivered) AS t FROM tasks WHERE state='completed' AND delivered IS NOT NULL AND "
                      f"delivered >= {errorreports.FUNNEL_FIRST_TIME}",
               "person": f"SELECT MIN(added) AS t FROM people WHERE added >= {errorreports.FUNNEL_FIRST_TIME}"}


def error_report_funnel(t0, taken=None):
    """Inside LOCK: the report's `funnel` block (errorreports.funnel), or None: while errorreports.FUNNEL is False
    (True since 28 November 2026, when our side took it), for a DAY after our side refused a report with it
    (error_report_send), and when no step goes. A step that a report that our side took carried (error_reports_funnel)
    goes no more, and its record is not read again. `built` is the owner's Mac's claim of this hub (hub_claimed), which
    ends the setup's build. `taken`, when given, gets the steps of the block ("funnel"), which error_report_send keeps
    once our side took them."""
    if not errorreports.FUNNEL:
        return None
    hold = kv_time("error_reports_funnel_hold")
    if hold and t0 < hold <= t0 + errorreports.DAY:     # a hold from a clock that was ahead counts as none
        return None
    went = kv_json("error_reports_funnel", dict) or {}
    firsts = {step: q1(sql)["t"] for step, sql in FIRST_STEPS.items() if step not in went}
    if "built" not in went:
        firsts["built"] = hub_claimed(t0)
    block = errorreports.funnel(firsts, went, t0)
    if block is not None and taken is not None:
        taken["funnel"] = dict(block)
    return block


def error_reports_funnel_went(steps):
    """Inside LOCK, when our side took a report with the funnel: its steps go no more (error_report_funnel)."""
    went = kv_json("error_reports_funnel", dict) or {}
    went.update({step: day for step, day in steps.items() if step not in went})
    kv_set("error_reports_funnel", json.dumps(went, sort_keys=True))


def error_report_since(sent, t0):
    """Since when a report holds faults: the report before it, and never before the owner's yes. A time ahead of t0
    (a clock that was ahead) is none for the report before, and now for the yes: so nothing from before his yes goes,
    and nothing is lost."""
    on_at = kv_time("error_reports_on_at")
    return max(sent if sent and sent <= t0 else 0, min(on_at, t0) if on_at else 0)


def error_report_sweep(t0):
    """Once a pass of the tick (under LOCK): when error reports are on and the day's report is due, or an early one
    (errorreports.due), start its send in a thread of its own, because a call over the network must not hold the
    tick. The try is written before anything else, so a step below that raises, or a hub that stops during the send,
    tries again after errorreports.RETRY and not at each pass. A channel that is not ours holds the reports a DAY.
    First the look that keeps what the health block needs over time, and that asks for the early reports
    (error_report_look). The send gets the early ask that it answers, read after its body is made
    (error_report_send)."""
    error_report_look(t0)
    sent = kv_time("error_reports_sent")
    when = errorreports.due(error_reports_on(), sent, kv_time("error_reports_tried"), kv_time("error_reports_hold"),
                            t0, kv_time("error_reports_early_at"), error_report_earlies())
    if not when:
        return
    if _error_report["thread"] is not None and _error_report["thread"].is_alive():
        return
    stamp = repr(float(t0))
    kv_set("error_reports_tried", stamp)
    try:
        url = errorreports.endpoint(release_channel())
    except errorreports.ReportError as e:
        kv_set("error_reports_hold", repr(t0 + e.retry_after))
        log("hub", f"the error report did not go: {e}")
        return
    taken = {}
    body = error_report_body(error_report_since(sent, t0), taken=taken)
    if body is None:            # a fact out of shape (the fleet's id): nothing goes, and it is tried again later
        log("hub", "the error report did not go: a fact of this fleet is out of shape")
        return
    thread = threading.Thread(target=error_report_send, args=(url, body, stamp), name="error-report", daemon=True,
                              kwargs={"early": when == "early", "asked": kv_get("error_reports_early_at"),
                                      "taken": taken})
    _error_report["thread"] = thread
    thread.start()


def error_report_send(url, body, stamp, early=False, timeout=None, asked=None, taken=None, past=False):
    """The send of one report, outside LOCK. The switch is read again just before it, so a report that the owner
    turned off meanwhile does not go. Our side's hold is kept (a 429's Retry-After, a DAY for any other 4xx, an hour
    for a 5xx or a 3xx: errorreports.send); a report that went marks its day, and an early one (`early`) counts as
    one of the day's errorreports.EARLY_MOST.
    `asked`: the early ask that this report answers (error_reports_early_at when its body was made), which a report
    that went ends while the key still holds it: an event that came during the send wrote a new value
    (error_report_early), which waits for the next report. Each report that went is kept with the kinds of its faults
    (error_report_took); `past`, a report before a restart past the day's early reports, counts in its own cap and
    not as one of them (error_report_before_restart).

    The contract's "The health of a fleet": after a 400 to a report with the health block, for any reason (a site
    that does not take the block yet, or a word that it does not take yet), the same report goes again at once
    without the block, while the switch is still on, and the block waits a DAY from the report's stamp
    (error_reports_health_hold). When our side took a report with the block, the block's counts start again from what
    it carried (`taken`, error_reports_counted); a report that went without it resets none of them, and neither does
    one whose body was made before a new yes of the owner during the send (an off and an on: `taken`'s `on_at` is not
    error_reports_on_at), whose counts error_reports_counts_start began again at that yes.

    The funnel (error_report_funnel) is the newest block, so a 400 to a report with it takes it out first, in the same
    way: the report goes again at once without it, the funnel waits a DAY from the stamp (error_reports_funnel_hold),
    and its steps wait. When our side took a report with it, its steps go no more (error_reports_funnel_went)."""
    with LOCK:
        if not error_reports_on():
            return
    while True:
        try:
            errorreports.send(url, body, timeout=timeout)
            break
        except errorreports.ReportError as e:
            if e.status == 400 and "funnel" in body:
                body = {key: value for key, value in body.items() if key != "funnel"}
                with LOCK:
                    kv_set("error_reports_funnel_hold", repr(float(stamp) + errorreports.DAY))
                    log("hub", f"{e} to the error report with the funnel: it goes again now without the funnel, "
                               f"and the funnel goes again in a day")
                    if not error_reports_on():      # the owner turned reports off during the first send
                        return
                continue
            if e.status == 400 and "health" in body:
                body = {key: value for key, value in body.items() if key != "health"}
                with LOCK:
                    kv_set("error_reports_health_hold", repr(float(stamp) + errorreports.DAY))
                    log("hub", f"{e} to the error report with the fleet's health: it goes again now without the "
                               f"health, and the health goes again in a day")
                    if not error_reports_on():      # the owner turned reports off during the first send
                        return
                continue
            with LOCK:
                if e.retry_after:
                    kv_set("error_reports_hold", repr(now() + e.retry_after))
                log("hub", f"the error report did not go: {e}")
            return
        except Exception:
            print_fault()
            return
    with LOCK:
        kv_set("error_reports_sent", stamp)
        if "health" in body and taken and taken.get("on_at") == kv_get("error_reports_on_at"):
            error_reports_counted(taken)
        if "funnel" in body and taken and taken.get("funnel"):
            error_reports_funnel_went(taken["funnel"])
        if early and not past:
            error_report_earlies(add=float(stamp))
        error_report_took(add={"at": float(stamp), "kinds": errorreports.kinds(body), "past": bool(past)})
        if asked is not None and kv_get("error_reports_early_at") == asked:
            kv_set("error_reports_early_at", None)      # this report holds what the early one was asked for
        which = ("the error report before a restart, past the day's early ones" if past else
                 "an early error report" if early else "the day's error report")
        log("hub", f"sent {which}: {len(body['faults'])} errors, {len(body['refusals'])} refused calls"
                   + (", and the fleet's health" if "health" in body else "")
                   + (f", and {len(body['funnel'])} first steps" if "funnel" in body else ""))


# ---- W15: the fleet's health in the report (the reliability plan of 21 November 2026, 3.3; the website's
# docs/CONTRACTS.md, "The health of a fleet")
#
# Every value of the block is a word of a copy of our side's lists (errorreports.STATES, STEPS, CAUSES, CHECKS), a
# version, a whole number or a time, never a word that a machine or a program made: no host, link name, address, path,
# provider's name or git line. So the block takes from each source only a word of its fixed list, which the copy
# checks again (errorreports.health), and the counts and times that the hub keeps itself.

def error_reports_counts_start():
    """Inside LOCK, when the owner turns error reports on: the counts and records of the health block start now, so
    that a report holds only what came after his yes, as its faults do."""
    reading = errorreports.machine_reading()
    kv_set("error_reports_oom", json.dumps({"boot": reading["boot"], "kills": reading["kills"]}) if reading else None)
    for key in ("error_reports_starts", "error_reports_release", "error_reports_watch", "error_reports_warnings",
                "error_reports_early_at", "error_reports_hub_stalled"):
        kv_set(key, None)


def error_report_early(why):
    """Inside LOCK: an early report goes at the next pass of the tick (errorreports.due), while error reports are on:
    the plan's 3.3, when something breaks. An ask that waits is not asked again, and the next report that goes, early
    or not, ends it; but while a send runs, an ask gets a new value, so that the send, which ends only the ask that it
    answers (error_report_send), leaves this one for the next report. In the DAY after our side refused the health
    block (error_reports_health_hold), an early report carries the faults of the code and no block. `why` is for the
    hub's log only."""
    sending = _error_report["thread"] is not None and _error_report["thread"].is_alive()
    if not error_reports_on() or (kv_time("error_reports_early_at") and not sending):
        return
    kv_set("error_reports_early_at", repr(now()))
    log("hub", f"an error report goes early: {why}")


def error_report_earlies(add=None):
    """Inside LOCK: the times of the early reports that went in the last DAY (errorreports.due), and with `add` one
    more, which is kept. A time ahead of the clock by a DAY or less stays counted: a clock that went back gives no
    more early reports."""
    t0 = now()
    kept = [t for t in kv_json("error_reports_earlies", list) or []
            if finite(t) and t0 - t < errorreports.DAY and t - t0 <= errorreports.DAY]
    if add is not None:
        kept.append(add)
        kv_set("error_reports_earlies", json.dumps(kept))
    return kept


def error_report_took(add=None):
    """Inside LOCK: the reports that our side took in the last DAY, each {"at": its stamp, "kinds": the kinds of its
    faults (errorreports.kinds), "past": whether it was a report before a restart past the day's early reports}, and
    with `add` one more, which is kept. The report records nothing else of what it sent, so this is its own small
    record: an entry older than a DAY (or more than a DAY ahead of the clock) drops at each read, and it keeps the
    newest TOOK_MOST, each with at most errorreports.MOST kinds. It says which kinds of fault went that day, and how
    many reports went past the four (error_report_before_restart)."""
    t0 = now()
    kept = [r for r in kv_json("error_reports_took", list) or []
            if isinstance(r, dict) and finite(r.get("at")) and t0 - r["at"] < errorreports.DAY
            and r["at"] - t0 <= errorreports.DAY and isinstance(r.get("kinds"), list)]
    if add is not None:
        kept = (kept + [add])[-TOOK_MOST:]
        kv_set("error_reports_took", json.dumps(kept))
    return kept


def error_report_look(t0, force=False):
    """Inside LOCK, at most once a WATCH_EVERY while error reports are on, and before each report (`force`): what the
    health block keeps over time, because the release rows, the server watch and the hub's own warnings keep only
    what holds now, and the early reports that come of it (error_look_release, error_look_watch, error_look_warnings).
    Nothing on a machine with no /proc
    (errorreports.machine_reading: a hub on a Mac): its reports hold no block, so the block's records serve nothing,
    and an early report for a check or a release would carry nothing of it and only use one of the day's four. The
    early reports of a start and of a failed restart onto new code still go there: what they are for is in the report
    without the block, its `version` (the code that runs) and the faults of the code before the stop.

    The looks go on in the DAY after our side refused the block (error_reports_health_hold): they are the only
    writers of the records that give the block its `since` and `tries`, and the release rows, the server watch and the
    warnings keep only what holds now, so a day with no look would count all the runs of that day as one try, and give
    a release or a warning of that day a `since` up to a day late, at every fleet at once. A known limit of that rule
    (W15 accepted it): an early report that a look asks in that day goes with no block, says nothing of what asked
    for it, and uses one of the day's four.

    A known limit, of its cost: error_look_warnings reads health_view once a minute under LOCK, inside the pass, as one
    owner read of GET /ui/health does. Most of it is reads of the records (about 7 to 11 ms on a test hub of 41 agents
    on 12 servers, 22 November 2026), but it also starts git processes that keep nothing: one `git cat-file` for each
    server where a release did not start (release_named, in refused_starts), one `git diff` for each agent in setup
    whose check was made at other code (check_holds), and vault_source again after a read that failed. Where git is
    slow, a few of them make the pass longer, and a pass longer than TICK_WARN raises the `timers` warning that this
    same look reads (an early report, inside the four of a day). Two fixes are open: a mode of health_view for the
    kinds alone, which builds no words (refused_starts without release_named, machine_rows without verify_view); or a
    measure first. A test hub can measure it, with a configuration checkout that is a real git repository and rows of
    refused starts and of agents in setup; the git time of each process is this machine's, not a small server's."""
    if not error_reports_on():
        return
    looked = _error_report["looked"]
    if not force and looked is not None and 0 <= t0 - looked < WATCH_EVERY:
        return
    _error_report["looked"] = t0
    if errorreports.machine_reading() is None:
        return
    error_look_release(t0)
    error_look_watch(t0)
    error_look_warnings(t0)


def error_newest(rows):
    """The newest release of `rows` (of the table releases), by the numbers of its version (errorreports.version_key),
    else None: the ids of two tracks do not order their releases."""
    known = [r for r in rows if errorreports.version_key(r["version"]) is not None]
    return max(known, key=lambda r: (errorreports.version_key(r["version"]), r["id"])) if known else None


def error_release_runs(row, cap=None):
    """True for a release that this hub runs: done, passed (a later one holds it, pass_held_releases), or kept at the
    step `already` (releases.Update: this fleet runs it already). `cap`: the version key of the code that this process
    still runs after a restart onto new code that did not start (error_report_runs_old): a release above it is done in
    its row and does not run."""
    runs = row["state"] in (releases.DONE, PASSED) or row["state"] == releases.KEPT and row["step"] == "already"
    key = errorreports.version_key(row["version"])
    return runs and (cap is None or key is not None and key <= cap)


def error_floor(rows, floors=(), cap=None):
    """The version key of the newest release that this hub runs: of `floors` (the release of the code that runs) and
    of the rows that it runs (error_release_runs), else None."""
    keys = [k for k in floors if k] + [errorreports.version_key(r["version"]) for r in rows
                                         if error_release_runs(r, cap)]
    return max((k for k in keys if k), default=None)


def error_behind(rows, floors=(), cap=None):
    """The rows of `rows` that this hub knows of and does not run (error_release_runs): those newer, by the numbers of
    their versions, than the newest release that it runs (error_floor).

    A known limit: the rows do not say their track, so a fleet that turns the early track off keeps the early
    releases that it did not take as releases that it does not run, in `newest`, `behind` and `since`, until it runs a
    release with a higher version (UI-API.md 1.204)."""
    floor = error_floor(rows, floors, cap)
    return [r for r in rows if not error_release_runs(r, cap) and errorreports.version_key(r["version"]) is not None
            and (floor is None or errorreports.version_key(r["version"]) > floor)]


def error_runs_cap():
    """(the version key of the code that this process still runs, when a restart onto new code did not start, and
    the time of that restart when its command failed, else None), else (None, None) (error_report_runs_old)."""
    runs = _error_report["runs"]
    return (errorreports.version_key(runs["version"]), runs["at"]) if runs else (None, None)


def error_behind_facts(behind, revs, t0, failed=None):
    """(since, tries, cause) of the time that this hub is behind (the contract's `since`, `tries` and `cause`), from
    the rows of the releases that it does not run (error_behind) and the look's record of each (`revs`,
    error_look_release): `since`, when the hub first learned of one of them, so that a new release does not start the
    time again; `tries`, their runs that did not end done, which all came after that; `cause`, the cause of the last
    of those runs (None: none). (None, 0, None) when the hub runs the newest release that it knows of. A release that
    the look has no record of (more than its rows back) counts from its own first time in the row. `failed`: the time
    of a restart onto new code that did not start (error_runs_cap): it is one more try of a release that ended done in
    its row and does not run, with the cause "other"."""
    if not behind:
        return None, 0, None
    marks = []
    for row in behind:
        mark = revs.get(row["revision"])
        if not isinstance(mark, dict) or not finite(mark.get("learned")):
            mark = {"learned": min(t for t in (row["started"], row["finished"], t0) if finite(t)), "tries": 0}
        marks.append(mark)
    last = max((m for m in marks if finite(m.get("last"))), key=lambda m: m["last"], default=None)
    tries, cause = sum(int(m.get("tries") or 0) for m in marks), last.get("cause") if last else None
    if failed is not None and any(error_release_runs(row) for row in behind):
        tries += 1
        cause = "other" if last is None or failed >= last["last"] else cause
    return min(m["learned"] for m in marks), tries, cause


def error_look_release(t0):
    """Inside LOCK: what the health block needs over time of the releases that the channel named, in
    error_reports_release: for each release of the newest rows, `learned` (when a look first saw its row; for a row
    that was there at the first look, the first of its run's start, its end and that look, a time later than the true
    one, so that a wait reads shorter and never longer), `tries` (its runs that did not end done, each one counted
    once by its end, `last`) and `cause` (the cause of the last of them).

    The early reports of the plan's 3.3 come of it: a release's third run that did not end done, once for each
    release, and a time behind (error_behind_facts) of errorreports.BEHIND_WAIT with a run since then that did not end
    done, as our side counts `behind` (the contract's behind_hours), once for each time behind: `late` keeps the
    newest release that the hub runs (error_floor) at the ask, so that a new release that comes, or a `since` that
    moves because its release left the rows that the look reads, asks no second report. Neither comes for a run that
    the fleet holds on purpose (errorreports.NO_ALARM), which our side does not count either. That time behind ends
    when the hub runs a newer release than at the ask, or none is behind: then the report goes early once more, unless
    the time behind of that newer release asks one itself, because our side reads a hub's newest report, and would
    count a fleet that is in order again as behind until its next day's report.

    A release that the channel holds (its row `held`, record_manifest) has no record: no run of it can fail, so it
    starts no time behind, and its time starts at the first look that sees it no longer held. Else a hold of ours of 6
    hours would count each fleet as 6 hours behind at its first run of that release that did not end done."""
    rows = q("SELECT id, revision, version, state, step, cause, started, finished FROM releases ORDER BY id DESC "
             "LIMIT ?", (4 * RELEASE_WALK,))
    was = kv_json("error_reports_release", dict)
    first_look = was is None or not isinstance(was.get("revs"), dict)
    before, revs = ({} if first_look else was["revs"]), {}
    for row in rows:
        if errorreports.version_key(row["version"]) is None or row["state"] == "held":
            continue
        mark = before.get(row["revision"])
        mark = dict(mark) if isinstance(mark, dict) and finite(mark.get("learned")) else {
            "learned": min(t for t in (row["started"], row["finished"], t0) if finite(t)) if first_look else t0,
            "tries": 0, "last": None, "cause": None}
        ended = row["state"] in (releases.KEPT, releases.ROLLED_BACK, releases.FAILED) and \
            not error_release_runs(row) and finite(row["finished"])
        if ended and row["finished"] != mark.get("last"):
            mark.update(tries=int(mark.get("tries") or 0) + 1, last=row["finished"], cause=row["cause"])
            if mark["tries"] >= errorreports.THIRD_RUN and not mark.get("third") and \
                    row["cause"] not in errorreports.NO_ALARM:
                mark["third"] = True
                error_report_early(f"release {row['version']} ended a run that was not done for the third time")
        revs[row["revision"]] = mark
    cap, failed = error_runs_cap()
    runs = _error_report["runs"]
    floors = (errorreports.version_key(runs["version"] if runs else error_head_version(t0)),)
    behind, floor = error_behind(rows, floors, cap), error_floor(rows, floors, cap)
    since, tries, cause = error_behind_facts(behind, revs, t0, failed)
    floor = ".".join(str(n) for n in floor) if floor else "none"
    late = None if first_look else was.get("late")
    if floors[0] is None:
        # The version of the code that runs is not known in this look: the first read of a process that failed (git's
        # 30 seconds, no memory for a new process), which error_head_version has no earlier reading to keep, or a hub
        # before its first release. The floor would then be the rows' alone, "none" on a fleet with no row that it
        # runs, and the next good read would move it back: two early reports for no event. So this look says nothing
        # of a time behind, and keeps `late` as it was. error_head_version reads the version again UNKNOWN_KEPT
        # seconds after such a reading, also while HEAD stays, so after a read that failed the looks say nothing for
        # those minutes only. A hub with no release.json at all asks for no 6-hour report; its day's report still
        # carries `since`, `tries` and `behind`.
        pass
    elif since is not None and tries and cause not in errorreports.NO_ALARM and \
            t0 - since >= errorreports.BEHIND_WAIT:
        if late != floor:
            late = floor
            error_report_early("this fleet has stayed 6 hours behind its newest release after a run that was not "
                               "done")
    elif late is not None and (not behind or late != floor):
        late = None
        error_report_early("the time that this fleet stayed 6 hours behind its newest release has ended")
    kept = {"revs": revs, "late": late}
    if kept != was:
        kv_set("error_reports_release", json.dumps(kept, sort_keys=True))


UNKNOWN_KEPT = 600     # seconds that error_head_version keeps a reading of "unknown" with no version before it


def error_head_version(t0):
    """Inside LOCK, in the look at `t0`: running_version(), read again only when the checkout's HEAD moved (kit_revision
    keeps its reading 30 seconds and reads the checkout's files), so that the look once a minute starts no git process
    while HEAD stays.

    A reading of "unknown" after a version keeps that version: a read that failed (git's 30 seconds, no memory for a
    new process) would else move the floor of error_look_release to the rows' alone and back, and each move asks for
    an early report. A delivery moves HEAD and no release.json, and a release that changes the code restarts this
    process, so the version kept is the one of the code that runs, or one under it, which the rows of the releases
    that it ran raise. A reading of "unknown" with no version before it (the first read of a new process that failed)
    is read again UNKNOWN_KEPT seconds later, also while HEAD stays: kept by HEAD, it would turn off the 6-hour report
    of error_look_release until a delivery moved HEAD, which can be days on a quiet fleet. A hub before its first
    release has no release.json and reads "unknown" again at each move and every UNKNOWN_KEPT seconds."""
    head, kept = kit_revision(), _error_report.get("head")
    if head is not None and kept and kept[0] == head and \
            (kept[1] != "unknown" or 0 <= t0 - kept[2] < UNKNOWN_KEPT):
        return kept[1]
    version = running_version()
    if version == "unknown" and kept and kept[1] != "unknown":
        version = kept[1]
    _error_report["head"] = (head, version, t0)
    return version


def error_look_watch(t0):
    """Inside LOCK: since when each server fails each fact of the server watch (its kv server_watch keeps only what
    fails now), in error_reports_watch, as the health block's `since` needs it: the time of the look that first saw
    it, or None for one that failed at the first look (no time says since when). A fact that turns bad on the hub's
    own server asks for an early report (the plan's 3.3)."""
    watch, was = kv_json("server_watch", dict) or {}, kv_json("error_reports_watch", dict)
    hub_machine, marks, bad = (TEAM.get("hub") or {}).get("machine"), {}, []
    for server, said in watch.items():
        told = [k for k in (said.get("told") or []) if k in WATCH_WORDS] if isinstance(said, dict) else []
        before = (was or {}).get(server)
        before = before if isinstance(before, dict) else {}
        if told:
            marks[server] = {k: before[k] if k in before else None if was is None else t0 for k in told}
        if server == hub_machine and was is not None:
            bad += [k for k in told if k not in before]
    if bad:
        error_report_early(f"the hub's own server needs care ({', '.join(sorted(bad))})")
    if marks != was:            # also an empty record at the first look: the next look is not the first
        kv_set("error_reports_watch", json.dumps(marks, sort_keys=True))


# ---- F5 piece 3: the hub's own warnings in the report (the owner, 22 November 2026: "If user has the option ON to
# share telemetry data, it must be sent automatically, instead of waiting for the user to manually send it", and his
# "Yes" of that day to the privacy sentence that names them)
#
# The warnings of the owner's System status (health_view) whose way out is ours ("Tell us", Report a problem), and
# those of the fleet's own machinery, go in the report's checks as codes of errorreports.CHECKS: whether each stands
# now, on the hub's own server and on how many others, and since when. Only a warning's kind and the server that it is
# about are read, never its words: they hold the names of agents and servers, a program's lines (the database check, a
# schema step, the helper's own words of a failed start) and the owner's times. A server's name stays in the hub. The
# Report a problem window stays the one way to send words to us, and to get an answer.
WARNING_CODES = {
    "integrity": "records",                 # its records failed their check
    "schema": "schema",                     # its records refused a step of a release
    "timers_stalled": "timers",             # its timers stopped
    "machine_refused": "release_start",     # a release did not start on a server
    # a server's update failed or is behind (the owner's answer to card F5-3, 22 November 2026: "Send it, and add the
    # clause: a server's update failed or is behind")
    "machine_failed": "server_update",
    "machine_behind": "server_update",
    "manager_down": "manager_session",      # the manager's session does not run (both causes of manager_warning)
    "helper_offline": "helper",             # an agent's helper went silent
    "machine_stale": "helper",
    "vault_behind": "vault",                # a server's vault is out of date
}
# The kinds that never go: the owner's own work, plan or step (a copy of the fleet, an allowance, a manager on the
# hub's own user, a trust in a server's vault that ends soon or ended, because his Mac did not sign it again: its
# program is not out of date, and the privacy page names no such code; and the manager's other kinds: a sign-out, a
# question on its screen, a limit, its silence, a switch), and what goes already (hub_fault as faults, which ask for
# an early report themselves in fault_flush, and which health_view makes only while no report can go; disk_low as
# the check disk). test_error_reports holds every kind that health_view can make to be in WARNING_CODES or here, and no
# other kind, so that a new warning needs a decision.
WARNING_KEPT = ("backup_missing", "backup_old", "hub_fault", "vault_pin_ends", "vault_pin_ended", "manager_hub_user",
                "manager_silent", "manager_limited", "manager_screen", "manager_signed_out", "manager_switch_stalled",
                "manager_switching", "allowance_spent", "allowance_pace", "disk_low")
WARNING_HUB = ("records", "schema", "timers")       # the hub's own: `servers` is 0
# A code that turns bad asks for an early report. Not `helper`, `vault` and `server_update`: a Mac that sleeps silences
# its helper, a vault catches itself up within ten minutes, and a server's update has the owner's own button (Update
# <Agent>). `server_update` counts an update that failed (machine_failed), and a server whose revision differs from the
# hub's with no update under way (machine_behind): an update that waits for its turn, is asked or runs is no warning, so
# it is not counted. While a restart onto new code runs (error_report_restarting, until a restart that did not start:
# error_report_runs_old), machine_behind is not counted: the checkout's HEAD is at a release that no server was asked
# to take yet, and the report before the restart sent each server as behind until the fleet's next day report (seen
# on the health counts, 19 December 2026). Two known limits: a server whose update was asked and never taken is not
# counted, however long it waits; and a look in the seconds between a release's move of the checkout and the restart's
# first step marks each server once (it asks no early report, and the next look clears it). `timers` can ask: a pass whose step that restarts
# work raises keeps the warning up while the passes run, and the first pass after a pass that hung reads it before it
# ends.
WARNING_EARLY = ("records", "schema", "timers", "release_start", "manager_session")


def error_warnings_now():
    """Inside LOCK: {code: server keys} of the warnings of health_view that the report sends (WARNING_CODES) and that
    stand now: "" for the hub's own server, and for each code of WARNING_HUB; else the server's name, or "?" for a
    warning that names none. A server's name is only counted (error_health_checks)."""
    kinds, hub_machine, found = [], (TEAM.get("hub") or {}).get("machine"), {}
    restarting = _error_report["code"] is not None and _error_report["runs"] is None
    health_view(kinds)
    for kind, server in kinds:
        if restarting and kind == "machine_behind":     # behind a HEAD that no server was asked to take yet
            continue
        code = WARNING_CODES.get(kind)
        if code is not None:
            hub_own = code in WARNING_HUB or (server is not None and server == hub_machine)
            found.setdefault(code, set()).add("" if hub_own else str(server or "?"))
    # a central vault that never answered (CENTRAL_NEVER_MISSES): the code `vault` on the hub's own server, for our
    # side only; no row of the owner's System status says it, because the owner's app shows the stop on its own row
    if CENTRAL_NEVER["misses"] >= CENTRAL_NEVER_MISSES and kv_get(CENTRAL_SEEN) is None and owner_key() is not None:
        found.setdefault("vault", set()).add("")
    return found


def error_look_warnings(t0):
    """Inside LOCK: since when each code of WARNING_CODES stands on each server that it is about, in
    error_reports_warnings, as error_look_watch keeps the watch's facts: the time of the look that first saw it, or
    None for one that stood at the first look (no time says since when). A code of WARNING_EARLY that turns bad, after
    a look where it stood nowhere, asks for an early report (the plan's 3.3): one event, one report, and a code that
    stays bad, or turns bad on one more server, asks for none. A health_view that raises is a fault of the hub: the
    record goes, so the checks say that they cannot say (error_health_checks), and the next look is a first look."""
    try:
        standing = error_warnings_now()
    except Exception:
        print_fault()
        kv_set("error_reports_warnings", None)
        return
    was = kv_json("error_reports_warnings", dict)
    marks = {}
    for code, keys in standing.items():
        before = (was or {}).get(code)
        before = before if isinstance(before, dict) else {}
        marks[code] = {k: before[k] if k in before else None if was is None else t0 for k in keys}
    turned = sorted(code for code in marks if code in WARNING_EARLY and was is not None and not was.get(code))
    if turned:
        error_report_early(f"a warning of the hub stands ({', '.join(turned)})")
    if marks != was:            # also an empty record at the first look: the next look is not the first
        kv_set("error_reports_warnings", json.dumps(marks, sort_keys=True))


def error_reports_ooms(reading):
    """Inside LOCK: the processes that the kernel ended for lack of memory since the last report with the health block
    that our side took (error_reports_oom: the count of the machine's start that report held, and the id of that
    start), or since the machine started, when it started again since then (the kills of the start before are lost
    with it). With no count kept yet (a hub whose reports were on before W15), the count starts now."""
    base = kv_json("error_reports_oom", dict)
    if base is None:
        kv_set("error_reports_oom", json.dumps({"boot": reading["boot"], "kills": reading["kills"]}))
        return 0
    kills = base.get("kills")
    if base.get("boot") == reading["boot"] and isinstance(kills, int) and 0 <= kills <= reading["kills"]:
        return reading["kills"] - kills
    return reading["kills"]


def error_reports_counted(taken):
    """Inside LOCK, when our side took a report with the health block: its `ooms` and `starts` count from what that
    report held (`taken`: the machine's start and its count of kills, and the starts, as the report was made; the
    contract's "Since the last report"), so that no read of /proc after the send is needed, and the starts that came
    after the report was made stay counted. A report that our side took and whose answer the hub never got is counted
    again in the next one: the hub cannot know it."""
    kv_set("error_reports_oom", json.dumps({"boot": taken["boot"], "kills": taken["kills"]}))
    kv_set("error_reports_starts", max(kv_count("error_reports_starts") - taken["starts"], 0))


def error_hub_judged(t0):
    """The keys of WATCH_WORDS whose state the server watch can say for the hub's own server now (server_watch_sweep),
    on Linux, the one system with the block's /proc: its disk and memory, which the hub measures itself (server_load),
    while that measurement has its figures; its SSH and npm by the hub's own read (hub_hardening_troubles), while that
    read counts and has the fact; each fact that a fresh reading of its own server service carries; and a macOS
    update, which a Linux server never waits for. The block sends null for any other one, unless the watch says that
    it fails. W8's one table of checks replaces this copy of the watch's reading."""
    hub_machine = (TEAM.get("hub") or {}).get("machine")
    if HUB_KIND != "linux" or not hub_machine:
        return set()
    load, judged = HUB_LOAD["load"] or {}, {"macos_update"}
    judged |= {k for k in ("disk", "memory") if load.get(f"{k}_used") is not None and load.get(f"{k}_total")}
    read, claimed = HUB_HARDENING["read"], hub_claimed(t0)
    if read is not None and 0 <= t0 - read["at"] < MACHINE_STALE and claimed is not None and t0 - claimed >= JOIN_GRACE:
        judged |= {k for k, fact in MENDED_FACTS.items() if read.get(fact) is not None}
    joined = q1("SELECT created FROM server_keys WHERE server=?", (hub_machine,))
    reading = server_reading(hub_machine, server_agents(hub_machine)) \
        if joined and t0 - joined["created"] >= JOIN_GRACE else None
    if reading and reading["source"] == "server" and t0 - max(reading["reported_at"], STARTED) <= SERVER_QUIET:
        sec = reading.get("security") or {}
        judged |= {"quiet"} | {k for k, fact in (("firewall", "firewall"), ("network", "tailscale"),
                                                 ("updates_off", "unattended_upgrades"), ("restart", "reboot_required"))
                               if sec.get(fact) is not None}
        if sec.get("unattended_upgrades") and "upgraded_at" in sec:
            judged.add("updates")
        gate = q1("SELECT reported FROM egress_servers WHERE server=?", (hub_machine,))
        if gate is None or gate["reported"] > t0 - SERVER_QUIET:
            judged |= {"egress", "egress_table"}
    return judged


def error_health_checks(t0):
    """Inside LOCK: the checks of the health block. W8 (one table of health checks, lifecycle.health_reading) is not
    built, so these are only the facts that the hub reads today and can say truly: the server watch's (WATCH_WORDS,
    server_watch_sweep), each key once, the passing ones too. `hub` is true while the watch says that the hub's own
    server fails it, false while it can say that it does not (error_hub_judged), else null; `servers`, the other
    servers that the watch says fail it now; `since`, the earliest time that one of them turned bad (error_look_watch),
    null when that cannot be said for one of them. W8 adds the rest of the contract's codes (uplink, ipv4_route,
    ipv6_route, dns, channel, upstream, tailnet, clock, oom, release_lag), and W9 the repairs.

    Then each code of the hub's own warnings (WARNING_CODES), once, the passing ones too, from the look that runs just
    before (error_look_warnings): `hub` true while it stands on the hub's own server (a code of WARNING_HUB stands
    only there), false while it does not, and null when the look could not read the warnings; `servers` the other
    servers that it stands on; `since` as for the watch's."""
    watch, marks = kv_json("server_watch", dict) or {}, kv_json("error_reports_watch", dict) or {}
    hub_machine, judged, checks = (TEAM.get("hub") or {}).get("machine"), error_hub_judged(t0), {}
    for key in WATCH_WORDS:
        failing = {s for s, said in watch.items() if isinstance(said, dict) and key in (said.get("told") or [])}
        entry = checks.setdefault(errorreports.word(key, errorreports.CHECKS), {"hub": set(), "servers": set(),
                                                                                "since": []})
        entry["hub"].add(True if hub_machine in failing else False if key in judged else None)
        entry["servers"] |= failing - {hub_machine}
        entry["since"] += [(marks.get(s) if isinstance(marks.get(s), dict) else {}).get(key) for s in failing]
    found = [{"code": code, "hub": True if True in e["hub"] else None if None in e["hub"] else False,
              "servers": len(e["servers"]),
              "since": min(e["since"]) if e["since"] and all(finite(t) for t in e["since"]) else None}
             for code, e in checks.items()]
    record, stalled = kv_json("error_reports_warnings", dict), error_hub_stalled(t0)
    for code in dict.fromkeys(WARNING_CODES.values()):
        marks = (record or {}).get(code)
        marks = marks if isinstance(marks, dict) else {}
        times, on_hub = list(marks.values()), None if record is None else "" in marks
        if code == "timers" and stalled is not None:    # the unit's watchdog ended the hub (error_reports_started)
            times, on_hub = times + [stalled], True
        found.append({"code": errorreports.word(code, errorreports.CHECKS), "hub": on_hub,
                      "servers": len([k for k in marks if k != ""]),
                      "since": min(times) if times and all(finite(t) for t in times) else None})
    return found


# The ends of the hub that its unit records (lifecycle.HUB_WATCH) and that are a stall of the hub: the watchdog's, after
# 90 s with no WATCHDOG=1, and the timeout, with no READY=1 in TimeoutStartSec, or a stop that went past
# TimeoutStopSec=15 (a hub that did not answer its stop). The others (exit-code, signal, core-dump) are a stop that
# the hub did not plan, which error_reports_started already sees.
HUB_STALL_ENDS = ("watchdog", "timeout")


def error_hub_stalled(t0):
    """Inside LOCK: the time of the oldest stall of the hub (HUB_STALL_ENDS) while the DAY of the check `timers` that it
    fails runs (error_reports_hub_stalled, set by error_reports_started), else None. A mark whose day ends more than a
    DAY ahead, from a clock that was ahead, counts as none."""
    mark = kv_json("error_reports_hub_stalled", dict) or {}
    at, until = mark.get("at"), mark.get("until")
    return at if finite(at) and finite(until) and t0 < until <= t0 + errorreports.DAY else None


def error_hub_ends_taken():
    """main(), at each start, before it serves: the ends of the hub that its unit recorded since the last start
    (lifecycle.hub_ends_take, which empties the file, so once a start), with a WARNING in the journal for each stall
    (HUB_STALL_ENDS). Returns the stalls. A fault here stops no start, and gives none."""
    try:
        ends = lifecycle.hub_ends_take(os.path.expanduser("~"))
    except Exception:
        print_fault()
        return []
    stalls = [end for end in ends if end["result"] in HUB_STALL_ENDS]
    for end in stalls:
        at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(end["at"]))
        print(f"WARNING: the hub's service ended the hub at {at} ({end['result']}: no word that it worked, or that it "
              f"stopped, came in time)", flush=True)
    return stalls


def error_health_release(version, t0, restarting=False):
    """Inside LOCK: the release of the health block. `newest` is the newest release that the channel named to this hub
    (error_newest), and this hub's own version (`version`) while the channel named none; `state` and `step` are its
    row's, and with no row the state is "none"; `behind` the releases that the hub knows of and does not run
    (error_behind); `since`, `tries` and `cause` are those of the time that the hub is behind (error_behind_facts:
    null, 0 and "none" while it runs the newest release that it knows of); `channel` the status of the hub's last poll
    of the channel (0: no answer). The release that the hub restarts onto counts as run in the report before the
    restart (the contract: behind does not count it), because the restart goes to it: `restarting` is its version
    (version_at the restart's revision), one more floor of error_behind. finish_release writes its row done before
    the restart, and so state is done; after an error in the hub during the run (release_work, settle_releases) its
    row is failed, and only that floor counts it as run. That report takes no cap of an earlier restart that did not
    start either, so it counts that release and each one under it as run also from the old code of such a restart.
    After a restart onto new code that did not start (error_report_runs_old), the releases above the code that still
    runs do not run, though their rows are done: they are behind, and after a failed command the newest of them is
    `failed` and the restart is one try with the cause "other" (error_behind_facts)."""
    channel = kv_count("releases_status")
    rows = q("SELECT id, revision, version, state, step, cause, started, finished FROM releases")
    newest = error_newest(rows)
    if newest is None:
        return {"newest": version, "state": "none", "step": None, "cause": None, "tries": 0, "since": None,
                "behind": 0, "channel": channel}
    cap, failed = (None, None) if restarting else error_runs_cap()
    floors = (errorreports.version_key(version), errorreports.version_key(restarting) if restarting else None)
    behind = error_behind(rows, floors, cap)
    revs = (kv_json("error_reports_release", dict) or {}).get("revs")
    since, tries, cause = error_behind_facts(behind, revs if isinstance(revs, dict) else {}, t0, failed)
    # done, but its restart's command failed
    stuck = failed is not None and error_release_runs(newest) and not error_release_runs(newest, cap)
    return {"newest": newest["version"], "state": releases.FAILED if stuck else newest["state"], "step": newest["step"],
            "cause": cause, "tries": tries, "since": since, "behind": len(behind), "channel": channel}


def error_report_health(t0, version, taken=None, restarting=False):
    """Inside LOCK: the report's `health` block (errorreports.health), or None: for a DAY after our side refused a
    report with it (error_report_send), and on a machine with no /proc (errorreports.machine_reading). `machine` is
    the hub's own server, with the kills for lack of memory (error_reports_ooms) and the hub's starts
    (error_reports_started) since the last report with the block that our side took. `taken`, when given, gets what
    the block counts (error_reports_counted); `restarting`: in the report before a restart, the version of the release
    that it goes to (error_health_release)."""
    hold = kv_time("error_reports_health_hold")
    if hold and t0 < hold <= t0 + errorreports.DAY:     # a hold from a clock that was ahead counts as none
        return None
    reading = errorreports.machine_reading()
    if reading is None:
        return None
    error_report_look(t0, force=True)
    starts = kv_count("error_reports_starts")
    machine = dict(reading, ooms=error_reports_ooms(reading), starts=starts)
    block = errorreports.health(error_health_release(version, t0, restarting), error_health_checks(t0), machine)
    if block is not None and taken is not None:
        taken.update(boot=reading["boot"], kills=reading["kills"], starts=starts, on_at=kv_get("error_reports_on_at"))
    return block


def error_reports_started(restored=False):
    """main(), at each start of the hub, before its timers: the start counts in the health block's `starts` while
    error reports are on, and an early report goes (the plan's 3.3) when the hub starts on other code than the
    revision that its last restart onto new code went to (error_reports_restart; same_code: a delivery or another
    write of the configuration ref moves its HEAD and no program file), or after a stop that it did not plan
    (error_reports_running is still there: no stop of the service and no restart in place ended the process before
    it, error_reports_stopping; a start by exec is the restart in place itself, also when its stop could not take
    LOCK to clear the mark, SERVING["execed"]). The mark that the hub runs is set again only once
    the stop signal has its handler (error_reports_serving), so that a stop in the start's own seconds reads as
    planned; a crash in those seconds is then not seen. A start on restored records sends none: their marks are the
    copy's.

    A stall of the hub that its unit ended (error_hub_ends_taken: its watchdog, or a timeout of its start or of its
    stop) sends an early report too, and fails the check `timers` on the hub's own server for a DAY from this start,
    since the oldest such end (error_hub_stalled). An end more than a DAY before this start, before the second of
    the owner's yes, or with no valid time of that yes (error_reports_on_at) gets only a WARNING in the journal.
    The unit's file of ends is emptied at each start, also while reports are off or the records are
    restored; a start on restored records clears the copy's mark. An end is lost when a stop of the hub or a failed
    write falls between the take (error_hub_ends_taken) and the mark that records it."""
    stalls = error_hub_ends_taken()
    with LOCK:
        unplanned, restart = bool(kv_get("error_reports_running")), kv_json("error_reports_restart", dict)
        kv_set("error_reports_running", None)
        kv_set("error_reports_restart", None)
        if restored:            # the copy's mark of a stall would fail `timers` on this server
            kv_set("error_reports_hub_stalled", None)
        if not error_reports_on():
            return
        kv_set("error_reports_starts", kv_count("error_reports_starts") + 1)
        if restored:
            return
        t0, on_at = now(), kv_time("error_reports_on_at")
        stalls = [end for end in stalls if finite(on_at) and end["at"] >= math.floor(on_at)
                  and t0 - end["at"] <= errorreports.DAY]
        if stalls:
            since = min([min(end["at"], t0) for end in stalls] + [error_hub_stalled(t0) or t0])
            kv_set("error_reports_hub_stalled", json.dumps({"at": since, "until": t0 + errorreports.DAY}))
            error_report_early("the hub's service ended a stall of the hub")
        runs = kit_revision(fresh=True) if restart is not None else None
        if runs and restart.get("to") and runs != restart["to"] and not same_code(restart["to"], runs):
            error_report_early("the hub started on other code than its restart onto new code went to")
        elif unplanned and not SERVING["execed"]:
            error_report_early("the hub started after a stop that it did not plan")


def error_reports_serving():
    """main(), once SIGTERM has its handler: the hub runs, so a start that finds this mark again follows a stop that
    the hub did not plan (error_reports_started). A fault here stops no start."""
    try:
        with LOCK:
            kv_set("error_reports_running", "1")
    except Exception:
        print_fault()


def error_reports_stopping():
    """after_serving, with LOCK held, and main() after a KeyboardInterrupt: a stop of the service and a restart in
    place are stops that the hub planned, so its next start sends no early report for them (error_reports_started). A
    fault here stops no stop."""
    for step in (lambda: kv_set("error_reports_running", None),
                 full_copies_kept):         # and the hourly count of the full copies goes on in the next process
        try:
            step()
        except Exception:
            print_fault()


def error_report_runs_old(pinned, failed=True):
    """Inside LOCK, when a restart onto new code did not start (restart_hub_soon): its command failed (`failed`), or
    the fleet has no restart command (CFG hub_restart []). This process goes on with the code of `pinned`, while its
    checkout's HEAD is at the new release, so each report that it sends names the release at `pinned`
    (error_report_body, error_report_before_restart), and its block counts the releases above it as behind
    (error_health_release). That is a fact of this process, kept in its memory also while error reports are off, so
    that reports that the owner turns on later still say it. A second one keeps the first: that is still the code
    that runs. A failed command is one try of the release that did not start (`at`, error_behind_facts), asks for an
    early report while reports are on (the plan's 3.3), and ends the mark of the restart (error_reports_restart):
    that failure is said, and a later start by hand onto the new code is no start on old code. A fleet with no
    restart command chose it: no try, so no early report, now or 6 hours later."""
    if pinned and not _error_report["runs"]:
        _error_report["runs"] = {"revision": pinned, "version": version_at(pinned), "at": now() if failed else None}
    if failed:
        kv_set("error_reports_restart", None)
        error_report_early("the hub runs its old code after a failed restart onto new code")     # reads the switch


def error_report_restarting(pinned):
    """The restart's own thread (restart_hub_soon), outside LOCK, as its first step: from now on the checkout's HEAD is
    at the new release, and this process runs the code of `pinned` until it ends, for up to some minutes (the compile
    in pieces, the report before the restart, a bridge's restart, the drain of the restart in place). So each report
    that the tick sends in that time names the release of `pinned` (error_report_body), whose code and faults it
    holds, and not the one at HEAD. A second one keeps the first, as error_report_runs_old does: a process that a
    restart did not end runs that code still. A fact of this process, kept also while error reports are off."""
    if not pinned or _error_report["code"]:
        return
    version = version_at(pinned)        # a git process: not under LOCK
    with LOCK:
        if not _error_report["code"]:
            _error_report["code"] = version


def error_report_before_restart(pinned, reached):
    """The restart's own thread (restart_hub_soon), outside LOCK, before the hub restarts from `pinned` onto new code
    at `reached`, while error reports are on: the revision that the restart goes to is kept (error_reports_restart),
    so that a start on other code sends its report early; and the report goes now, when it holds a fault (an exception
    or a stall) of the code that runs now, fewer than errorreports.EARLY_MOST early reports went in the last DAY, and
    our side holds nothing back, so that the faults of this code, which the next code does not keep (fault_rows), are
    not lost (the plan's 3.3, the open point "Faults of a replaced code"). It counts as one of the day's early reports.
    Past those, it still goes, at most RESTART_PAST_MOST times in a DAY and not as one of them, when it holds a fault
    of a new kind: a class and an innermost file (errorreports.kinds) that no report that our side took in the last
    DAY held (error_report_took). A fleet that releases often, with a fault that comes back in each code, uses the
    four on its first restarts, and without this each new fault of its later codes that day was lost with its code,
    with no card on the owner's screen (the review of 25 November 2026; his words: "share it automatically"); a
    fault that only comes back sends nothing past the four.
    A report with refused calls alone waits for its day, as the privacy page says ("about once a day"). The report
    names the release of the code that runs now (version_at `pinned`, or the code of an earlier restart that did not
    start, error_report_runs_old: the checkout's HEAD is at `reached` already), and the one that the hub restarts onto
    counts as run with each one under it, also from such old code, and also when an error in the hub ended its run and
    its row is failed (its version is one more floor: error_health_release). The restart waits RESTART_REPORT_WAIT
    seconds at most for its send, which goes on in its thread; one that did not end is tried again after RETRY. The
    report's body, else None."""
    with LOCK:
        t0 = fault_pass_time()      # under LOCK, after the stamp of a report that went while this waited
        if not error_reports_on():      # nothing is kept or sent while the owner has error reports off
            return None
        kv_set("error_reports_restart", json.dumps({"to": reached, "at": t0}))
        hold, thread = kv_time("error_reports_hold"), _error_report["thread"]
        past = len(error_report_earlies()) >= errorreports.EARLY_MOST
        took = error_report_took()
        if (hold and t0 < hold <= t0 + errorreports.DAY) or (thread is not None and thread.is_alive()) or \
                past and sum(1 for r in took if r.get("past")) >= RESTART_PAST_MOST:
            return None
        try:
            url = errorreports.endpoint(release_channel())
        except errorreports.ReportError:
            return None
        fault_flush(t0)         # what diagnostics.py counted since the last pass of the tick
        taken = {}
        runs = _error_report["runs"]                # this process's code, also after a restart of it that did not start
        version = runs["version"] if runs else version_at(pinned) if pinned else None
        body = error_report_body(error_report_since(kv_time("error_reports_sent"), t0), version, taken,
                                 restarting=version_at(reached) if reached else "unknown")
        if body is None or not body["faults"]:
            return None
        if past and not set(errorreports.kinds(body)) - {kind for r in took for kind in r["kinds"]}:
            return None         # past the four, only a new kind of fault goes
        stamp = repr(float(t0))
        kv_set("error_reports_tried", stamp)
        thread = _error_report["thread"] = threading.Thread(
            target=error_report_send, args=(url, body, stamp), name="error-report", daemon=True,
            kwargs={"timeout": RESTART_REPORT_WAIT, "asked": kv_get("error_reports_early_at"), "taken": taken,
                    "early": True, "past": past})
        thread.start()
    thread.join(RESTART_REPORT_WAIT)
    return body


