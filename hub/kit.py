# hub/kit.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one namespace
# of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds goals and profiles, and the
# kit's commits (KIT, commit_kit_file); Google Drive and Gmail.

import atrest, base64, collections, contextlib, datetime, errno, fcntl, google, hashlib, json, lifecycle, math, os, re
import refusal_words, releases, shutil, signal, sqlite3, stat, subprocess, threading, time, urllib.error, urllib.parse
import urllib.request, uuid, zlib


# ---------------------------------------------------------------- goals and profiles (owner API 1.3)

GOAL_REF = re.compile(r"(?i)^\s*G-?(\d+)\s*$")
CURRENCY = re.compile(r"[A-Z]{3}")
OPEN_TASK = "state NOT IN (" + ",".join(f"'{s}'" for s in TERMINAL) + ")"      # made from TERMINAL, never typed
TASKS_OPEN = f"SELECT * FROM tasks WHERE {OPEN_TASK}"       # turn_end_sweep's rows
GOAL_ACTIONS = {"pause": (("active",), "paused"), "resume": (("paused",), "active"), "done": (("active", "paused"), "done"),
                "drop": (("active", "paused"), "dropped"), "reopen": (("done", "dropped"), "active")}
GOAL_OPEN = ("active", "paused")    # the goals the fleet is working on; the others are there to look back at
GOAL_LOOK_BACK = 20                 # closed goals, or matches of a search, in one answer
GOAL_HISTORY = 50                   # the most recent lines of how one goal was managed
# The plan of a goal: steps in the manager's own words, in order. A step is a line of text and, at most, the task
# that carries it and one of these states. "todo" is where a step starts; "failed" is what was tried and did not
# work, and it stays in the plan so the next read does not try it again.
GOAL_STEP_STATES = ("todo", "doing", "blocked", "done", "failed")
GOAL_PLAN_MAX = 50                  # steps in one plan: more than this is not a plan


class UtcAlone(datetime.tzinfo):
    """UTC on a machine with no time zone data (the package tzdata, which the installers add since 16 November 2026),
    where zoneinfo knows no zone, not even UTC: the offset, the name and the key of zoneinfo.ZoneInfo("UTC")."""
    key = "UTC"

    def utcoffset(self, dt):
        return datetime.timedelta(0)

    def dst(self, dt):
        return datetime.timedelta(0)

    def tzname(self, dt):
        return "UTC"

    def __repr__(self):
        return "UtcAlone()"


UTC_ALONE = UtcAlone()


def zone_named(name):
    """zoneinfo.ZoneInfo(name), and UTC_ALONE for UTC where the machine has no time zone data: each sweep of the hub's
    tick and each time that it writes reads the zone of goal_settings, so a missing package stopped them all. Another
    name raises what ZoneInfo raises, as before."""
    import zoneinfo
    try:
        return zoneinfo.ZoneInfo(name)
    except zoneinfo.ZoneInfoNotFoundError:
        if name == "UTC":
            return UTC_ALONE
        raise


def goal_settings():
    """(sweep minutes, review hour, time zone) from team.json "goals"; 15, 9 and UTC without it."""
    import zoneinfo
    conf = TEAM.get("goals") if isinstance(TEAM.get("goals"), dict) else {}
    try:
        minutes, hour = float(conf.get("sweep_minutes", 15)), int(conf.get("review_hour", 9))
        zone = zone_named(str(conf.get("timezone", "UTC")))
        if 1 <= minutes <= 1440 and 0 <= hour <= 23:
            return minutes, hour, zone
    except (ValueError, TypeError, zoneinfo.ZoneInfoNotFoundError):
        pass
    return 15.0, 9, zone_named("UTC")


def goal_time(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, goal_settings()[2]).strftime("%Y-%m-%d %H:%M %Z") if ts else "never"


def gref(goal_id):
    return f"G-{goal_id}"


def goal_text(value, what, limit, one_line=False):
    """The owner's text, stripped, of 1 to `limit` characters. one_line: no line end of any kind (str.splitlines: a
    line feed, a carriage return, U+0085, U+2028, U+2029 and the others), because a name goes into the lines of the
    hub's own texts, a header among them, and a line end in it would begin a line there."""
    text = value.replace("\r\n", "\n").strip() if isinstance(value, str) else ""
    if not 1 <= len(text) <= limit or (one_line and len(text.splitlines()) > 1):
        raise ValueError(f"{what} must be {'one line of ' if one_line else ''}1 to {limit} characters")
    return text


def cents_of(value, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        raise ValueError(f"{what} must be a number")
    cents = round(value * 100)
    if not 0 <= value <= 1e9 or abs(value * 100 - cents) > 1e-6:
        raise ValueError(f"{what} must be from 0 to 1,000,000,000 with at most two decimals")
    return cents


def goal_limits(value):
    """The owner's limits, checked and in the one form that the hub stores and returns."""
    if not isinstance(value, dict) or set(value) != {"money", "tokens", "deadline", "not_to_do"}:
        raise ValueError("limits needs exactly money, tokens, deadline and not_to_do")
    money = value["money"]
    if money is not None:
        if not isinstance(money, dict) or set(money) != {"amount", "currency"}:
            raise ValueError("limits.money must be {amount, currency} or null")
        cents = cents_of(money["amount"], "limits.money.amount")
        if not isinstance(money["currency"], str) or not CURRENCY.fullmatch(money["currency"]):
            raise ValueError("limits.money.currency must be three capital letters")
        money = {"amount": cents / 100, "currency": money["currency"]}
    tokens = value["tokens"]
    if tokens is not None:          # owner API 1.10: measured, never capped; stored old values stay as history
        raise ValueError("limits.tokens must be null: Fleet measures tokens and sets no token limit")
    deadline = value["deadline"]
    if deadline is not None and (isinstance(deadline, bool) or not isinstance(deadline, (int, float))
                                 or not 0 < deadline < 1e11):
        raise ValueError("limits.deadline must be epoch seconds or null")
    items = value["not_to_do"]
    if not isinstance(items, list) or len(items) > 20:
        raise ValueError("limits.not_to_do must be a list of at most 20 texts")
    items = [goal_text(i, "each not_to_do item", 500) for i in items]
    return {"money": money, "tokens": tokens, "deadline": None if deadline is None else float(deadline), "not_to_do": items}


def goal_row(goal_id):
    return q1("SELECT * FROM goals WHERE id=?", (goal_id,))


def spent_cents(goal_id):
    return q1("SELECT COALESCE(SUM(cents),0) s FROM spends WHERE goal=?", (goal_id,))["s"]


def goal_history(goal_id, by, kind, detail=""):
    ins("INSERT INTO goal_history(goal,ts,by,kind,detail) VALUES(?,?,?,?,?)", (goal_id, now(), by, kind, cut_whole(str(detail), 2000)))


def plan_steps(goal_id):
    """The goal's plan, in the order the manager wrote it."""
    return q("SELECT * FROM goal_steps WHERE goal=? ORDER BY n", (goal_id,))


def step_parts(step_id):
    """The tasks that a step of a plan is split across, in the order they were given out. One piece of work that was
    too much for one agent: each part is a task of its own, on the agent that suits that part."""
    return q("SELECT id, owner, state, title FROM tasks WHERE step=? ORDER BY id", (step_id,))


def open_step_parts(step_id):
    return q(f"SELECT id, owner FROM tasks WHERE step=? AND {OPEN_TASK} ORDER BY id", (step_id,))


def all_step_parts():
    """step_parts of every step, in one read: {step: [tasks]}, each list in the order of step_parts. Each part also
    says whether open_step_parts holds it (`is_open`, 1 or a false value). tasks has no index on step, so each read of
    step_parts reads every task: the Mac app reads every goal's plan every 3 seconds (GET /ui/state), which was one
    read of the whole table for each step of each plan, all under the hub's lock (11 November 2026)."""
    parts = {}
    for p in q(f"SELECT step, id, owner, state, title, {OPEN_TASK} AS is_open FROM tasks WHERE step IS NOT NULL "
               "ORDER BY id"):
        parts.setdefault(p["step"], []).append(p)
    return parts


def step_where(step_id):
    """"; part of step 4 of G-3" for a task that is one part of a split piece of work, and "" for every other task."""
    s = q1("SELECT goal, n FROM goal_steps WHERE id=?", (step_id,)) if step_id else None
    return f"; part of step {s['n']} of {gref(s['goal'])}" if s else ""


def step_stands_text(step_id):
    """Where the split piece of work stands, for the message that carries one part's result to the manager. A lead
    reads its subtasks' news in the session of the parent task (filed_under); the manager has one session for every
    goal, so the news itself has to say which piece it belongs to and what that piece still waits on."""
    if not step_id:
        return ""
    s = q1("SELECT goal, n FROM goal_steps WHERE id=?", (step_id,))
    if not s:
        return ""
    where = f"It is one part of step {s['n']} of {gref(s['goal'])}. "
    left = open_step_parts(step_id)
    if left:
        return where + ("That step still waits on " +
                        ", ".join(f"{tref(r['id'])} ({r['owner']})" for r in left) + ". ")
    return where + (f"It was the LAST open part: check every part, then say what step {s['n']} is with "
                    f"update_goal step_id={s['n']} step_state=done (or failed, or blocked with what it waits for). ")


def step_view(s, parts_of=None):
    """One step of a plan as the owner's apps show it. parts_of: all_step_parts(), so that a view of many steps reads
    their parts once; without it, the step reads its own."""
    parts = step_parts(s["id"]) if parts_of is None else parts_of.get(s["id"], [])
    return {"n": s["n"], "text": s["text"], "task": s["task"], "state": s["state"],
            # manager_as_lead: a step split across several agents. Empty for a step one task carries, which is still
            # read from task above, so nothing that read this object before reads anything new.
            "parts": [{"task": p["id"], "agent": p["owner"], "state": p["state"], "title": p["title"]} for p in parts],
            "created": s["created"], "updated": s["updated"]}


def step_line(s):
    """One step of a plan: its number, its words, its state, the task that carries it with where that task stands,
    and the parts it is split across, so a step that still says "doing" over work that ended is seen at once."""
    t = q1("SELECT state FROM tasks WHERE id=?", (s["task"],)) if s["task"] else None
    carried = f" ({tref(s['task'])}{' ' + t['state'] if t else ''})" if s["task"] else ""
    parts = step_parts(s["id"])
    split = ""
    if parts:
        split = "; split across " + ", ".join(f"{tref(p['id'])} {p['owner']} {p['state']}" for p in parts)
        if not open_step_parts(s["id"]) and s["state"] not in ("done", "failed"):
            split += ". EVERY PART HAS ENDED: check them, then say what the step is with update_goal step_state"
    return f"{s['n']}. {s['text']} [{s['state']}]" + carried + split


def plan_lines(goal_id):
    """The plan as the manager reads it back: every step, done and failed ones included, so a session that is gone
    leaves nothing behind. Empty for a goal that has no plan yet."""
    rows = plan_steps(goal_id)
    if not rows:
        return []
    out = ["  Plan:"] + [f"    {step_line(s)}" for s in rows]
    if not [s for s in rows if s["state"] in ("doing", "todo")] and [s for s in rows if s["state"] == "blocked"]:
        out.append("    Every step of the plan is blocked, done or failed: say what happens next.")
    return out


def plan_blocked_step(goal_id):
    """The first blocked step of a plan that cannot move: nothing is being worked on and nothing is waiting to be
    started. None when the plan can move, or when there is no plan."""
    rows = plan_steps(goal_id)
    if not rows or [s for s in rows if s["state"] in ("doing", "todo")]:
        return None
    return next((s for s in rows if s["state"] == "blocked"), None)


def live_next_step(g, parts_of=None):
    """The goal's next step; a step whose work has ended counts as none, so the goal looks idle and the manager is
    asked for the next one. The work is the one task that carries the step, or, for a step split across several
    agents, every part of it: one part still open keeps the step alive. parts_of: all_step_parts(), as for
    step_view."""
    if not g["next_step"]:
        return None
    t = q1("SELECT state FROM tasks WHERE id=?", (g["next_task"],)) if g["next_task"] else None
    if t and t["state"] in TERMINAL:
        return None
    if g["next_step_id"]:
        if parts_of is None:
            ended = step_parts(g["next_step_id"]) and not open_step_parts(g["next_step_id"])
        else:
            parts = parts_of.get(g["next_step_id"], [])
            ended = parts and not [p for p in parts if p["is_open"]]
        if ended:
            return None
    return {"text": g["next_step"], "task": g["next_task"], "step": g["next_step_id"], "set_at": g["next_set"]}


KIND_AGAIN = 3600       # seconds: a standing session that spent this recently is matched to a task again
# What a report puts into each column of a session that the hub knows already; a column that the report does not hold
# keeps its value. record_session_tokens makes its write and the condition of that write from these words. A helper
# sends its newest 500 sessions every 30 seconds, nearly all of them as they were, and each one that was written again
# took time and log, and marked its goal as changed in the apps' journal (cursor_triggers).
SESSION_TAKES = {
    "total": "excluded.total", "last_activity": "excluded.last_activity",
    **{c: f"COALESCE(excluded.{c},{c})" for c in ("input", "cache_read", "cache_write", "output", "calls", "model",
                                                  "first_cache_share", "models", "kind")},
    "runtime": "COALESCE(runtime,excluded.runtime)",
    # the account it spent from: the reading of the report in which it last spent, or the one that its agent left
    # (account_left) while that session still spends that one
    "account": "CASE WHEN excluded.total<>total OR account IS NULL THEN COALESCE(excluded.account,account) "
               "ELSE account END",
    "task_kind": "CASE WHEN excluded.kind IS NULL THEN task_kind ELSE excluded.task_kind END"}


def record_session_tokens(agent, rows, runtime=None, reading=None, own=False, screen=False):
    """Per-session totals from a helper's usage report, in one transaction. The hub sums them per goal.

    AUTONOMY.md P8: a row of a helper with session_kinds also carries the session's four kinds of tokens, its model
    calls, its model and the share of its first call that came from the cache, and a row of one with session_models
    its tokens by model; an older row leaves them as they are. The hub adds the session's runtime (the report's), its
    account (the report's reading, while the session spends), its kind and task kind (session_kind), and its points of
    that account's main usage window. A task's thread records can arrive after a usage report, so a standing session
    that spent within KIND_AGAIN is matched again. A session that the report leaves as it was is not written, so
    `reported` is the time of the report that last changed it.

    The lane "Tokens by day and model": what each session's totals grew by since its stored row goes into token_slots,
    in the same write (slot_rows); own: these sessions run on the owner's own model (usage.local_model), so their slots
    name each model own/<model> (slot_model). screen: the threads of the agent's screen tasks (usage.screen_tokens),
    which spend from the account of the screen's own reading, not from the agent's model account."""
    if not rows:
        return
    t0 = now()
    # the AI providers build: its account's group key
    account = (None if screen else model_group(agent)) or reading_account(reading)
    before = bool(account) and not (own or screen or model_group(agent)) and bool(accounts_left(agent))
    with area("activity"), write_tx():
        ids = [r["session_id"] for r in rows]
        known = {r["session_id"]: r for at in range(0, len(ids), 500) for r in read_rows(
            f"SELECT session_id, total, kind, input, cache_read, cache_write, output, calls, model, models, account "
            f"FROM session_tokens WHERE agent=? AND session_id IN "
            f"({','.join('?' * len(ids[at:at + 500]))})", (agent, *ids[at:at + 500]))}
        slots = slot_rows(agent, rows, known, t0, own)
        values = []
        for r in rows:
            if own:         # its model and models by the names of its slots (slot_model), for each reader's prices
                r = dict(r, model=slot_model(r.get("model"), own) or None,
                         **({"models": [[slot_model(m[0], own) or None, *m[1:]] for m in r["models"]]}
                            if isinstance(r.get("models"), list) else {}))
            old = known.get(r["session_id"])
            kind = task_kind = None
            if not old or old["kind"] is None or old["kind"] == "standing" and (
                    old["total"] != r["total"] or (r["last_activity"] or 0) > t0 - KIND_AGAIN):
                kind, task_kind = session_kind(agent, r["session_id"])
            left = account_left(agent, r["last_activity"] or t0, r["session_id"], current=account,
                                account=old["account"] if old else account) \
                if before and (not old or old["total"] != r["total"]) else None
            values.append((agent, r["session_id"], r["total"], r["last_activity"], t0,
                           *(r.get(k) for k in ("input", "cache_read", "cache_write", "output", "calls", "model",
                                                "first_cache_share")),
                           json.dumps(r["models"]) if "models" in r else None, runtime,
                           left["key"] if left else account, kind, task_kind))
        DB.executemany(
            "INSERT INTO session_tokens(agent,session_id,total,last_activity,reported,input,cache_read,cache_write,"
            "output,calls,model,first_cache_share,models,runtime,account,kind,task_kind) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(agent,session_id) DO UPDATE SET reported=excluded.reported, " +
            ", ".join(f"{c}={new}" for c, new in SESSION_TAKES.items()) + " WHERE " +
            " OR ".join(f"{c} IS NOT {new}" for c, new in SESSION_TAKES.items()), values)
        slot_write(slots)
        if account:
            window_shares(agent, account, reading, t0)


def session_kind(agent, session_id):
    """(kind, task kind) of one session of an agent (AUTONOMY.md P8): the newest task whose thread records name the
    session, else a standing session -- its own standing session, an owner chat, a conversation window -- which has
    no task kind."""
    t = read_row("SELECT t.* FROM thread_events te JOIN tasks t ON t.id=te.task WHERE te.type='session' AND "
                 "json_extract(te.data, '$.session_id')=? AND t.owner=? ORDER BY t.id DESC LIMIT 1",
                 (session_id, agent))
    return task_kind_of(t) if t else ("standing", None)


def task_kind_of(t):
    """(kind, task kind) of one task, which the costs compare one period with the last by: a duty case by its duty,
    a wake by its check, a conversation task (lane L2's source_conversation), else a task by its goal or none."""
    if t["responsibility"] or t["duty_case"]:
        case = None if t["responsibility"] else read_row("SELECT responsibility FROM duty_cases WHERE id=?",
                                                         (t["duty_case"],))
        duty = t["responsibility"] or (case["responsibility"] if case else None)
        return "case", rref(duty) if duty else None
    if t["trigger_id"]:
        return "wake", f"trigger {t['trigger_id']}"
    if "source_conversation" in t.keys() and t["source_conversation"]:
        return "conversation", "conversation"
    return "task", gref(t["goal_id"]) if t["goal_id"] else "task"


def reading_account(reading):
    """The account that a usage reading names as its runtime's own, or None: no reading, or one whose identity is not
    the runtime's now (signed out, or another account since)."""
    if not reading or not reading.get("account_key") or reading.get("error") in IDENTITY_ERRORS:
        return None
    return reading["account_key"]


def main_window(reading, t0):
    """The window of an account reading that the window shares count in: the longest window that is the whole
    account's allowance (not one model's share of it) and has not reset since, the most used of equal ones. None for
    a reading that is stale or not a clean read, and for one without such a window."""
    if not reading or reading.get("error") or t0 - (reading.get("collected_at") or 0) > USAGE_STALE:
        return None
    windows = [w for w in reading.get("windows") or [] if w.get("window_minutes") and w.get("resets_at")
               and w["resets_at"] > t0]
    whole = [w for w in windows if not SHARE_OF_ONE_MODEL.fullmatch(w.get("label") or "")]
    return max(whole or windows, key=lambda w: (w["window_minutes"], w["used_percent"]), default=None)


def window_shares(agent, account, reading, t0):
    """Each session of `agent` on `account` in that account's main window gets its percentage points of the window
    (AUTONOMY.md decision 33): the window's used percent, split over the fleet's sessions in it by their list-dollar
    cost. So the shares of one window add up to its used percent, and the account's use outside the fleet is spread
    over them in proportion. Inside record_session_tokens' write."""
    held("window_shares")
    w = main_window(reading, t0)
    if not w:
        return
    rows = read_rows("SELECT agent, session_id, runtime, model, models, input, cache_read, cache_write, output FROM "
                     "session_tokens WHERE account=? AND last_activity>=?",
                     (account, w["resets_at"] - w["window_minutes"] * 60))
    book = price_book()
    costs = {(r["agent"], r["session_id"]): session_cost(r, book) for r in rows}
    spent = sum(c for c in costs.values() if c)
    if spent:
        # What one session spends moves the share of each other one of the account, most of them by less than the row
        # keeps: such a row is not written
        shares = [(round(c * w["used_percent"] / spent, 4), a, s) for (a, s), c in costs.items()
                  if a == agent and c is not None]
        DB.executemany("UPDATE session_tokens SET window_share=? WHERE agent=? AND session_id=? AND "
                       "window_share IS NOT ?", [(*share, share[0]) for share in shares])


def price_book():
    """{runtime: its token_weights now}: the table's prices, or the owner's own in team.json runtime_facts."""
    return {name: facts_now(TEAM, name)["token_weights"] for name in RUNTIMES}


def session_cost(r, book):
    """List dollars of one session's tokens at the prices of its runtime now (AUTONOMY.md P8, P10), so one period
    compares with another at the same prices: each model of the session at its own, because its sub-agents and
    workflow agents often run another one (decision 41). None for a session whose four kinds are not known, or whose
    runtime has no prices."""
    if r["input"] is None:
        return None
    prices = [(token_price(book.get(r["runtime"]), model), tokens) for model, tokens in session_models(r)]
    return sum(tokens[k] * price[k] for price, tokens in prices for k in TOKEN_KINDS) / 1e6 \
        if all(price for price, _ in prices) else None


def session_models(r):
    """[(model, {kind: tokens})] of one session: its models as its helper reported them (helper feature
    session_models), while they add up to the session's four kinds; else all of it at the session's own model, as an
    older helper reports it, and as a session that spent since its last report with them is."""
    try:
        models = json.loads(r["models"]) if "models" in r.keys() and r["models"] else None
        models = [(m[0], dict(zip(TOKEN_KINDS, m[1:5]))) for m in models] if models else None
    except (ValueError, TypeError, IndexError):
        models = None
    if models and all(sum(tokens[k] for _, tokens in models) == r[k] for k in TOKEN_KINDS):
        return models
    return [(r["model"], {k: r[k] for k in TOKEN_KINDS})]


# ---- the lane "Tokens by day and model" (owner API 1.260): what each session spent, and when
#
# A helper reports each session's running totals every 30 seconds, and session_tokens keeps only the newest ones. So
# the hub keeps what each report added to them, in 15-minute slots (token_slots): each model of the session apart, in
# the slot of the session's newest call, which is within one report of the time that the tokens were spent. Each start
# of the hub puts in what the slots lack against the totals (slot_fill): the sessions from before the slots, and what a
# release without them recorded. A session's totals go down when one of its records goes away (Claude Code removes old
# ones, and the helper then counts without it, usage.read_files): the slots keep what was spent, and what the totals
# grow by after that counts, so the slots of a session add up to its totals, or to more after such a drop. No helper
# sends totals that went down and then come back, which would count twice. GET /ui/costs with by= reads the slots
# (costs_series).

SLOT_SECONDS = 900                  # 15 minutes: every time zone's day starts on a quarter hour
SLOT_FIELDS = ("input", "cache_read", "cache_write", "output", "calls")     # usage.MODEL_FIELDS, in its order
SLOT_SUMS = ", ".join(f"SUM({k}) {k}" for k in SLOT_FIELDS)
TOKEN_SLOTS_FROM = "token_slots_from"   # kv: the first start that kept the slots; before it each session is in one


def slot_of(ts):
    """The slot of a time: the start of its 15 minutes, in whole seconds since 1970."""
    return int(ts // SLOT_SECONDS) * SLOT_SECONDS


def slot_count(value):
    """A count of tokens or calls as a helper reports it (usage.number): a whole number from 0 to 2**53 - 1, and None
    as 0. Anything else, which no code of the hub writes, is a ValueError."""
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 2**53 - 1 or value % 1:
        raise ValueError("not a count")
    return int(value)


def slot_models(text):
    """The models that session_tokens keeps for a session, as the list that its helper sent, or None."""
    try:
        models = json.loads(text) if text else None
    except ValueError:
        return None
    return models if isinstance(models, list) else None


def slot_split(totals, models, model):
    """{model: [its SLOT_FIELDS]} of one session's totals (a row or a dict with SLOT_FIELDS): its models as its helper
    reported them, while they add up to the totals; else all of it at the session's own model. A model that is not
    named is ''. None for totals that are not counts."""
    try:
        want = [slot_count(totals[k]) for k in SLOT_FIELDS]
    except (KeyError, IndexError, ValueError):
        return None
    split = {}
    try:
        for entry in models or ():
            values = [slot_count(v) for v in entry[1:]]
            if len(values) != len(SLOT_FIELDS):
                raise ValueError("not a model's row")
            name = str(entry[0] or "")
            split[name] = [a + b for a, b in zip(split.get(name, [0] * len(SLOT_FIELDS)), values)]
    except (TypeError, ValueError, IndexError, KeyError):
        split = {}
    if split and [sum(v[i] for v in split.values()) for i in range(len(SLOT_FIELDS))] == want:
        return split
    return {str(model or ""): want}


def slot_growth(have, after, grow, model):
    """{model: [growth of each of SLOT_FIELDS]}: what the session's split `after` stands above what each model's slots
    hold (`have`), when that is at least `grow`, what the session's totals grew by, in each field (more is what the
    slots lacked: a report that a stored row passed over); else `grow`, all of it at the session's newest model. So
    the growth after a report without the split, after a split that moved between models (past usage.MODELS_MAX a
    helper folds the smallest into one of no name), or after totals that went down, still gives each token once. Each
    model gets its own share again at the first report whose split stands at or above what its slots hold; after the
    session's totals went down its slots stay above them, so its growth goes to its newest model from then on."""
    zero = [0] * len(SLOT_FIELDS)
    above = {m: [a - b for a, b in zip(after.get(m, zero), have.get(m, zero))] for m in {*after, *have}}
    if all(v >= 0 for values in above.values() for v in values) and \
            all(sum(values[i] for values in above.values()) >= grow[i] for i in range(len(SLOT_FIELDS))):
        grew = above
    else:
        grew = {str(model or ""): grow}
    return {m: values for m, values in grew.items() if any(values)}


def slot_model(model, own):
    """The name of a model in token_slots: own/<model> for one that runs on the owner's own model server or machine,
    which costs nothing (costs_series; the price file's own/), as the owner's own server names its models already. A
    model that no report named stays '' (one with no tokens, in the records of each fleet so far)."""
    name = str(model or "")
    return "own/" + name if own and name and not name.startswith("own/") else name


def slot_named(split, own):
    """A split (slot_split) under the names of token_slots (slot_model): two names that become one add up."""
    named = {}
    for model, values in split.items():
        model = slot_model(model, own)
        named[model] = [a + b for a, b in zip(named.get(model, [0] * len(SLOT_FIELDS)), values)]
    return named


def slot_rows(agent, rows, known, t0, own=False):
    """The token_slots rows of one usage report: what each session with its four kinds grew by since its stored row
    (`known`, read before the report's write), given to its models by slot_growth, in the slot of its newest call, and
    never in one after the hub's own clock (the helper's machine has its own). A session that the hub did not know, or
    knew without its kinds, grew by all of it. A session that a report names twice counts once, at its last row, as
    session_tokens keeps it. A stored row that is not counts (no code of the hub writes one) gives that session no
    slot, and never stops the report. own: each model is own/<model> (slot_model)."""
    machine = (agents().get(agent) or {}).get("machine")
    grown = []
    for r in {r["session_id"]: r for r in rows}.values():
        old = known.get(r["session_id"])
        if r.get("input") is None:      # a row of an older helper: the stored kinds stay as they are, and so do these
            continue
        fresh = old is None or old["input"] is None
        try:
            if not fresh and all(old[k] == r[k] for k in SLOT_FIELDS):
                continue                # reported again with nothing new, as most sessions of each report are
            after = slot_split(r, r.get("models"), r.get("model"))
            before = [0] * len(SLOT_FIELDS) if fresh else [slot_count(old[k]) for k in SLOT_FIELDS]
        except (KeyError, TypeError, ValueError):
            continue
        if after is not None:
            grow = [max(0, sum(v[i] for v in after.values()) - before[i]) for i in range(len(SLOT_FIELDS))]
            if any(grow):
                grown.append((r, slot_named(after, own), grow,
                              slot_model(r.get("model") or (old["model"] if old is not None else None), own)))
    have, ids = {}, [r["session_id"] for r, *_ in grown]
    for at in range(0, len(ids), 500):
        for h in read_rows(f"SELECT session_id, model, {SLOT_SUMS} FROM token_slots WHERE agent=? AND session_id IN "
                           f"({','.join('?' * len(ids[at:at + 500]))}) GROUP BY session_id, model",
                           (agent, *ids[at:at + 500])):
            have.setdefault(h["session_id"], {})[h["model"]] = [h[k] for k in SLOT_FIELDS]
    out = []
    for r, after, grow, model in grown:
        last = r.get("last_activity")
        slot = slot_of(min(t0, last) if last is not None else t0)
        out += [(agent, r["session_id"], slot, m, *values, machine)
                for m, values in slot_growth(have.get(r["session_id"], {}), after, grow, model).items()]
    return out


def slot_write(slots):
    """slot_rows' rows into token_slots, inside record_session_tokens' write: a slot that has a row of the session and
    model adds to it."""
    held("slot_write")
    DB.executemany(
        "INSERT INTO token_slots(agent,session_id,slot,model,input,cache_read,cache_write,output,calls,machine) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent,session_id,slot,model) DO UPDATE SET "
        "input=input+excluded.input, cache_read=cache_read+excluded.cache_read, "
        "cache_write=cache_write+excluded.cache_write, output=output+excluded.output, calls=calls+excluded.calls, "
        "machine=COALESCE(excluded.machine,machine)", slots)


def slot_fill():
    """Inside migrate's transaction, at each start: what the slots of each session with its four kinds lack against
    its totals goes into the slot of its last activity, where the costs reading counts the whole session, and never
    into one after the last report that changed it (`reported`, the hub's own clock). At the first start that is each
    session from before the slots; later it is what a release without them recorded (a rollback). SQL finds those
    sessions, so a start reads only them in Python. Their machine is not known.

    A release without the slots also renames and deletes agents without them. So first the slots of a session that no
    row of session_tokens holds under their agent go to the one agent whose row holds a session of that id, and the
    fill does not count that session again. The models of an agent that runs the owner's own model now take their
    own/ names (slot_model), as its reports name them."""
    in_transaction("slot_fill")
    accounts = team_read().get("accounts")
    owns = {name: local_model(conf, accounts) for name, conf in agents().items()}
    lost = read_rows("SELECT o.agent, o.session_id FROM (SELECT agent, session_id FROM token_slots GROUP BY agent, "
                     "session_id) o WHERE NOT EXISTS (SELECT 1 FROM session_tokens st WHERE st.agent=o.agent AND "
                     "st.session_id=o.session_id)")
    if lost:
        ids, holders = sorted({r["session_id"] for r in lost}), {}
        for at in range(0, len(ids), 500):
            for r in read_rows(f"SELECT agent, session_id FROM session_tokens WHERE session_id IN "
                               f"({','.join('?' * len(ids[at:at + 500]))})", tuple(ids[at:at + 500])):
                holders.setdefault(r["session_id"], []).append(r["agent"])
        DB.executemany("UPDATE OR IGNORE token_slots SET agent=? WHERE agent=? AND session_id=?",
                       [(holders[r["session_id"]][0], r["agent"], r["session_id"]) for r in lost
                        if len(holders.get(r["session_id"], ())) == 1])
    out = []
    for r in read_rows(f"SELECT st.*, s.agent AS slotted FROM session_tokens st LEFT JOIN (SELECT agent, session_id, "
                       f"{SLOT_SUMS} FROM token_slots GROUP BY agent, session_id) s ON s.agent=st.agent AND "
                       f"s.session_id=st.session_id WHERE st.input IS NOT NULL AND (s.agent IS NULL OR " +
                       " OR ".join(f"COALESCE(st.{k},0)>s.{k}" for k in SLOT_FIELDS) + ")"):
        try:
            own = owns.get(r["agent"], False)
            after = slot_split(r, slot_models(r["models"]), r["model"])
            if after is None:
                continue
            after = slot_named(after, own)
            have = {} if r["slotted"] is None else {
                h["model"]: [h[k] for k in SLOT_FIELDS] for h in read_rows(
                    f"SELECT model, {SLOT_SUMS} FROM token_slots WHERE agent=? AND session_id=? GROUP BY model",
                    (r["agent"], r["session_id"]))}
            kept = [sum(v[i] for v in have.values()) for i in range(len(SLOT_FIELDS))]
            grow = [max(0, sum(v[i] for v in after.values()) - kept[i]) for i in range(len(SLOT_FIELDS))]
            slot = slot_count(slot_of(min(t for t in (r["last_activity"], r["reported"]) if t is not None)))
        except (TypeError, ValueError, OverflowError):
            continue                    # a row that no code of the hub wrote: that session gets no slot
        out += [(r["agent"], r["session_id"], slot, m, *values, None)
                for m, values in slot_growth(have, after, grow, slot_model(r["model"], own)).items()]
    DB.executemany(
        "INSERT INTO token_slots(agent,session_id,slot,model,input,cache_read,cache_write,output,calls,machine) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent,session_id,slot,model) DO UPDATE SET "
        "input=input+excluded.input, cache_read=cache_read+excluded.cache_read, "
        "cache_write=cache_write+excluded.cache_write, output=output+excluded.output, calls=calls+excluded.calls",
        out)


# A goal's measured tokens: the sum of the totals of its sessions, each pair (agent, session id) once, which a session
# record of a task of the goal and of that agent names (DISTINCT), and the newest `reported` of them. This is the read
# of every goal from the rows themselves; it reads every session record of every task (thread_session_of), so the
# state reads the sums that the hub keeps (goal_token_sums, goal_token_triggers), and this read fills them at a start
# that installs their triggers (state_cursor_schema).
GOAL_TOKENS_LIVE = ("SELECT s.goal_id goal, SUM(st.total) total, COUNT(*) n, MAX(st.reported) at FROM session_tokens st "
                    "JOIN (SELECT DISTINCT t.goal_id, t.owner, json_extract(te.data, '$.session_id') sid FROM tasks t "
                    "JOIN thread_events te ON te.task=t.id AND te.type='session' WHERE t.goal_id IS NOT NULL) s "
                    "ON st.agent=s.owner AND st.session_id=s.sid GROUP BY s.goal_id")


def goal_tokens(goal_id):
    """(measured tokens of the goal's task sessions, newest `reported`), or (None, None) before any report. From the
    kept sum (goal_token_sums) while this process installed its triggers (cursor_on): the goal delta of each stream read
    every session record of every task, and every task with a step, 101 times as many SQLite steps at 25,000 tasks as at
    250 (R24's audit, 3 December 2026)."""
    if cursor_on():
        row = q1("SELECT total, at FROM goal_token_sums WHERE goal=?", (goal_id,))
        return (int(row["total"]), row["at"]) if row else (None, None)
    row = q1("SELECT SUM(st.total) total, MAX(st.reported) at FROM session_tokens st JOIN "
             "(SELECT DISTINCT t.owner, json_extract(te.data, '$.session_id') sid FROM tasks t "
             "JOIN thread_events te ON te.task=t.id AND te.type='session' WHERE t.goal_id=?) s "
             "ON st.agent=s.owner AND st.session_id=s.sid", (goal_id,))
    return (int(row["total"]), row["at"]) if row and row["total"] is not None else (None, None)


def all_goal_tokens():
    """goal_tokens of every goal, in one read: {goal: (tokens, newest `reported`)}, and no entry for a goal before
    any report. Each read of goal_tokens read every session event of every task (its index), so the Mac app's read of
    every goal every 3 seconds (GET /ui/state) read them once for each goal, under the hub's lock (11 November 2026).
    From the kept sums while their triggers are this process's (cursor_on), as goal_tokens."""
    rows = q("SELECT goal, total, at FROM goal_token_sums" if cursor_on() else GOAL_TOKENS_LIVE)
    return {r["goal"]: (int(r["total"]), r["at"]) for r in rows if r["total"] is not None}


def goal_token_triggers():
    """The triggers that keep goal_token_sums equal to GOAL_TOKENS_LIVE, one row for each goal with a measured session:
    `total`, `n` (its pairs that have a reading) and `at`. A pair (agent, session) joins a goal when a session record of
    a task of the goal and agent first names it, or the task takes the goal or the agent later (a session record can
    come before or after the session's first reading, and a rename moves tasks.owner and session_tokens.agent one table
    at a time); it leaves when no such record names it any more. A reading adds what its total grew by. Each step reads
    the records of one session (thread_session_of) or of one task (its UNIQUE index), never every goal task. Known
    limits, which no write of the hub makes (R24's readers, 3 December 2026): no step lowers `at`, so it stays the
    newest time that it was after the pair that gave it left the goal (a reading's delete, a task that moves to another
    goal or agent, a session record that moves or goes) and after a reading's `reported` went back (the hub's is the
    time of its reading); a session id that a record's JSON gives as a number matches no reading here (a CAST would take
    the index away), as in the hub's other joins of session records (each runtime writes a string); and no trigger
    follows tasks.needs or reads a row's time. The hub deletes no session record, reading or task, moves no task to
    another goal, and moves tasks.owner and session_tokens.agent together (rename_rows). To keep `at` exact when a pair
    leaves, a trigger would read every pair of the goal again."""
    sid = "json_extract({}.data, '$.session_id')"
    upsert = " ON CONFLICT(goal) DO UPDATE SET total=total+excluded.total, n=n+excluded.n, at=MAX(at, excluded.at)"

    def pair_in(goal, agent, session, but=""):
        """Whether a session record of a task of `goal` and of `agent` names `session`; `but` leaves one out."""
        return (f"EXISTS (SELECT 1 FROM thread_events e JOIN tasks o ON o.id=e.task WHERE e.type='session' AND "
                f"{sid.format('e')}={session} AND o.goal_id={goal} AND o.owner={agent}{but})")

    def goals_of(agent, session):
        """The goals whose pairs hold (agent, session)."""
        return (f"SELECT t.goal_id FROM thread_events e JOIN tasks t ON t.id=e.task WHERE e.type='session' AND "
                f"{sid.format('e')}={session} AND t.owner={agent} AND t.goal_id IS NOT NULL")

    def record_in(ref, but):
        """A session record `ref` (NEW) joins the goal of its task: its reading is added when no other record named
        the pair."""
        return (f"INSERT INTO goal_token_sums(goal,total,n,at) SELECT t.goal_id, st.total, 1, st.reported FROM tasks t "
                f"JOIN session_tokens st ON st.agent=t.owner AND st.session_id={sid.format(ref)} WHERE "
                f"{ref}.type='session' AND t.id={ref}.task AND t.goal_id IS NOT NULL AND NOT "
                f"{pair_in('t.goal_id', 't.owner', sid.format(ref), but)}{upsert};")

    def record_out(ref, but):
        """A session record `ref` (OLD) leaves: its reading is taken off when no other record names the pair."""
        goals = (f"SELECT t.goal_id FROM tasks t JOIN session_tokens st ON st.agent=t.owner AND "
                 f"st.session_id={sid.format(ref)} WHERE {ref}.type='session' AND t.id={ref}.task AND "
                 f"t.goal_id IS NOT NULL AND NOT {pair_in('t.goal_id', 't.owner', sid.format(ref), but)}")
        return (f"UPDATE goal_token_sums SET total=total-(SELECT st.total FROM tasks t JOIN session_tokens st ON "
                f"st.agent=t.owner AND st.session_id={sid.format(ref)} WHERE t.id={ref}.task), n=n-1 WHERE goal IN "
                f"({goals}); DELETE FROM goal_token_sums WHERE n<=0 AND goal=(SELECT goal_id FROM tasks WHERE "
                f"id={ref}.task);")

    def task_sessions(task, goal, agent, but=""):
        """The session ids of a task's records whose pair (agent, session) no other record of `goal` names."""
        return (f"SELECT {sid.format('r')} FROM thread_events r WHERE r.task={task} AND r.type='session' AND NOT "
                f"{pair_in(goal, agent, sid.format('r'), but)}")

    def task_out(task):
        """A task with OLD's goal and agent left that goal (another goal or agent, or its delete)."""
        gone = f"st.agent=OLD.owner AND st.session_id IN ({task_sessions(task, 'OLD.goal_id', 'OLD.owner')})"
        return (f"UPDATE goal_token_sums SET total=total-(SELECT COALESCE(SUM(st.total), 0) FROM session_tokens st "
                f"WHERE {gone}), n=n-(SELECT COUNT(*) FROM session_tokens st WHERE {gone}) WHERE goal=OLD.goal_id; "
                f"DELETE FROM goal_token_sums WHERE n<=0 AND goal=OLD.goal_id;")

    pair_old, pair_new = goals_of("OLD.agent", "OLD.session_id"), goals_of("NEW.agent", "NEW.session_id")
    reading_out = (f"UPDATE goal_token_sums SET total=total-OLD.total, n=n-1 WHERE goal IN ({pair_old}); "
                   f"DELETE FROM goal_token_sums WHERE n<=0 AND goal IN ({pair_old});")
    reading_in = (f"INSERT INTO goal_token_sums(goal,total,n,at) SELECT DISTINCT t.goal_id, NEW.total, 1, NEW.reported "
                  f"FROM thread_events e JOIN tasks t ON t.id=e.task WHERE e.type='session' AND "
                  f"{sid.format('e')}=NEW.session_id AND t.owner=NEW.agent AND t.goal_id IS NOT NULL{upsert};")
    task_in = (f"INSERT INTO goal_token_sums(goal,total,n,at) SELECT NEW.goal_id, s, c, m FROM (SELECT "
               f"SUM(st.total) s, COUNT(*) c, MAX(st.reported) m FROM session_tokens st WHERE NEW.goal_id IS NOT NULL "
               f"AND st.agent=NEW.owner AND st.session_id IN "
               f"({task_sessions('NEW.id', 'NEW.goal_id', 'NEW.owner', ' AND o.id<>NEW.id')})) WHERE c>0{upsert};")
    moved = "(OLD.goal_id IS NOT NEW.goal_id OR OLD.owner IS NOT NEW.owner)"
    bodies = {
        "record_insert": ("AFTER INSERT ON thread_events WHEN NEW.type='session'",
                          record_in("NEW", " AND e.id<>NEW.id")),
        "record_delete": ("AFTER DELETE ON thread_events WHEN OLD.type='session'", record_out("OLD", "")),
        "record_update": ("AFTER UPDATE OF task, type, data ON thread_events WHEN OLD.type='session' OR "
                          "NEW.type='session'", record_out("OLD", " AND e.id<>OLD.id") + " " +
                          record_in("NEW", " AND e.id<>NEW.id")),
        "task_update": (f"AFTER UPDATE OF goal_id, owner ON tasks WHEN {moved} AND (OLD.goal_id IS NOT NULL OR "
                        "NEW.goal_id IS NOT NULL)", task_out("NEW.id") + " " + task_in),
        "task_delete": ("AFTER DELETE ON tasks WHEN OLD.goal_id IS NOT NULL", task_out("OLD.id")),
        # (a new task of a goal whose id names records already: those of a deleted task with the same id)
        "task_insert": ("AFTER INSERT ON tasks WHEN NEW.goal_id IS NOT NULL", task_in),
        "reading_insert": ("AFTER INSERT ON session_tokens", reading_in),
        "reading_update": ("AFTER UPDATE OF total, reported ON session_tokens WHEN OLD.agent IS NEW.agent AND "
                           "OLD.session_id IS NEW.session_id AND (OLD.total IS NOT NEW.total OR OLD.reported IS NOT "
                           "NEW.reported)",
                           f"UPDATE goal_token_sums SET total=total+NEW.total-OLD.total, at=MAX(at, NEW.reported) "
                           f"WHERE goal IN ({pair_new});"),
        "reading_moved": ("AFTER UPDATE OF agent, session_id ON session_tokens WHEN OLD.agent IS NOT NEW.agent OR "
                          "OLD.session_id IS NOT NEW.session_id", reading_out + " " + reading_in),
        "reading_delete": ("AFTER DELETE ON session_tokens", reading_out)}
    return {f"cursor_goal_tokens_{name}": f"CREATE TRIGGER cursor_goal_tokens_{name} {when} BEGIN {body} END"
            for name, (when, body) in bodies.items()}


def budget_use(g):
    """The used share of the goal's money limit, or None without one. A money limit of 0 with recorded spending is
    used up. Tokens are measured, but no token limit counts (owner API 1.10), also an old goal's stored one."""
    money = json.loads(g["limits"])["money"]
    if not money:
        return None
    cap, spent = round(money["amount"] * 100), spent_cents(g["id"])
    return spent / cap if cap else (math.inf if spent else None)


def steer_view(r, files=None):
    """One steer as the owner's apps read it. attachments (owner API 1.223): its files as a message's files are
    (attachment_view); files: those views, given by a caller that read every steer's files at once (GET /ui/state),
    else read here. hand and runtime (owner feature message_hands): who sent it, as an owner's message says it
    (message_hand); the steer's session id stays in its row."""
    if files is None:
        files = [attachment_view(f) for f in read_rows("SELECT * FROM attachments WHERE message=? ORDER BY id",
                                                       (r["request_id"],))]
    return dict({"id": r["id"], "task": r["task"], "attempt": r["attempt"], "text": r["text"], "created": r["created"],
                 "read_at": r["read_at"], "request_id": r["request_id"], "client": r["client"], "attachments": files},
                **message_hand(r["hand"], r["session"]))


def budget_text(g):
    money = json.loads(g["limits"])["money"]
    return f"money {spent_cents(g['id']) / 100:.2f} of {money['amount']:.2f} {money['currency']}" if money else ""


def release_goal_holds(goal_id, by):
    """Resume the tasks that a goal pause held, each with a check when an outcome of it is unknown, as
    release_subtasks."""
    resumed, still = [], []
    for r in q("SELECT h.task FROM goal_holds gh JOIN holds h ON h.id=gh.hold WHERE gh.goal=? AND h.state<>'released' "
               "ORDER BY h.task", (goal_id,)):
        try:
            release_hold(r["task"], "check", by, via="goal")
            resumed.append(r["task"])
        except ToolError:
            still.append(r["task"])
    q("DELETE FROM goal_holds WHERE goal=?", (goal_id,))
    return resumed, still


def budget_pause(g):
    """An active goal whose money budget is used up takes no new task. Money is recorded before it is spent, so its
    running tasks continue. Tokens never pause a goal or hold a task (owner API 1.10)."""
    if g["state"] != "active" or (budget_use(g) or 0) < 1:
        return False
    q("UPDATE goals SET state='paused', paused_by='budget', revision=revision+1, updated=?, idle_since=NULL WHERE id=?",
      (now(), g["id"]))
    goal_history(g["id"], "hub", "budget", f"The money budget is used up ({budget_text(g)}). No new task starts.")
    emit(manager_name(), "say", f"[goal {gref(g['id'])}] {g['title']} has used up its money budget ({budget_text(g)}). "
         f"No new task starts for it; running tasks continue. Raise Needs you so that the owner can raise the limit or "
         f"drop the goal.")
    return True


def limits_text(limits):
    money = limits["money"]
    parts = [f"money {money['amount']:.2f} {money['currency']}" if money else "no money without the owner",
             f"deadline {goal_time(limits['deadline'])}" if limits["deadline"] else "no deadline"]
    text = "Limits: " + "; ".join(parts) + "."
    if limits["not_to_do"]:
        text += " Never: " + "; ".join(limits["not_to_do"]) + "."
    return text


def goal_reads():
    """What goal_view reads for each goal, read once for all of them: (all_goal_tokens(), all_step_parts())."""
    return all_goal_tokens(), all_step_parts()


def goal_view(g, reads=None, include_plan=True):
    """One goal as the owner's apps show it. reads: goal_reads(), so that a view of every goal reads its tokens and the
    parts of its steps once; without it, the goal reads its own. include_plan False: `plan` is [] and no step or part
    is read (GET /ui/goals/<id>?include_plan=0, goal_read)."""
    read = q1("SELECT read_at FROM events WHERE id=?", (g["event_id"],)) if g["event_id"] else None
    if reads is None:
        tokens, measured_at = goal_tokens(g["id"])  # one read for both: it joins the goal's tasks to their sessions
        parts_of = None
    else:
        (tokens, measured_at), parts_of = reads[0].get(g["id"], (None, None)), reads[1]
    return {"id": g["id"], "title": g["title"], "text": g["text"], "state": g["state"], "paused_by": g["paused_by"],
            "revision": g["revision"], "limits": json.loads(g["limits"]), "spent": spent_cents(g["id"]) / 100,
            "tokens_used": tokens, "tokens_measured_at": measured_at,
            "next_step": live_next_step(g, parts_of),
            "plan": [step_view(s, parts_of) for s in plan_steps(g["id"])] if include_plan else [],
            "wake_at": g["wake_at"], "result": g["result"],
            "created": g["created"], "updated": g["updated"], "read_at": read["read_at"] if read else None,
            "reviewed_at": g["reviewed_at"], "request_id": g["request_id"],
            "marker": {"kind": g["marker_kind"], "since": g["marker_since"], "detail": g["marker_detail"]}
            if g["marker_kind"] else None}


def goal_ref(value):
    m = GOAL_REF.match(str(value or ""))
    if not m:
        raise ToolError(f"'{value}' is not a goal id. Use the form G-3.")
    g = goal_row(int(m.group(1)))
    if not g:
        raise ToolError(f"There is no goal G-{m.group(1)}.")
    return g


def task_goal(value):
    """create_task: G-<id> links the task to an active goal. Other text stays a plain label, as before 1.3."""
    if not GOAL_REF.match(str(value or "")):
        return None
    g = goal_ref(value)
    budget = "its money budget is used up; raise Needs you so that the owner can raise the limit"
    if g["state"] != "active":
        why = {"paused": "the owner paused it" if g["paused_by"] == "owner" else
               budget if (budget_use(g) or 0) >= 1 else "the hub paused it for a budget; the owner resumes it",
               "done": "it is done", "dropped": "the owner dropped it"}[g["state"]]
        raise ToolError(f"No new task for {gref(g['id'])}: {why}.")
    if (budget_use(g) or 0) >= 1:
        raise ToolError(f"No new task for {gref(g['id'])}: {budget}.")
    return g["id"]


def parse_wake(value, field="wake_at", within=366 * 86400):
    """An ISO date or date and time in the fleet's own time zone. A date alone means the review hour of that day.
    One parser for every "at this time" the fleet takes: a goal's wake_at and a reminder's at (asking_and_waiting)."""
    import datetime
    _, hour, zone = goal_settings()
    text = str(value).strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            at = datetime.datetime.fromisoformat(text).replace(hour=hour, tzinfo=zone)
        else:
            at = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
            at = at if at.tzinfo else at.replace(tzinfo=zone)
    except ValueError:
        raise ToolError(f"{field} must be an ISO date or date and time, for example 2026-10-14 or 2026-10-14T09:00. "
                        f"A time with no zone is read in the fleet's own time zone.")
    ts = at.timestamp()
    if not now() < ts or (within is not None and ts > now() + within):
        raise ToolError(f"{field} must be in the future" + (" and within one year." if within is not None else "."))
    return ts


def goal_tasks_text(goal_id):
    rows = q("SELECT id, state FROM tasks WHERE goal_id=? ORDER BY id", (goal_id,))
    return ", ".join(f"{tref(t['id'])} {t['state']}" for t in rows) or "none"


def goal_block(g):
    """One open goal, where it stands today."""
    v = goal_view(g)
    out = [f"{gref(g['id'])} [{g['state']}{' by ' + g['paused_by'] if g['paused_by'] else ''}] {g['title']}",
           "  " + limits_text(v["limits"])]
    money = v["limits"]["money"]
    if money:
        out.append(f"  Recorded spending: {v['spent']:.2f} of {money['amount']:.2f} {money['currency']}. "
                   f"Record each spend with record_spend, before it is spent.")
    if v["tokens_used"] is not None:
        out.append(f"  Measured tokens: {v['tokens_used']:,} (no token limit).")
    step = v["next_step"]
    out.append("  Next step: " + (f"{step['text']}" + (f" ({tref(step['task'])})" if step["task"] else "") if step else "none")
               + (f"; look again {goal_time(g['wake_at'])}" if g["wake_at"] else ""))
    if g["marker_kind"]:
        out.append(f"  NEEDS ATTENTION: {g['marker_kind'].replace('_', ' ')}. {g['marker_detail']}")
    out += plan_lines(g["id"])
    out.append("  Tasks: " + goal_tasks_text(g["id"]))
    out.append("  Goal text: " + g["text"])
    return out


def goal_line(g):
    """One closed goal, in one line."""
    return (f"{gref(g['id'])} [{g['state']}] {g['title']} — "
            + (g["result"] or "no result written") + f" ({goal_time(g['updated'])})")


def goal_story(g):
    """One goal in full: its plan, where it stands, and how it was managed. The history rows are written as the goal
    is worked on (created, plan, next step, review, spend, budget, and the owner's own pause, resume, done and drop),
    and this is the one place that reads them back. A manager whose session is gone reads the plan and the story here
    and carries on, because neither was ever only in that session."""
    if g["state"] in GOAL_OPEN:
        out = goal_block(g)
    else:
        out = ([f"{gref(g['id'])} [{g['state']}] {g['title']}",
                "  Result: " + (g["result"] or "none written.")]
               + plan_lines(g["id"])
               + ["  Tasks: " + goal_tasks_text(g["id"]), "  Goal text: " + g["text"]])
    out.append(f"  Written {goal_time(g['created'])}; last changed {goal_time(g['updated'])}.")
    rows = q("SELECT ts, by, kind, detail FROM goal_history WHERE goal=? ORDER BY id DESC LIMIT ?",
             (g["id"], GOAL_HISTORY))
    if not rows:
        out.append("  Nothing is recorded of how it was managed.")
        return out
    older = q1("SELECT COUNT(*) n FROM goal_history WHERE goal=?", (g["id"],))["n"] - len(rows)
    out.append("  How it was managed:")
    out += [f"    {goal_time(h['ts'])} {h['by']} {h['kind'].replace('_', ' ')}"
            + (f": {h['detail']}" if h["detail"] else "") for h in reversed(rows)]
    if older > 0:
        out.append(f"    ({older} older line{'s are' if older != 1 else ' is'} not shown.)")
    return out


def goal_look_back(rows, heading, more):
    """A list of goals to look back at: one line each, and how to open one."""
    out = [heading] + ["  " + goal_line(g) for g in rows[:GOAL_LOOK_BACK]]
    if len(rows) > GOAL_LOOK_BACK:
        out.append(f"  ({len(rows) - GOAL_LOOK_BACK} more. {more})")
    out.append('see_goals with goal="G-<id>" gives one of them in full, with how it was managed.')
    return "\n".join(out)


def t_see_goals(agent, a):
    """The goals the fleet is working on, one goal in full, the closed ones, or a search over them all. The default
    leaves the closed ones out, so a long-lived fleet does not put every goal it ever had into a session."""
    if a.get("goal") not in (None, ""):
        return "\n".join(goal_story(goal_ref(a["goal"])))
    find = str(a.get("search") or "").strip()
    if find:
        if len(find) < 2:
            raise ToolError("Search for at least two characters.")
        rows = [g for g in q("SELECT * FROM goals ORDER BY id DESC")
                if find.lower() in f"{g['title']}\n{g['text']}\n{g['result'] or ''}".lower()]
        if not rows:
            return f'No goal has "{find}" in its title, its text or its result.'
        return goal_look_back(rows, f'{len(rows)} goal{"s" if len(rows) != 1 else ""} with "{find}", the newest '
                                    f'first:', "Use more words.")
    closed = q("SELECT * FROM goals WHERE state NOT IN ('active','paused') ORDER BY id DESC")
    if a.get("closed"):
        if not closed:
            return "No goal is closed yet."
        return goal_look_back(closed, f'{len(closed)} closed goal{"s" if len(closed) != 1 else ""}, the newest '
                                      f'first:', 'Find an older one with search="<words>".')
    rows = q("SELECT * FROM goals WHERE state IN ('active','paused') ORDER BY id")
    back = (f'Looking back: {len(closed)} closed goal{"s" if len(closed) != 1 else ""}. see_goals with closed=true, '
            f'with search="<words>" over every goal, or with goal="G-<id>" for one in full and how it was managed.'
            if closed else 'see_goals with goal="G-<id>" gives one goal in full, with how it was managed.')
    if not rows:
        return ("No goal is open. A goal comes from the owner's own words: when they say in chat what they want "
                "the fleet to reach, write it down with update_goal (no goal, with title and text). Chat is still no "
                "task.\n" + back)
    out = []
    for g in rows:
        out += goal_block(g)
    out.append(back)
    return "\n".join(out)


def goal_from_words(agent, a):
    """A goal the owner asked for in his chat, written down. He fills in no form: he says what he wants the fleet to
    reach, and the agent that heard it records it here. The goal carries no limits, so every spend on it stays the
    owner's to approve (record_spend refuses one without a budget)."""
    try:
        title = goal_text(a.get("title"), "title", 200, True)
        text = goal_text(a.get("text"), "text", 8000)
    except ValueError as e:
        raise ToolError(f"To write down a new goal, leave goal out and give a title and the goal itself: {e}.") from None
    guard(agent, title, text)
    command, stored = agent_write(agent, "update_goal", a, {"title": title, "text": text})
    if stored:
        return stored["text"]
    t0 = now()
    limits = json.dumps({"money": None, "tokens": None, "deadline": None, "not_to_do": []})
    with transaction():
        gid = DB.execute("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                         "VALUES(?,?,'active',1,?,?,?,?)", (title, text, limits, t0, t0, command[1])).lastrowid
        DB.execute("INSERT INTO goal_history(goal,ts,by,kind,detail) VALUES(?,?,?,?,?)",
                   (gid, t0, agent, "created", title))
        said = (f"{gref(gid)} is written down: {title}. Plan it: create its tasks with goal=\"{gref(gid)}\", then "
                f"call update_goal with a next step or a wake_at date. It has no money budget, so raise Needs you "
                f"before any spend.")
        keep_command(command, {"goal": gid, "text": said}, t0)
    return said


def goal_task(g, task, what):
    """A task id that must belong to this goal: the one that carries a step of its plan."""
    t = q1("SELECT goal_id FROM tasks WHERE id=?", (task,))
    if not t or t["goal_id"] != g["id"]:
        raise ToolError(f"{what} must be a task of {gref(g['id'])}.")
    return task


def plan_write(agent, g, a, t0):
    """Write a step of the goal's plan, or change one. A step is its words, at most the task that carries it and one
    of GOAL_STEP_STATES, so the plan stays words and not a form. Returns (what to say, the next step it decides).

    The step the manager is on is the goal's next step, so a state write decides next_step and next_task from the
    plan itself: nothing is written in two places."""
    words = str(a.get("step") or "").strip()
    which = parse_id(a["step_id"], "step") if a.get("step_id") not in (None, "") else None
    task = goal_task(g, parse_task(a["step_task"]), "step_task") if a.get("step_task") not in (None, "") else None
    state = str(a.get("step_state") or "").strip().lower() or None
    if state and state not in GOAL_STEP_STATES:
        raise ToolError(f"step_state is one of {', '.join(GOAL_STEP_STATES)}.")
    if len(words) > 1000:
        raise ToolError("A step is at most 1000 characters. Write the plan as several steps.")
    guard(agent, words)
    if which is None:
        if not words:
            raise ToolError("Give step with the words of a new step, or step_id with what to change about one.")
        rows = plan_steps(g["id"])
        if len(rows) >= GOAL_PLAN_MAX:
            raise ToolError(f"{gref(g['id'])} already has {GOAL_PLAN_MAX} steps. Close the ones that are done, or "
                            f"make the rest a goal of its own.")
        n, stands = (rows[-1]["n"] + 1 if rows else 1), state or "todo"
        ins("INSERT INTO goal_steps(goal,n,text,task,state,created,updated) VALUES(?,?,?,?,?,?,?)",
            (g["id"], n, words, task, stands, t0, t0))
        goal_history(g["id"], agent, "plan", f"step {n} [{stands}]: {words}"
                     + (f" ({tref(task)} carries it)" if task else ""))
        said = f"Step {n} of {gref(g['id'])} is written [{stands}]."
    else:
        s = q1("SELECT * FROM goal_steps WHERE goal=? AND n=?", (g["id"], which))
        if not s:
            raise ToolError(f"{gref(g['id'])} has no step {which}. see_goals with goal=\"{gref(g['id'])}\" gives "
                            f"its plan.")
        if not (words or task is not None or state):
            raise ToolError("To change step " + str(which) + ", give its new words in step, the task that carries it "
                            "in step_task, or its state in step_state.")
        # manager_as_lead: a step split across several agents is one piece of work, so it ends when every part has.
        # This is deliver_result's refusal for a lead's subtasks, one level up, and for the same reason.
        if state == "done" and (left := open_step_parts(s["id"])):
            raise ToolError(f"Step {which} of {gref(g['id'])} is split and still has open parts: "
                            + ", ".join(f"{tref(r['id'])} ({r['owner']})" for r in left)
                            + ". Check or cancel each part first; a part that failed makes the step failed or "
                              "blocked, not done.")
        sets, args = ["updated=?"], [t0]
        for column, value in (("text", words or None), ("task", task), ("state", state)):
            if value is not None:
                sets.append(f"{column}=?")
                args.append(value)
        q(f"UPDATE goal_steps SET {', '.join(sets)} WHERE id=?", (*args, s["id"]))
        parts = ([f"is {state}"] if state else []) + ([f"{tref(task)} carries it"] if task is not None else []) \
            + ([f'"{words}"'] if words else [])
        goal_history(g["id"], agent, "plan", f"step {which} " + ", ".join(parts))
        said = f"Step {which} of {gref(g['id'])} is changed."
    if not state:
        return said, None                   # the plan grew or was reworded: the goal's next step is not this call's
    rows = plan_steps(g["id"])
    n = which if which is not None else rows[-1]["n"]
    changed = next(s for s in rows if s["n"] == n)
    on = changed if changed["state"] == "doing" else next((s for s in rows if s["state"] == "doing"), None)
    if not on:
        said += f" {gref(g['id'])} has no step being worked on now: say which one is next."
    elif on["n"] == n:
        said += f" It is the next step of {gref(g['id'])} now."
    else:
        said += f" Step {on['n']} is the next step."
    return said, (on["text"], on["task"], on["id"]) if on else (None, None, None)


def t_update_goal(agent, a):
    if a.get("goal") in (None, ""):
        return goal_from_words(agent, a)
    g = goal_ref(a.get("goal"))
    if g["state"] in ("done", "dropped"):
        raise ToolError(f"{gref(g['id'])} is {g['state']}. Only the owner can reopen it.")
    step, note, result = (str(a.get(k) or "").strip() for k in ("next_step", "note", "result"))
    wake = parse_wake(a["wake_at"]) if a.get("wake_at") not in (None, "") else None
    task = parse_task(a["next_task"]) if a.get("next_task") not in (None, "") else None
    plan = any(a.get(k) not in (None, "") for k in ("step", "step_id", "step_task", "step_state"))
    if not (step or wake or note or result or plan):
        raise ToolError("Give a step of the plan (step, step_id, step_task, step_state), a next_step, a wake_at "
                        "date, a note or a result.")
    if result and plan:
        raise ToolError("Close the goal in a call of its own: a result ends it, so a step of its plan says nothing.")
    if task is not None:
        t = q1("SELECT goal_id FROM tasks WHERE id=?", (task,))
        if not step or not t or t["goal_id"] != g["id"]:
            raise ToolError(f"next_task must be a task of {gref(g['id'])}, given together with next_step.")
    if len(step) > 1000 or len(note) > 2000 or len(result) > 8000:
        raise ToolError("next_step is at most 1000 characters, note 2000 and result 8000.")
    guard(agent, step, note, result)
    t0 = now()
    if result:
        left = q(f"SELECT id FROM tasks WHERE goal_id=? AND {OPEN_TASK} ORDER BY id", (g["id"],))
        if left:
            raise ToolError(f"{gref(g['id'])} still has open tasks: {', '.join(tref(r['id']) for r in left)}. "
                            f"Finish or cancel them first.")
        q("UPDATE goals SET state='done', paused_by=NULL, result=?, revision=revision+1, updated=?, reviewed_at=?, "
          "marker_kind=NULL, marker_since=NULL, marker_detail=NULL, idle_since=NULL WHERE id=?", (result, t0, t0, g["id"]))
        goal_history(g["id"], agent, "done", result)
        return f"{gref(g['id'])} is done.{goal_rules_said(g['id'])} Report the checked result to the owner with tell_owner."
    said, derived = plan_write(agent, g, a, t0) if plan else ("", None)
    sets, args = ["reviewed_at=?"], [t0]
    if step:
        # Words of its own, tied to no step of the plan: next_step_id goes back to none, so live_next_step judges
        # this one by next_task alone.
        sets += ["next_step=?", "next_task=?", "next_step_id=?", "next_set=?"]
        args += [step, task, None, t0]
    elif derived:                       # the plan decided it, (None, None, None) included: the step it was on ended
        sets += ["next_step=?", "next_task=?", "next_step_id=?", "next_set=?"]
        args += [*derived, t0]
    if wake:
        sets.append("wake_at=?")
        args.append(wake)
    with transaction():
        DB.execute(f"UPDATE goals SET {', '.join(sets)} WHERE id=?", (*args, g["id"]))
        if wake:        # plan C13: the hub brings the manager back to the goal at that time, once; a new time replaces it
            DB.execute("UPDATE reminders SET done=1 WHERE goal=? AND done=0", (g["id"],))
            DB.execute("INSERT INTO reminders(due,note,agent,goal,created) VALUES(?,?,?,?,?)",
                       (wake, f"{gref(g['id'])} {g['title']}: you planned to look at this goal again now. Check its "
                              f"tasks and results with see_goals, then call update_goal with a next step or a date.",
                        agent, g["id"], t0))
    if step or wake:
        detail = [step + (f" ({tref(task)})" if task else "")] if step else []
        goal_history(g["id"], agent, "next_step", "; ".join(detail + ([f"look again {goal_time(wake)}"] if wake else [])))
    if note:
        goal_history(g["id"], agent, "review", note)
    return said or f"{gref(g['id'])} updated."


def t_record_spend(agent, a):
    g = goal_ref(a.get("goal"))
    if g["state"] != "active":
        raise ToolError(f"{gref(g['id'])} is {g['state']}. Record no spend for it and approve none.")
    money = json.loads(g["limits"])["money"]
    if not money:
        raise ToolError(f"{gref(g['id'])} has no money budget. Do not approve the spend: raise Needs you, "
                        f"because only the owner decides.")
    try:
        cents = cents_of(float(a.get("amount")), "amount")
    except (TypeError, ValueError):
        raise ToolError("amount must be a number with at most two decimals.")
    currency = str(a.get("currency") or "").strip().upper()
    what = str(a.get("what") or "").strip()
    if cents <= 0 or currency != money["currency"] or not 1 <= len(what) <= 500:
        raise ToolError(f"Record a spend of more than 0 in {money['currency']}, and say in at most 500 characters what it pays for.")
    task = parse_task(a["task"]) if a.get("task") not in (None, "") else None
    if task is not None and not named_task(agent, task):       # a narrowed pair's task too (narrowed_from)
        raise ToolError(f"There is no task {tref(task)}.")
    guard(agent, what)
    spent, cap = spent_cents(g["id"]), round(money["amount"] * 100)
    if spent + cents > cap:
        raise ToolError(f"Refused: this spend would pass the budget of {gref(g['id'])} ({spent / 100:.2f} of "
                        f"{cap / 100:.2f} {currency} recorded). Do not approve it. Raise Needs you so that the owner can "
                        f"raise the limit.")
    sid = ins("INSERT INTO spends(goal,cents,currency,what,task,by,created) VALUES(?,?,?,?,?,?,?)",
              (g["id"], cents, currency, what, task, agent, now()))
    goal_history(g["id"], agent, "spend", f"S-{sid}: {cents / 100:.2f} {currency} for {what}")
    return (f"Recorded S-{sid}. {gref(g['id'])} has recorded {(spent + cents) / 100:.2f} of {cap / 100:.2f} {currency}."
            + (" The budget is used up: no new task starts for this goal." if spent + cents >= cap else ""))


def goal_sweep(t0):
    """Fixed checks on every open goal, from the hub tick. No AI turn: the manager gets a message only for a
    budget step and a goal that newly needs attention, and both wait for its next read, an hour at most
    (LATER_SAY). There is no daily review (plan C13): a goal reaches the manager through its markers, which are
    state, and through its own wake_at, which is a reminder at that time."""
    mgr = manager_name()
    minutes = goal_settings()[0]
    for g in q("SELECT * FROM goals WHERE state IN ('active','paused') ORDER BY id"):
        share = budget_use(g)
        if not budget_pause(g) and not g["warned"] and share is not None and 0.8 <= share < 1:
            q("UPDATE goals SET warned=1 WHERE id=?", (g["id"],))
            emit(mgr, "say", f"[goal {gref(g['id'])}] {g['title']} has used {share:.0%} of its budget ({budget_text(g)}). "
                 f"Plan the rest within the limit.", extra=LATER_SAY)
        g = goal_row(g["id"])
        planned = live_next_step(g) or (g["wake_at"] and g["wake_at"] > t0)
        if g["state"] == "active" and not planned and not g["idle_since"]:
            q("UPDATE goals SET idle_since=? WHERE id=?", (t0, g["id"]))
        elif (planned or g["state"] != "active") and g["idle_since"]:
            q("UPDATE goals SET idle_since=NULL WHERE id=?", (g["id"],))
        g = goal_row(g["id"])
        kind, detail = goal_marker(g, t0, share)
        if kind != g["marker_kind"]:
            q("UPDATE goals SET marker_kind=?, marker_since=?, marker_detail=? WHERE id=?",
              (kind, t0 if kind else None, detail, g["id"]))
        elif kind and detail != g["marker_detail"]:
            q("UPDATE goals SET marker_detail=? WHERE id=?", (detail, g["id"]))
    if t0 - float(kv_get("goal_sweep_at") or 0) >= minutes * 60:
        kv_set("goal_sweep_at", t0)
        lines, sig = [], []
        for g in q("SELECT * FROM goals WHERE state IN ('active','paused') ORDER BY id"):
            deadline = json.loads(g["limits"])["deadline"]
            if g["marker_kind"]:
                lines.append(f"{gref(g['id'])} {g['title']}: {g['marker_kind'].replace('_', ' ')}. {g['marker_detail']}")
                sig.append(f"{g['id']}:{g['marker_kind']}")
            if deadline and t0 < deadline <= t0 + 86400:
                lines.append(f"{gref(g['id'])} {g['title']}: due {goal_time(deadline)}.")
                sig.append(f"{g['id']}:due")
        if sweep_news("goal_sweep_sig", sig):
            emit(mgr, "say", "[hub] Goal sweep. These goals need you:\n" + "\n".join(lines) +
                 "\nFor each one, act, then call update_goal with a next step or a date.", extra=LATER_SAY)


def goal_marker(g, t0, share):
    """Why an open goal needs attention, the first that applies, or (None, None)."""
    if g["state"] not in ("active", "paused"):
        return None, None
    deadline = json.loads(g["limits"])["deadline"]
    if g["paused_by"] == "budget":
        if (share or 0) >= 1:
            return "budget_reached", f"The budget is used up ({budget_text(g)}). The owner can raise the limit."
        return "budget_reached", ("The hub paused this goal for a token limit, which Fleet no longer uses. It stays "
                                  "paused until the owner resumes it.")
    if deadline and deadline < t0:
        return "deadline_passed", f"The deadline was {goal_time(deadline)}."
    stalled = q1(f"SELECT id, stalled_reason FROM tasks WHERE goal_id=? AND {OPEN_TASK} AND stalled_since IS NOT NULL "
                 "ORDER BY id LIMIT 1", (g["id"],))
    if stalled:
        return "task_stalled", f"{tref(stalled['id'])}: {stalled['stalled_reason'] or 'it has no live path'}."
    waiting = plan_blocked_step(g["id"])
    if waiting:
        return "plan_blocked", f"Every step of the plan waits on something. Step {waiting['n']}: {waiting['text']}"
    # plan C13: the manager had its turn since the goal lost its next step, and ended it without one
    if g["state"] == "active" and g["idle_since"] and turn_ended(manager_name()) > g["idle_since"]:
        return "no_next_step", "The goal has no next step and no date."
    if share is not None and 0.8 <= share < 1:
        return "budget_near", f"{share:.0%} of the budget is used ({budget_text(g)})."
    if share is not None and share >= 1:
        return "budget_reached", f"The budget is used up ({budget_text(g)}). The owner can raise the limit."
    return None, None


def goal_state_change(g, action, note):
    """Carry out one owner state action. Returns the extra result fields."""
    gid, mgr = g["id"], manager_name()
    open_tasks = [r["id"] for r in q(f"SELECT id FROM tasks WHERE goal_id=? AND {OPEN_TASK} ORDER BY id", (gid,))]
    if action == "resume" and g["paused_by"] == "budget" and (budget_use(g) or 0) >= 1:
        raise Refusal(409, "the money budget is still used up; raise the limit first")
    if action == "done" and open_tasks:
        raise Conflict(f"{gref(gid)} still has open tasks", open_tasks=open_tasks)
    extra = {}
    if action in ("pause", "drop"):
        kind = "pause" if action == "pause" else "stop"
        holds = []
        for tid in open_tasks:
            try:
                h, changed = request_hold(tid, kind, "owner", note or f"{gref(gid)} {'paused' if kind == 'pause' else 'dropped'}")
            except ToolError:
                continue
            if changed and action == "pause":
                q("INSERT OR REPLACE INTO goal_holds(hold,goal) VALUES(?,?)", (h["id"], gid))
            holds.append(h["id"])
        extra["holds"] = holds
    if action == "resume":
        resumed, still = release_goal_holds(gid, "owner")
        extra.update(resumed=resumed, still_held=still)
    if action != "pause":
        q("DELETE FROM goal_holds WHERE goal=?", (gid,))
    state = GOAL_ACTIONS[action][1]
    q("UPDATE goals SET state=?, paused_by=?, result=CASE WHEN ?='reopen' THEN NULL ELSE result END, idle_since=NULL, "
      "marker_kind=NULL, marker_since=NULL, marker_detail=NULL, review_asked=NULL, revision=revision+1, updated=? "
      "WHERE id=?", (state, "owner" if action == "pause" else None, action, now(), gid))
    goal_history(gid, "owner", {"pause": "paused", "resume": "resumed", "done": "done", "drop": "dropped",
                                "reopen": "reopened"}[action], note)
    tasks = ", ".join(tref(t) for t in open_tasks) or "none"
    say = {"pause": f"The owner paused {gref(gid)} ({g['title']}). Its open tasks are being paused: {tasks}. "
                    f"Create no task for it until the owner resumes it.",
           "resume": f"The owner resumed {gref(gid)} ({g['title']}). Resumed: "
                     f"{', '.join(tref(t) for t in extra.get('resumed', [])) or 'none'}; still held: "
                     f"{', '.join(tref(t) for t in extra.get('still_held', [])) or 'none'}. "
                     f"Plan the next step and call update_goal.",
           "done": f"The owner closed {gref(gid)} ({g['title']}) as done.",
           "drop": f"The owner dropped {gref(gid)} ({g['title']}). The owner asks you to cancel its open tasks: {tasks}. "
                   f"They are being stopped now. Create no new task for it.",
           "reopen": f"The owner reopened {gref(gid)} ({g['title']}). Plan it again: create tasks with goal=\"{gref(gid)}\" "
                     f"and call update_goal."}[action]
    if action in ("pause", "done", "drop"):     # T-12995: the rules that name it, for the manager to change or pause
        say += goal_rules_said(gid)
    emit(mgr, "say", f"[goal {gref(gid)}] {say}" + (f" Owner's note: {note}" if note else ""))
    return extra


PROFILE_KEYS = {"character": ("Character",), "responsible_for": ("Responsible for",),
                "may_do": ("May do without asking", "What you may decide without the owner"),
                "must_ask": ("Must ask first", "What goes to the owner (Needs you)"),
                "knowledge": ("Knowledge",), "logins": ("Logins it may use", "Logins"),
                "knowledge_files": ("Knowledge files",)}
PROFILE_REQUIRED = ("character", "responsible_for", "may_do", "must_ask")
SECTION_LINE = re.compile(r"^\*\*([^*\n]+?)\.\*\*[ \t]*(.*)$")
BLOCK_START = re.compile(r"^(?:[-*+] |\d+[.)] |#|>|\||```)")


def profile_key(title):
    for key, titles in PROFILE_KEYS.items():
        if title.lower() in (t.lower() for t in titles):
            return key
    return "other"


def parse_profile(text):
    """Each **<Title>.** paragraph of a profile file is one section."""
    found, current = [], None
    for line in text.replace("\r\n", "\n").split("\n"):
        m = SECTION_LINE.match(line)
        if m:
            current = (m.group(1).strip(), [m.group(2)] if m.group(2).strip() else [])
            found.append(current)
        elif current is not None:
            current[1].append(line)
    sections, seen = [], set()
    for title, lines in found:
        key = profile_key(title)
        key = "other" if key in seen else key
        seen.add(key)
        sections.append({"key": key, "title": title, "text": "\n".join(lines).strip()})
    return sections


# The manager proposes changes to its own profile in a plan of team changes, which the owner's press makes (owner API
# 1.214), so an owner's save keeps the opening that a new fleet's manager profile ships with (publish/profiles/
# manager.md, which holds these words) instead of the workers' line.
MANAGER_OPENING = ("Written by the owner. The manager reads it at every start, and proposes changes to it in a plan "
                   "of team changes, which take effect on the owner's yes.\n\nThis file says what the manager is for "
                   "and what the owner does and does not let it do. How a tool is called is never here: a tool's own "
                   "description is its current contract and says what the tool is for and when to reach for it, and "
                   "`RULES.md` says how the work goes. Those two travel with the hub and are always the hub's own; "
                   "this file is the owner's and no update ever touches it, so anything in it that restated a tool "
                   "would go stale here and nowhere else.")


def render_profile(agent, sections):
    """The one form in which the hub writes a profile, so that a read after a save gives the same sections."""
    opening = MANAGER_OPENING if agent == manager_name() else "Written by the owner. Agents cannot change it."
    out = [f"# Profile: {agent}", "", opening, ""]
    for s in sections:
        if BLOCK_START.match(s["text"]):
            out += [f"**{s['title']}.**", "", s["text"], ""]
        else:
            out += [f"**{s['title']}.** {s['text']}", ""]
    return "\n".join(out).rstrip("\n") + "\n"


def profile_sections(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise ValueError("sections must be a list of 1 to 16 sections")
    sections, counts = [], {}
    for s in value:
        if not isinstance(s, dict) or set(s) != {"key", "title", "text"}:
            raise ValueError("each section needs exactly key, title and text")
        key = s["key"]
        if key not in PROFILE_KEYS and key != "other":
            raise ValueError(f"unknown section key {key!r}")
        title = s["title"].strip() if isinstance(s["title"], str) else ""
        title = title[:-1].rstrip() if title.endswith(".") else title
        if not 1 <= len(title) <= 80 or "\n" in title or "*" in title:
            raise ValueError("a section title is 1 to 80 characters on one line, without *")
        if profile_key(title) != key:
            raise ValueError(f"the title {title!r} does not belong to the key {key}" if key == "other" else
                             f"the {key} section needs one of these titles: {', '.join(PROFILE_KEYS[key])}")
        text = goal_text(s["text"], f"the text of {title}", 8000)
        if any(SECTION_LINE.match(line) for line in text.split("\n")):
            raise ValueError(f"a line in {title} starts like a section title (**...**)")
        if key == "knowledge_files":
            knowledge_list(text)
        counts[key] = counts.get(key, 0) + 1
        sections.append({"key": key, "title": title, "text": text})
    for key in PROFILE_KEYS:
        if counts.get(key, 0) > 1 or (key in PROFILE_REQUIRED and counts.get(key) != 1):
            raise ValueError(f"a profile needs {'exactly' if key in PROFILE_REQUIRED else 'at most'} one {key} section")
    return sections


def git_blob(rev, path):
    """A committed file's exact bytes, or None. A file of a whole commit id comes from kit_files, which keeps it. An
    owner's knowledge file comes from the hub's store (R15) whatever the revision, and from the ref only while the store
    does not hold it (settle_owner_knowledge)."""
    if owner_store_path(path):
        try:
            data = owner_knowledge_bytes(path)
        except OwnerFileUnread:
            return None
        if data is not None:
            return data
    if isinstance(rev, str) and COMMIT_ID.fullmatch(rev):
        return kit_files(rev, (path,))[path]
    try:
        r = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "show", f"{rev}:{path}"], capture_output=True, timeout=30,
                           stdin=subprocess.DEVNULL, env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


class KitUnread(Exception):
    """git gave no answer now for a file of the configuration ref (kit_file): a read that failed, not a missing file."""


def kit_file(rev, path):
    """A committed file's exact bytes at commit `rev`, or None when the commit holds no file at `path`. git_blob gives
    None for a read that failed as for no file; for its None this asks git once more with kit_batch, which tells a
    missing path from no answer, and raises KitUnread for no answer (also for no `rev`), so that a write, or a check
    that refuses one or holds an activation, never takes a failed read for no file. An owner's knowledge file that the
    hub's store holds and cannot read now is an OwnerFileUnread, a KitUnread."""
    if owner_store_path(path):
        data = owner_knowledge_bytes(path)
        if data is not None:
            return data
    data = git_blob(rev, path) if rev else None
    if data is not None:
        return data
    if rev:
        with KIT_FILES_LOCK:            # a batch of this commit answered "missing" (kit_files): so it stays, no git
            if KIT_PATHS.get((kit_dir(), rev, path), KIT_UNSEEN) is None:
                return None
    read = kit_batch(kit_dir(), rev, [path]) if rev else {}
    if not read:
        raise KitUnread(path)
    return read.get(path, (None, None))[1]


KIT_UNSEEN = object()       # a path that KIT_PATHS does not hold (kit_file)


# The files of the configuration ref by commit (kit_files). A commit id names its tree for ever, so what a commit holds
# at a path never changes, and nothing here is ever read again from git. KIT_PATHS: (checkout, commit, path) -> the
# file's blob id, or None for a path that the commit does not hold as a file. KIT_OBJECTS: blob id -> its bytes, so a
# file that many commits share is kept once. Both forget their oldest first.
KIT_PATHS = collections.OrderedDict()
KIT_OBJECTS = collections.OrderedDict()
KIT_FILES_LOCK = threading.Lock()       # held only while the two change, never while git runs; LOCK may be held
KIT_PATHS_MOST = 16384                  # paths: about 14 a commit on the owner's hub (each profile, team.json)
KIT_OBJECTS_MOST = 16 * 1024 * 1024     # bytes of the blobs
_kit_object_bytes = [0]


def kit_files(rev, paths):
    """{path: its exact bytes at commit `rev` of the hub checkout, or None}, as `git show <rev>:<path>` gives them,
    for a whole commit id. The paths that KIT_PATHS does not hold are read in one `git cat-file --batch`, with the
    commit itself first: a commit that the checkout does not have keeps nothing, so it is read again once it is
    there. An answer of another kind than a file, or one that does not parse, is read with `git show` and not kept.

    Why: a view that runs under LOCK read each profile with a git process of its own, three times for each agent in
    a capacity read. A route reads its files at the commit of now before it takes LOCK (kit_reads_ahead), and the
    view under LOCK then finds them here."""
    folder, paths = kit_dir(), list(dict.fromkeys(paths))
    found, wanted = {}, []
    for path in [p for p in paths if owner_store_path(p)]:     # the hub's store, never kept here (R15)
        try:
            data = owner_knowledge_bytes(path)
        except OwnerFileUnread:
            data, found[path] = None, None
            paths.remove(path)
            continue
        if data is not None:
            found[path] = data
            paths.remove(path)
    with KIT_FILES_LOCK:
        for path in paths:
            key = (folder, rev, path)
            if key in KIT_PATHS:
                oid = KIT_PATHS[key]
                if oid is None or oid in KIT_OBJECTS:
                    KIT_PATHS.move_to_end(key)
                    if oid is not None:
                        KIT_OBJECTS.move_to_end(oid)
                    found[path] = None if oid is None else KIT_OBJECTS[oid]
                    continue
            wanted.append(path)
    batch = [p for p in wanted if p and not any(c in p for c in "\n\r\0")]
    read = kit_batch(folder, rev, batch) if batch else {}
    for path in wanted:
        if path in read:
            found[path] = read[path][1]
            continue
        try:                    # not kept: git's own answer, as before kit_files
            r = subprocess.run([*GIT_PLAIN, "-C", folder, "show", f"{rev}:{path}"], capture_output=True, timeout=30,
                               stdin=subprocess.DEVNULL, env=git_who_env())
            found[path] = r.stdout if r.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            found[path] = None
    with KIT_FILES_LOCK:
        for path, (oid, data) in read.items():
            KIT_PATHS[(folder, rev, path)] = oid
            KIT_PATHS.move_to_end((folder, rev, path))
            if oid is not None and oid not in KIT_OBJECTS:
                KIT_OBJECTS[oid] = data
                _kit_object_bytes[0] += len(data)
        while len(KIT_PATHS) > KIT_PATHS_MOST:
            KIT_PATHS.popitem(last=False)
        while _kit_object_bytes[0] > KIT_OBJECTS_MOST and KIT_OBJECTS:
            _kit_object_bytes[0] -= len(KIT_OBJECTS.popitem(last=False)[1])
    return found


def kit_batch(folder, rev, paths):
    """{path: (blob id, bytes) or (None, None)} for the paths that one `git cat-file --batch` of `rev` answers as a
    file or as missing, or {} when the commit is not there or the answer does not parse. Each answer is
    "<id> <type> <size>\\n<bytes>\\n", or "<name> missing\\n"."""
    names = [f"{rev}^{{commit}}"] + [f"{rev}:{p}" for p in paths]
    try:
        r = subprocess.run([*GIT_PLAIN, "-C", folder, "cat-file", "--batch"], capture_output=True, timeout=30,
                           input="".join(n + "\n" for n in names).encode(), env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if r.returncode != 0:
        return {}
    out, at, answers = r.stdout, 0, []
    for name in names:
        end = out.find(b"\n", at)
        if end < 0:
            return {}
        head = out[at:end].decode("utf-8", "replace")
        if head == f"{name} missing":
            answers.append((None, None, None))
            at = end + 1
            continue
        parts = head.split(" ")
        if len(parts) != 3 or not parts[2].isdigit() or not re.fullmatch(r"[0-9a-f]{40,64}", parts[0]):
            return {}
        size = int(parts[2])
        if out[end + 1 + size:end + 2 + size] != b"\n":
            return {}
        answers.append((parts[0], parts[1], out[end + 1:end + 1 + size]))
        at = end + 2 + size
    if at != len(out) or answers[0][1] != "commit":
        return {}                           # no such commit here: nothing is kept
    return {p: (oid, data) if kind == "blob" else (None, None)
            for p, (oid, kind, data) in zip(paths, answers[1:]) if kind in ("blob", None)}


def kit_reads_ahead(paths=(), starts=None):
    """Called before LOCK by a route whose view reads the configuration ref under LOCK: the files `paths` at its commit
    of now, into kit_files, and with `starts` (an agent) what a start text of that agent reads from git, its skills
    (skills_listed) and the knowledge catalog (knowledge_entries), each kept for its commit. The view under LOCK then
    finds them all and starts no git process, unless a commit lands in between, when it reads what it lacks as it did
    before. Each read here is kept by the commit that it is of, as the view itself would keep it, so it can be early
    and never wrong.

    Why: with no owner write at all, a lock probe of the owner's hub waited 0.25 to 0.8 s about every 22 to 31 s (18
    November 2026), and a capacity read held LOCK for 37 git processes. In a thread that holds LOCK already this is
    the read that the view would make anyway."""
    rev = kit_revision(fresh=True)
    if rev and paths:
        kit_files(rev, paths)
    if starts is not None:
        skills_listed(starts)
        knowledge_entries()


def profile_paths():
    """The profile of each agent of the team, as profile_view reads it."""
    return [f"profiles/{name}.md" for name in agents()]


def profile_logins(agent, rev=None, strict=False):
    """The bws:// logins in the owner's profile section "Logins it may use", from the hub checkout's commit (or from
    the revision that the caller read once for many agents). strict: KitUnread for a profile that git does not give
    now (profile_view), in place of a profile that lists no login."""
    rev = rev or kit_revision(fresh=True)        # an owner who removes a login is obeyed at once
    view = (profile_view(agent, rev, strict=True) if strict else profile_view(agent, rev)) if rev or strict else None
    text = next((x["text"] for x in view["sections"] if x["key"] == "logins"), "") if view else ""
    return {m.lower() for m in re.findall(r"bws://[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", text)}


def profile_view(agent, rev, strict=False):
    """The agent's profile at commit `rev`: its path, its SHA-256 (None for no file), its sections and its text.
    strict: KitUnread for a profile that git does not give now (kit_file), for a reader that writes, refuses a write or
    holds an activation; without it a read that failed is a profile with no text, as before."""
    path = f"profiles/{agent}.md"
    data = kit_file(rev, path) if strict else git_blob(rev, path) if rev else None
    text = data.decode("utf-8", "replace") if data is not None else ""
    return {"agent": agent, "path": path, "sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
            "sections": parse_profile(text), "text": text}


_code_diffs = {}
FLEET_FILES = re.compile(r"(?:^|/)[^/]+\.py$|^team\.json$|^profiles/|^rules/|^(?:RULES|CLAUDE|AGENTS)\.md$")
# Never run by helpers: lifecycle.OWNER_ONLY, which a helper reads, names the same files.
OWNER_ONLY = re.compile(r"(?:^|/)(?:test_[^/]*|ui_fixture|selftest|verify|pilot|vault|place)\.py$")


def same_code(rev, desired):
    """A machine runs the hub's revision when its revision differs from it in no Fleet file. Task outputs,
    knowledge and other documents, which agents commit and pull all the time, do not count."""
    if not rev or not desired:
        return False
    if rev == desired:
        return True
    if (rev, desired) not in _code_diffs:
        # -z: a name as git keeps it, never quoted ("caf\303\251.py" passed for no .py); --no-renames: a rename is the
        # path that went and the path that came (a hub.py moved to notes.txt passed as notes.txt alone) (Door, r12)
        code, out, _ = git_kit("diff", "--name-only", "-z", "--no-renames", rev, desired, errors="surrogateescape")
        if code != 0:
            return False            # an unknown commit: not cached, it can arrive later
        if len(_code_diffs) > 512:
            _code_diffs.clear()
        _code_diffs[(rev, desired)] = not any(fleet_code(p) for p in out.split("\0") if p)
    return _code_diffs[(rev, desired)]


def fleet_code(path):
    """A file whose change a machine must take (same_code). A skill's script is no Fleet code either (design v4 D1): no
    helper runs it, so a checkout without the skill an agent wrote a minute ago is not behind. Nor is a task's output
    (4 November 2026): T-124 delivered four .py files, and every machine stood "behind" on the owner's System status
    until a release asked them all to update."""
    return bool(FLEET_FILES.search(path)) and not OWNER_ONLY.search(path) and not path.startswith(SKILLS + "/") \
        and not path.startswith(lifecycle.OUTPUTS)


def contains_revision(rev, target):
    """True when commit `rev` has commit `target` in its history: a machine that runs a later commit than the one
    that the hub requested has that update. An unknown commit is not contained (it can arrive later)."""
    if not (isinstance(rev, str) and isinstance(target, str) and REVISION.match(rev) and REVISION.match(target)):
        return False
    if git_kit("cat-file", "-e", f"{rev}^{{commit}}")[0] != 0:
        fetch_soon()        # a later commit that a task pushed: the next status report finds it
        return False
    return git_kit("merge-base", "--is-ancestor", target, rev)[0] == 0


FETCH_EVERY = 60            # seconds from the end of the hub's last fetch for an unknown commit to the next one
_fetch = {"at": 0.0, "thread": None}
_fetch_lock = threading.Lock()


def fetch_soon():
    """Fetch origin's main for a commit that the hub's repository does not have: a worker can run a later commit than
    the requested one, which a task of its own pushed and no hub step fetched. In a thread of its own, so that LOCK is
    never held meanwhile; one at a time, and at most each FETCH_EVERY seconds after the last one ended. Of the branch
    that the hub is on, because a task pushes its output to the same configuration ref, into a ref of the hub's own
    (refs/fleet/origin-<branch>), which no other fetch of the hub writes. Returns the thread that it started,
    or None."""
    team = CFG.get("team_path")         # main() always sets it: a hub imported as a module (tests) fetches nothing,
    if not team:                        # and never into the checkout that holds this file
        return None
    with _fetch_lock:
        busy = _fetch["thread"] is not None and _fetch["thread"].is_alive()
        if busy or time.time() - _fetch["at"] < FETCH_EVERY:
            return None
        folder = os.path.dirname(os.path.abspath(team))     # from the same reading, never kit_dir()'s fallback:
        # the thread fetches into this checkout, whatever comes meanwhile
        code, url, _ = git_kit("remote", "get-url", "origin", folder=folder)
        on, head, _ = git_kit("symbolic-ref", "--quiet", "HEAD", folder=folder)     # in full, as checkout_branch
        head = head[len("refs/heads/"):] if head.startswith("refs/heads/") else ""
        branch = head if on == 0 and BRANCH_NAME.match(head) else CODE_BRANCH

        def run():
            try:
                if code == 0 and url:       # by its address: git then writes no remote-tracking ref of origin
                    git_kit("fetch", "-q", "--no-write-fetch-head", url,
                            f"+refs/heads/{branch}:refs/fleet/origin-{branch}", timeout=60, folder=folder)
            finally:
                with _fetch_lock:
                    _fetch["at"] = time.time()
        _fetch["thread"] = threading.Thread(target=run, name="fetch-for-update", daemon=True)
        _fetch["thread"].start()
        return _fetch["thread"]


def base_revision(data):
    base = data.get("base_revision")
    if isinstance(base, bool) or not isinstance(base, int) or base < 1:
        raise ValueError("base_revision must be a whole number of 1 or more")
    return base


UPDATE_STEP = "update_step:"    # kv + agent: the commit that this machine takes before the hub's own (request_update)


def request_update(agent, desired):
    """Ask one machine's helper to update Fleet when it is idle. Returns "current" or "requested".

    **Every agent of the fleet, the manager included.** The manager was left out of this while it shared the hub's
    own OS user and checkout on the hub machine: a fast-forward there would have moved the very checkout the hub
    serves. Since owner API 1.12 each agent runs from its own checkout (`fleet.claim_checkout`), and both Linux
    installers give each agent of the hub machine its own user, its own clone over `git://` and its own systemd
    user service (HUB-INSTALL.md, "One OS user for each agent"). So the manager's kit update is a worker's —
    fetch, fast-forward onto the configuration ref, `systemctl --user restart fleet-manager` — and it needs no
    root and nobody at a console. What still needs root and the owner's own Mac is the hub process itself, the OS
    and its reboots; the manager's kit is none of those.

    Until 19 October 2026 it was manual, and the cost was not that somebody had to type three lines: it was that
    a release reached every machine except the hub's, which stayed two releases behind while `/ui/health` warned
    about it and offered an Update button that called a route refusing the manager. A screen that reports a
    problem carries its fix, so the route takes the manager and a release asks it like the rest.

    **A machine that slept through a change of the release keys is asked for two updates**, one after the other: first
    onto the commit that brings it the new keys (machine_commit), and at its report from there onto `desired`
    (record_status, while UPDATE_STEP holds that first commit)."""
    st = q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
    rev = json.loads(st["data"]).get("revision") if st else None
    named = desired if same_code(rev, desired) else machine_commit(desired, "agent", agent, takes=True)
    if (kv_get(UPDATE_STEP + agent) or None) != (None if named == desired else named):
        with area("quiet"):
            kv_set(UPDATE_STEP + agent, None if named == desired else named)
    if same_code(rev, desired):
        return "current"
    if named != desired and same_code(rev, named):
        return "requested"          # it took that commit and waits there for the others of its Mac: record_status asks
    desired = named
    up = q1("SELECT state, desired FROM machine_updates WHERE agent=?", (agent,))
    if up and (up["state"], up["desired"]) == ("requested", desired):
        return "requested"          # asked already: apply_team asks every machine before a write asks its own agent
    q("INSERT INTO machine_updates(agent,state,requested,desired,detail,started,finished) "
      "VALUES(?,?,?,?,NULL,NULL,NULL) ON CONFLICT(agent) DO UPDATE SET state=excluded.state, "
      "requested=excluded.requested, desired=excluded.desired, detail=NULL, started=NULL, finished=NULL",
      (agent, "requested", now(), desired))
    emit(agent, "update", "Update Fleet when idle", extra={"desired_revision": desired})
    return "requested"


# What the hub may write on the configuration ref, the owner's own files, is lifecycle.CONFIG_FILES: the same pattern
# that a release keeps as the fleet's data (lifecycle.data_path) and that a checkout takes with no release
# (lifecycle.may_take), so the three can never disagree.


def kit_floor():
    """The hub user's release floor (lifecycle.floor_path), or None for a hub imported as a module (tests), which
    keeps none: main() sets it."""
    return CFG.get("release_floor")


# A write of the hub's is on the disk when the hub answers, so a power cut takes none (real power cuts on test servers,
# 25 to 27 December 2026: ext4, git 2.43 and 2.34). A file system can write the bytes of a new file later than its
# name, and git forces only its packs to the disk by itself. So each git call of the hub's has the setting that forces
# the rest (GIT_SYNCS), and the hub forces what that setting does not reach:
#   - the files of the checkout, which git never syncs (sync_kit_move);
#   - the names of the objects that it wrote, in their folders: that setting is for their bytes (sync_kit_objects);
#   - each reference and the index of a write and of a move, for a git before 2.36, whose setting is for objects alone;
#   - what a push of another program's brought to the origin, before the checkout moves onto it (sync_kit_brought).
# An object of the hub's own write that the disk does not take stops the write before a reference names it. After that,
# and for what a push of another program's brought, a fault of the disk is a line in the log: the start puts a file of
# the checkout back from the objects. An update run on the other machines (lifecycle.take) and the first claim of a new
# hub (hubsetup.py) do not come this way.
# What a cut in the middle of a write leaves is cleared at the hub's start (kit_cut_settled). Not a branch file that
# names no commit: the hub puts no branch back by itself, so it then changes nothing and asks a person.


def sync_path(path, must=False):
    """fsync of one file or folder. True when it is there: an object that git holds in a pack is not, and a link counts
    as none. A disk that refuses it (a fault, or no space) gets one line in the log, and the write goes on: its
    reference has moved. `must`, for what a reference names next: a KitFault. A file system that knows no fsync of a
    folder is no fault."""
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        google_sync(fd)         # no part of Google: a file's bytes on the disk itself, also on a Mac
    except OSError as e:
        if fd is None and e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return False
        if fd is None or e.errno not in (errno.EINVAL, errno.ENOTSUP):
            if must:
                raise KitFault(500, f"the write failed: the disk did not take the bytes of {path} ({e.strerror}). "
                                    f"Nothing was saved") from e
            print(f"The disk did not take the bytes of {path}: {e}. A power cut can leave it empty.", flush=True)
    finally:
        if fd is not None:
            os.close(fd)
    return True


def sync_kit_objects(where, ids, must=False):
    """The loose objects `ids` of the repository that git's arguments `where` name (kit_tree_commit), then the folders
    that hold their names, and then the folder of those, which can be new, on the disk. must: as sync_path."""
    store = os.path.join(where[1], *(() if where[0] == "--git-dir" else (".git",)), "objects")
    held = [one[:2] for one in ids if sync_path(os.path.join(store, one[:2], one[2:]), must)]
    for folder in set(held):
        sync_path(os.path.join(store, folder), must)
    if held:
        sync_path(store, must)


def sync_kit_names(top, *names):
    """The references `names` of the git folder `top` (or its index), each with the folder that holds its name: one
    that git keeps in packed-refs alone gets a new file at its next move."""
    for name in names:
        if sync_path(os.path.join(top, name)):
            sync_path(os.path.dirname(os.path.join(top, name)))


def sync_kit_start(folder, commit, *names):
    """ORIG_HEAD of the checkout `folder` at `commit`, on the disk with the references `names`. Where git cannot write it
    (its lock is there, or the file holds no commit), git's own merge moves nothing either."""
    git_kit("update-ref", "ORIG_HEAD", commit, folder=folder)
    sync_kit_names(os.path.join(folder, ".git"), "ORIG_HEAD", *names)


KIT_FORCED = {}         # "move": the two commits of the hub's last write, whose objects are on the disk in the origin


def sync_kit_brought(folder, old, new):
    """What a move of the checkout `folder` from commit `old` to `new` is about to name, on the disk: the objects, in
    the checkout and in its bare origin, with the origin's reference (a push of another program's can have brought them
    there; the hub's own write forced them). It is before the move: an object that is not whole goes at the hub's start
    only while the checkout's own commit does not need it (kit_cut_ref), and the origin's branch then holds each write
    that was answered."""
    code, out, err = git_kit("rev-list", "--objects", "--no-object-names", new, "^" + old, folder=folder)
    ids = out.split() if code == 0 else []
    if code != 0:
        print(f"git did not say what commit {new[:12]} brings, so its objects are not forced to the disk before the "
              f"checkout moves onto it: {err[-200:]}", flush=True)
    code, url, err = git_kit("remote", "get-url", "origin", folder=folder)
    bare = kit_origin_path(url) if code == 0 else None
    if code not in (0, 2):              # 2: there is no origin
        print(f"git did not say which origin the checkout has, so what commit {new[:12]} brings is not forced to the "
              f"disk there: {err[-200:]}", flush=True)
    sync_kit_objects(["-C", folder], ids)
    if bare:                            # (no bare one: the files are not there, and nothing is forced)
        if KIT_FORCED.get("move") != (old, new):
            sync_kit_objects(["--git-dir", bare], ids)
        sync_kit_names(bare, f"refs/heads/{config_branch()}")   # also where kit_ref_move had no answer for its move


def sync_kit_move(folder, old, new):
    """What a move of the checkout `folder` from commit `old` to `new` wrote, on the disk: the checkout's references and
    its index, then its files, and then each folder on the way to those files. A file that went is a changed folder."""
    branch = config_branch()
    sync_kit_names(os.path.join(folder, ".git"), "index", "ORIG_HEAD", f"refs/heads/{branch}",
                   f"refs/remotes/origin/{branch}")
    folders = {""}
    for path, mode in lifecycle.changed_paths(folder, git_plain_run, old, new) or []:
        if mode != lifecycle.GONE:
            sync_path(os.path.join(folder, path))
        while path:
            path = os.path.dirname(path)
            folders.add(path)
    for one in sorted(folders, key=len, reverse=True):
        sync_path(os.path.join(folder, one))


def kit_boot_time():
    """When the system booted, on the clock that gives files their times, or None where the system does not say it."""
    clock = getattr(time, "CLOCK_BOOTTIME", getattr(time, "CLOCK_MONOTONIC_RAW", None))     # Linux, macOS
    return None if clock is None else time.time() - time.clock_gettime(clock)


def kit_cut_settled():
    """At the hub's start, before it reads team.json: what a power cut in the middle of a write left is cleared, so that
    the hub starts, and its next write goes on with no person as after each other stop. That write had no answer yet,
    and what it brought to the origin is taken back or taken in as after such a stop too (settle_kit_push, kit_commit).

    First the branches (kit_branches_lost), because the hub never puts one back by itself: where a branch file of the
    checkout or of its origin names no commit, all stays as it is, team.json too, and a person is asked. The log then
    names the file and says what to look at (kit_branches_words), main tells the fleet's manager (kit_branches_told),
    and each save is refused (kit_branches_checked). A read that fails counts as such a file: it proves nothing. No
    later step writes or removes a branch file either.

    Then only what is from before the system's boot is touched (kit_from_before): what git left in the checkout and in
    its bare origin (kit_cut_git), the files of a move of the checkout (kit_cut_files), and team.json (kit_cut_team).
    Each is one line in the log, and a fault in one step skips no other one. Left to a person, and the log says it: what
    the origin's branch names and that is gone (kit_cut_lost) or not whole, and an object that the checkout's own commit
    needs and that is not whole in one of the two repositories (kit_cut_ref). With no line in the log: one that this
    commit needs and that is gone altogether, another branch of the origin's, whose objects with no bytes go, and the
    files of a move that this start does not find (or their entries in git's index): a write then says "local changes",
    and a team.json that holds a part of its text stays so. It does not find one onto a commit that is not the fetched
    reference's (a reload, the end of a server's rename), nor one whose fetched reference or ORIG_HEAD the cut took:
    move_kit forces both before it moves, another program does not. And it sees no branch file that the cut kept whole
    at an older commit, which a person's own git in the checkout can leave: git then says that it is behind the origin.

    Returns the branch files that name no commit ({path: why}), or None."""
    folder, boot = kit_dir(), kit_boot_time()
    own, branch = os.path.join(folder, ".git"), config_branch()
    if not os.path.isdir(own):
        return None
    code, url, err = git_kit("remote", "get-url", "origin")
    bare = kit_origin_path(url) if code == 0 else None
    lost = kit_branches_lost(own, bare)
    if lost:
        print(kit_branches_words(own, bare, branch, lost), flush=True)
        return lost
    problem = None if code in (0, 2) else f"git did not say which origin the checkout has: {err[-200:]}"     # 2: none
    try:
        bare = bare if kit_is_bare(bare) else None
    except KitFault as e:
        problem = e
    if problem:
        print(f"The hub's start left {folder} as it is, and what a power cut left in it too: {problem}", flush=True)
        return None
    if boot is None:
        return None

    def index():
        if not os.path.lexists(os.path.join(own, "index")):
            git_kit("read-tree", "HEAD")    # an index with no bytes went (kit_cut_git), and each write reads it
    steps = [lambda: kit_cut_git(own, f"refs/remotes/origin/{branch}", boot), index]
    if bare:
        steps += [lambda: kit_cut_git(bare, f"refs/heads/{branch}", boot),
                  lambda: kit_cut_lost(bare, f"refs/heads/{branch}")]
    for step in (*steps, lambda: kit_cut_files(folder, boot), lambda: kit_cut_team(folder, bare, boot)):
        try:
            step()
        except Exception:
            print_fault()
    return None


def kit_branch_lost(path):
    """What is wrong with the branch file `path`, in a few words, or None: it names a commit or another reference, or
    there is no such file (git then takes the branch's line in packed-refs). git replaces the file whole, so one with no
    commit is no moment of a move: a power cut leaves it, of a git before 2.36, and of a git of any version without the
    hub's settings (GIT_SYNCS), as a person's own."""
    try:
        with open(path, "rb") as f:
            text = f.read(256)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError as e:
        return f"cannot be read ({e.strerror})"
    if re.match(rb"ref:|(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:[\s\0]|\Z)", text):
        return None
    return "names no commit" if text.strip(b"\0") else "is empty"


def kit_branches_lost(own, bare):
    """{path: what is wrong with it} of each branch file that names no commit (kit_branch_lost), in the checkout's git
    folder `own` and in its origin `bare`, if that is a path. A folder that cannot be read is one too. Not the names
    that git takes for no branch: its lock files, and those that start with a dot."""
    lost = {}

    def fault(e):
        if e.errno not in (errno.ENOENT, errno.ENOTDIR):
            lost[e.filename] = f"cannot be read ({e.strerror})"
    for top in filter(None, (own, bare)):
        for at, folders, names in os.walk(os.path.join(top, "refs", "heads"), onerror=fault):
            folders[:] = [one for one in folders if not one.startswith(".")]
            for path in [os.path.join(at, one) for one in names if not one.startswith(".") and one[-5:] != ".lock"]:
                why = kit_branch_lost(path)
                if why:
                    lost[path] = why
    return lost


def kit_branches_words(own, bare, branch, lost):
    """What the log says of the branch files `lost` (kit_branches_lost): that nothing was changed, what the names that
    are left hold, how far each is to be trusted, and what a person looks at before they write one. It proposes no
    commit, because nothing proves the last answer: the origin's branch is on the disk before the checkout moves
    (kit_ref_move, sync_kit_brought), so it holds each save that was answered, and maybe one that was not."""
    def held(where, name):              # also a commit that is not there, or not whole
        if not (where and os.path.isdir(where)):
            return "is not on this machine"
        return "holds " + (git_kit("--git-dir", where, "rev-parse", "--verify", "--quiet", name)[1] or "nothing")

    def gone(top):                      # its file, or a folder on the way to it
        at = os.path.join(top or "", "refs", "heads", branch or "")
        return bool(top and branch) and any(at == path or at.startswith(path + os.sep) for path in lost)
    mine, theirs = gone(own), gone(bare)
    said = [f"{' and '.join(f'{path} {why}' for path, why in lost.items())}. The hub changed nothing in the two "
            f"repositories, and it puts no branch back by itself. Until a person has written the right commit there, each "
            f"save is refused{', and no machine can fetch from the origin' if theirs else ''}."]
    if mine or theirs:
        fetched, name = f"refs/remotes/origin/{branch}", f"refs/heads/{branch}"
        said.append(f"The origin's branch {held(bare, name)}, the checkout's branch {held(own, name)}, {fetched} "
                    f"{held(own, fetched)}, ORIG_HEAD {held(own, 'ORIG_HEAD')} and the origin's {KIT_HEAD_REF} "
                    f"{held(bare, KIT_HEAD_REF)}.")
        said.append("With both branches gone, each of the others can be older than the last save." if mine and theirs else
                    "Unless somebody set it back, the origin's branch has each save that the hub answered, and it can "
                    "end with one that had no answer. Each of the others can be older than the last save." if mine else
                    "The checkout's branch has each save that the hub answered, but no later push of another program's; "
                    "whoever pushed one still has it. Each of the others can be older than the last save.")
        # the origin has each commit of the checkout's too, and a cut can come before the fetch of its last one
        git = f"git --git-dir {bare}" if mine and bare and os.path.isdir(bare) else f"git -C {own[:-5]}"
        said.append(f"Look before anybody writes a commit there, as the hub's user; these two change nothing: `{git} log "
                    f"--stat -5 <commit>` shows the last saves up to one, and `{git} show <commit>:team.json` its "
                    f"team.json, to compare with the file in the checkout and with the last saves that you know.")
    if len(lost) > mine + theirs:
        said.append("The commit of a branch that the hub does not write is known to whoever made or pushed it.")
    if any(why.startswith("cannot") for why in lost.values()):
        said.append("Of what cannot be read, look at its rights and at the disk first.")
    said.append(f"Then write the whole id of the commit into {'each file' if len(lost) > 1 else 'that file'}, and start "
                f"the hub again: that start clears what else a power cut left.")
    with contextlib.suppress(OSError), open(os.path.join(own[:-5], "team.json"), "rb") as f:
        if not f.read().strip(b"\0"):
            said.append("team.json of the checkout is empty too, so the hub does not start before that.")
    return "\n  ".join(said)


def kit_branches_told(lost):
    """One note to the fleet's manager of the branch files `lost` that this start found (kit_cut_settled), once the hub
    has its records: one for each time that a file lost its commit, and none again at a later start."""
    def since(path):
        with contextlib.suppress(OSError):
            return os.lstat(path).st_mtime_ns
    try:
        kit_outside_tell("no commit " + " ".join(f"{path} {since(path)}" for path in sorted(lost)),
                         f"[hub] {' and '.join(f'{path} {why}' for path, why in lost.items())}. That file says which "
                         f"commit a branch of the fleet's configuration is at. The hub changed nothing, and it puts no "
                         f"branch back by itself, so each save is refused until a person has looked at it on the hub's "
                         f"machine. The hub's log says at what to look before anybody writes that file: a commit taken "
                         f"without that look can be older than the last save. Ask the owner with raise_needs_you.")
    except Exception:
        print_fault()


def kit_branches_checked(bare):
    """A Refusal that names the file where a branch of the checkout or of its origin `bare` names no commit
    (kit_branches_lost), before anything of a save is written: git's own status calls each file a local change there, or
    the fetch after the move of the origin fails. A KitFault where one cannot be read, which can pass by itself."""
    for path, why in kit_branches_lost(os.path.join(kit_dir(), ".git"), bare).items():
        raise (KitFault if why.startswith("cannot") else Refusal)(
            409, f"Nothing was saved, and nothing was changed: {path} {why}. A person has to look at it "
                 f"first, on the machine where Founderizer runs. Its log says at what, from the last start.")


def kit_from_before(st, boot):
    """True for a file whose time is from before the boot. A time that is still to come is one too: a machine with no
    clock of its own starts with an earlier time than the one it had."""
    return st.st_mtime < boot or st.st_mtime > time.time()


def kit_cut_gone(path):
    """Remove `path`, which a power cut left, with a line in the log. One that does not go stays, as before."""
    with contextlib.suppress(OSError):
        at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(os.lstat(path).st_mtime))
        os.remove(path)
        print(f"The hub removed {path}, written at {at} UTC, which a power cut in the middle of a write left.",
              flush=True)


def kit_cut_git(where, name, boot):
    """One repository's part of kit_cut_settled. git's lock files go, but for one that a process has open: git makes
    one, writes it and renames it soon after, and one that stays refuses each later write. So do references with no
    bytes, at which each fetch stops, but never a branch: a fetch and the hub write the others anew. So does an index
    with no bytes. So do loose objects that are not whole and that neither the checkout nor `name` needs any more
    (kit_cut_ref), because git takes an object that is there for a whole one and a second try of the same write could
    never go on."""
    objects, found, left, lost = os.path.join(where, "objects"), [], [], {}
    for at, folders, names in os.walk(where):
        if at == where:
            folders[:] = [one for one in folders if one in ("refs", "objects")]
        elif at == objects:
            folders[:] = [one for one in folders if len(one) == 2]      # the loose ones; kit_pack_leftovers has pack/
        for path in [os.path.join(at, one) for one in names]:
            with contextlib.suppress(OSError):
                st = os.lstat(path)
                if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and kit_from_before(st, boot):
                    found.append((path, st))
    last = max((st.st_mtime for _, st in found if st.st_mtime < boot), default=0)

    def empty(path, st):
        """No bytes, or, of a file from the last minute before the cut, its length with bytes of zero: git writes none
        that starts with one."""
        if not st.st_size or st.st_mtime < last - 60:
            return not st.st_size
        with contextlib.suppress(OSError), open(path, "rb") as f:
            return f.read(1) == b"\0"
        return False

    def broken(path, st, name):
        """An object with no bytes, or, of one from the last minute before the cut, with other bytes than its name
        says: its start alone, or its start and then bytes of zero."""
        if not st.st_size or st.st_mtime < last - 60:
            return not st.st_size
        try:
            with open(path, "rb") as f:
                data = zlib.decompress(f.read())
        except zlib.error:
            return True
        except OSError:
            return False
        return (hashlib.sha1 if len(name) == 40 else hashlib.sha256)(data).hexdigest() != name
    for path, st in found:
        kind, *rest = os.path.relpath(path, where).split(os.sep)
        if path.endswith(".lock") or (kind == "index" or kind == "refs" and rest[0] != "heads") and empty(path, st):
            left.append(path)
        elif kind == "objects" and len(rest) == 2 and broken(path, st, "".join(rest)):
            lost["".join(rest)] = path
    held = kit_files_held(left) if left else ()
    if held is None:        # git's lock files stay where the system can tell who holds one, and did not
        held = [path for path in left if path.endswith(".lock") and os.path.isdir(KIT_PROC)]
    for path in left:
        if path not in held:
            kit_cut_gone(path)
    if lost and kit_cut_ref(where, name, lost):
        for path in lost.values():
            kit_cut_gone(path)


def kit_cut_ref(where, name, lost):
    """True when neither the checkout's commit nor the reference `name` needs one of `lost` any more, a repository's
    objects that are not whole, so that they can go. The fetched reference goes back to the checkout's commit where it
    needs one, else each later fetch stops at it: it is a copy, which the next fetch writes anew. The origin's branch
    never does (a push of another program's, whose git has none of the hub's settings, can need one). Then, and when the
    checkout's commit needs one itself, when the reference does not move and when git says neither, all stays as it is,
    and the log says so at each start. No other reference and no commit of before is asked for."""
    def git(*args):
        return git_kit("--git-dir", where, *args)

    def needs(*commits):
        code, out, err = git("rev-list", "--objects", "--no-object-names", *commits)
        said = out if code == 0 else err.replace("/", "")       # git names the object that it stopped at by its path
        # (a pack can have it whole: git reads all of it, because its kind alone is in the first bytes of a part)
        needed = any(one in said and git_kit("--git-dir", where, "cat-file", "-p", one, errors="replace")[0]
                     for one in lost)
        return needed, "" if code == 0 else err or "git ended with a fault"
    head, at = git_kit("rev-parse", "--verify", "--quiet", "HEAD")[1], git("rev-parse", "--verify", name)[1]
    own, why = needs("--no-walk", head)
    if own:
        why = f"the checkout's own commit {head[:12]} needs one of them, and a person has to put it back from the " \
              f"other one of the two repositories"
    elif at and not why:
        theirs, why = needs(at, "^" + head)
        if theirs and name.startswith("refs/heads/"):
            why = f"{name} names {at}, which needs one of them, and the hub moves no branch back by itself. " + \
                  KIT_CUT_LOOK.format(head)
        elif theirs:
            code, _, err = git("update-ref", "-m", "Fleet hub start", name, head, at)
            why = err or "git moved nothing" if code else ""
            if not why:
                print(f"The hub put {name} of {where} back from {at} to {head[:12]}, the checkout's commit: a power "
                      f"cut took what it named. The next fetch writes it anew.", flush=True)
    if why:
        print(f"A power cut left {len(lost)} objects that are not whole in {where}, and they stay there, so a save "
              f"can be refused: {' '.join(why.split())[:1000]}", flush=True)
    return not why


# What a person does where the origin's branch names a commit that is not whole there (kit_cut_ref, kit_cut_lost)
KIT_CUT_LOOK = ("A person looks first at what that commit brought: whoever pushed it still has it. Then they set the "
                "branch by hand (the checkout is at {}) and start the hub again, and the push can come once more.")


def kit_cut_lost(bare, name):
    """One line in the log where the origin's reference `name` names a commit of which a part is not there at all, so
    that git refuses each later save: a cut can take what another program's push brought, names and all. Nothing is
    repaired here."""
    def git(*args):
        return git_kit("--git-dir", bare, *args)
    head, at = git_kit("rev-parse", "--verify", "--quiet", "HEAD")[1], git("rev-parse", "--verify", "--quiet", name)[1]
    if not head or at in ("", head) or git("cat-file", "-e", head + "^{commit}")[0] != 0:
        return
    code, _, err = git("rev-list", "--objects", "--quiet", at, "^" + head)
    if code != 0:
        print(f"{name} of {bare} names {at}, and git does not find all of that commit there, so each save can be "
              f"refused. {KIT_CUT_LOOK.format(head)} git said: {err[-200:]}", flush=True)


def kit_cut_files(folder, boot):
    """The files' part of kit_cut_settled. A move of the checkout (move_kit) writes ORIG_HEAD, takes each old file away,
    writes the new one, and moves git's index and branch after that. So a cut leaves a file that is gone, that holds
    nothing or a part of its new text, or that holds all of it while the branch is at the commit before. Each file of
    the last move that stands so gets what the checkout's commit gives it (also one that a person took away or cut
    short: the two look the same). A file that differs in another way is a person's change: it stays, and a write says
    so, as before. So does one whose entry in git's index is of neither commit: a person staged it. An entry that is of
    one of the two goes back to the checkout's commit, also where a person staged that text (or that removal): the start
    cannot tell it from what the cut left, and the text is still in its commit. A move that brings program code (a
    release) is left alone here: the hub that starts can be of either commit."""
    def commit(name):
        return git_kit("rev-parse", "--verify", "--quiet", name + "^{commit}")[1]
    orig = os.path.join(folder, ".git", "ORIG_HEAD")
    try:
        if not kit_from_before(os.lstat(orig), boot):
            return
        with open(orig, "rb") as f:
            text = f.read()
    except OSError:                     # no move yet
        return
    if not text.strip(b"\0"):           # the first move of a git before 2.36: git refuses each later one with it
        kit_cut_gone(orig)
    head, tip = commit("HEAD"), commit(f"refs/remotes/origin/{config_branch()}")
    old, new = (commit("ORIG_HEAD") or commit("HEAD^"), head) if tip in ("", head) else (head, tip)
    if not (old and new) or git_kit("merge-base", "--is-ancestor", old, new)[0] != 0:
        return
    moved = lifecycle.changed_paths(folder, git_plain_run, old, new)
    if not moved or not all(lifecycle.data_move(path, mode) for path, mode in moved):
        return
    # each path of that move, with its mode in the checkout's commit
    modes = dict(moved if head == new else lifecycle.changed_paths(folder, git_plain_run, new, head) or [])

    def differ(rev, *how):
        code, out, err = git_kit("--literal-pathspecs", "diff-index", *how, "-z", "--name-only", rev, "--", *modes,
                                 errors="surrogateescape")
        if code != 0:
            raise KitFault(500, f"git did not compare the files with commit {rev[:12]}: {err[-200:]}")
        return set(out.split("\0"))
    files, index, back = differ(head), differ(head, "--cached"), []
    staged = index & differ(old if head == new else new, "--cached")
    for path, mode in modes.items():
        at = os.path.join(folder, path)
        there = os.path.lexists(at)
        if path not in files and path not in index and not (there and mode == lifecycle.GONE):
            continue                    # it stands as the commit has it
        if path in staged:
            continue
        if there:
            st = os.lstat(at)
            if not stat.S_ISREG(st.st_mode) or not kit_from_before(st, boot):
                continue
            with open(at, "rb") as f:
                mine = f.read()
            if mine == kit_blob(f"{head}:{path}"):
                if path not in index:
                    continue            # its bytes, with a time that git's index does not have
            elif not kit_cut_part(mine, kit_blob(f"{new}:{path}") or b""):
                continue
            if mode == lifecycle.GONE:
                os.remove(at)           # the new commit brings it again
        back.append(path)
    if back:
        git_kit("--literal-pathspecs", "reset", "-q", "HEAD", "--", *back)      # the index can be the new commit's
        put = [path for path in back if modes[path] != lifecycle.GONE]
        code, _, err = git_kit("--literal-pathspecs", "checkout", "-q", "HEAD", "--", *put) if put else (0, "", "")
        for path in back:
            sync_path(os.path.join(folder, path))
            sync_path(os.path.dirname(os.path.join(folder, path)))
            print(f"The hub {'put' if code == 0 else 'could not put'} {path} of its checkout back to commit "
                  f"{head[:12]}: a power cut in a move of the checkout, or a person, had taken its text." +
                  (f" git said: {err[-200:]}" if code else ""), flush=True)


def kit_cut_team(folder, bare, boot):
    """team.json's part of kit_cut_settled, after the rest: one that is gone, or that holds no bytes or only bytes of
    zero, gets what the checkout's commit gives it, also where kit_cut_files did not find the move that took it (its
    reference went back in this start). Any other byte in it can be a person's. So can its entry in git's index, which
    stays, unless it is the one of a commit of the move: that is what the cut left, each write would stop at it, and it
    goes back to the checkout's commit too. Where there is no entry, none is made. The log says where one stays: a
    person's, or that of a move onto another commit than the fetched reference's (kit_cut_settled)."""
    at = os.path.join(folder, "team.json")
    try:
        if not stat.S_ISREG(os.lstat(at).st_mode) or not kit_from_before(os.lstat(at), boot):
            return
        with open(at, "rb") as f:
            if f.read().strip(b"\0"):
                return
    except FileNotFoundError:
        pass
    except OSError:
        return
    branch = config_branch()

    def entry(name, *where):            # the text of team.json at `name`; "" is git's index
        return git_kit(*where, "rev-parse", "--verify", "--quiet", name + ":team.json")[1]
    moves = [entry(name) for name in ("HEAD", "HEAD^", "ORIG_HEAD", f"refs/remotes/origin/{branch}")]
    if bare:                            # the cut can take the fetched reference
        moves.append(entry(f"refs/heads/{branch}", "--git-dir", bare))
    # (`git checkout` writes the index too, and makes one of this file alone where there is none)
    how = ["checkout", "-q", "HEAD"] if entry("") in filter(None, moves) else \
        ["restore", "-q", "--worktree", "--source=HEAD"]
    code, _, err = git_kit(*how, "--", "team.json")
    sync_path(at)
    sync_path(folder)
    print(f"The hub {'could not put' if code else 'put'} team.json of its checkout back to its commit: a power cut "
          f"left none." + (f" git said: {err[-200:]}" if code else ""), flush=True)
    if entry("") != moves[0] and os.path.lexists(os.path.join(folder, ".git", "index")):
        print(f"git's index of {folder} keeps another team.json than that commit's, which the cut or a person left, and "
              f"each save is refused while it is there. `git restore --staged team.json` ends it.", flush=True)


def kit_cut_part(mine, whole):
    """True when `mine` is what a power cut leaves of `whole`: nothing, its start, or bytes of zero where the file had
    its length on the disk before its bytes."""
    return len(mine) <= len(whole) and all(one in (0, its) for one, its in zip(mine, whole))


def move_kit(target):
    """Fast-forward the hub checkout onto `target` under the one check of every move (lifecycle.may_take), with the
    hub user's floor raised after it. None, or the reason the checkout stays where it is."""
    folder, floor = kit_dir(), kit_floor()
    keep_floor(folder, floor, run=git_plain_run)
    problem = may_take(folder, target, run=git_plain_run, floor=floor)
    if problem:
        return problem
    before = git_kit("rev-parse", "HEAD", folder=folder)[1]
    if COMMIT_ID.fullmatch(before):
        sync_kit_brought(folder, before, target)
        # what the start needs after a cut in this move to find its files (kit_cut_files): where it began, and what the
        # fetch brought. The merge leaves an ORIG_HEAD that is right as it is
        sync_kit_start(folder, before, f"refs/remotes/origin/{config_branch()}")
    code, out, err = git_kit("merge", "-q", "--ff-only", target, folder=folder)
    if code != 0:
        return "the fast-forward failed: " + (err or out)[-200:]
    if COMMIT_ID.fullmatch(before):
        # a pair's kept name, which a Mac's disk lost with the other (Door, round 8)
        lifecycle.restore_folded(folder, git_plain_run, before, target)
        sync_kit_move(folder, before, target)
    keep_floor(folder, floor, run=git_plain_run)
    kit_head_served()           # root's vault program reads the commit that the hub runs now
    kit_pack_later(["-C", folder], os.path.join(folder, ".git"))
    return None


# The hub packs its checkout and its bare origin itself: git's automatic gc and maintenance are off at each git call of
# the hub's (GIT_OWN_SETTINGS) and at its pushes (GIT_RECEIVE_PACK's receive.autogc), so the loose objects of the
# fetches and of the writes (hash-object and commit-tree in the bare origin) and the packs would only grow, and
# each read of git looks in each pack. A move of the checkout looks at the checkout, a move of the bare origin's ref
# (kit_ref_move) at the origin (kit_pack_later). When git's own count says that one wants a pack (kit_pack_due: git's
# own defaults of its automatic gc, gc.auto and gc.autoPackLimit, as a follow packs a helper's repository:
# lifecycle.FOLLOW_GC_LOOSE and FOLLOW_GC_PACKS), the hub runs the two tasks of git maintenance that read no
# reachability and so run no gc.recentObjectsHook of the repository's config: loose-objects (the loose copies of
# objects that a pack holds go, then each other loose object goes into a pack) and incremental-repack (small packs into
# one, under a multi-pack-index). Neither removes an object that no other pack holds, and git lets them run beside the
# hub's other git calls. Each task is a process group of its own, which ends whole at KIT_PACK_LIMIT (kit_group_end:
# SIGTERM first, at which git removes its lock objects/maintenance.lock). Its record (KIT_PACK_GROUP) is in the
# objects folder from its start until the hub sees its end: at the task's end, or at a later run, which ends a pack
# that a stop of the hub left running once it is older than the limit (kit_pack_leftovers). A run takes the loose
# objects into a pack and the next one removes their loose copies, so a pack is at most KIT_PACK_RUNS runs while the
# count still says so. One pack of the hub's runs at a time (KIT_PACK_ONE), and a repository whose task the limit ended
# starts no pack at its next KIT_PACK_REST moves that may want one.
# Known limits:
#   - only kit_ref_move packs the origin: release_run's push and kit_ref_push (the undo, the set-forward and the
#     restore) start no pack, so their objects wait for the next write's move (reader B's N5 of e68ace769);
#   - the expire step of incremental-repack removes packs before it writes the new multi-pack-index: a kill between
#     the two (a SIGKILL, a stop of the machine; the limit's SIGTERM only in that short step) leaves a multi-pack-index
#     that names a lost pack, and each later incremental-repack fails, once in the log, until a person removes
#     objects/pack/multi-pack-index (each pack keeps its own .idx: reader A's NIT 3 of e68ace769);
#   - a pack that a stop of the hub left is ended only by a later run, which comes when the count wants a pack again:
#     until then it runs with no limit (CPU only: its own lock keeps the other gits off; reader A's NIT 2 of 15d901fb7);
#   - the files that earlier packs left are removed only in the repository's own objects folder: not through a linked
#     objects or objects/pack folder, a commondir file, or a linked worktree's .git file;
#   - a record can outlive its group (a pack that a stop of the hub left and that ended by itself, until the next run
#     that wants a pack), and after a full turn of the system's pids a group of the hub's own user whose leader ended
#     while only gits of that user run (a person's `git gc &` as that user, a push group of the hub's) reads as the
#     pack's: the next run ends those gits (reader A's NIT 1 and reader B's N4 of 464063d90);
#   - a file's age is its mtime against the clock, which a step of the clock moves (a record's age is on the boot's
#     own clock, time.monotonic); a lock that a live git holds stays whatever its age, and a tmp_ file waits a day;
#   - time.monotonic stops while the system sleeps or is suspended, so a pack that a stop left ends later by that time
#     (the safe side), and a process in another time namespace of the same boot (a container started again) reads
#     another zero, which the record's boot check does not see (reader A's NIT 2 of 66b3de03c).
KIT_PACK_LOOSE = lifecycle.FOLLOW_GC_LOOSE
KIT_PACK_PACKS = lifecycle.FOLLOW_GC_PACKS
KIT_PACK_LIMIT = 1800           # seconds of one task of a run (kit_pack_run), then its process group ends; also the age
#                                 from which a lock of git's packing can be left over, and from which a pack that a stop
#                                 of the hub left ends
KIT_PACK_TMP_AGE = 86400        # seconds from which a temporary file of objects/pack (tmp_*) can be left over: a closed
#                                 one has only its age to keep it (a person's repack with bitmaps renames its tmp_idx_
#                                 after the bitmaps: reader A's NIT 3 of 15d901fb7); git prune waits two weeks
KIT_PACK_RUNS = 2
KIT_PACK_REST = 8               # moves that may want a pack (kit_pack_hint) and start none after a task that the time
#                                 limit ended
KIT_PACK_GROUP = "fleet-pack-group"     # the record of the task that runs now, a file in the repository's objects
#                                         folder (a local clone copies it: it then names a group of this machine's hub,
#                                         or one that ended, which the next run reads as such)
KIT_PID_MOST = 4194304          # the largest process number of Linux (PID_MAX_LIMIT); macOS's is smaller
KIT_PACKERS = {}                # {a repository's git folder: the thread that packs it now} (kit_pack_later)
KIT_PACK_TOLD = {}              # {a repository's git folder: the last fault of its packing that the log said}
KIT_PACK_RESTS = {}             # {a repository's git folder: the moves that still start no pack} (KIT_PACK_REST)
KIT_PACK_TURN = threading.Lock()
KIT_PACK_ONE = threading.Lock()     # held by the pack that runs: two at once did the same work on the same new objects
#                                     (a write packs the origin, and its move of the checkout the checkout: reader B's N4)


class KitPackLimit(str):
    """kit_pack_run's answer when the time limit ended a task (kit_pack_later lets the repository rest)."""


def kit_pack_hint(gitdir):
    """git's own estimate from the folders of the git folder `gitdir`, with no git process, as `git gc --auto` makes it
    (the loose objects of one of the 256 folders, objects/17, and the packs): True when the repository may want a pack,
    and for a .git that is a file (a linked worktree's), whose objects are elsewhere. The pack's thread then asks git
    itself (kit_pack_due). False for a folder that holds no git folder."""
    if os.path.isfile(gitdir):
        return True
    objects = os.path.join(gitdir, "objects")
    if not os.path.isdir(objects):
        return False
    try:
        loose = sum(1 for name in os.listdir(os.path.join(objects, "17")) if len(name) >= 38)
    except OSError:
        loose = 0
    try:
        packs = sum(1 for name in os.listdir(os.path.join(objects, "pack")) if name.endswith(".pack"))
    except OSError:
        packs = 0
    return loose > -(-KIT_PACK_LOOSE // 256) or packs > KIT_PACK_PACKS


def kit_pack_due(git, env):
    """git's own count (`git count-objects -v`, as lifecycle.pack_due reads it) of the repository that the command
    `git` names: True when it wants a pack (more than KIT_PACK_LOOSE loose objects or more than KIT_PACK_PACKS packs),
    False when it does not, or why it could not count in a few words."""
    try:
        r = subprocess.run([*git, "count-objects", "-v"], capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                           env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"git could not count the objects of {git[-1]}: {e}"
    out = r.stdout.decode("utf-8", "replace")
    counts = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line) if r.returncode == 0 else {}
    loose, packs = counts.get("count", ""), counts.get("packs", "")
    if not (loose.isdigit() and packs.isdigit()):
        return (f"git could not count the objects of {git[-1]}: "
                f"{(r.stderr.decode('utf-8', 'replace') or out).strip()[-200:]}")
    return int(loose) > KIT_PACK_LOOSE or int(packs) > KIT_PACK_PACKS


def kit_pack_run(git, env, where):
    """One run of the two tasks (above) in the repository that the command `git` names, each in a process group of its
    own that ends whole at KIT_PACK_LIMIT, with its record in the objects folder (kit_pack_record) from its start until
    the hub sees its end, after what earlier packs left there (kit_pack_leftovers). None, why not in a few words, or a
    KitPackLimit."""
    try:
        r = subprocess.run([*git, "rev-parse", "--git-path", "objects"], capture_output=True, timeout=60,
                           stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"the hub could not find the objects folder of {where[-1]}: {e}"
    objects = r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""
    if not objects:
        return (f"the hub could not find the objects folder of {where[-1]}: "
                f"{r.stderr.decode('utf-8', 'replace').strip()[-200:]}")
    if not os.path.isabs(objects):        # git gives it from the folder of `-C`
        objects = os.path.join(where[1] if where[0] == "-C" else os.getcwd(), objects)
    gitdir = os.path.join(where[1], ".git") if where[0] == "-C" else where[1]
    try:            # files only in the repository's own objects folder: git follows a commondir file (reader B's N1)
        problem = kit_pack_leftovers(objects, os.path.normpath(objects) == os.path.join(os.path.normpath(gitdir),
                                                                                         "objects"))
    except OSError as e:
        problem = f"the hub could not read what an earlier pack left in {objects}: {e}"
    if problem:
        return problem
    # each task in a git of its own: git 2.43 wrote no multi-pack-index ("no pack files to index") in the process
    # whose loose-objects task had made the repository's first pack
    for task in ("loose-objects", "incremental-repack"):
        try:
            p = subprocess.Popen([*git, "-c", "maintenance.autoDetach=false", "-c", "core.multiPackIndex=true",
                                  "maintenance", "run", "--quiet", f"--task={task}"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                 start_new_session=True, env=env)
        except OSError as e:
            return f"git could not pack {where[-1]}: {e}"
        try:
            kit_pack_record(objects, {"pgid": p.pid, "start": kit_proc_start(p.pid), "boot": kit_boot_id(),
                                      "t": time.monotonic()})
            out, err = p.communicate(timeout=KIT_PACK_LIMIT)
        except subprocess.TimeoutExpired:       # a record whose group may run stays: the next run reads it
            if kit_group_end(p.pid, leader=p):
                kit_pack_record(objects, None)      # it names no group of the hub's now (reader B's MUST 1)
                return KitPackLimit(f"git took longer than {KIT_PACK_LIMIT} seconds to pack {where[-1]}, so the hub "
                                    f"ended it")
            return KitPackLimit(f"git took longer than {KIT_PACK_LIMIT} seconds to pack {where[-1]}, and a process "
                                f"of it still runs after the hub ended it: the hub leaves its files until it ends")
        except OSError as e:                    # no record (kit_pack_record): no task runs with none
            kit_group_end(p.pid, leader=p)
            return f"the hub could not keep the record of its pack of {where[-1]}: {e}"
        except BaseException:
            kit_group_end(p.pid, leader=p)
            raise
        kit_pack_record(objects, None)
        if p.returncode != 0:
            return f"git could not pack {where[-1]}: {(err or out).decode('utf-8', 'replace').strip()[-200:]}"
    return None


def kit_pack_record(objects, row):
    """The record of the pack's task that runs now in the objects folder `objects` (KIT_PACK_GROUP): `row`, the
    {"pgid", "start", "boot", "t"} of its process group (its leader's number, start and boot as KIT_PUSH_GROUP keeps a
    push's, and its start on the boot's own clock, time.monotonic, which no step of the clock moves), or none. Written
    to a new file of its own, never through a link that is there (reader B's N1 and reader A's NIT 4 of 15d901fb7)."""
    path = os.path.join(objects, KIT_PACK_GROUP)
    if row is None:
        kit_pack_gone(path)
        return
    kit_pack_gone(path + ".new")                # a write that a stop cut, a link (it goes as a link), a folder
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(row, f)
    os.replace(path + ".new", path)


def kit_pack_record_read(objects):
    """The record of the objects folder `objects` (kit_pack_record): None for no record, False for one that is no
    record of the hub's (no regular file: a link, a FIFO that would block the pack's thread, a folder; a cut write; a
    pgid that is no process number; a "t" that is no finite number), else its row. It reads no link and waits for no
    writer. An open that fails for a cause that passes (no file descriptor, no memory, a signal) raises: the record
    stays (reader A's NIT 4 of 464063d90)."""
    try:
        fd = os.open(os.path.join(objects, KIT_PACK_GROUP), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:                # a link (ELOOP), a socket (ENXIO), one that the hub cannot read: no record
        if e.errno in (errno.EMFILE, errno.ENFILE, errno.EINTR, errno.EAGAIN, errno.ENOMEM):
            raise
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        row = json.loads(raw)
        pgid, t = row["pgid"], float(row.get("t", 0))
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return False
    if type(pgid) is not int or not 1 < pgid <= KIT_PID_MOST or not math.isfinite(t):    # no init, no killpg(-n), no
        return False                                                    # OverflowError; no age of inf or nan
    return {"pgid": pgid, "start": row.get("start"), "boot": row.get("boot"), "t": t}


def kit_pack_leftovers(objects, own):
    """What earlier packs left in the objects folder `objects`, before each run (kit_pack_run, with KIT_PACK_ONE held,
    so that no other pack of this process runs); `own`: whether it is the repository's own objects folder:
      - the task of the record (KIT_PACK_GROUP) ends first, when it is still that git and older than KIT_PACK_LIMIT
        (kit_pack_row_ended): a stop of the hub (its exec at a release, or systemd's KillMode=process) ends the hub's
        own process alone, and the group ran on with no limit and no one to read its end (both readers of e68ace769,
        SHOULD 1). A younger one keeps its work: this run leaves its files and does nothing. A record that is no
        record of the hub's (kit_pack_record_read) goes, with a line in the log;
      - then, in the repository's own objects folder (`own`, and no linked objects/pack folder), git's locks
        objects/maintenance.lock and objects/pack/multi-pack-index.lock older than KIT_PACK_LIMIT, and the temporary
        files of objects/pack (tmp_*, which git prune removes: a pack-objects that a signal ended leaves its partial
        pack there, and the hub runs no prune) older than KIT_PACK_TMP_AGE, each a regular file of the hub's own user,
        go when no live process of the hub's own user holds them open (kit_files_held). With a lock that stays, each
        later `git maintenance run --quiet` exits 0 and packs nothing.
    A file that such a process holds stays (a person's git maintenance can hold its lock longer than KIT_PACK_LIMIT),
    and so does each one where the system cannot tell (no KIT_PROC: macOS). There such a file, a lock or an old tmp_*,
    stops the hub's packing of that repository, with one line in the log, until a person removes it. The age keeps a
    file that git closed and renames next (a pack, a multi-pack-index). None, or why the hub leaves them, in a few
    words."""
    row, record = kit_pack_record_read(objects), os.path.join(objects, KIT_PACK_GROUP)
    if row is False:
        if not kit_pack_gone(record):
            return f"{record} is no record of the hub's packs, and the hub cannot remove it"
        print(f"The hub removed {record}, which is no record of its packs that it can read.", flush=True)
    elif row is not None:
        if not kit_pack_row_ended(row):
            return (f"a pack that the hub started in {objects} may still run (its process group {row['pgid']}): "
                    f"the hub leaves its files")
        kit_pack_record(objects, None)
    pack, mine, now = os.path.join(objects, "pack"), os.getuid(), time.time()
    if not own or os.path.islink(objects) or os.path.islink(pack) or not os.path.isdir(pack):
        return None
    old = []
    for name in ["maintenance.lock", "pack/multi-pack-index.lock",
                 *(f"pack/{each}" for each in os.listdir(pack) if each.startswith("tmp_"))]:
        path = os.path.join(objects, name)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        age = KIT_PACK_TMP_AGE if name.startswith("pack/tmp_") else KIT_PACK_LIMIT
        if stat.S_ISREG(st.st_mode) and st.st_uid == mine and now - st.st_mtime > age:
            old.append(path)
    if not old:
        return None
    held = kit_files_held(old)
    if held is None:
        return f"the hub cannot tell whether a live git holds {', '.join(old)} (no {KIT_PROC}), so it leaves them"
    for path in old:
        if path not in held:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)
            print(f"The hub removed {path}, which a pack of git's that never ended cleanly left.", flush=True)
    return None


def kit_pack_row_ended(row):
    """Whether the process group of a pack's record (kit_pack_record_read) runs no more, after its end (kit_group_end)
    when it is still that git and older than KIT_PACK_LIMIT. That git: its leader runs with the record's start
    (kit_proc_start) and is git (kit_proc_command); or its leader ended, the record's boot is the system's, and each
    member that runs is a git of the hub's own user (kit_group_members). A group of another boot, a leader's number that
    another program has now (another start, another command), and a group with any other member (a daemon of the hub's
    user or of an agent's, whose leader ended while its members run: reader B's MUST 1 of 15d901fb7) are no group of
    the hub's: they end nothing, and the record goes. A member that ps names with no command (a program run from a
    file named " ") is no git (reader B's MUST 1 of 464063d90). False while it may still run: its end was not
    confirmed, it is younger than the limit on the boot's own clock, or the system cannot tell (no start or command of
    the leader, no boot, no ps, or a group that runs while ps names none of its members). Known limit (above): a group
    of only gits of the hub's user whose leader ended reads as the pack's."""
    pgid, start, boot = row["pgid"], row["start"], row["boot"]
    now_boot = kit_boot_id()
    if boot and now_boot and boot != now_boot or not kit_group_alive(pgid):
        return True
    if kit_pid_alive(pgid):
        now_start = kit_proc_start(pgid)
        if start is None or now_start is None:
            return False
        if now_start != start:
            return True
        command = kit_proc_command(pgid)
        if command != "git":
            return command is not None                  # another command is another program; none is a doubt
    elif not (boot and now_boot):
        return False
    else:
        members = kit_group_members(pgid)
        if not members:                         # no answer, or none named while the group runs: a doubt
            return False
        if any(uid != str(os.getuid()) or name != "git" for uid, name in members):
            return True
    if time.monotonic() - row["t"] < KIT_PACK_LIMIT:
        return False
    return kit_group_end(pgid)


def kit_group_members(pgid):
    """[(its uid, its command's name)] of each member of the process group `pgid` that runs (a zombie does not), from
    ps (KIT_PS), with "" for a member that ps names with no command (its row has three fields); None when ps gives no
    answer."""
    try:
        r = subprocess.run([KIT_PS, "-A", "-o", "pgid=,uid=,stat=,comm="], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env={"PATH": CODE_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    rows = [line.split(None, 3) for line in r.stdout.splitlines()]
    return [(row[1], os.path.basename(row[3].strip()) if len(row) == 4 else "") for row in rows
            if len(row) >= 3 and row[0] == str(pgid) and not row[2].startswith("Z")]


def kit_pack_gone(path):
    """Remove `path`, a file of the hub's packing, or what a writer of the objects folder put at its name (a link goes
    as a link, a folder whole: reader A's NIT 3 and reader B's N3 of 464063d90): True when nothing is there after."""
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            shutil.rmtree(path)
        else:
            os.remove(path)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return True


def _kit_unreadable_non_git(name):
    """True when PID `name` in KIT_PROC has a readable comm that is neither git nor python (e.g. a non-dumpable
    same-uid runner or daemon whose /proc/<pid>/fd denies readlink), or when it ends, a git too: its memory is gone
    then (a vsize of 0 in its stat, field 23 of proc(5)), so it writes no file any more, and its fd folder is root's
    until it is gone itself. Fails closed (False) if comm cannot be read."""
    folder, comm = os.path.join(KIT_PROC, name), ""
    with contextlib.suppress(OSError, IndexError), open(os.path.join(folder, "stat"), "rb") as f:
        if f.read().rpartition(b")")[2].split()[20] == b"0":
            return True
    with contextlib.suppress(OSError), open(os.path.join(folder, "comm"), encoding="utf-8", errors="replace") as f:
        comm = f.read().strip()
    if not comm:
        return not os.path.isdir(folder)
    return comm != "git" and not comm.startswith(("git-", "python"))


def kit_files_held(paths):
    """The paths of `paths` that a live process of the hub's own user holds open (the links of KIT_PROC/<pid>/fd), or
    None where the system cannot tell: no KIT_PROC (macOS), or the folder of such a process that cannot be read for
    another cause than its end. A file of git's packing is the hub's own user's (kit_pack_leftovers), and so is each
    git that can hold it; a process whose KIT_PROC folder is root's (one that is not dumpable, as ssh) holds none. The
    links give each file by its real path, so each path is compared by its own (a hub's folder reached by a link)."""
    if not os.path.isdir(KIT_PROC):
        return None
    wanted, held, mine = {os.path.realpath(path): path for path in paths}, set(), os.getuid()
    try:
        names = [name for name in os.listdir(KIT_PROC) if name.isdigit()]
    except OSError:
        return None
    for name in names:
        fds = os.path.join(KIT_PROC, name, "fd")
        try:
            if os.stat(os.path.join(KIT_PROC, name)).st_uid != mine:
                continue
            numbers = os.listdir(fds)
        except (FileNotFoundError, ProcessLookupError):         # it ended
            continue
        except PermissionError:
            if _kit_unreadable_non_git(name):
                continue
            return None
        except OSError:
            return None
        for number in numbers:
            try:
                link = os.readlink(os.path.join(fds, number))
            except (FileNotFoundError, ProcessLookupError):     # a file that it closed meanwhile, or it ended
                continue
            except PermissionError:
                if _kit_unreadable_non_git(name):
                    break
                return None
            except OSError:
                return None
            if link in wanted:
                held.add(wanted[link])
    return held


def kit_pack(where):
    """Pack the repository that git's arguments `where` name (["-C", the hub checkout] or ["--git-dir", the bare
    origin]) while git's own count says that it wants a pack (above), in the foreground, with kit_git's environment and
    GIT_OWN_SETTINGS: at most KIT_PACK_RUNS runs (kit_pack_run). None, or why not in a few words (a KitPackLimit for a
    task that the time limit ended): also when git's count still says so after runs that exited 0, so that the log says
    it."""
    program, env = kit_git()
    git = [program, *GIT_OWN_SETTINGS, *where]
    for _ in range(KIT_PACK_RUNS):
        due = kit_pack_due(git, env)
        if due is not True:
            return due or None
        problem = kit_pack_run(git, env, where)
        if problem:
            return problem
    due = kit_pack_due(git, env)
    if due is True:
        # many packs come down slowly: incremental-repack combines the packs that are smaller than the second-largest,
        # and the next run's expire removes them, about one pack at each run (reader A's probe P3 of e68ace769)
        return (f"git packed {where[-1]} {KIT_PACK_RUNS} times, and its count still says that it wants a pack: more "
                f"packs than two runs combine, more loose objects than they take, or a lock objects/maintenance.lock "
                f"of a git that runs now")
    return due or None


def kit_pack_later(where, gitdir):
    """kit_pack of the repository that git's arguments `where` name, whose git folder is `gitdir`, in a thread of its
    own when its folders say that it may want a pack (kit_pack_hint): one thread at a time for each repository, one
    pack at a time of all (KIT_PACK_ONE), and a move never waits for it. After a task that the time limit ended, the
    repository's next KIT_PACK_REST moves that may want a pack start none (KIT_PACK_RESTS, counted in moves: no clock),
    so that a pack that needs longer than the limit on this machine is not 30 minutes of work and a partial pack at
    each move (both readers of e68ace769). A fault is said in the log once, until another one comes."""
    if not kit_pack_hint(gitdir):
        return
    key = os.path.abspath(gitdir)

    def pack():
        with KIT_PACK_ONE:
            problem = kit_pack(where)
        if problem and problem != KIT_PACK_TOLD.get(key):
            print(f"The hub's packing of its git repositories: {problem}", flush=True)
        KIT_PACK_TOLD[key] = problem
        if isinstance(problem, KitPackLimit):
            with KIT_PACK_TURN:
                KIT_PACK_RESTS[key] = KIT_PACK_REST
    with KIT_PACK_TURN:
        held = KIT_PACKERS.get(key)
        if held is not None and held.is_alive():
            return
        if KIT_PACK_RESTS.get(key):
            KIT_PACK_RESTS[key] -= 1
            return
        KIT_PACKERS[key] = threading.Thread(target=pack, name="kit-pack", daemon=True)
        KIT_PACKERS[key].start()


# kv: the commit of team.json or a profile that commit_kit_file pushes, from before its push until the hub checkout
# has it, or until a commit that undoes it is on the ref. Every write of those files holds LOCK or its turn (KIT), so
# at most one is open at a time. Its writes are quiet: no screen of the owner's shows it (live_changes).
KIT_PUSHED = "kit_pushed"
KIT_PUSH_GROUP = "kit_push_group"   # kv: a list of {"pgid", "start", "boot"}: commit_kit_file's push while it runs,
#                                     and each group whose end was not confirmed (kit_push_group_ended)
KIT_PROC = "/proc"                  # where Linux tells a process's start and command (a test puts another)
KIT_PS = "ps"                       # where no KIT_PROC is (macOS): ps tells them (a test puts another)
KIT_SYSCTL = "sysctl"               # and sysctl tells the system's boot (a test puts another)
KIT_PUSHES = set()                  # the leaders (pgids) of this process's pushes that run now: never ended as a
#                                     push of before (kit_push_group_ended; the reader's NIT of round 17)
KIT_TERM_GRACE = 2                  # seconds from a push group's SIGTERM, which lets git leave its ref transaction,
#                                     to its SIGKILL
# **The hub's own commits of the configuration ref** (the design "Only the hub's own commits steer a machine", 28
# November 2026, P2): kv, a JSON list of each commit that the hub pushes there, written before its push (commit_kit_file
# for each write, undo_kit_push for the commit that undoes a cut write), each one with no cap. With the commits that a
# release run pushed (release_attempts of release_sent), they are what the hub may take in of a commit that its checkout
# does not hold: hub_made judges each commit of the ref's line, never only the trees, because a commit of another writer
# that a second one takes back still stands in the history that a reader of it believes (a skill's gift mark, the
# author of a knowledge file). In the database, so a restart keeps it; a restore puts the copy's list in its place at
# the next start, after the restore's own commit was taken in, so no commit of the hub's own waits on the ref then.
KIT_OWN = "kit_own_commits"
KIT_TOLD_KEPT = 256                     # the newest incidents told (kit_outside_tell)
KIT_PAIRS_TOLD = "kit_pairs_told"       # kv: each pair of names that the manager read of (kit_pairs_look), with no cap
KIT_PAIRS_LOOK_MOST = 5                 # pair notes that one look sends at most; the next look sends the next ones

# The turn of a write of the hub's own files (commit_kit_file). A writer takes KIT before LOCK, so two writes run one
# after the other, as they did when LOCK held each of them for its whole git work. A thread that holds LOCK never waits
# for KIT, because the write that holds KIT can wait for LOCK: such a thread writes in LOCK, and is refused while
# another write runs its git without LOCK (kit_flying). An owner command whose route says so (ui_command `unlocked`)
# runs its act in its turn with no LOCK held (kit_turn), and the fetch, the clone, the commit and the push of its write
# with none: an Add secret held LOCK for about 4 seconds of git, and the owner's state read, every tool call, every
# helper poll and the tick waited for it (17 November 2026).
KIT = threading.RLock()
FLIGHT = {"thread": None, "restore": False}     # the thread whose turn writes without LOCK now (kit_turn, and the
                                                # git of commit_kit_file), or whose restore unpacks under KIT without
                                                # LOCK (ui_restore, "restore" True); under LOCK
KIT_BUSY = "The hub is saving another change of its files now. Nothing was written: try again in a few seconds."
# The same refusal while a restore unpacks a copy under KIT (ui_restore), which takes minutes for a large copy: "a few
# seconds" would not be true (the hub-side second reader's R4-2, 22 November 2026).
KIT_BUSY_RESTORE = ("A copy of this fleet is being put back now, which can take some minutes. Nothing was written: "
                    "try again when it is done.")


# A write while an update run goes on and the ref holds the release that it sent, before its own follow. The run waits
# for nothing (it starts when no turn runs), and its checks take minutes.
RELEASE_LANDS = ("An update of this fleet is being put in place now, which takes some minutes. Nothing was written: "
                 "try again when it is done.")


@contextlib.contextmanager
def kit_lock():
    """KIT, then LOCK: for a writer of the hub's files that holds neither, so that it waits for a write in its turn
    instead of meeting it. A thread that holds LOCK already takes LOCK alone (it never waits for KIT)."""
    if LOCK._is_owned() and not KIT._is_owned():
        with LOCK:
            yield
        return
    with KIT, LOCK:
        yield


@contextlib.contextmanager
def kit_turn():
    """KIT alone, with no LOCK: the turn of an owner command whose route lets the git work of its write run with no
    lock held (ui_command `unlocked`, command_run). The act keeps the turn from its first read of the hub's files to
    its last step after the commit; each of its steps on the records takes LOCK for itself (q, ins, write_tx and
    apply_team do), and its commit_kit_file runs its git with none held. Until R13 such an act held LOCK, and
    commit_kit_file let go of it at each depth in the middle of the stack (KitOutside) and took it back after each
    stretch of git. A thread that holds LOCK already never waits for KIT (kit_lock): its act runs under that LOCK, and
    so does its git.

    The whole turn is a flight (FLIGHT, kit_flying), and not only the git of its commit_kit_file, whose own mark of the
    flight gives this one back at its end: a writer that holds LOCK and no turn (a step of tick) never waits for KIT,
    and between two steps of the act it would write the hub's files under it. The act's commit, made from the team
    that it read before, then went over that write, and its apply_team put the older team in memory after it (R13's
    second read, B1: a vault that default_access_sweep gave, gone). So such a writer is refused (KIT_BUSY), or its
    sweep waits for its next pass, from the act's first read to its last step."""
    if LOCK._is_owned() and not KIT._is_owned():
        yield
        return
    with KIT:
        with LOCK:
            flown, FLIGHT["thread"] = FLIGHT["thread"], threading.get_ident()
        try:
            yield
        finally:
            with LOCK:
                FLIGHT["thread"] = flown


def kit_flying():
    """True while another thread writes the hub's files in its turn without LOCK: an owner command's act in kit_turn,
    from its first read to its last step, and the git of a commit_kit_file outside LOCK, between whose push and
    fast-forward the ref holds a commit of the hub's own (KIT_PUSHED) that the checkout does not. Nothing may take it
    back or write past it then. Read under LOCK."""
    return FLIGHT["thread"] not in (None, threading.get_ident())


def undo_kit_push(remote):
    """`remote`, the hub's own commit of team.json or a profile (KIT_PUSHED), is the tip of the configuration ref and
    not in the hub checkout: the fast-forward after its push failed, or the hub stopped in between. Its write was
    answered as failed, and its steps after the commit never ran: the team in memory, a rename's records, a server's
    job, the machines' update requests. A commit of the hub's own that only takes the team.json and profile parts
    back would finish half of such a write, so the hub undoes the whole commit on the ref instead: the ref then holds
    what the hub runs, the next write takes it in as data, and the same change sent again is a new write with every
    step. Each machine that took the commit meanwhile is asked to follow the ref again. None when it is undone (by
    this call or by another write meanwhile), else why not."""
    with LOCK:                  # two writes never undo it at once
        if kv_get(KIT_PUSHED) != remote:
            return None
        if kit_flying():        # another write's own commit, pushed and not yet taken in: that write takes it in
            return "another write of the hub's own files runs now"
        # The caller read the checkout before LOCK: a reload onto the ref (reload_team) or the end of a server's
        # rename (finish_machine_rename) can have taken the commit in since, with its steps. That is never undone.
        if git_kit("merge-base", "--is-ancestor", remote, "HEAD")[0] == 0:
            with area("quiet"):
                q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, remote))
            return None
        branch = config_ref()
        code, url, _ = git_kit("remote", "get-url", "origin")
        url = kit_origin_path(url) if code == 0 else url
        try:
            bare = url if code == 0 and kit_is_bare(url) else None
        except KitFault as e:
            return str(e)
        program, env = kit_git()

        def git(*args, data=None):
            # the hub's own settings (no hook, no signing) and git's own objects, as each git call of the hub's
            # (GIT_OWN_SETTINGS, kit_ref_lacks: a ref of `git replace` on the origin gives no other commit or tree)
            r = subprocess.run([program, "--no-replace-objects", *GIT_OWN_SETTINGS,
                                *(["--git-dir", bare] if bare else ["-C", kit_dir()]), *args], input=data,
                               capture_output=True, timeout=60, stdin=None if data is not None else subprocess.DEVNULL,
                               env=dict(env, GIT_AUTHOR_NAME="Fleet hub", GIT_AUTHOR_EMAIL="hub@fleet.invalid",
                                        GIT_COMMITTER_NAME="Fleet hub", GIT_COMMITTER_EMAIL="hub@fleet.invalid"))
            return r.returncode, r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace")
        try:
            # `remote` is the ref's tip, so the commit that undoes it holds its parent's tree, as `git revert` makes it,
            # with git revert's own words; made with git's plumbing, with no clone (R15). Its tree is the tree before
            # the write that it undoes and its parent is that write, by commit-tree's own arguments (Door's readers of
            # rounds 13 and 14)
            code, tree, _ = git("rev-parse", "--verify", "--quiet", f"{remote}^^{{tree}}")
            done, subject, _ = git("log", "-1", "--format=%s", remote)
            if code != 0 or done != 0 or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", tree):
                return f"the hub could not prepare the commit that undoes {remote[:12]}"
            code, undo, _ = git("commit-tree", "--no-gpg-sign", tree, "-p", remote, "-F", "-",
                                data=kit_message(f'Revert "{subject}"\n\nThis reverts commit {remote}.'))
            if code != 0 or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", undo):
                return f"the hub could not prepare the commit that undoes {remote[:12]}"
            sync_kit_objects(["--git-dir", bare] if bare else ["-C", kit_dir()], [undo], must=True)
            kit_mark_own(remote)        # the write that it undoes is the hub's own too, with no mark from here on
            kit_mark_own(undo)          # and so is the commit that undoes it, which the next write takes in (hub_made)
            if bare:
                try:
                    kit_ref_move(bare, branch, undo, remote)
                except KitFault as e:
                    # commit-tree wrote the undo's object into the origin: a mark that stayed would let another program
                    # set the ref onto it as the hub's own (reader 1, 3 December), as kit_commit takes its mark back
                    if kit_ref_lacks(bare, branch, undo):
                        kit_unmark_own(undo)
                    return f"the move of the ref onto the commit that undoes {remote[:12]} failed: {e}"
            else:
                code, status, _ = kit_ref_push(url, f"{undo}:refs/heads/{branch}")
                if code is None:        # no answer in time (Door's readers of the merge onto the stack)
                    return (f"git did not answer in time at the push of the commit that undoes {remote[:12]}, which "
                            f"may have landed")
                if code != 0:
                    # receive-pack takes the objects in before it judges the ref, so a refused push left the undo in
                    # the origin: its mark goes when git refused it and the ref lacks it, as kit_write_push's (both
                    # readers of 80b8964ed, NIT 1 and N2)
                    if status and (kit_ref_lacks(url, branch, undo) or
                                   not os.path.isdir(url) and kit_fetched_lacks(undo, branch)):
                        kit_unmark_own(undo)
                    return f"the push of the commit that undoes {remote[:12]} failed: " + kit_push_failed(status)
        except subprocess.TimeoutExpired:
            return "git did not answer in time"
        except KitFault as e:
            return f"the commit that undoes {remote[:12]} did not reach the disk: {e}"
        with area("quiet"):
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, remote))
        print(f"The hub undid its own commit {remote[:12]} on the configuration ref: the hub checkout never took it "
              f"in, so the steps of its write never ran.", flush=True)
        if git_kit("fetch", "-q", "origin", timeout=60)[0] != 0:
            return f"the hub took {remote[:12]} back on the ref and could not fetch the commit that undoes it"
        # each machine follows the hub's own commit that undoes it, never origin's tip of this moment, which a commit of
        # another writer can have moved since
        for name in agents():               # a machine that has the undoing commit already is "current"
            if q1("SELECT 1 FROM machine_status WHERE agent=?", (name,)):
                request_update(name, undo)
    return None


def settle_kit_push():
    """At the hub's start, before the timers and the server (after kit_leftovers_ended), and before a release run,
    which merges onto the ref's tip: the hub's own commit of team.json or a profile that is the tip of the
    configuration ref and not in the hub checkout (KIT_PUSHED) is undone (undo_kit_push). A mark whose commit never
    reached the ref, or that the checkout holds, is forgotten, and only that mark: a write's new one can come meanwhile.
    One that cannot be checked now stays for the next write. It raises nothing, because a hub that cannot start cannot
    be reached. In the turn of the hub's writes (KIT), so that a write whose push landed and whose fast-forward comes
    next is never taken back."""
    with contextlib.nullcontext() if LOCK._is_owned() else KIT:
        settle_kit_mark()


def kit_leftovers_ended(replaced=None, restored=False):
    """At the hub's start only (main, before settle_kit_push, the timers and the server: no write of this process runs
    yet), what a stop of an earlier process left: its push, which could still land after this start read the ref
    (kit_push_group_ended), first the row of the records that this start's restore replaced (`replaced`, read by
    kit_push_row_of before take_restore), then this records' own, then its temporary clones (kit_temp_clones_gone),
    then the served ref of the hub's own commit, which a move of the checkout while no hub ran left behind (hub.sh, a
    restore: kit_head_served).
    After a restore (`restored`) this records' own row is the copy's: its pid, its start and its boot are of the
    machine that the copy came from, maybe days ago, so it goes with no kill (the reader's NIT 2 of round 16). Never
    from another thread: a write under LOCK alone (machine_names_sweep) can push and clone beside a release run, which
    holds KIT only. Cleanup: a fault of it stops nothing."""
    def copys_row_gone():
        with area("quiet"):
            kv_set(KIT_PUSH_GROUP, None)
    steps = ([lambda: kit_push_group_ended(replaced)] if replaced else []) + \
        [copys_row_gone if restored else kit_push_group_ended, kit_temp_clones_gone, kit_head_served]
    for step in steps:
        try:
            step()
        except Exception:
            print_fault()


def kit_push_row_of(db_path):
    """The push group's row (KIT_PUSH_GROUP) of the records at `db_path` as they are before take_restore can replace
    them (main, before it takes them: the reader's NIT 3 of round 15), or None: no file, no such row, or records that
    cannot be read."""
    if not os.path.isfile(db_path):
        return None
    try:
        with contextlib.closing(sqlite3.connect(f"file:{urllib.parse.quote(db_path)}?mode=ro", uri=True)) as db:
            row = db.execute("SELECT v FROM kv WHERE k=?", (KIT_PUSH_GROUP,)).fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row and row[0] else None


def kit_push_group_ended(given=None):
    """A push of commit_kit_file runs in a process group of its own, whose leader's pid, start and the system's boot
    the hub keeps while it runs (KIT_PUSH_GROUP: a list of rows, one for each push whose end is not confirmed). The
    hub's unit has KillMode=process, so a stop ends the hub's own process alone, and such a push (its git push, its
    receive-pack, a hook) could still land after the next start read the ref. That start (kit_leftovers_ended) looks
    at each row before it reads the ref, and ends a group only where it can tell that the group is that push's; a
    group that it leaves alone (each doubt below) can still land after that read (kit_push_row_ended):
      - a row of another boot (kit_boot_id) needs nothing: no process of before a boot runs;
      - while the leader runs with the same start (kit_proc_start) and its command is git (kit_proc_command), its group
        ends (kit_group_end: SIGTERM, then SIGKILL);
      - a leader that ended while members of its group still run (a receive-pack, an ssh, a git-remote-https, a shell)
        is a group that ends too, when the row's boot and the system's are known and the same and each member that runs
        is of the hub's own user (kit_group_members; a group with a member of another user, or whose members ps does
        not name, is left alone, with one line in the log: reader A's follow-up of 464063d90 and NIT 1 of 66b3de03c)
        (Door's SHOULD of round 15): no new process takes the group's number while a member of it runs, so that group
        is the push's own. The one window: the push's whole group ended once, and a new group of the hub's user took
        its number and lost its leader before this start. After a restart, by exec too (reap_children reaps the
        push's leader before this start reads the row), that is a full turn of the system's pids in the seconds from
        the stop to this start; and a row whose end kit_group_end did not confirm stays until the next start, which
        can come hours later (reader B's N1 of 0ad26cf1d);
      - a pid that the system gave since to another program (another start, another command), or a leader whose start
        or command cannot be read (no KIT_PROC and no KIT_PS), is a doubt, and a doubt kills nothing: one line in the
        log.
    A push of this process that runs now (KIT_PUSHES) is never ended. This is cleanup only: the restore's "pushing"
    note keeps step (c) on whatever the push does (config_restore_landed). A row goes once its group needs nothing
    more; the row of a group whose end kit_group_end could not confirm stays for the next start, and no write waits
    for it (the reader's SHOULD of round 18: receive-pack updates the ref only from the value that the push saw).
    True when no row stays. `given`: the rows of records that a restore replaced (kit_leftovers_ended), in place of
    this records' own, which this does not write."""
    rows = kit_push_rows(given if given is not None else kv_get(KIT_PUSH_GROUP))
    kept = [row for row in rows if not kit_push_row_ended(row)]
    if given is None and kept != rows:
        kit_push_rows_kept(kept)
    return not kept


def kit_push_rows(raw):
    """The rows of KIT_PUSH_GROUP's value: a list of {"pgid", "start", "boot"}, or the one row of a hub of before round
    19; none for no value or for one that is no JSON."""
    try:
        value = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [row for row in (value if isinstance(value, list) else [value]) if isinstance(row, dict)]


def kit_push_rows_kept(rows):
    """KIT_PUSH_GROUP's value: `rows`, or none for no row."""
    with area("quiet"):
        kv_set(KIT_PUSH_GROUP, json.dumps(rows) if rows else None)


def kit_push_row_ended(row):
    """One row of kit_push_group_ended: True when its group needs nothing more (it ended, a doubt, another boot, a row
    that cannot be read), False while it may still run (its end was not confirmed, or a push of this process that runs
    now)."""
    try:
        pgid, start, boot = int(row["pgid"]), row.get("start"), row.get("boot")
    except (ValueError, TypeError, KeyError):
        return True
    if pgid in KIT_PUSHES:              # a push of this process that runs now: its own end takes its row out
        return False
    now_boot, ended = kit_boot_id(), True
    if pgid > 1 and not (boot and now_boot and boot != now_boot):
        if kit_pid_alive(pgid):
            now_start = kit_proc_start(pgid)
            if start is not None and now_start == start and kit_proc_command(pgid) == "git":
                ended = kit_group_end(pgid)
            else:
                print(f"the hub leaves the push group {pgid} of an earlier process alone: it cannot tell that it is "
                      f"that git (no {KIT_PROC} and no {KIT_PS}, a start or a command of another program)", flush=True)
        elif boot and now_boot and kit_group_alive(pgid):  # its leader ended, members run, and the boot is the
            members = kit_group_members(pgid)               # same: a group of another boot is not it (Door's SHOULD)
            # By the user alone, not the name (a pack record's check): a push's members are also an ssh, a
            # git-remote-https or a shell (reader A's NIT 1 of 66b3de03c)
            if members and all(uid == str(os.getuid()) for uid, _ in members):
                ended = kit_group_end(pgid)
            else:
                print(f"the hub leaves the push group {pgid} of an earlier process alone: a member of it is of another "
                      f"user, or ps names none", flush=True)
    return ended


def kit_boot_id():
    """The system's boot: KIT_PROC/sys/kernel/random/boot_id on Linux, and where no KIT_PROC is (macOS) the boot's own
    id that `sysctl -n kern.bootsessionuuid` gives (KIT_SYSCTL; kern.boottime moves when the clock is stepped, Door's
    SHOULD (e) of round 16); or None where the system does not say it."""
    try:
        with open(os.path.join(KIT_PROC, "sys", "kernel", "random", "boot_id"), encoding="ascii") as f:
            return f.read().strip() or None
    except (OSError, UnicodeDecodeError):
        if os.path.isdir(KIT_PROC):
            return None
    try:
        r = subprocess.run([KIT_SYSCTL, "-n", "kern.bootsessionuuid"], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env={"PATH": CODE_PATH + ":/usr/sbin:/sbin", "LC_ALL": "C",
                                                         "TZ": "UTC"})
    except (OSError, subprocess.SubprocessError):
        return None
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def kit_proc_ps(pid):
    """(the start, the command's name) of the process `pid` from ps (KIT_PS), where no KIT_PROC is (macOS): its start
    in UTC to the second (lstart, in the C locale) and the name of its command; or None."""
    try:
        r = subprocess.run([KIT_PS, "-o", "lstart=,comm=", "-p", str(pid)], capture_output=True, text=True,
                           timeout=10, stdin=subprocess.DEVNULL,
                           env={"PATH": CODE_PATH, "LC_ALL": "C", "TZ": "UTC"})
    except (OSError, subprocess.SubprocessError):
        return None
    words = r.stdout.split()
    if r.returncode != 0 or len(words) < 6:
        return None
    return " ".join(words[:5]), os.path.basename(" ".join(words[5:]))


def kit_proc_start(pid):
    """The start of the process `pid`: field 22 of KIT_PROC/<pid>/stat (clock ticks since the system's boot) where
    KIT_PROC is, else ps's (kit_proc_ps); or None when the system does not say it."""
    if not os.path.isdir(KIT_PROC):
        told = kit_proc_ps(pid)
        return told[0] if told else None
    try:
        with open(os.path.join(KIT_PROC, str(pid), "stat"), encoding="ascii", errors="replace") as f:
            fields = f.read().rsplit(")", 1)[1].split()         # after the command, which can hold spaces
        return fields[19]                                       # fields 3 on: 22 is the 20th of them
    except (OSError, IndexError):
        return None


def kit_proc_command(pid):
    """The command of the process `pid`: KIT_PROC/<pid>/comm where KIT_PROC is, else ps's (kit_proc_ps); or None."""
    if not os.path.isdir(KIT_PROC):
        told = kit_proc_ps(pid)
        return told[1] if told else None
    try:
        with open(os.path.join(KIT_PROC, str(pid), "comm"), encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def kit_git():
    """git and its environment for commit_kit_file's writes, as code_git's: its plumbing in the bare origin
    (kit_tree_commit, kit_ref_move: no clone since R15) or in the hub checkout's own repository, and the push to an
    origin that is no bare repository of this machine (kit_write_push). Made from nothing, with no configuration of the
    machine or of its user (no push.followTags, core.hooksPath or author.name of the user's own), and no variable of
    the hub's (GIT_AUTHOR_NAME and the like)."""
    program = shutil.which("git", path=CODE_PATH) or "git"
    env = {"PATH": CODE_PATH, "HOME": os.path.expanduser("~"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_LAZY_FETCH": "1"}        # as git_who_env: no promisor remote of the origin's config runs a program
    # and from git_who_env (config-head): ssh with no configuration file of the user's (ssh -F /dev/null), or the
    # GIT_SSH_COMMAND that the hub's own service sets (Door's readers of rounds 15 and 16), and safe.directory for the
    # hub's checkout, which the clone reads (my reader of rounds 15 and 16)
    env.update({k: v for k, v in git_who_env().items()
                if k in ("GIT_SSH_COMMAND", "GIT_SSH", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")})
    return program, env


def kit_push(argv):
    """One push of the hub's own commit to the configuration ref (`argv`, the whole git command): commit_kit_file's to
    an origin that is no bare repository of this machine (kit_write_push), and through kit_ref_push the undo's, the
    set-forward's and the restore's. In a process group of its own, with kit_git's environment: at its time limit
    (CODE_PUSH_LIMIT) or at any fault, a Ctrl-C too (which no longer reaches git in its own session), and a fault of the
    row's write too, the whole group ends, receive-pack and its hooks too (kit_group_end), and the fault goes on. Its
    leader's pid, start and the system's boot are a row of KIT_PUSH_GROUP while it runs, beside the rows of groups of
    before whose end was not confirmed, so that the next start ends a push that a stop of the hub left alive where it
    can tell the group is that push's (kit_push_group_ended); its row stays after a fault whose end of the group was not
    confirmed. It refuses no push for a row of before. (its exit code, its stdout, its stderr)."""
    p, ended, mine = None, True, None
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             stdin=subprocess.DEVNULL, start_new_session=True, env=kit_git()[1])
        KIT_PUSHES.add(p.pid)
        mine = {"pgid": p.pid, "start": kit_proc_start(p.pid), "boot": kit_boot_id()}
        kit_push_rows_kept(kit_push_rows(kv_get(KIT_PUSH_GROUP)) + [mine])     # beside the rows of before
        out, err = p.communicate(timeout=CODE_PUSH_LIMIT)
    except BaseException:
        if p is not None:
            ended = kit_group_end(p.pid, leader=p)
        raise
    finally:
        if p is not None:
            KIT_PUSHES.discard(p.pid)
        if mine is not None and ended:  # a member that still runs keeps its row for the next start (Door's NIT)
            kit_push_rows_kept([row for row in kit_push_rows(kv_get(KIT_PUSH_GROUP)) if row != mine])
    return p.returncode, out.strip(), err.strip()


def kit_group_end(pgid, leader=None):
    """The process group `pgid` ends whole: SIGTERM, which lets git leave its ref transaction, then SIGKILL after
    KIT_TERM_GRACE seconds while a member still runs, and a wait of at most 10 seconds more. With `leader` (the
    group's Popen), its output is read to the end and it is reaped. True when no member runs at the end."""
    for sig, grace in ((signal.SIGTERM, KIT_TERM_GRACE), (signal.SIGKILL, 10)):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, sig)
        deadline = time.monotonic() + grace
        if leader is not None:
            with contextlib.suppress(subprocess.TimeoutExpired, OSError, ValueError):
                leader.communicate(timeout=grace)
        while kit_group_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.1)
        if not kit_group_alive(pgid):
            return True
    return False


def kit_group_alive(pgid):
    """Whether a member of the process group `pgid` still runs (a zombie that waits for its parent does not). A refused
    signal says nothing either way, so ps decides: macOS refuses killpg(pgid, 0) with EPERM for a group that holds only
    zombies (Linux gives 0 there), and a group of another user's members also refuses it. A running member that ps
    lists keeps the group alive, and a ps that gives no answer reads as alive. A ps that cannot see another user's
    processes (Linux with hidepid) reads a group of only another user's members as not alive: never a push group of
    the hub's own, whose members are the hub's own user, so it is a reuse of the number, whose row then goes."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    try:
        r = subprocess.run([KIT_PS, "-A", "-o", "pgid=,stat="], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env={"PATH": CODE_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return True
    if r.returncode != 0:
        return True
    rows = [line.split() for line in r.stdout.split("\n")]
    return any(len(row) >= 2 and row[0] == str(pgid) and not row[1].startswith("Z") for row in rows)


def kit_ref_lacks(url, branch, commit):
    """Whether git says that the configuration ref `branch` of the origin `url` (a folder of this machine) does not hold
    `commit`: the repository has no such object (cat-file -e exits 1), or the ref's history does not hold it
    (merge-base --is-ancestor exits 1). Every other answer (no answer in time, no git, an exit 128, an origin that is
    no folder of this machine) is no such word, so a push whose refusal line came after its commit may have landed
    keeps its "pushing" note (Door's MUST 1 of round 14: a receive-pack that updated the ref and died before its
    report, under a pressure that also ends git's check in time). An origin that is no bare repository is read in its
    .git: `--git-dir` of its work tree exited 128, so a refused push to it kept its marks (reader 1 of 80b8964ed)."""
    if not os.path.isdir(url):
        return False
    try:
        url = url if kit_is_bare(url) else os.path.join(url, ".git")
    except KitFault:                    # a disk that gives no answer is no such word either
        return False
    # A known limit (Door's NIT of round 15): cat-file -e also exits 1 when git cannot open a pack (EMFILE). It is read
    # here only after the push itself ended with git's refusal line of this branch, so the push and this check would
    # both have to fail in that one way for a push that landed to read as refused.
    # git's own objects (--no-replace-objects): a refs/replace/<tip> that another program pushed to the origin, with a
    # rebuilt copy of the hub's commit, made merge-base say that the ref holds a commit that never landed (Door's
    # readers of the merge onto the stack)
    code = code_git(*GIT_OWN_SETTINGS, "--no-replace-objects", "--git-dir", url, "cat-file", "-e", commit,
                    timeout=CODE_GIT_LIMIT)[0]
    if code != 0:
        return code == 1
    return code_git(*GIT_OWN_SETTINGS, "--no-replace-objects", "--git-dir", url, "merge-base", "--is-ancestor", commit,
                    f"refs/heads/{branch}", timeout=CODE_GIT_LIMIT)[0] == 1


def kit_origin_path(url):
    """The hub checkout's origin as a path of this machine when it is one, as git reads it: a file:// address as its
    path, an absolute path as it is, and a relative one from the checkout's folder. An address with "://", or with a
    colon before its first slash (scp's form, host:repo.git or user@host:repo.git, which git reaches over ssh), is no
    path, and stays as it is. commit_kit_file pushes to this, and config_kit_origin reads it."""
    if url.startswith("file://"):
        return urllib.parse.unquote(url[len("file://"):])
    colon, slash = url.find(":"), url.find("/")
    if "://" in url or colon > 0 and (slash < 0 or colon < slash) or url.startswith("/"):
        return url
    return os.path.normpath(os.path.join(kit_dir(), url))


def kit_clone_prefix():
    """The name's start of commit_kit_file's temporary clones: fleet-profile- and a mark of this hub's checkout, so that
    kit_temp_clones_gone of another hub of the same user (a test hub) never takes this one's."""
    return "fleet-profile-" + hashlib.sha256(os.path.realpath(kit_dir()).encode()).hexdigest()[:12] + "-"


def kit_temp_clones_gone():
    """At the start only (kit_leftovers_ended): the temporary clones of commit_kit_file that a killed hub of this
    checkout left (kit_clone_prefix), of this user and older than a minute: no write of this process runs yet."""
    import tempfile
    base, mine, t0, prefix = tempfile.gettempdir(), os.getuid(), time.time(), kit_clone_prefix()
    try:
        names = [n for n in os.listdir(base) if n.startswith(prefix)]
    except OSError:
        return
    for name in names:
        path = os.path.join(base, name)
        with contextlib.suppress(OSError):
            held = os.lstat(path)
            if stat.S_ISDIR(held.st_mode) and held.st_uid == mine and t0 - held.st_mtime > 60:
                shutil.rmtree(path, ignore_errors=True)


def kit_pid_alive(pid):
    """Whether the process `pid` still runs (a zombie that waits for its parent does not): os.kill's answer, then the
    state of KIT_PROC/<pid>/stat where KIT_PROC is, else ps's. A read that fails for another cause than a process that
    ended, and a ps that fails, count as "it runs": its exit 1 is both "no such process" and its own fault (Door's MUST
    of round 18), and each caller then leaves the process alone or waits."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if os.path.isdir(KIT_PROC):
        ended = config_git_pid_ended(pid, None)
        return ended is not True
    try:
        r = subprocess.run([KIT_PS, "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env={"PATH": CODE_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return True
    return not (r.returncode == 0 and r.stdout.strip().startswith("Z"))

def kit_own(tip):
    """releases.Update's `own`: `tip` is a write of the hub's own whose steps never ran (KIT_PUSHED). Asked in the turn
    of the hub's writes, so that a write whose push landed and whose fast-forward comes next is no such write: the
    release run follows its commit (catch_up), as it did when that write held LOCK to its end."""
    with contextlib.nullcontext() if LOCK._is_owned() else KIT:
        return tip == kv_get(KIT_PUSHED)


def kit_mark_own(*commits):
    """Record `commits` as the hub's own (KIT_OWN), before the push that puts one on the ref. One read and one write
    under LOCK: a release run marks its pushes from its own thread, and the minute's look and kit_held hold the turn
    without LOCK, so two marks at once must not drop one (the next look would judge it another writer's). The record
    has no cap, so a mark adds its ids to the record's text: no filter and dump of the whole list (my reader of round
    10), and a copy restore marks this machine's commits in one write (Door's readers of round 11). Its base is a read
    and a parse of the row under LOCK, never the parse that kit_own_state keeps: a reader with no lock can write an
    older parse there at any time, and a mark on it dropped the commits that came after (Door's readers of round 11)."""
    if not commits:
        return
    with LOCK:
        row = read_row("SELECT v FROM kv WHERE k=?", (KIT_OWN,))
        text = row["v"] if row else None
        try:
            parsed = json.loads(text or "[]")
        except ValueError:
            parsed = None
        if not isinstance(parsed, list):
            # a text that does not parse is never written over: it is the record of a person to read (my reader of
            # round 11); the commits stay out of it. It never heals by itself, so the manager reads it once for each
            # such text (Door's readers of round 12); the log line and the note in a thread of their own, which waits
            # for LOCK, since a caller can hold a transaction() open (Door's readers of rounds 13 and 14)
            told = threading.Thread(target=kit_own_unreadable, args=(text, list(commits)), name="kit-own-unreadable",
                                    daemon=True)
            KIT_TELLS[:] = [t for t in KIT_TELLS if t.is_alive()] + [told]
            told.start()
            return
        held = {c for c in parsed if isinstance(c, str)}     # a dict or a list in it: no 500 (my reader, round 12)
        new = [c for c in dict.fromkeys(commits) if isinstance(c, str) and COMMIT_ID.fullmatch(c) and c not in held]
        if not new:
            return
        ids = ", ".join(json.dumps(c) for c in new)
        added = text.rstrip()[:-1] + ", " + ids + "]" if parsed else "[" + ids + "]"
        with area("quiet"):
            kv_set(KIT_OWN, added)
        kept = KIT_OWN_READ[0]          # the cache of that same text grows by the same ids; else the next read parses
        if kept[0] == text:
            KIT_OWN_READ[0] = (added, kept[1] + new, kept[2] | set(new), True)


def kit_own_unreadable(text, commits):
    """kit_mark_own's word on a record of the hub's own commits whose `text` does not parse: one log line, and one
    note to the manager for each such text."""
    try:
        log("hub", f"the record of the hub's own commits cannot be read; {commits_words(commits)} not written into it")
        kit_outside_tell(f"own record {hashlib.sha256(str(text).encode('utf-8', 'surrogateescape')).hexdigest()}",
                         "[hub] The hub's record of its own commits on the fleet's configuration ref cannot be read, "
                         "so it records no new commit of its own there: the minute's look then takes the hub's own "
                         "writes for another program's commits, puts its files back over them and says so. A person "
                         "on the hub's machine must look at that record (the hub's kv row kit_own_commits): tell the "
                         "owner with raise_needs_you.")
    except Exception:
        print_fault()


def kit_unmark_own(*commits):
    """Take `commits` out of the record of the hub's own commits (KIT_OWN): pushes that git refused with an answer and
    that the ref does not hold, which never landed. A mark that stayed made such a commit the hub's own for good, and
    another program that rebuilt its bytes and pushed it had its commit taken in (Door's readers of round 12). One read
    and one write under LOCK, as kit_mark_own; a record that does not parse stays as it is."""
    drop = {c for c in commits if isinstance(c, str)}
    if not drop:
        return
    with LOCK:
        row = read_row("SELECT v FROM kv WHERE k=?", (KIT_OWN,))
        try:
            parsed = json.loads(row["v"] if row and row["v"] else "[]")
        except ValueError:
            return
        if not isinstance(parsed, list) or not drop & {c for c in parsed if isinstance(c, str)}:
            return
        with area("quiet"):
            kv_set(KIT_OWN, json.dumps([c for c in parsed if not (isinstance(c, str) and c in drop)]))
        log("hub", f"took {commits_words(sorted(drop))} out of the record of its own commits: git refused or lacks "
                   f"them")


def kit_fetched_lacks(commit, branch):
    """True when git says for sure that origin's `branch`, fetched now, does not hold `commit`: the fetch worked, and
    git here has no such object (a fetch of a ref that holds it brings it) or the ref's line does not hold it: since
    R15 a write to an origin that is no bare repository of this machine is made in the hub checkout's own repository,
    so its object is here and the ref's line decides. False for any answer that is not git's own "no". For the record
    of the hub's own commits (kit_unmark_own) with any origin; kit_ref_lacks reads an origin that is a folder here
    directly, with no fetch."""
    if git_kit("fetch", "-q", "origin", timeout=60)[0] != 0:
        return False
    code, _, err = git_kit("cat-file", "-e", commit)
    if code == 1 and not err:
        return True
    if code != 0:
        return False
    code, _, err = git_kit("merge-base", "--is-ancestor", commit, f"origin/{branch}")
    return code == 1 and not err


def kit_own_lacks(listed):
    """Those of the ids `listed` that git here lacks after a fetch, a set. Such a commit never landed on this ref, and
    another program that built its bytes later would have its commit taken in as the hub's own (Door's readers of round
    12). The set is empty after a fetch or a read that fails."""
    if not listed or git_kit("fetch", "-q", "origin", timeout=60)[0] != 0:
        return set()
    try:
        kinds = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "cat-file", "--batch-check"],
                               input="".join(c + "\n" for c in listed), capture_output=True, text=True, timeout=120,
                               env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {line.split()[0] for line in kinds.stdout.splitlines() if line.endswith(" missing")} \
        if kinds.returncode == 0 else set()


def kit_own_kept(db, own):
    """keep_own_server_records's part for the records of the hub's own commits: this machine's, `own`, go into the ones
    of the copy that `db` has open, inside its caller's transaction. Each of them is there beside the copy's:

    - the commits of the hub (KIT_OWN), but for one that git here lacks (kit_own_lacks). A text of the copy's that does
      not parse is a person's to read and stays (kit_mark_own);
    - the restores and what they passed: a restore made after the copy is the hub's own, and an old forged gift line
      stays passed (Door's readers of round 7).

    Of the pending restore there is one, this machine's, still pending: the settle decides whether it landed (Door's
    readers of round 11). With none here, the copy's own stays for the settle: one of another history is dropped there.

    The floor (kit_floor_of): where git gives no clear answer, the copy's stays and reads as unread, with both in
    KIT_FLOOR_WAITS until a start decides (kit_floor_settled)."""
    held = {k: v for k, v in db.execute("SELECT k, v FROM kv WHERE k IN (?,?,?,?,?,'db_id')",
                                        (KIT_OWN, KIT_RESTORES, KIT_PASSED, KIT_RESTORE_PENDING, KIT_OWN_FLOOR))}

    def commits(listed):
        return [c for c in listed if isinstance(c, str) and COMMIT_ID.fullmatch(c)] if isinstance(listed, list) else []

    def joined(key, listed):
        return list(dict.fromkeys(kit_own_parse(held.get(key))[1] + commits(listed)))
    if isinstance(own.get("kit_own"), list) and kit_own_parse(held.get(KIT_OWN))[3]:
        listed = joined(KIT_OWN, own["kit_own"])
        lacks = kit_own_lacks(listed)
        kv_put(db, KIT_OWN, json.dumps([c for c in listed if c not in lacks]))
    for field, key in (("kit_restores", KIT_RESTORES), ("kit_passed", KIT_PASSED)):
        if commits(own.get(field)):
            kv_put(db, key, json.dumps(joined(key, own[field])))
    pending = own.get("kit_restore_pending")
    if isinstance(pending, dict) and commits([pending.get("commit")]):
        kv_put(db, KIT_RESTORE_PENDING, json.dumps({"commit": pending["commit"],
                                                    "names": commits(pending.get("names"))}))
    if "kit_own_floor" in own:
        mine, theirs = own["kit_own_floor"], held.get(KIT_OWN_FLOOR)
        try:
            kv_put(db, KIT_OWN_FLOOR, kit_floor_of(mine, theirs))
        except KitFloorUnclear:
            kv_put(db, KIT_FLOOR_WAITS, json.dumps({"mine": mine, "theirs": theirs, "db": held.get("db_id")}))


KIT_OWN_READ = [(None, [], frozenset(), True)]  # the parse of KIT_OWN's text, one tuple replaced whole: (text, its
                                                # commits in order, the same as a set, whether it parsed)


def kit_own_parse(text):
    """(KIT_OWN's `text`, its commits in order, the same as a set, whether the text parses)."""
    try:
        parsed = json.loads(text or "[]")
    except ValueError:
        parsed = None
    listed = [c for c in parsed if isinstance(c, str) and COMMIT_ID.fullmatch(c)] if isinstance(parsed, list) else []
    return text, listed, frozenset(listed), isinstance(parsed, list)


def kit_own_state():
    """(KIT_OWN's text, its commits in order, the same as a set) as this call read them, parsed once for each text:
    the record has no cap, and outside_commits, kit_waiting, the team plans' and the profile orders' readers ask it at
    each call. The answer is this call's own read and parse, never the shared KIT_OWN_READ read again after the check:
    another reader can write an older parse there meanwhile (Door's readers of round 11). read_row, which commits
    nothing: a start text reads it inside admit_task's transaction too."""
    row = read_row("SELECT v FROM kv WHERE k=?", (KIT_OWN,))
    text = row["v"] if row else None
    kept = KIT_OWN_READ[0]              # one read of the tuple: a reader of another thread replaces it whole
    if text != kept[0]:
        kept = kit_own_parse(text)
        KIT_OWN_READ[0] = kept
    return kept[0], kept[1], kept[2]


def kit_own_listed():
    return list(kit_own_state()[1])


class OwnCommits:
    """kit_own_commits's answer: a commit is in it when one of its sets holds it, with no copy of the sets, which have
    no cap (the record, the commits below the floor). `unread`: the floor's commits are not read now (kit_floor_line
    None), so a commit that is not in it can still be the hub's own: a reader that decides for good waits."""
    __slots__ = ("sets", "unread")

    def __init__(self, *sets, unread=False):
        self.sets, self.unread = sets, unread

    def __contains__(self, commit):
        return any(commit in one for one in self.sets)


def kit_own_commits(restores=None):
    """The commits that the hub pushed to the configuration ref and may take in: KIT_OWN, the write of team.json or a
    profile that waits to be taken back (KIT_PUSHED, which only the hub writes), each push of a release run whose
    end nobody saw yet (release_attempts), every restore commit of the hub's (kit_restores), a pending one too; and
    each commit that the floor holds (kit_floor_line). The one rule of "the hub's own" for every reader:
    outside_commits, skill_commits, the profile orders and the team plans (Door's readers of round 11: the readers that
    knew no floor lost each skill's commit, task and mark of outside reads from before this code)."""
    extra = set(kit_restores() if restores is None else restores)
    pushed = kv_get(KIT_PUSHED)
    if isinstance(pushed, str) and COMMIT_ID.fullmatch(pushed):
        extra.add(pushed)
    for row in release_sent():
        extra.update(one["commit"] for one in release_attempts(row) if isinstance(one.get("commit"), str))
    line = kit_floor_line()
    return OwnCommits(kit_own_state()[2], extra, line or frozenset(), unread=line is None)


KIT_FLOOR_LINES = {}        # {(the hub checkout, a floor): the commits that the floor holds}: read once for each floor
KIT_FLOOR_FAILED = {}       # {(the hub checkout, a floor): when its read failed}: no new read for KIT_FLOOR_AGAIN
KIT_FLOOR_AGAIN = 60        # seconds before a floor's line that git could not read is read again (Door's readers, r12)


def kit_floor_line():
    """The commits that the floor (KIT_OWN_FLOOR) holds, read once for each floor id: the commits of a floor are fixed,
    and a floor moves only where kit_floor_kept sets it again (git here lacks it) or a copy restore keeps the copy's
    lower one (kit_floor_of), which is then another key. Empty with no floor, or one that git here does not
    give; a read that failed is read again after KIT_FLOOR_AGAIN, not at each call (up to 120 s, often under LOCK).
    Empty with no floor; None for a floor that is set and whose line is not read now (git gives no clear answer about
    it, git lacks it until the next start sets it again, or its rev-list failed): a reader that would decide for good
    on "not the hub's own" waits then (my reader of rounds 13 and 14: the pool seed set its mark with nothing
    kept, and a plan cut before the floor read as not made)."""
    floor = kv_get(KIT_OWN_FLOOR)
    if not floor:
        return frozenset()
    if kv_get(KIT_FLOOR_WAITS) or kit_floor_known(floor) is not True:   # a copy's floor that waits (Door, r17-18)
        return None
    key = (kit_dir(), floor)
    line = KIT_FLOOR_LINES.get(key)
    if line is None:
        if time.monotonic() - KIT_FLOOR_FAILED.get(key, -KIT_FLOOR_AGAIN) < KIT_FLOOR_AGAIN:
            return None
        code, out, _ = git_kit("rev-list", floor, timeout=120)
        if code != 0:
            KIT_FLOOR_FAILED[key] = time.monotonic()
            return None
        line = frozenset(out.split())
        KIT_FLOOR_LINES.clear()
        KIT_FLOOR_LINES[key] = line
    return line


KIT_OWN_FLOOR = "kit_own_floor"         # kv: the hub checkout's commit at the first start of this code (kit_floor_kept)


KIT_FLOORS_KNOWN = set()        # {(the hub checkout, a floor that git has there)}: kit_floor_known asks git once
KIT_FLOORS_UNKNOWN = {}         # {(the hub checkout, a floor): when git gave no clear answer}: KIT_FLOOR_AGAIN


def kit_floor_known(floor):
    """True when `floor` is a commit that the hub checkout's git has; False for git's own "no" (cat-file -e of the
    bare id: exit 1 with no words), for a text that is no commit id and for an object that is no commit; None when git
    gives no clear answer (a timeout, an OSError, a fault): the floor stays, and the next start asks again. Every
    other answer read as "no" set the floor again at HEAD, which made each commit of another writer that a restore
    covered the hub's own for good (Door's readers of round 12)."""
    if not (isinstance(floor, str) and COMMIT_ID.fullmatch(floor)):
        return False
    key = (kit_dir(), floor)
    if key in KIT_FLOORS_KNOWN:
        return True
    if time.monotonic() - KIT_FLOORS_UNKNOWN.get(key, -KIT_FLOOR_AGAIN) < KIT_FLOOR_AGAIN:
        return None                 # a git that hangs costs one cat-file in a while (Door's readers, r13-14)
    code, _, err = git_kit("cat-file", "-e", floor)
    if code == 1 and not err:
        return False
    code, kind, _ = git_kit("cat-file", "-t", floor) if code == 0 else (code, "", err)
    if code != 0:
        KIT_FLOORS_UNKNOWN[key] = time.monotonic()
        return None
    if kind != "commit":
        return False
    KIT_FLOORS_KNOWN.add(key)
    return True


KIT_FLOOR_WAITS = "kit_own_floor_of"    # kv: {"mine", "theirs", "db"}: the floors of this machine and of the copy whose
#                                         records `db` are, until git says which of them holds (kit_floor_settled)


class KitFloorUnclear(RuntimeError):
    """kit_floor_of's fault: git gave no clear answer about the copy's floor of the hub's own commits."""


def kit_floor_of(mine, theirs):
    """The floor of the hub's own commits in the records of a copy that this machine took: the copy's, `theirs`, where
    git here has it and it is this machine's, `mine`, or below it, or this machine has none; else this machine's. A
    fresh install's first start sets its floor at a commit that holds what the copy's restores covered, and that higher
    floor made each of those commits the hub's own (Door's readers of round 12). A copy's floor of another history
    counts for nothing (my reader of round 11). KitFloorUnclear when git gives no clear answer: one fault of git wrote
    this machine's higher floor for good (Door's readers of rounds 13 and 14)."""
    mine = mine if isinstance(mine, str) and COMMIT_ID.fullmatch(mine) else None
    known = kit_floor_known(theirs) if theirs else False
    if known and mine and theirs != mine:
        code, _, err = git_kit("merge-base", "--is-ancestor", theirs, mine)
        known = True if code == 0 else False if code == 1 and not err else None
    if known is None:
        raise KitFloorUnclear("git gave no clear answer about the copy's floor of the hub's own commits")
    return theirs if known else mine


def kit_floor_waits(kv):
    """KIT_FLOOR_WAITS as a dict where it is about the records whose rows `kv` holds, else None. Its floor is still the
    one that the copy had at its move, and the records are those that got it: a floor that a hub wrote since stays, and
    one that went into a copy of these records says nothing on another machine."""
    try:
        waits = json.loads(kv.get(KIT_FLOOR_WAITS) or "null")
    except (ValueError, RecursionError):
        return None
    return waits if isinstance(waits, dict) and waits.get("db") == kv.get("db_id") and "mine" in waits and \
        waits.get("theirs") == kv.get(KIT_OWN_FLOOR) else None


def kit_floor_settled():
    """At each start (restored_own): the floor that waits for git's answer about a copy is decided, in one write with
    the end of its wait. KitFloorUnclear where git still gives none: it waits for the next start."""
    kv = {k: kv_get(k) for k in (KIT_FLOOR_WAITS, KIT_OWN_FLOOR, "db_id")}
    if not kv[KIT_FLOOR_WAITS]:
        return
    waits = kit_floor_waits(kv)
    floor = kit_floor_of(waits["mine"], waits["theirs"]) if waits else kv[KIT_OWN_FLOOR]
    with transaction(), area("quiet"):
        kv_set_rows(KIT_OWN_FLOOR, floor)
        kv_set_rows(KIT_FLOOR_WAITS, None)


def kit_floor_kept():
    """At the hub's start: KIT_OWN_FLOOR, once, the commit that the hub checkout holds then. Every commit that it holds
    is the hub's own or was handled by the hub's writes before this code, which kept no record of them. A floor that git
    here does not have (the copy of another hub's records, or a repository of another history) is set again at HEAD
    (my reader of round 11), with a log line; one that git gives no clear answer about stays, and the next start asks
    again (Door's readers of round 12). So does a copy's floor that waits (KIT_FLOOR_WAITS)."""
    if kv_get(KIT_FLOOR_WAITS):
        return
    floor = kv_get(KIT_OWN_FLOOR)
    known = kit_floor_known(floor) if floor else False
    if known:
        return
    if known is None:
        log("hub", f"git gave no clear answer about the floor {floor[:12]} of the hub's own commits; it stays, and "
                   f"the next start asks again")
        return
    head = kit_revision(fresh=True)
    if floor and head:
        log("hub", f"the floor {str(floor)[:12]} of the hub's own commits is no commit of this repository; it is set "
                   f"again at {head[:12]}")
    if head and COMMIT_ID.fullmatch(head):
        with area("quiet"):
            kv_set(KIT_OWN_FLOOR, head)


def outside_commits(rev, remote):
    """The commits of the ref's own line from `rev` to `remote` (its first parents, oldest first) that the hub did not
    push (kit_own_commits) and that come after the last restore commit of the hub's on that line (kit_restore): [] when
    each one is the hub's own or handled, None when git cannot list them. The line's first parents only: the second
    parent of a release's merge is the published code, whose signature the check of every move proves; a merge of
    another writer is on the line, and is its commit. A commit before a restore commit is handled: that commit put
    the hub's own tree back over it, so it blocks no write and no release. A commit that the checkout held at the
    first start of this code (KIT_OWN_FLOOR, kit_floor_kept) is the hub's too: the record of its own commits starts
    empty there, and a ref set back onto a commit of the day before met each commit of that day as another writer's,
    so every write and the look stopped for good (Door's readers of round 10)."""
    floor = kv_get(KIT_OWN_FLOOR)
    floor = floor if kit_floor_known(floor) is not False else None  # none that git lacks: `^<floor>` fails each read
    code, out, _ = git_kit("rev-list", "--first-parent", "--reverse", remote, f"^{rev}",
                           *([f"^{floor}"] if floor else []))
    if code != 0:
        return None
    line, restores = out.split(), kit_restores()
    own = kit_own_commits(restores)
    last = max((n for n, c in enumerate(line) if c in restores), default=-1)
    return [c for c in line[last + 1:] if c not in own]


def hub_made(rev, remote):
    """True when each commit of the ref's line from the hub checkout's `rev` to the ref's tip `remote` is one that the
    hub pushed, or one over which a restore commit of the hub's put its own tree back (outside_commits): never a
    judgment of the trees alone (the design "Only the hub's own commits steer a machine", P2)."""
    return outside_commits(rev, remote) == []


def commits_words(found):
    """The commits of another writer in a few words: each by its short id, or their count and the first and last."""
    return ", ".join(c[:12] for c in found) if len(found) <= 3 else \
        f"{len(found)} commits, from {found[0][:12]} to {found[-1][:12]}"


# The features of Release's helper and server service (the design "Only the hub's own commits steer a machine"): P3, the
# checkout follows exactly config_head and restores its tree from a bare copy of its own; P4, the helper compares the
# steering map before a start and sends the final start_failed on a failed hash. Neither is on main on 28 November 2026,
# so on today's fleets the hub holds no start. The hub always restores its own files over another writer's commits with
# a commit of its own (kit_restore), and those commits stay in the history for good: no code moves the history back
# (Door's decision of round 7: a move back once every machine follows config_head is a later piece, with its own read).
STEERING_FEATURE = "steering_check"
KIT_RESTORES = "kit_restores"           # kv: every restore commit of the hub's whose push landed (kit_restore), with
                                        # no cap: the hub reads Fleet-Passed lines only from these
KIT_RESTORE_PENDING = "kit_restore_pending"     # kv: {"commit", "names"} of the restore whose push runs, or whose
                                                # record a stop cut: the hub's own and a restore (kit_restore_pending)
KIT_PASSED = "kit_passed"               # kv: each commit that a restore of the hub's named, with no cap (kit_passed)
KIT_RESTORE_MAIL = lifecycle.SKILL_PASSED_MAIL          # the author mail and the subject of a restore commit, which no
KIT_RESTORE_SUBJECT = lifecycle.SKILL_PASSED_SUBJECT    # other commit of the hub's has (commit_message_refusal)
KIT_OUTSIDE_SEEN = "kit_outside_seen"   # kv: {"at", "told": [incidents]} (kit_outside_tell)
KIT_PASSED_ALARM = 1000     # names in one restore above which the manager's note is a size alarm (kit_size_seen)
KIT_PASSED_TOTAL_ALARM = 20000  # names that KIT_PASSED holds in all above which a restore's note is a size alarm
KIT_PASSED_FULL = "kit_passed_full_said"    # kv: the alarm of the total went, and the total is still above it
KIT_OUTSIDE_BYTES = 64 * 1024 * 1024    # added objects of another writer's tip above which the manager's note is a size
                                        # alarm
KIT_SWEEP_EVERY = 60                    # seconds between two looks of the tick at the ref's tip (kit_outside_sweep)
_kit_sweep = {"at": 0.0, "thread": None}
_kit_sweep_lock = threading.Lock()


KIT_RECORDS_READ = {}       # {key: (its text, the value that JSON gave)}: each record is parsed once for each text


def kit_record(key, kind):
    """A record of the hub's own commits in kv, as JSON of `kind`, or None: read with read_row, which commits nothing,
    so that the start list of a session reads it also inside admit_task's transaction (skills_listed). The records
    have no cap, so each text is parsed once and kept until it changes (Door's and Release's readers of round 8); a
    caller gets a copy."""
    row = read_row("SELECT v FROM kv WHERE k=?", (key,))
    if not row:
        return None
    kept = KIT_RECORDS_READ.get(key)
    if kept is None or kept[0] != row["v"]:
        try:
            kept = (row["v"], json.loads(row["v"]))
        except ValueError:
            kept = (row["v"], None)
        KIT_RECORDS_READ[key] = kept
    value = kept[1]
    return (list(value) if isinstance(value, list) else dict(value)) if isinstance(value, kind) else None


def kit_restores():
    """The hub's restore commits: the record (KIT_RESTORES), and the restore whose push runs or whose record a stop cut
    (kit_restore_pending), so that the hub never judges its own restore as another writer's commit."""
    pending = kit_restore_pending()
    return {c for c in kit_record(KIT_RESTORES, list) or [] if isinstance(c, str) and COMMIT_ID.fullmatch(c)} | \
        ({pending["commit"]} if pending else set())


def kit_restore_pending():
    """{"commit", "names"} of the restore that the hub wrote down before its push (KIT_RESTORE_PENDING), or None. A
    stop between its push and its record leaves it here: it counts as the hub's own and as a restore, and the next
    restore records it when the ref holds it, or drops it (kit_restore_settle)."""
    value = kit_record(KIT_RESTORE_PENDING, dict)
    names = value.get("names") if value else None
    if value and isinstance(value.get("commit"), str) and COMMIT_ID.fullmatch(value["commit"]) and \
            isinstance(names, list) and all(isinstance(c, str) and COMMIT_ID.fullmatch(c) for c in names):
        return value
    return None


def kit_passed():
    """Each commit that a restore of the hub's named in a Fleet-Passed trailer (KIT_PASSED), and those of a pending
    restore: the hub's readers of gifts read them as passed for good, also where git cannot read the restore's message,
    so an old forged Fleet-Given line never marks a gift again."""
    pending = kit_restore_pending()
    return {c for c in kit_record(KIT_PASSED, list) or [] if isinstance(c, str) and COMMIT_ID.fullmatch(c)} | \
        set(pending["names"] if pending else [])


def kit_restore_record(commit, names):
    """The restore `commit`, whose push landed, as the hub's own, a restore and the names that it passed, in one take
    of LOCK's own lock (kit_flight says why); and no pending restore any more."""
    with LOCK.lock:
        kit_mark_own(commit)
        with area("quiet"):
            kv_set(KIT_RESTORES, json.dumps([c for c in kit_record(KIT_RESTORES, list) or []
                                             if isinstance(c, str) and c != commit] + [commit]))
            passed = [c for c in kit_record(KIT_PASSED, list) or [] if isinstance(c, str)]
            held = set(passed)
            kv_set(KIT_PASSED, json.dumps(passed + [c for c in names if c not in held]))
            kv_set(KIT_RESTORE_PENDING, None)


def kit_restore_settle(remote):
    """A pending restore (kit_restore_pending), before the next one and at each take-in of the ref: recorded when the
    ref's tip `remote` or the hub checkout holds it (its push landed and a stop cut its record), else dropped (its push
    failed). A restore that the checkout holds is never dropped: its names stay passed also when another writer forces
    a tip without it (Door's readers of round 8). Dropped only on git's own "no" for both (exit 1, no words) and a
    checkout whose commit git gives: a timeout or a fault of git keeps it pending (Door's readers of round 10). A
    commit that git here does not have (its own "no", exit 1 with no words) never landed on this ref: the hub made it
    here, and each fetch of a ref that holds it brings it (a copy of records of before round 12 can name another
    history's), so a restore is never refused for good on it (kit_restore)."""
    pending, text = kit_restore_pending(), kv_get(KIT_RESTORE_PENDING)
    if not pending:
        return
    known = git_kit("cat-file", "-e", pending["commit"])
    if known[0] == 1 and not known[2]:
        with LOCK.lock, area("quiet"):  # only the value that it read: a restore made meanwhile stays (Door, round 12)
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_RESTORE_PENDING, text))
        return
    head = kit_revision(fresh=True)
    answers = [git_kit("merge-base", "--is-ancestor", pending["commit"], one) for one in (remote, head) if one]
    if any(code == 0 for code, _, _ in answers):
        kit_restore_record(pending["commit"], pending["names"])
    elif head and len(answers) == 2 and all(code == 1 and not err for code, _, err in answers):
        with LOCK.lock, area("quiet"):
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_RESTORE_PENDING, text))


@contextlib.contextmanager
def kit_flight():
    """In the turn of the hub's writes (KIT), for git that writes the ref with no LOCK: this thread's write is the one
    open write (FLIGHT) while it runs, so a writer that holds LOCK alone (the tick's sweeps) is refused (kit_flying)
    instead of writing beside it. The mark is set and taken back under LOCK: a write of LOCK alone that runs ends
    first. A thread that holds LOCK, or whose write is marked already, changes nothing. Its own lock (LOCK.lock), never
    TeamLock's take for an agent's request: write_knowledge, write_skill and deliver_result come here with CALL.agent
    set, and an agent that a delete or a rename took away meanwhile raised Left in the finally, which left the mark set
    until a restart: every write of LOCK alone, the minute's look and undo_kit_push were refused (Door's readers of
    round 8). The mark goes in a finally of its own, whatever the lock does."""
    if LOCK._is_owned() or FLIGHT["thread"] == threading.get_ident():
        yield
        return
    with LOCK.lock:
        FLIGHT["thread"] = threading.get_ident()
    try:
        yield
    finally:
        try:
            with LOCK.lock:
                FLIGHT["thread"] = None
        finally:
            FLIGHT["thread"] = None


def kit_added_bytes(ref, base):
    """The bytes of the objects that `ref` brings and `base` does not hold, as git keeps them unpacked, or None when
    git cannot say (which the manager's note gives as a size alarm). Every machine's fetch takes them (rev-list
    --objects and cat-file, which every git has). The names of another writer's files need not be UTF-8."""
    code, out, _ = git_kit("rev-list", "--objects", ref, f"^{base}", timeout=120, errors="surrogateescape")
    if code != 0:
        return None
    names = "".join(line.split(" ", 1)[0] + "\n" for line in out.splitlines() if line)
    try:
        r = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "cat-file", "--batch-check=%(objectsize)"], input=names,
                           capture_output=True, text=True, timeout=120, env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    sizes = r.stdout.split()
    return sum(int(n) for n in sizes) if r.returncode == 0 and all(n.isdigit() for n in sizes) else None


def kit_outside_tell(key, text):
    """The note `text` to the manager, the first time that the hub meets incident `key` (a tip of another writer, with
    the hub's own commit that it met it on), and its mark in the record of the incidents told (KIT_OUTSIDE_SEEN), in one
    transaction: one note for each, none for each write that meets the same one, and a stop between the two loses
    neither (Door's readers of round 12). With no manager in the team nothing is marked: the next time tells it. A tip
    that comes again after the hub moved on is a new incident (Door's readers of round 7). True when the note went."""
    mgr = manager_name()
    if not mgr:
        return False
    filed, about = filed_about(mgr, "say", None)
    with transaction():
        row = DB.execute("SELECT v FROM kv WHERE k=?", (KIT_OUTSIDE_SEEN,)).fetchone()
        try:
            before = json.loads(row[0]) if row and row[0] else {}
        except ValueError:
            before = {}
        told = [t for t in (before.get("told") or [] if isinstance(before, dict) else []) if isinstance(t, str)]
        if key in told:
            return False
        kv_set_rows(KIT_OUTSIDE_SEEN, json.dumps({"at": now(), "told": (told + [key])[-KIT_TOLD_KEPT:]}))
        DB.execute(*event_row(mgr, "say", filed, str(text), now(), json.dumps({}), about))
    return True


def kit_outside_seen(found, ref, base):
    """One log line and one note to the manager in the hub's own lines for each new incident (kit_outside_tell: the tip
    `ref` of another writer, met on the hub's own commit `base`), whose commits `found` the hub restores its files
    over: such a commit on the hub's own machine is an intrusion or a broken tool, which the manager judges, and it can
    ask the owner with a card. At once, before the restore's push: a note that waited for the count of their objects
    was lost at a restart (Door's readers of round 10), and so was one after the push (Door's readers of round 11); the
    size comes after it (kit_size_seen). Nothing new on the owner's screen."""
    count = f"{len(found)} commit{'' if len(found) == 1 else 's'}"
    # an incident is told only once a manager has its note: with no manager, a next try of the same restore tells it
    # (Door's readers of round 11)
    told = kit_outside_tell(f"{ref} {base}", f"[hub] Another program on the hub's machine put {count} on the fleet's "
                            f"configuration ref, which this hub did not make ({commits_words(found)}). "
                            "The hub puts its own files back over them with a commit of its own, to which every "
                            "machine moves, so every machine runs the fleet's own files again; those commits stay in "
                            "the history for good, and the hub says so when what they add is large. It can be an "
                            "intrusion or a broken tool on that machine: decide whether the owner must know, and ask "
                            "with raise_needs_you if so.")
    log("hub", f"found {count} of another writer on the configuration ref ({commits_words(found)}, tip {ref[:12]}); "
               f"restoring" + (", and the manager is told" if told else ""))


def kit_size_seen(found, ref, size, named=0, total=0):
    """After a restore, in a thread of its own (kit_put_back): the bytes that another writer's commits `found` add
    (kit_added_bytes), which every machine fetches and the history keeps, and the count of them that the restore
    names (`named`: a line or an author mail that a reader of gifts takes), which the hub's records keep for good and
    write again at each restore, and `total`, the names that the record of what restores passed holds in all (Door's
    readers of round 12). Above KIT_OUTSIDE_BYTES, KIT_PASSED_ALARM or KIT_PASSED_TOTAL_ALARM, or when git could not
    count the bytes, one log line and one note to the manager: a size alarm, the first step of a writer that fills the
    machines' disks or the hub's records, again and again (SECURITY.md). No name is left out above the count: a commit that the restore
    does not name carries its forged gift line (Door's readers of round 11)."""
    full = total > KIT_PASSED_TOTAL_ALARM
    if full != bool(kv_get(KIT_PASSED_FULL)):       # said once until the record is below its bound again (Door, r13-14)
        with area("quiet"):
            kv_set(KIT_PASSED_FULL, "1" if full else None)
    else:
        full = False
    many = named > KIT_PASSED_ALARM
    if size is not None and size <= KIT_OUTSIDE_BYTES and not many and not full:
        return
    mib = "a size that git could not count" if size is None else f"{size / (1024 * 1024):.1f} MiB"
    log("hub", f"size alarm: the commits of another writer ({commits_words(found)}, tip {ref[:12]}) add {mib}, and "
               f"the restore names {named} of them, of {total} that the hub's records keep")
    mgr = manager_name()
    if mgr:
        emit(mgr, "say", f"[hub] SIZE ALARM: the commits that another program put on the fleet's configuration ref "
                         f"({commits_words(found)}) add files that every machine fetches and the history keeps: "
                         + (f"{mib}, more than {KIT_OUTSIDE_BYTES // (1024 * 1024)} MiB. " if size is not None and
                            size > KIT_OUTSIDE_BYTES else f"{mib}. " if size is not None else
                            "git could not count them. ")
                         + (f"{named} of them carry lines or author mails that a reader of the owner's gifts takes, "
                            f"more than {KIT_PASSED_ALARM}: the hub's records keep each of them for good. "
                            if many else "")
                         + (f"The hub's records keep {total} such commits in all, more than {KIT_PASSED_TOTAL_ALARM}, "
                            f"and write them again at each restore. " if full else "")
                         + "A writer that pushes such commits again and again fills the disks of the machines: decide "
                           "whether the owner must know, and ask with raise_needs_you if so.")


def kit_named(commit):
    """The count of the Fleet-Passed lines of the hub's restore `commit`: 0 when git cannot read its message."""
    code, out, _ = git_kit("show", "-s", "--format=%B", commit, errors="surrogateescape")
    return sum(line.startswith(f"{lifecycle.SKILL_PASSED_TRAILER}: ") for line in out.splitlines()) if code == 0 else 0


def kit_waiting(head):
    """The newest commit of the hub's own that holds the checkout's `head`, whose line from `head` is the hub's own or
    handled, and that git still has: the hub's own write that waits on the ref (its push landed, its fast-forward did
    not), or `head` when there is none. Not a write of team.json or a profile that waits to be taken back (KIT_PUSHED):
    its steps never ran; nor one that changes Fleet code (a release run's push: its follow takes it in). A restore over
    a tip forced below it, and a set-back below it, keep it (Door's readers of round 8: a delivery lost with no word).
    Three calls of git find the few commits of the hub's own that the checkout lacks; each of those gets the checks."""
    pushed = kv_get(KIT_PUSHED)
    restores = kit_restores()           # a restore each minute pushes no waiting write out of view (Door, round 10)
    named = [c for c in kit_own_listed() if c not in restores][-64:]
    named = [c for c in named if c not in (head, pushed)]         # the newest: a waiting write is there
    try:
        kinds = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "cat-file", "--batch-check=%(objectname) %(objecttype)"],
                               input="".join(c + "\n" for c in named), capture_output=True, text=True, timeout=60,
                               env=git_who_env())
        known = [line.split()[0] for line in kinds.stdout.splitlines() if line.endswith(" commit")]
    except (OSError, subprocess.TimeoutExpired):
        known = []
    code, out, _ = git_kit("rev-list", *known, f"^{head}", timeout=60) if known else (1, "", "")
    lacked = set(out.split()) if code == 0 else set()
    best, depth = head, 0
    for commit in (c for c in named if c in lacked):
        line = git_kit("rev-list", commit, f"^{head}")
        if line[0] != 0 or pushed in line[1].split() or \
                git_kit("merge-base", "--is-ancestor", head, commit)[0] != 0 or outside_commits(head, commit) != [] or \
                not same_code(head, commit):
            continue
        steps = git_kit("rev-list", "--first-parent", "--count", commit, f"^{head}")[1]
        if steps.isdigit() and int(steps) > depth:
            best, depth = commit, int(steps)
    return best


def kit_set_forward(branch, head, tip):
    """The ref's tip `tip` is an older commit that the hub checkout holds, so another writer set the ref back, and a
    machine that clones or fetches it now gets older files (Door's readers of round 7). When each commit from `tip` to
    the checkout's `head` on its first-parent line is the hub's own or handled (outside_commits: another writer's commit
    below a restore that the checkout took in is handled), the hub pushes `head` with a lease on `tip`, and tells the
    manager once for each such incident, also when it cannot put the commit back (Release's readers of round 8). Returns
    the ref's tip after it."""
    def not_back(why):
        log("hub", f"could not put its own commit {head[:12]} back on the configuration ref, which another writer set "
                   f"back to {tip[:12]} ({why})")
        kit_outside_tell(f"not back {tip} {head}", f"[hub] Another program on the hub's machine set the fleet's "
                         f"configuration ref back to an older commit ({tip[:12]}), and the hub could not put its own "
                         f"newest commit back ({why}). A machine that fetches the ref gets older files, and the hub's "
                         f"writes can stop until the ref holds its commit again. It can be an intrusion or a broken "
                         f"tool on that machine: tell the owner with raise_needs_you, because a person on the hub's "
                         f"machine must look.")
        return tip
    between = outside_commits(tip, head)
    if between is None:                 # git could not list them: no word of an intrusion (Door's readers of round 10)
        log("hub", f"could not read the configuration ref's line from {tip[:12]}, which another writer set back, to "
                   f"its own {head[:12]}: git failed; the next look tries again")
        return tip
    if between:
        return not_back("the line between them holds a commit that it did not make")
    head = kit_waiting(head)            # the hub's own write that waited on the ref goes back with it
    code, url, _ = git_kit("remote", "get-url", "origin")
    code, status, _ = kit_ref_push(kit_origin_path(url), f"{head}:refs/heads/{branch}",
                                   f"--force-with-lease=refs/heads/{branch}:{tip}") if code == 0 else (1, "", "")
    if code is None and git_kit("fetch", "-q", "origin", timeout=60)[0] == 0 and \
            git_kit("rev-parse", f"origin/{branch}")[1] == head:
        code = 0                        # no answer in time, and the ref, read once, holds it: it landed
    if code != 0:
        return not_back("git did not answer in time, and the push may still land" if code is None else
                        kit_push_failed(status))
    git_kit("fetch", "-q", "origin", timeout=60)
    log("hub", f"another writer set the configuration ref back to {tip[:12]}; the hub put {head[:12]} back")
    kit_outside_tell(f"back {tip} {head}", f"[hub] Another program on the hub's machine set the fleet's configuration "
                     f"ref back to an older commit ({tip[:12]}), so a machine that fetched it got older files. The "
                     f"hub put its own newest commit back on the ref. It can be an intrusion or a broken tool on that "
                     f"machine: decide whether the owner must know, and ask with raise_needs_you if so.")
    return head


KIT_PAIRS_SEEN = {}         # {(checkout, commit): kit_fold_pairs of that commit}: the minute's look reads git once for each


def kit_fold_pairs():
    """The groups of names of the hub checkout's tree (each name and each of its folders) that a Mac's disk holds as
    one, by case, the Unicode form of letters or a code point that HFS+ ignores (releases.folded), or None when git
    cannot say. Kept for the checkout's commit: the minute's look asks each minute, and only a commit changes it."""
    head = head_commit(kit_dir()) or kit_revision(fresh=True)
    key = (kit_dir(), head)
    if not head:
        return None
    if key in KIT_PAIRS_SEEN:
        return KIT_PAIRS_SEEN[key]
    code, out, _ = git_kit("ls-tree", "-r", "-z", "--name-only", head, errors="surrogateescape")
    if code != 0:
        return None
    groups = {}
    for part in lifecycle.name_parts(out.split("\0")):
        groups.setdefault(releases.folded(part), set()).add(part)
    found = sorted(sorted(group) for group in groups.values() if len(group) > 1)
    KIT_PAIRS_SEEN.clear()
    KIT_PAIRS_SEEN[key] = found
    return found


def kit_pairs_look():
    """The pairs of names that the fleet's own tree holds from before the hub refused them at its writes (round 6: the
    owner's knowledge/Suppliers.md beside knowledge/suppliers.md): one note to the manager for each, in a record of its
    own with no cap (KIT_PAIRS_TOLD), at most KIT_PAIRS_LOOK_MOST in one look; never a removal by the hub, which could
    delete the owner's file (Release's readers of round 7 and 8). A Mac's checkout holds the two names as one file, so
    a change of one of them reaches a Mac wrong, and a removal of one deletes the file there. On a hub whose own disk
    ignores case, its checkout holds them as one file too and reads as changed, so every write stops there until a
    person on the hub's machine removes one name: the note says so."""
    pairs = kit_fold_pairs() or []
    mgr = manager_name()
    if not pairs or not mgr:            # no pair is told, and none marked, until a manager reads it (Door's readers of
        return                          # round 11): the next look tells it then
    with LOCK.lock:
        told = set(c for c in kit_record(KIT_PAIRS_TOLD, list) or [] if isinstance(c, str))
    new = [group for group in pairs if " ".join(group) not in told][:KIT_PAIRS_LOOK_MOST]
    if not new:
        return
    mac = git_kit("config", "--bool", "core.ignorecase")[1].strip() == "true"
    for group in new:
        shown = [name.encode("utf-8", "surrogateescape").decode("utf-8", "replace") for name in group]  # SQLite takes
        names = ", ".join(shown[:-1]) + " and " + shown[-1]                     # no lone surrogate (Door, round 8)
        log("hub", f"the configuration holds names that a Mac's disk holds as one: {names}")
        emit(mgr, "say", f"[hub] The fleet's configuration holds names that a Mac's disk holds as one file: "
                         f"{names}. A Mac keeps only one of them, so a change of either reaches a Mac wrong, and a "
                         f"removal of one deletes the file there. Ask the owner which name to keep: the other must "
                         f"go, by the owner's own step for a file of the owner's."
                         + (" This hub's own disk ignores case too, so its checkout reads as changed and every "
                            "write stops there: a person on the hub's machine must remove one name with git, and "
                            "the owner should know." if mac else ""))
    with LOCK.lock, area("quiet"):      # marked once its notes went (Door's readers of round 10)
        kept = [c for c in kit_record(KIT_PAIRS_TOLD, list) or [] if isinstance(c, str)]
        kv_set(KIT_PAIRS_TOLD, json.dumps(kept + [" ".join(group) for group in new]))


def kit_take_restore(head, tip):
    """The look's restore `tip` into the hub checkout, as a write takes the ref in, when it is a restore of the hub's
    that holds the checkout's `head`, each commit between is the hub's own or handled, none is a write of team.json or
    a profile that waits to be taken back (KIT_PUSHED: the next write undoes it), and no Fleet code changes (a release
    run's push: its follow takes it in). The next restore then stands on it, so a machine on it moves on by a
    fast-forward (Door's readers of round 7 and 8: a tool that forced the ref back twice left every machine on the
    first restore for good, also when the hub's own data write waited under it). A pending restore that it takes in is
    recorded (kit_restore_settle)."""
    if tip == head or tip not in kit_restores() or git_kit("merge-base", "--is-ancestor", head, tip)[0] != 0:
        return
    line = git_kit("rev-list", tip, f"^{head}")
    if line[0] != 0 or kv_get(KIT_PUSHED) in line[1].split() or outside_commits(head, tip) != [] or \
            not same_code(head, tip):
        return
    with kit_lock():                    # the move of the checkout, as a write's, under LOCK (my reader of round 8)
        problem = move_kit(tip)
        kit_revision(fresh=True)
    if problem:
        log("hub", f"could not take its own restore commit {tip[:12]} into its checkout: {problem}")
        return
    kit_restore_settle(tip)
    if git_kit("rev-parse", f"{head}^{{tree}}")[1] != git_kit("rev-parse", f"{tip}^{{tree}}")[1]:
        changed()                       # the hub's own data write that it took in with it (live_changes)


def kit_keep(rev, remote, own):
    """The commit that the hub's own files are restored from: the newest of the hub's own
    commits that `remote` holds whose first-parent line from `rev` is the hub's own (outside_commits, so a commit over
    which a restore put the hub's tree back counts as handled); else `rev`. Never only the own prefix of the ref's line:
    a merge of another writer can hold one of the hub's writes by its second parent. Not a write of team.json or a
    profile that waits to be taken back (KIT_PUSHED): its steps never ran."""
    code, out, _ = git_kit("rev-list", remote, f"^{rev}")
    if code != 0:
        return None
    keep, depth, pushed = rev, 0, kv_get(KIT_PUSHED)
    for commit in (c for c in out.split() if c in own and c != pushed):
        line = git_kit("rev-list", "--first-parent", commit, f"^{rev}")
        steps = line[1].split() if line[0] == 0 else []
        if steps and len(steps) > depth and git_kit("merge-base", "--is-ancestor", rev, commit)[0] == 0 and \
                outside_commits(rev, commit) == []:
            keep, depth = commit, len(steps)
    return keep


def kit_gift_carriers(remote, keep):
    """The commits that `remote` holds and `keep` does not that a reader of gifts can take: a message with a line of
    GIFT_LINES (Fleet-Given, Fleet-Passed), or the author mail of the owner's gift or of the hub's restore (a commit of
    the owner's mail that renames skills/alice to skills/mallory with the same tree carries alice's marks to mallory
    with no line at all: Door's readers of round 8). None when git cannot say. A restore names only these, so its
    message stays small however many commits come. The records are git's own (log -z, lifecycle.log_records), so no
    message forges another commit's record, and the text need not be UTF-8; when git cannot say, kit_restore names every
    commit of the other writer."""
    code, out, _ = git_kit("--no-replace-objects", "log", "-z", "--encoding=none", "--format=%H%x1f%ae%x1f%B", remote,
                           f"^{keep}", timeout=120, errors="surrogateescape")
    ids = git_kit("rev-list", remote, f"^{keep}", timeout=120) if code == 0 else (1, "", "")
    if ids[0] != 0:
        return None
    mails = (lifecycle.SKILL_GIFT_MAIL, lifecycle.SKILL_PASSED_MAIL)
    records = lifecycle.log_records(out, set(ids[1].split()))
    if records is None:
        return None
    # strip(): one more name than the readers take (they compare the mail as git gives it) is no harm
    return {commit for commit, mail, body, _ in records if GIFT_LINES.search(body) or mail.strip() in mails}


def kit_push_failed(status):
    """A short form of a failed push of the ref, in the hub's own words: never git's text, which a hook of the host can
    write (Door's readers of round 6). `status`: git's own status line of the push's refspec (kit_ref_push), whose
    flag "[rejected]" is git's own refusal here, for a lease that the ref no longer meets or a push that is no
    fast-forward; a remote's "[remote rejected]" carries words of the host, and counts as no such word."""
    return "the ref moved meanwhile" if any(line.split("\t")[2:3] and line.split("\t")[2].startswith("[rejected]")
                                            for line in (status or "").split("\n")) else "git could not push it"


def kit_ref_push(url, refspec, *options, folder=None):
    """One push of the hub's own commit to the configuration ref other than commit_kit_file's (kit_write_push):
    undo_kit_push's to an origin that is no bare repository of this machine, kit_set_forward and kit_restore, as that
    one runs: through kit_push, so that a push whose time ran out, or that a fault ends, ends with its whole process
    group, a local receive-pack under it too, and leaves its row for the next start while a member still runs (my reader of the rounds on the stack: under a plain timeout only git ended, and
    its receive-pack could land later, or keep refs/heads/<branch>.lock); with GIT_OWN_SETTINGS and the receive-pack
    guard of a local origin (git_receive_pack), from the hub checkout or `folder`. (exit code, git's own status line of
    `refspec` alone from --porcelain, its stderr); a push whose time ran out is (None, "", why): no answer of git's,
    so a caller keeps what may have landed (kit_restore keeps its restore pending)."""
    try:
        code, said, err = kit_push([kit_git()[0], "-C", folder or kit_dir(), *GIT_OWN_SETTINGS, "push",
                                    *git_receive_pack(url), "--porcelain", "-q", *options, url, refspec])
    except subprocess.TimeoutExpired:
        return None, "", "git did not answer in time"
    except OSError as e:                # no git to start (kit_push's Popen): a push that never ran
        return 1, "", str(e)
    status = "\n".join(line for line in said.split("\n") if line.startswith("!\t") and
                       line.split("\t")[1:2] == [refspec])
    return code, status, err


def kit_restore(branch, keep, remote, passed):
    """One commit of the hub's own on top of another writer's tip `remote`, whose tree is exactly that of the hub's
    `keep`, fleet code included (the design "Only the hub's own commits steer a machine", P2, Door's form C): every
    machine that took the other writer's commits moves to it by a fast-forward and has the hub's files again, also a
    helper that follows origin's tip. When `remote` does not hold `keep` (a tip forced onto an older base), `keep` is
    its second parent, so a machine on `keep` moves to it by a fast-forward too and each later write goes on; its first
    parent is always `remote`, so it is the last commit of the ref's line (outside_commits). Its author mail and
    subject are the restore's (KIT_RESTORE_MAIL, KIT_RESTORE_SUBJECT), and it names in a Fleet-Passed trailer each
    commit of the other writer (`passed`) whose message has a line that a reader of gifts takes (kit_gift_carriers),
    so no reader takes a Fleet-Given or Fleet-Passed line of theirs (lifecycle.skill_passed, skill_gift_marks). Its
    push is a fast-forward with a lease on `remote`. Before it, the hub writes it down as pending (a stop after the push
    leaves it the hub's own: kit_restore_pending); once it landed, it records it as the hub's own, as a restore and the
    names that it passed (kit_restore_record); a push that failed leaves no record that another writer could later
    push. Returns the commit. A Refusal (409) when git could not make the commit; a KitFault when the lease or git
    refused its push, which the next try makes again, and while git cannot say whether the last restore landed
    (kit_restore_settle keeps it pending): a new one would write over its record (Door's readers of round 11). The
    caller's words name no ref and no commit: the log has them (Door's readers of round 11)."""
    kit_restore_settle(remote)
    held = kit_restore_pending()
    if held:
        log("hub", f"could not say whether its restore {held['commit'][:12]} landed on origin/{branch}; no new "
                   f"restore over {commits_words(passed)} until git can")
        raise KitFault(502, "The hub's configuration holds changes that this hub did not make, and git could not say "
                            "whether the hub's last commit that puts its own files back landed. Nothing was written: "
                            "the next try asks git again")
    carriers = kit_gift_carriers(remote, keep)
    code, tree, _ = git_kit("rev-parse", "--verify", f"{keep}^{{tree}}")
    holds = git_kit("merge-base", "--is-ancestor", keep, remote)[0] == 0
    names = [c for c in passed if carriers is None or c in carriers]      # git cannot say: each one
    message = KIT_RESTORE_SUBJECT + "\n" + ("\n" + "".join(f"{lifecycle.SKILL_PASSED_TRAILER}: {c}\n" for c in names)
                                           if names else "")
    try:
        made = subprocess.run(["git", "-C", kit_dir(), *git_who("Fleet hub", KIT_RESTORE_MAIL), "commit-tree", tree,
                               "-p", remote, *([] if holds else ["-p", keep]), "-F", "-"],
                              input=message, capture_output=True, text=True, timeout=60, env=git_who_env()) \
            if code == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        made = None
    commit = made.stdout.strip() if made is not None and made.returncode == 0 else ""
    if not COMMIT_ID.fullmatch(commit):
        raise Refusal(409, f"origin/{branch} holds commits that this hub did not make ({commits_words(passed)}), and "
                           f"git could not make the hub's commit that puts its own files back over them. Nothing "
                           f"was written")
    pending = json.dumps({"commit": commit, "names": names})
    with LOCK.lock, area("quiet"):      # before its push: a stop after the push leaves it the hub's own
        kv_set(KIT_RESTORE_PENDING, pending)
    code, url, _ = git_kit("remote", "get-url", "origin")
    code, status, _ = kit_ref_push(kit_origin_path(url), f"{commit}:refs/heads/{branch}",
                                   f"--force-with-lease=refs/heads/{branch}:{remote}") if code == 0 else (1, "", "")
    if code != 0:
        fetched = git_kit("fetch", "-q", "origin", timeout=60)[0] == 0
        held = git_kit("merge-base", "--is-ancestor", commit, f"origin/{branch}") if fetched else (128, "", "no fetch")
        if held[0] == 0:
            code = 0                    # a push that landed with no answer: the ref holds it (the readers of round 7)
        elif code is None or not (kit_push_failed(status) == "the ref moved meanwhile" or
                                  held[0] == 1 and not held[2]):
            # no clear "no" of git's, from the push or from the ref: it can have landed, so it stays pending and the
            # hub's own, and the settle decides at the next try (my reader of round 12)
            log("hub", f"could not say whether its restore {commit[:12]} over {commits_words(passed)} landed on "
                       f"origin/{branch}; it stays pending")
            raise KitFault(502, "The hub's configuration holds changes that this hub did not make, and git could not "
                                "say whether the hub's commit that puts its own files back landed. Nothing was "
                                "written: the next try asks git again")
    if code != 0:
        with LOCK.lock, area("quiet"):  # it never landed: no record that another writer could push later
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_RESTORE_PENDING, pending))
        log("hub", f"the push of its restore {commit[:12]} over {commits_words(passed)} on origin/{branch} failed "
                   f"({kit_push_failed(status)})")
        raise KitFault(409, f"The hub's configuration holds changes that this hub did not make, and the push of the "
                            f"hub's commit that puts its own files back over them failed ({kit_push_failed(status)}). "
                            f"Nothing was written: the next try makes it again")
    kit_restore_record(commit, names)   # its push landed: the hub's own, a restore and what it passed
    git_kit("fetch", "-q", "origin", timeout=60)
    print(f"The hub put its own files back over {commits_words(passed)}, which it did not make, on origin/{branch} "
          f"with its commit {commit[:12]}.", flush=True)
    return commit


KIT_TELLS = []              # the threads of kit_put_back's notes (kit_tells_wait)


def kit_tells_wait(timeout=60):
    """Wait for the notes of the restores made so far (kit_put_back's threads): a test reads them after."""
    for one in list(KIT_TELLS):
        one.join(timeout)


def kit_put_back(branch, rev, remote):
    """In the turn of the hub's writes, on the configuration ref only: the ref's tip `remote` holds commits that the hub
    did not make (outside_commits), on top of the hub checkout's `rev` or beside it. The hub restores its own files over
    them with a commit of its own (kit_restore): each machine moves to it by a fast-forward, and the commits stay in the
    history for good, handled; no code moves the history back. The write, or the release run, goes on: returns the
    restore commit. A Refusal or a KitFault from kit_restore."""
    found = outside_commits(rev, remote)
    if found is None:
        raise KitFault(502, f"git could not list the commits of origin/{branch} after {rev[:12]}. Nothing was written")
    if not found:
        return remote
    if LOCK._is_owned():
        # the restore reads another writer's commits with git (their log, their objects), for as long as they make it
        # take: never under LOCK, which every request waits for. The minute's look, which holds no LOCK, makes it, and
        # the write comes again (my reader of round 10)
        log("hub", f"origin/{branch} holds commits that it did not make ({commits_words(found)}); the minute's look "
                   f"restores over them, not this write under LOCK")
        raise KitLater(409, "The hub's configuration holds changes that this hub did not make. The hub puts its own "
                            "files back over them within a minute, outside this write. Nothing was written: try again "
                            "then")
    own = kit_own_commits()
    keep = kit_keep(rev, remote, own)
    if keep == rev:                     # a tip forced below the hub's own write that waits on the ref: keep that write
        keep = kit_waiting(rev)
    line = git_kit("rev-list", "--reverse", remote, f"^{keep}") if keep else (1, "", "")
    if line[0] != 0:
        raise KitFault(502, f"git could not list the commits of origin/{branch} after {rev[:12]}. Nothing was written")
    # no note while git cannot say whether the last restore landed: kit_restore refuses then, and the restore that
    # comes later would find the incident told (Door's readers of round 12)
    kit_restore_settle(remote)
    held = kit_restore_pending()
    if held:
        log("hub", f"could not say whether its restore {held['commit'][:12]} landed on origin/{branch}; no new "
                   f"restore over {commits_words(found)} until git can")
        raise KitFault(502, "The hub's configuration holds changes that this hub did not make, and git could not say "
                            "whether the hub's last commit that puts its own files back landed. Nothing was written: "
                            "the next try asks git again")
    # the note before the restore's push: a stop after it, or a fetch that takes long, loses no note (Door's readers
    # of round 11); a push that fails is made again by the next try, of the same incident, with no second note
    kit_outside_seen(found, remote, rev)
    commit = kit_restore(branch, keep, remote, [c for c in line[1].split() if c not in own])

    def tell():
        try:
            kit_size_seen(found, remote, kit_added_bytes(remote, keep), kit_named(commit), len(kit_passed()))
        except Exception:
            print_fault()
    # the count of another writer's objects (two calls of git, up to 120 s each) never holds LOCK, the turn or the open
    # write (Door's readers of round 8): a thread of its own, which kit_tells_wait waits for
    told = threading.Thread(target=tell, name="config-ref-size", daemon=True)
    KIT_TELLS[:] = [t for t in KIT_TELLS if t.is_alive()] + [told]
    told.start()
    return commit


def branch_is_config():
    return config_branch() == CONFIG_BRANCH


def kit_held(tip):
    """releases.Update's `held`: True when each commit of the ref's line from the hub checkout to `tip` is the hub's
    own or handled (the checkout holds `tip`, or outside_commits names none); None when the hub cannot read them (its
    fetch of the tip failed); the ref's new tip when another writer's commits were there and the hub put its own files
    back over them (kit_put_back, as the one open write: kit_flight), so that the run lands on that
    commit; False when that failed. Asked in the turn of the hub's writes, so that a write whose push landed and whose
    fast-forward comes next is held once it ended (the design "Only the hub's own commits steer a machine", P2). The
    tip's objects come into a ref of its own (refs/fleet/held-<branch>), as release_tip fetches: no FETCH_HEAD and no
    ref of origin."""
    with contextlib.nullcontext() if LOCK._is_owned() else KIT:
        if not (isinstance(tip, str) and COMMIT_ID.fullmatch(tip)):
            return None
        if git_kit("cat-file", "-e", f"{tip}^{{commit}}")[0] != 0:
            branch, (code, url, _) = config_branch(), git_kit("remote", "get-url", "origin")
            if not branch or code != 0 or git_kit("fetch", "-q", "--no-write-fetch-head", url,
                                                  f"+refs/heads/{branch}:refs/fleet/held-{branch}",
                                                  timeout=60)[0] != 0 or \
                    git_kit("cat-file", "-e", f"{tip}^{{commit}}")[0] != 0:
                return None
        head = kit_revision(fresh=True)
        if not head:
            return None
        if kit_holds(tip):              # the ref set back onto an older commit of the checkout's: put the newest back
            if not branch_is_config() or tip == head and kit_waiting(head) == head:
                return True
            with kit_flight():
                moved = kit_set_forward(CONFIG_BRANCH, head, tip)
            return moved if moved != tip else False     # a run never merges onto a ref left set back (Door, round 8)
        outside = outside_commits(head, tip)
        if outside is None:
            return None
        if not outside:
            return True
        if not branch_is_config():
            return False
        try:
            with kit_flight():
                return kit_put_back(CONFIG_BRANCH, head, tip)
        except (KitFault, Refusal):
            return False


def kit_outside_sweep(t0):
    """The tick's look at the configuration ref's tip, each KIT_SWEEP_EVERY seconds, in a thread of its own: another
    writer's commits there get the hub's restore commit at once, and not only at the next write, so that machines run
    their files for the shortest time; then KIT_HEAD_REF names the hub's commit again (kit_head_served). Only a hub as
    hub.sh installs one looks (installed_hub, as release_sweep asks):
    a test's or a scratch hub has its tick in a process that changes CFG and the checkout under it, and its writes and
    release runs still put the hub's files back (kit_put_back). Returns the thread that it started, or None."""
    if not installed_hub() or kit_flying():     # a write runs its git without LOCK now: the next tick looks
        return None
    with _kit_sweep_lock:
        busy = _kit_sweep["thread"] is not None and _kit_sweep["thread"].is_alive()
        if busy or t0 - _kit_sweep["at"] < KIT_SWEEP_EVERY:
            return None
        _kit_sweep["at"] = t0

        def run():
            try:
                kit_outside_look()
                kit_pairs_look()
            except Exception:
                print_fault()
            try:
                kit_head_served()   # a move of the checkout outside the hub, or a ref that another writer moved
            except Exception:
                print_fault()
        _kit_sweep["thread"] = threading.Thread(target=run, name="config-ref-look", daemon=True)
        _kit_sweep["thread"].start()
        return _kit_sweep["thread"]


def kit_outside_look():
    """One look of kit_outside_sweep. It fetches the ref's tip into a ref of the look's own (refs/fleet/look-<branch>)
    before it takes the turn of the hub's writes, and takes the turn only for a tip that is not the hub checkout's
    commit: a minute's look holds no write back for a fetch. In the turn, it fetches again and, as the one open write
    (kit_flight): puts the hub's files back over another writer's commits and takes its restore into the checkout
    (kit_put_back, kit_take_restore), or puts the checkout's commit back on a ref that another writer set back
    (kit_set_forward). Returns the ref's tip after it, or None."""
    def fetched():
        branch = config_branch()
        code, url, _ = git_kit("remote", "get-url", "origin")
        if branch != CONFIG_BRANCH or code != 0 or \
                git_kit("fetch", "-q", "--no-write-fetch-head", url, f"+refs/heads/{branch}:refs/fleet/look-{branch}",
                        timeout=60)[0] != 0:
            return None, None
        code, tip, _ = git_kit("rev-parse", f"refs/fleet/look-{branch}")
        return branch, (tip if code == 0 and COMMIT_ID.fullmatch(tip) else None)
    branch, tip = fetched()
    head = head_commit(kit_dir()) or kit_revision(fresh=True)  # a worktree, reftable: git's word (round 10)
    if not tip or tip == head and kit_waiting(head) == head:    # a ref set back onto the checkout's own commit, below
        return tip                                              # the hub's own write that waits on it, is no such tip
    with KIT:
        branch, tip = fetched()
        head = kit_revision(fresh=True)
        if not tip or not head or tip == head and kit_waiting(head) == head:
            return tip
        try:
            with kit_flight():
                if kit_holds(tip):
                    return kit_set_forward(branch, head, tip)
                tip = kit_put_back(branch, head, tip)
                kit_take_restore(head, tip)
                return tip
        except (KitFault, Refusal) as e:
            log("hub", f"could not put its own files back over another writer's commits now: {e}")
            return None


def settle_kit_mark():
    """settle_kit_push in its turn."""
    mark = kv_get(KIT_PUSHED)
    if not mark:
        return
    try:
        branch, rev = config_branch(), kit_revision(fresh=True)
        if not (branch and rev) or git_kit("fetch", "-q", "origin", timeout=60)[0] != 0:
            print(f"WARNING: the hub could not check its own commit {mark[:12]} on the configuration ref; its next "
                  f"write does.", flush=True)
            return
        code, remote, _ = git_kit("rev-parse", f"origin/{branch}")
        if code == 0 and remote == mark != rev and git_kit("merge-base", "--is-ancestor", rev, mark)[0] == 0:
            problem = undo_kit_push(mark)
            if problem:
                print(f"WARNING: {problem}. The hub's next write tries again.", flush=True)
            return
        with area("quiet"):
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, mark))
    except Exception:
        print_fault()


KIT_NAME_WORDS = ("it keeps a name with an empty part, or a part that starts with a dot, as another or as none, and a "
                  "disk that ignores case (a Mac) keeps a name that differs only in case from another of the same "
                  "write as that one")


def kit_names(before, after, written, named):
    """Refuses a write of the configuration ref whose names git would not keep as they are given (19 November 2026):
    git keeps a file under the plain form of its name ("a/./b" is "a/b") and none under an empty part or a ".git"
    part, and the write said that it was done. before, after: {folder: the names in it} of the tree before the write
    and of the tree that it makes, for each folder on the way to a written file ("" for the top).

    Each folder and the file of a new name also differ from every other in more than case and the Unicode form of
    their letters (releases.folded), for each write (since the design "Only the hub's own commits steer a machine";
    `named`, an agent's paths, keeps no rule of its own). A hub on Linux keeps both "a.md" and "A.md", or "a.md" and
    "A.md/x", and a checkout on a Mac holds the two as one, sees its own change in it and stays where it is
    (lifecycle.follow_config_ref), for every release after it. Two folders that differ only in case leave a Mac
    checkout clean, and are refused all the same. A part that is there already keeps its name; a restore's copy holds
    no such pair (read_bundle)."""
    for one in written:
        if any(part in ("", ".", "..") or part.rstrip(". ").lower() == ".git" for part in one.split("/")):
            raise Refusal(422, f"git keeps no file under the name {one}: {KIT_NAME_WORDS}")
    # Each write, the owner's and a restore's too (Release's reader of round 5): a new name that the disk of a Mac holds
    # as another of the tree, by case or by the Unicode form of its letters (releases.folded), is refused with the
    # name that is there; knowledge/Suppliers.md beside knowledge/suppliers.md was taken from the owner.
    for one in written:
        steps = one.split("/")
        for n in range(1, len(steps) + 1):
            folder, name, part = "/".join(steps[:n - 1]), steps[n - 1], "/".join(steps[:n])
            if name in before.get(folder, ()):
                continue
            other = sorted(m for m in after.get(folder, ()) if m != name and
                           releases.folded(m) == releases.folded(name))
            if other:
                where = part if part == one else f"the folder {part} of {one}"
                raise Refusal(422, f"{where} differs only in case from another file or folder, which a checkout on a "
                                   f"disk that ignores case (a Mac) holds as the same: the other is "
                                   f"{folder + '/' if folder else ''}{other[0]}, so write that name or another")


def kit_tree_entries(body, width):
    """{name: (mode, kind, object id)} of one raw tree object that `git cat-file --batch` gave: each entry is its mode,
    a space, its name, a zero byte and its id in `width` bytes. A name that is no UTF-8 keeps its bytes."""
    entries, at = {}, 0
    while at < len(body):
        space = body.index(b" ", at)
        zero = body.index(b"\0", space)
        mode = body[at:space].decode("ascii").rjust(6, "0")
        name = body[space + 1:zero].decode("utf-8", "surrogateescape")
        entries[name] = (mode, "tree" if mode == "040000" else "commit" if mode == "160000" else "blob",
                         body[zero + 1:zero + 1 + width].hex())
        at = zero + 1 + width
    return entries


def kit_tree_body(entries):
    """The raw tree object of `entries` (kit_tree_entries, the other way round), in git's order: a folder's name counts
    as one that ends with a slash. An entry that no write touched goes back as it was, also with a mode or a name that a
    later git takes from nobody (`hash-object --literally`): the ref holds it already."""
    rows = [(name.encode("utf-8", "surrogateescape"), *entry) for name, entry in entries.items()]
    return b"".join(mode.lstrip("0").encode() + b" " + name + b"\0" + bytes.fromhex(oid) for name, mode, _, oid in
                    sorted(rows, key=lambda row: row[0] + b"/" * (row[2] == "tree")))


def kit_trees(git, rev, folders):
    """({folder: its entries (kit_tree_entries), {} for a folder that commit `rev` does not have, None for one that is
    a file there}, the id of rev's top tree), of `folders` ("" for the top), in one `git cat-file --batch`. A KitFault
    when git gives no answer of them."""
    order = sorted(folders, key=lambda f: (f.count("/") + bool(f), f))
    r = git("cat-file", "--batch", data="".join(f"{rev}:{f}\n" if f else f"{rev}^{{tree}}\n" for f in order).encode())
    if r.returncode != 0:
        raise KitFault(502, "git could not read the configuration ref: " + r.stderr.decode("utf-8", "replace")[-200:])
    out, at, found, top = r.stdout, 0, {}, None
    try:
        for folder in order:
            end = out.index(b"\n", at)
            head, at = out[at:end].decode("utf-8", "replace").split(), end + 1
            if len(head) != 3:              # "<what was asked> missing": no such folder at rev
                found[folder] = {}
                continue
            oid, kind, size = head[0], head[1], int(head[2])
            body, at = out[at:at + size], at + size + 1
            if kind != "tree":
                found[folder] = None
                continue
            found[folder] = kit_tree_entries(body, len(oid) // 2)
            if not folder:
                top = oid
    except (ValueError, IndexError):
        raise KitFault(502, "git gave an answer of the configuration ref that the hub cannot read") from None
    if top is None:
        raise KitFault(502, f"git gives no tree of the configuration ref at {str(rev)[:12]}")
    return found, top


def kit_message(message):
    """A commit's message as `git commit -m` keeps it (cleanup "whitespace"): no white space at a line's end, no empty
    line first or last, one empty line for a run of them, and one new line at the end."""
    lines = [line.rstrip() for line in str(message).replace("\r\n", "\n").split("\n")]
    kept = []
    for line in lines:
        if line or (kept and kept[-1]):
            kept.append(line)
    while kept and not kept[-1]:
        kept.pop()
    return ("\n".join(kept) + "\n").encode("utf-8")


def kit_whole(git, put):
    """A KitFault unless git reads each object of `put` ({its id: its kind}) whole, in one `git cat-file --batch`. `git
    hash-object -w` takes one that is there for a whole one, also one that lost its bytes, and it asks for nothing that
    a folder names: a reference moved onto such a commit, and then each later save was refused, not that one alone."""
    r = git("cat-file", "--batch", data="".join(one + "\n" for one in put).encode())
    said = r.stderr.decode("utf-8", "replace").strip().splitlines() or ["git ended with a fault"]
    at, lost = 0, said[-1][-200:] if r.returncode else ""
    for one, kind in put.items() if not lost else ():
        head = re.compile(rb"([0-9a-f]+) ([a-z]+) ([0-9]+)\n").match(r.stdout, at)      # or "<id> missing"
        at = head.end() + int(head[3]) + 1 if head else 0       # its bytes, and a new line after them
        if not head or (head[1].decode(), head[2].decode()) != (one, kind) or r.stdout[at - 1:at] != b"\n":
            lost = one
            break
    if lost:
        raise KitFault(500, f"the write failed: a part that it needs is on the disk already, and lost some of its "
                            f"bytes ({lost}). Nothing was saved")


def kit_tree_commit(where, rev, writes, message, author=None, named=False):
    """The commit of `writes` ({path: bytes, or None for a removal}) on top of commit `rev`, made in the repository
    that git's arguments `where` name (--git-dir of the bare origin, or -C of the hub checkout) with git's plumbing
    alone, and no clone, no work tree and no index (R15 slice 4): `git cat-file --batch` reads the folders on the way to
    the files, `git hash-object -w --stdin` writes each file, and with `-t tree` each folder that changes, from the
    deepest up, and `git commit-tree` the commit. git gives none of them its name before the disk has its bytes
    (GIT_SYNCS), so a write that the disk refused leaves nothing that a second try takes for whole; `git mktree` reads
    no such setting. (the new commit, or None when its tree is rev's own: the ref holds these bytes already). Nothing
    moves a ref here (kit_ref_move). A Refusal for a name that git would not keep as it is given (kit_names), and for a
    file whose place is a folder, or a folder whose place is a file."""
    program, env = kit_git()
    # the hub's own settings (no hook, no signing) and git's own objects, as each git call of the hub's
    # (GIT_OWN_SETTINGS, kit_ref_lacks: a ref of `git replace` on the origin gives no other tree for `rev`)
    program = [program, "--no-replace-objects", *GIT_OWN_SETTINGS]

    def git(*args, data=None, more=None):
        return subprocess.run([*program, *where, *args], input=data, capture_output=True, timeout=60,
                              stdin=None if data is not None else subprocess.DEVNULL, env=dict(env, **(more or {})))
    folders = {""}
    for one in writes:
        steps = one.split("/")
        folders.update("/".join(steps[:n]) for n in range(1, len(steps)))
    trees, top = kit_trees(git, rev, folders)
    kit_names({f: set(e) for f, e in trees.items() if e}, {}, [one for one, data in writes.items() if data is not None],
              False)
    after = {f: dict(e or {}) for f, e in trees.items()}
    put = {}                                # what this write makes ({id: kind}), on the disk before a ref names it
    for one, data in sorted(writes.items()):
        steps = one.split("/")
        on_the_way = ["/".join(steps[:n]) for n in range(1, len(steps))]
        blocked = next((f for f in on_the_way if trees[f] is None), None)
        if blocked is not None:
            if data is None:
                continue                    # a file in a folder whose place is a file: there is none to remove
            raise Refusal(409, f"{blocked} is a file on the configuration ref, so {one} cannot be written")
        folder, name = "/".join(steps[:-1]), steps[-1]
        here = after[folder].get(name)
        if here is not None and here[1] == "tree":
            raise Refusal(409, f"{one} is a folder on the configuration ref, so it cannot be written as a file")
        if data is None:
            after[folder].pop(name, None)   # a removal that the ref has made already removes nothing
            continue
        r = git("hash-object", "-w", "--stdin", data=bytes(data))
        oid = r.stdout.decode("ascii", "replace").strip()
        if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid):
            raise Refusal(500, f"the hub could not commit {one}")
        put[oid] = "blob"
        after[folder][name] = ("100644", "blob", oid)
        for n, f in enumerate(on_the_way):  # each folder on the way is one, also a new one
            parent = "/".join(steps[:n])
            after[parent].setdefault(steps[n], ("040000", "tree", None))
    kit_names({f: set(e) for f, e in trees.items() if e}, {f: set(e) for f, e in after.items()},
              [one for one, data in writes.items() if data is not None], named)
    if not after[""]:
        raise Refusal(409, "the write would leave the configuration ref with no file")
    made = None
    for folder in sorted(after, key=lambda f: -(f.count("/") + bool(f))):
        if trees[folder] is None:
            continue                    # a file at a folder's place, which no write went through: it stays
        entries = after[folder]
        parent, _, name = folder.rpartition("/")
        if folder and not entries:
            after[parent].pop(name, None)   # a folder that the write left empty goes, as git rm leaves none
            continue
        if any(oid is None for _, _, oid in entries.values()):
            continue                    # never: each new folder is made before its parent (deepest first)
        r = git("hash-object", "-t", "tree", "-w", "--literally", "--stdin", data=kit_tree_body(entries))
        oid = r.stdout.decode("ascii", "replace").strip()
        if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid):
            raise Refusal(500, f"the hub could not commit {next(iter(sorted(writes)))}")
        put[oid] = "tree"
        if folder:
            after[parent][name] = ("040000", "tree", oid)
        else:
            made = oid
    if made is None:
        raise Refusal(500, f"the hub could not commit {next(iter(sorted(writes)))}")
    if made == top:
        return None
    sync_kit_objects(where, put, must=True)     # before the commit, whose own fsync puts their names on the disk
    kit_whole(git, put)
    name, mail = (f"Fleet agent {author}", f"{author}@fleet.invalid") if author else \
        ("Fleet owner", "owner@fleet.invalid")
    r = git("commit-tree", "--no-gpg-sign", made, "-p", rev, "-F", "-", data=kit_message(message),
            more={"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": mail, "GIT_COMMITTER_NAME": name,
                  "GIT_COMMITTER_EMAIL": mail})
    commit = r.stdout.decode("ascii", "replace").strip()
    if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
        raise KitFault(500, "git gave no id of the new commit, so nothing was written")
    sync_kit_objects(where, [commit], must=True)
    KIT_FORCED["move"] = rev, commit
    return commit


def kit_is_bare(path):
    """True when `path` is a folder of this machine that holds a bare git repository: its HEAD and its objects, and no
    work tree's .git. A KitFault where the disk does not say it: a fault read as "no" left out, with no word, what the
    hub does for a bare origin alone."""
    def kind(name):                     # 0: there is none
        try:
            return stat.S_IFMT(os.stat(os.path.join(path, name)).st_mode)
        except (FileNotFoundError, NotADirectoryError, ValueError):
            return 0
        except OSError as e:
            raise KitFault(500, f"The disk did not say what {os.path.join(path, name)} is ({e.strerror}).") from e
    return isinstance(path, str) and kind("HEAD") == stat.S_IFREG and kind("objects") == stat.S_IFDIR and \
        not kind(".git")


def kit_ref_read(bare, branch):
    """The commit of refs/heads/<branch> of the bare repository `bare`, read from its files with no git process (its
    loose file, else its line of packed-refs, as head_commit reads a checkout's), or None where they do not say it
    plainly: git then answers (commit_kit_file fetches)."""
    if not BRANCH_NAME.fullmatch(branch or "") or ".." in branch or os.path.exists(os.path.join(bare, "reftable")):
        return None
    ref = "refs/heads/" + branch
    try:
        try:
            with open(os.path.join(bare, *ref.split("/")), encoding="ascii") as f:
                loose = f.read().strip()
            return loose if COMMIT_ID.fullmatch(loose) else None
        except FileNotFoundError:
            pass
        with open(os.path.join(bare, "packed-refs"), encoding="ascii") as f:
            for line in f:
                commit, _, name = line.rstrip("\n").partition(" ")
                if name == ref:
                    return commit if COMMIT_ID.fullmatch(commit) else None
    except (OSError, ValueError):
        return None
    return None


def kit_ref_move(bare, branch, commit, old):
    """Move refs/heads/<branch> of the bare repository `bare` from `old` to `commit` in one step of git's own
    (`git update-ref <ref> <new> <old>`), only while it is at `old`: a KitRace when it is not (another write came
    first: nothing moved), a KitFault for a lock file that a stopped git left, or another fault of git."""
    program, env = kit_git()
    # GIT_OWN_SETTINGS: no reference-transaction hook of the origin runs at the hub's move
    r = subprocess.run([program, *GIT_OWN_SETTINGS, "--git-dir", bare, "update-ref", "-m", "Fleet hub write",
                        f"refs/heads/{branch}", commit, old], capture_output=True, text=True, timeout=60,
                       stdin=subprocess.DEVNULL, env=env)
    if r.returncode == 0:
        sync_kit_names(bare, f"refs/heads/{branch}")
        kit_pack_later(["--git-dir", bare], bare)   # its loose objects of the hub's writes (both readers, SHOULD 2)
        return
    told = (r.stderr or r.stdout).strip()
    if "but expected" in told or "reference already exists" in told:
        raise KitRace(409, "the write failed: another write of the configuration ref came first")
    if ".lock" in told:                 # a git that a kill ended inside its ref transaction
        raise KitFault(409, f"the write failed: {told[-200:]} (if no git of the hub runs, the lock file "
                            f"refs/heads/{branch}.lock in {bare} is left over: remove it)")
    raise KitFault(502, "the write failed: " + told[-200:])


# A line of a commit message that a reader of gifts takes (lifecycle.skill_passed, lifecycle.skill_gift_marks)
GIFT_LINES = re.compile(rf"^(?:{lifecycle.SKILL_PASSED_TRAILER}|{SKILL_GIFT_TRAILER}):", re.M)


def commit_message_refusal(message, author):
    """None when a message of commit_kit_file holds no line that a reader of gifts takes, but the trailer of the owner's
    gift itself (skill_gift_message, with the owner's mail), and not the subject of the hub's restore commit
    (kit_restore); else what it holds. Each writer puts the words of a person or an agent after words of its own, on
    one line (commit_outputs: a task's title), so such a line is a fault of the hub's code, and no write carries it: a
    task titled "Fleet-Passed: <commit>" would take the mark of the owner's gift away, and a line "Fleet-Given:" in a
    commit of the owner's mail would make a skill the owner's gift. Nor a control character but the new line, anywhere
    in the message: a reader of git's records splits on such bytes (Door's readers of round 7)."""
    if re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", str(message)):
        return "a control character"
    if str(message).split("\n", 1)[0].strip() == lifecycle.SKILL_PASSED_SUBJECT:
        return "the subject of the hub's restore commit"
    found = [line for line in str(message).split("\n") if GIFT_LINES.match(line)]
    if not found:
        return None
    gift = re.fullmatch(rf"{SKILL_GIFT_TRAILER}: ({lifecycle.SKILL_AGENT})/({lifecycle.SKILL_NAME})", found[0])
    if len(found) == 1 and gift and author is None and message == skill_gift_message(*gift.groups()):
        return None
    return f"a line that starts with {found[0].split(':', 1)[0]}:"


# The root command reviewer-setup (settings.reviewer_setup, hubsetup.py), while it runs in this process:
# ["reviewer-setup <role>"], which opens the subject of each commit that commit_kit_file makes, so that the history
# names the command and its role (Door's need 1). Empty at every other time, and in each hub that serves.
SETUP_SUBJECT = []


def commit_kit_file(path, data, message, more=None, author=None, allow=None, check=None, pushing=None):
    """Commit one configuration file for the owner (or its removal, with data None) on top of the hub's revision,
    straight into the origin's repository with git's plumbing (kit_tree_commit: no clone, no work tree), move origin's
    configuration ref onto it in one step that holds only while the ref is where the write found it (kit_ref_move),
    then fast-forward the hub checkout. Returns the new commit. more: other files for the same commit, {path: data}.

    The owner's knowledge files are not the ref's any more (R15): each write of one is stored in the hub's store
    (owner_store_write), after the rest of the write, which also takes the ref's own copy of such a file away; a write
    of such files alone makes no commit and returns the revision.

    author: the agent that asked for it, which signs the commit, so the history says who wrote a knowledge file
    (write_knowledge); the owner's own writes leave it out. allow: the paths this write may touch, CONFIG_FILES by
    default — an agent's knowledge write passes KNOWLEDGE_WRITE, which is knowledge/ without the owner's own files.
    check: called with the revision the commit is made on, once that revision is final; it raises to refuse the write
    (seen_check). The ref moves only from where the write found it (that revision, or a set-back of the ref below it
    that the write takes forward), so nothing can land between the check and the commit. Each
    file goes in whatever a .gitignore says: `allow` is the rule for the paths of a write. kit_names refuses a name that
    git would not keep as it is given.

    The hub writes the configuration ref and nothing else writes it, so a developer's push to the code branch cannot
    put origin ahead of the hub: that is what made every owner write answer 409 three times on 2026-10-16. Commits
    that the configuration ref gained without the hub (a document) are taken in first, as long as they change no Fleet
    file; one that changes code the running hub does not serve is refused instead, because the checkout would then move
    past the hub and turn every machine "behind". Another write that moves the ref between this write's read of it and
    its move (KitRace) makes this one go again on top of it, three times at most.

    A write of team.json or a profile marks its commit (KIT_PUSHED) before the ref moves: a fast-forward that fails
    after it, or a stop of the hub in between, leaves the commit on the ref and not in the checkout, and the next write
    or the hub's start undoes it on the ref (undo_kit_push). Before that, every later write of those files was refused
    as code that the hub does not run (7 November 2026), and the steps of the write after its commit were lost.

    Each write runs in its turn (KIT, which a write from outside LOCK takes here). A write whose caller holds no LOCK
    (an owner command whose route lets it, ui_command `unlocked`, which runs its act in kit_turn; an agent's knowledge
    or skill) runs its git with no lock held: the checks and the read of the ref, then the objects,
    the commit, the move of the ref and the fetch after it. It takes LOCK for the rest alone: the take-in of origin's
    newer commits, the mark (kv_set takes it), and the fast-forward of the checkout with its marks. So the checkout
    still moves only under LOCK, and while the git runs (FLIGHT), a writer that holds LOCK without a turn is refused
    (kit_flying) and nothing takes the written commit back (undo_kit_push). A caller that holds LOCK runs all of it
    under that LOCK.

    **A release that a run of this hub sent, and whose end nobody saw yet** (release_attempts), can be what the ref
    holds and the checkout does not. Its commit is taken in as other commits are (release_sent_here), and the write
    goes on top of it, also while tasks run: the run's own checks passed on that code, and move_kit checks its
    signature and its tree as for every move (may_take). So the owner's saves go through. From the take-in no new task
    session starts (release_holds_starts), except a duty's case and a start that its helper took already, as before any
    release; a conversation's messages wait only during an update run; and the hold ends after RELEASE_POLL, as any
    release's wait for the running turns does, so a turn that runs longer than that lets new sessions start on the old
    process. The look of the next tick puts the release in place at the first moment no turn runs (release_lands: the
    machines' update requests and the hub's restart), as after a reload onto such a tip. Until then the hub's process
    runs its old code beside the new files, as every helper does between its sync and its restart, and a module that
    it imports late meanwhile (door_targets, thread_door, teamspack, door_providers) comes from the new files: an
    accepted risk, for the files that the owner's saves keep. During an update run, whose push may be on the ref before
    its own follow, the write is a KitFault (RELEASE_LANDS). Until 25 November 2026 every write was refused here, as
    final, until a later run of the release.

    A refusal whose cause can pass by itself is a KitFault: the fetch failed, another write came first three times, git
    did not answer in time, the take-back of a write of the hub's own failed, the checkout did not take in a commit that
    landed, RELEASE_LANDS, or KIT_BUSY. A write whose bytes the ref holds already makes no commit and returns the
    revision. An origin that is no bare repository of this machine gets the commit by a push from the hub checkout, in
    whose repository it is made then (kit_push)."""
    refused = commit_message_refusal(message, author)
    if refused:
        raise Refusal(500, f"the hub refused its own commit message, which holds {refused}: only the hub's restore "
                           f"commit and the owner's gift of a skill write such a line. Nothing was written")
    if SETUP_SUBJECT:           # a root command of hubsetup.py runs in this process: its name and role open the subject
        message = f"{SETUP_SUBJECT[0]}: {message}"
    writes = {path: data, **(more or {})}
    for one in writes:
        # a removal of a file that a fleet held before a copy's key names were refused (CONFIG_PLACES): the owner's
        # remove_skill, remove_agent, rename_agent and a team plan take such a file away
        gone = writes[one] is None
        if not (allow or CONFIG_FILES).match(one) and not (allow is None and gone and CONFIG_PLACES.match(one)):
            raise Refusal(500, f"{one} is not a configuration file: the hub writes team.json, a profile and the "
                               "owner's knowledge, and nothing else")
    if not KIT._is_owned():
        if not LOCK._is_owned():
            # an agent's knowledge or skill, a task's output: after a write in its turn, as the one open write, so that
            # a writer of LOCK alone (the tick) is refused meanwhile (kit_flight)
            with KIT, kit_flight():
                return commit_kit_file(path, data, message, more, author, allow, check, pushing)
        if kit_flying():                # LOCK alone never waits for KIT: refused, before it reads or writes anything
            raise KitFault(409, KIT_BUSY_RESTORE if FLIGHT["restore"] else KIT_BUSY)
    owned = {one: content for one, content in writes.items() if owner_store_path(one)}
    if not owned:
        return kit_commit_again(writes, message, author, allow, check, pushing)
    # Pinned from before the first blob until the rows name them: the git below can run with no LOCK, and a removal of a
    # task's file with the same bytes (outputs_remove) dropped them meanwhile, so the saved file's row named bytes that
    # were gone. Inside the caller's transaction the pin ends before that transaction's commit and still holds long
    # enough: this thread has LOCK until the commit, and blob_drop looks at the pins and the rows under LOCK, so it
    # finds the pin or the row; the sweep takes no blob that was written a short time ago (BLOB_SWEEP_AFTER).
    with blob_pinned([hashlib.sha256(content).hexdigest() for content in owned.values() if content is not None]):
        for content in owned.values():  # the blobs first: one that a later step does not name goes at the sweep
            if content is not None:
                blob_put(content)
        rest = {one: content for one, content in writes.items() if one not in owned}
        rev = kit_revision(fresh=True)
        on_ref = {one: oid for one, oid in (owner_ref_files(rev) or {}).items() if one in owned}
        rest.update({one: None for one in on_ref})  # the ref's own copies of these files go with the rest of the write
        if rest:
            commit = kit_commit_again(rest, message, author, allow, check, pushing)
        else:
            if check:
                check(rev)
            commit = rev
        owner_ref_seen(on_ref)          # each text of the ref that this write took off never comes back (M1)
        if getattr(TX, "open", 0):      # inside the caller's transaction: its commit is this write's
            owner_store_rows(owned, author or "owner", now())
        else:
            owner_store_write(owned, author or "owner")
    changed()                           # an owner's knowledge file: the apps read the catalog again (live_changes)
    return commit


def kit_commit_again(writes, message, author, allow, check, pushing):
    """kit_commit, made again on top of a write that came first (KitRace), three times at most."""
    for attempt in range(3):
        try:
            return kit_commit(writes, message, author, allow, check, pushing)
        except KitRace:
            if attempt == 2:
                raise


def kit_commit(writes, message, author, allow, check, pushing):
    """commit_kit_file's write of the configuration ref, in the turn that it holds (KIT)."""
    # Outside LOCK in its turn (an owner command of kit_turn, an agent's knowledge or skill, a task's output), its git
    # runs with no lock held, and LOCK is taken for its steps on the records and on the checkout alone. Its caller
    # holds LOCK else, and it all runs under that (R13: until then an owner command held LOCK here, and KitOutside let
    # go of it at each depth in the middle of the stack, and took it back after each stretch of git).
    outside = not LOCK._is_owned()
    fleet = any(fleet_code(one) for one in writes)
    first_path = sorted(writes)[0]
    if outside:
        with LOCK:
            flown, FLIGHT["thread"] = FLIGHT["thread"], threading.get_ident()
    try:
        rev = first = kit_revision(fresh=True)  # no write moves the checkout outside its turn: LOCK adds nothing
        code, url, _ = git_kit("remote", "get-url", "origin")
        url = kit_origin_path(url) if code == 0 else url     # as config_kit_origin reads it
        kit_branches_checked(url if code == 0 else None)
        if git_kit("status", "--porcelain", "--untracked-files=no")[1]:
            raise Refusal(409, "the hub checkout has local changes")
        branch = config_ref()
        bare = url if code == 0 and kit_is_bare(url) else None
        remote = kit_ref_read(bare, branch) if bare else None
        if remote is None or remote != rev:
            # the ref is not where the checkout is, or its files do not say it: git's own fetch tells, and brings its
            # commits into the checkout for the take-in below
            code, _, err = git_kit("fetch", "-q", "origin", timeout=60)
            if code != 0:
                raise KitFault(502, "the hub could not fetch its repository: " + err[-200:])
            code, remote, _ = git_kit("rev-parse", f"origin/{branch}")
            if code != 0:
                raise Refusal(409, f"origin has no {branch} ref: the hub's configuration ref is missing")
        # Another writer's commits get the hub's restore commit first (kit_put_back), and the write goes on from it.
        # Not on the code branch of a hub before the split of 17 October 2026, which the developers push: there such a
        # commit refuses the write, as below.
        # a ref set back onto an older commit of the hub's own line: each commit between is the hub's own or handled
        # (outside_commits: another writer's commit below a restore that the checkout took in is handled; a commit
        # made by hand in this checkout is neither, and refuses the write as before)
        behind = remote != rev and git_kit("merge-base", "--is-ancestor", remote, rev)[0] == 0 and \
            outside_commits(remote, rev) == []
        waiting = None
        if remote != rev and branch == CONFIG_BRANCH and not behind:
            remote = kit_put_back(branch, rev, remote)
        elif branch == CONFIG_BRANCH:
            # a ref set back onto the checkout's commit or below it, under the hub's own write W that waits on the
            # ref: W comes into the checkout first, under LOCK below, so the write's commit carries it back (Door's
            # readers, round 10)
            waiting = kit_waiting(rev)
        # The hub's own write, whose ref move landed and whose steps after it never ran, is taken back before anything
        # else.
        if remote != rev and remote == kv_get(KIT_PUSHED) and \
                git_kit("merge-base", "--is-ancestor", rev, remote)[0] == 0:
            problem = undo_kit_push(remote)
            if problem:             # it can pass: each next write tries the undo again
                raise KitFault(409, f"origin/{branch} ends with a write of the hub's own that the hub could "
                                    f"not take back: {problem}")
            rev = kit_revision(fresh=True)
            code, _, err = git_kit("fetch", "-q", "origin", timeout=60)
            code, remote, _ = git_kit("rev-parse", f"origin/{branch}") if code == 0 else (code, None, err)
            if code != 0:
                raise Refusal(409, f"origin has no {branch} ref: the hub's configuration ref is missing")
        with kit_lock():    # the take-in moves the checkout, which moves only under LOCK
            if waiting and waiting != rev:
                # the checkout moves where move_kit(remote) moves it below: under LOCK, never in an unlocked owner
                # command's git with no lock held (my reader and Door's readers of round 11)
                problem = move_kit(waiting)
                if problem:
                    raise KitFault(409, f"the hub could not take in its own commit {waiting[:12]}, which a set-back of "
                                        f"origin/{branch} left out: {problem}")
                rev, behind = kit_revision(fresh=True), True
            # A ref that another writer set back onto an older commit of the hub's own line is behind the checkout: the
            # write goes on, and its commit is a fast-forward of that ref, which strands no checkout.
            if remote != rev and not (branch == CONFIG_BRANCH and behind):
                ahead = git_kit("merge-base", "--is-ancestor", rev, remote)[0] == 0
                sent = False
                if not (ahead and same_code(rev, remote)):
                    sent = ahead and release_sent_here(rev, remote)
                    if not sent:
                        raise Refusal(409, f"origin/{branch} " + ("carries changes that the hub does not run" if ahead
                                                                  else "lacks commits that the hub has"))
                    if release_applying():
                        raise KitFault(409, RELEASE_LANDS)
                else:
                    # `others`, not `outside`: that is this write's own flag of a write with no LOCK, which the finally
                    # reads to give the flight back
                    others = outside_commits(rev, remote)
                    if others is None:
                        raise KitFault(502, f"git could not list the commits of origin/{branch} after {rev[:12]}. "
                                            f"Nothing was written")
                    if others and branch == CONFIG_BRANCH:      # a commit that came after the restore above (an undo
                        raise KitFault(409, f"origin/{branch} holds commits that this hub did not make "  # between)
                                            f"({commits_words(others)}) that came while it wrote. Nothing was "
                                            f"written: the next write puts the hub's own files back over them")
                    if others:          # on the code branch of a hub from before the split
                        raise Refusal(409, f"origin/{branch} holds commits that this hub did not make "
                                           f"({commits_words(others)}), on the branch {branch} that this hub writes, "
                                           f"so the hub takes none of them in. Nothing was written. What clears it is "
                                           f"the move of this hub onto the configuration ref: sh config-ref.sh in its "
                                           f"checkout")
                problem = move_kit(remote)
                if problem:
                    raise Refusal(409, f"the hub could not take in origin/{branch}: {problem}")
                rev = kit_revision(fresh=True)
                if rev != remote:
                    raise Refusal(409, f"the hub checkout did not reach origin/{branch}")
                kit_restore_settle(remote)  # a pending restore that it took in is recorded (Door's readers of round 8)
                if sent:
                    # The hub's process still runs the code before it: new sessions wait from here, as for a release
                    # that a look found (release_holds_starts), and the look puts it in place at the first tick that
                    # no turn runs
                    _release["look"] = True
                    release_found(_release["found"] or now())
        if check:
            check(rev)
        if writes.get("team.json") is not None:     # a new or raised repository grant is in its project's record first
            readiness_grants_ahead(writes["team.json"])
        try:
            commit = kit_tree_commit(["--git-dir", bare] if bare else ["-C", kit_dir()], rev, writes, message, author,
                                     allow is not None)
            same = commit is None
            if not same:
                if pushing:         # a restore keeps the commit before the move (config_keyed_restoring),
                    pushing(commit, "pushing")      # first: a fault there leaves no mark of a commit never moved
                # before the move: one that lands with no answer is the hub's own all the same (KIT_OWN), which the
                # next write takes back (KIT_PUSHED, a write of team.json or a profile) or takes in
                kit_mark_own(commit)
                if fleet:
                    with area("quiet"):
                        kv_set(KIT_PUSHED, commit)
                if bare:
                    try:
                        # from where the write found the ref: the checkout's commit, or a set-back of the ref below it
                        # (behind), which the move takes forward
                        kit_ref_move(bare, branch, commit, remote)
                    except KitFault:
                        # update-ref moved nothing, or its answer was lost after the move: only git's own word that the
                        # ref lacks the commit tells a restore that it did not land, and takes its marks back (Door's
                        # readers of round 12)
                        if kit_ref_lacks(bare, branch, commit):
                            if pushing:
                                pushing(commit, "rejected")
                            kit_unmark_own(commit)
                            with area("quiet"):
                                q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, commit))
                        raise
                else:
                    kit_write_push(url, branch, commit, pushing)
        except subprocess.TimeoutExpired:
            raise KitFault(502, "git did not answer in time")
        fetched = same or git_kit("fetch", "-q", "origin", timeout=60)[0] == 0
        with kit_lock():    # the fast-forward of the checkout, and its marks
            if same:
                if rev != first:
                    changed()               # the take-in of origin's newer commits
                return rev
            if not fetched or move_kit(commit):     # it can pass: the next write takes the commit back, or in
                raise KitFault(500, f"{first_path} is in origin as {commit[:12]}, but the hub checkout did not "
                                    f"fast-forward: " + ("the hub takes that commit back, so make the change again"
                                                         if fleet else "the hub takes it in at its next write"))
            if fleet:
                with area("quiet"):
                    q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, commit))
            kit_revision(fresh=True)
            changed()                   # a profile, a knowledge file or team.json: not in the database (live_changes)
            return commit
    finally:
        if outside:
            with LOCK:
                FLIGHT["thread"] = flown


def kit_write_push(url, branch, commit, pushing):
    """The write's commit, made in the hub checkout's own repository, pushed to an origin that is no bare repository of
    this machine (kit_push), as a fast-forward of the configuration ref, with GIT_OWN_SETTINGS (no pre-push hook) and
    the receive-pack guard of a local origin (git_receive_pack). A push that git refused, and whose ref lacks the
    commit, takes its marks back (kit_mark_own, KIT_PUSHED)."""
    program = kit_git()[0]
    code, said, err = kit_push([program, "-C", kit_dir(), *GIT_OWN_SETTINGS, "push", *git_receive_pack(url),
                                "--porcelain", "-q", url, f"{commit}:refs/heads/{branch}"])
    if code == 0:
        return
    # git's status line of this branch alone (stdout): a hook's words, a path, a tag beside it are no refusal of it
    status = "\n".join(line for line in said.split("\n") if line.startswith("!\t") and
                       line.split("\t")[1:2] == [f"{commit}:refs/heads/{branch}"])
    lacks = bool(status) and kit_ref_lacks(url, branch, commit)
    if pushing and lacks:
        pushing(commit, "rejected")     # the push ended, git refused it, and git says the ref lacks it
    if status and (lacks or not os.path.isdir(url) and kit_fetched_lacks(commit, branch)):
        # git refused it with an answer, and the ref does not hold it: it never landed, so its marks go (Door's readers
        # of round 12); an origin that is no folder here, after a fetch of it
        kit_unmark_own(commit)
        with area("quiet"):
            q("DELETE FROM kv WHERE k=? AND v=?", (KIT_PUSHED, commit))
    told = (status + "\n" + err).strip()
    if "[remote rejected]" in status and "cannot lock ref" not in told:
        raise Refusal(409, "the push failed: " + told[-200:])   # the remote refused it: final
    if "cannot lock ref" in told:   # a git that a kill ended inside its ref transaction
        raise KitFault(409, f"the push failed: {told[-200:]} (if no git of the hub runs, the lock file "
                            f"refs/heads/{branch}.lock in {url} is left over: remove it)")
    if "rejected" in status or "non-fast-forward" in status:
        raise KitRace(409, "the push failed: " + told[-200:])    # another write came first: it goes on top
    raise KitFault(502, "the push failed: " + told[-200:])


# A long profile (the design "An agent keeps its own rules", version 2, slice 1; the owner's yes of 20 November 2026 to
# its decisions 1 and 2): a profile holds what is the owner's, and the fleet manager puts a long one in order. Agents'
# own texts have stores with no working limit; a profile's section takes 8,000 characters (profile_sections), and on 20
# November 2026 four profiles held more than 6,000. Since F15 (the owner, 22 November 2026: "This should happen
# autoamtically under the hood with no impact at all for the user"), the manager does it with an order, which needs no
# card (profile_order), and never with a card; the manager's own profile changes only with a card, so the hub asks it
# about no long profile of its own.
PROFILE_LONG = "profile_long:"      # kv, with the agent's name after it: the free text of its profile at the last ask
# kv: the first start of the release of orders named each long profile again, with the words of orders. The mark of
# the first round, "profile_long_seeded" (20 November 2026), stays in a fleet and no code reads it any more.
PROFILE_LONG_SEEDED = "profile_long_seeded_orders"
PROFILE_LONG_MARK = 6000        # characters of free text above which the manager is asked to put a profile in order
PROFILE_LONG_AGAIN = 1000       # characters more than at the last ask, before the manager is asked again
PROFILE_LONG_TRIED = {"start": False}       # this process tried the first start's pass (long_texts_seed)
# The rule of places, at the moment of use: a message of the hub's, so it is in no size ceiling of the rules.
PROFILE_LONG_RULE = (
    "A profile holds what is the owner's: what the agent is for, what it may do without asking, what it must ask "
    "first, and which person decides what. Put it in order with your own tools, and with no card. A line of a free "
    "section that says how the work of one duty goes moves into that duty's words (set_duty), word for word; a duty "
    "is such a place only while a check or clock watch of it runs, after a save of its words in this release, and "
    "only in the part of its words that a start shows. The steps of a job move into a skill of the agent, word for "
    "word: give it a task to write one (not for an agent whose Shell box is off; a skill that the owner gave is no "
    "place, and neither is a skill or a duty written after reads of outside text). Two forms move, in the profile and "
    "in the place alike: an item of a list with \"-\", \"*\" or \"+\" that is the whole section, one line each, and a "
    "whole paragraph with no list right before or after it; in the place, under a heading with the section's own "
    "title. Nothing moves out of a section that has a line ending with \":\", a heading, a line all in bold or a "
    "paragraph that ends no sentence, and no numbered item moves. Nothing goes into the agent's notes, its lessons, an "
    "owner file or a shared knowledge file. Then give one plan for this profile with change_team: each free section "
    "with only those items and paragraphs taken out, and no other change. The hub checks that each one stands word "
    "for word in such a place and that nothing else changed, and makes the plan at once, with no card. A line that "
    "is the owner's decision stays, and so does a line that each kind of the agent's work needs. Change no word of a "
    "line. Never raise a card to make a profile shorter: when no line can move, change nothing.")


def profile_free_text(sections):
    """The free text of a profile, which its mark counts: the larger of the characters of its other sections together
    and the characters of its longest rule section (the four required ones and each other one, as the app's isRule has
    them). Knowledge, Logins and Knowledge files do not count: they are lists of what the agent holds and reads."""
    rules = [len(s["text"]) for s in sections if s["key"] in PROFILE_REQUIRED or s["key"] == "other"]
    return max(sum(len(s["text"]) for s in sections if s["key"] == "other"), max(rules, default=0))


def profile_long_words(agent, n):
    """The hub's ask to the manager about one long profile of another agent."""
    return (f"The profile of {shown_role(agent)} (profiles/{agent}.md) is long: its free text holds {n:,} characters, "
            f"and one section takes 8,000. {PROFILE_LONG_RULE}")


def profile_long_after(agent, sections, ask):
    """After a write of the profile of these sections: the free text that the manager was last asked about, kept in kv,
    and the ask's words when `ask` and this write took the free text past the mark, or PROFILE_LONG_AGAIN characters
    past the last ask; else "". A write at or below the mark removes the record, so that the next one past it asks
    again. ask=False (a plan that the owner pressed, an order, the manager's own) records the new number and asks
    nothing, so the count starts from it; so does a write of the manager's own profile, which only a card changes, and
    the rule of the ask says never to raise a card for a shorter profile (F15). No ask while the manager may not write
    a plan (team_manager_refusal): the next save asks. Each ask was the owner's "Dont spam with messages!" (17 November
    2026) at each save, so a small save is quiet."""
    n, key = profile_free_text(sections), PROFILE_LONG + agent
    if n <= PROFILE_LONG_MARK:
        kv_set(key, None)
        return ""
    if not ask or agent == manager_name():
        kv_set(key, n)
        return ""
    try:
        last = int(kv_get(key) or 0)
    except (TypeError, ValueError):
        last = 0
    if last and n < last + PROFILE_LONG_AGAIN or team_manager_refusal():
        return ""
    kv_set(key, n)
    return profile_long_words(agent, n)


POOL_KEPT_SEEDED = "pool_default_kept"      # kv: the owner's "Only you" from before 1.328 is kept, once a database
POOL_KEPT_TRIED = {"start": False}
STANDING_SUBJECT = "Owner changed the standing of "     # save_resource's commit, by which the history names each rid


def pool_default_keep_seed(t0):
    """At the first pass of the timers of the release that brought the pool default (owner feature pool_default), one
    time for each database: each resource whose standing the owner changed before (a commit "Owner changed the standing
    of <rid>") and that has no entry now was their "Only you" then, when no entry meant that only they gave it. Under the
    default no entry means the manager's, so it gets {"owner": true} (the coordinator's validator, 24 November 2026).
    Outside LOCK (timers): its one git read, at most 30 seconds, holds nothing; a read that git does not answer now, or
    a write that the configuration refuses, leaves it for the next start."""
    if POOL_KEPT_TRIED["start"]:
        return
    POOL_KEPT_TRIED["start"] = True
    rev = kit_revision(fresh=True) if not kv_get(POOL_KEPT_SEEDED) else None
    if not rev:
        return
    # only the hub's own commits (kit_own_commits, the floor's too): another writer's commit with the subject kept a
    # resource as the owner's for good (Door's readers of round 12). With the floor's commits unread, the seed waits
    # for the next pass and sets no mark: its mark with nothing kept lost the owner's "Only you" of before for good
    # (my reader of rounds 13 and 14)
    own = kit_own_commits()
    if own.unread:
        POOL_KEPT_TRIED["start"] = False
        return
    try:
        out = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "log", "-z", "--encoding=none", "--format=%H%x1f%ae%x1f%s",
                              rev, "--", "team.json"],      # a subject of another encoding stops no start (Door, r11)
                             capture_output=True, text=True, errors="surrogateescape", timeout=30, env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return
    records = lifecycle.log_records(out.stdout) if out.returncode == 0 else None
    if records is None:
        return
    said = {words[len(STANDING_SUBJECT):].strip() for commit, _, words, _ in records
            if commit in own and words.startswith(STANDING_SUBJECT)}

    def change(team):
        pool, kept = dict(team.get("resources") or {}), False
        for rid in sorted(said):
            kind, what = resource_parts(rid)
            if rid in pool or kind in (None, "server") or not resource_held(kind, what, team):
                continue        # one that the fleet does not hold has no default to narrow: no row for it comes back
            try:
                pool[rid] = resource_entry(rid, {"owner": True}, team)
            except ValueError:
                continue            # a resource that the team no longer has
            kept = True
        if kept:
            team["resources"] = dict(sorted(pool.items()))
        return kept
    try:
        save_integration(None, change, 'The owner\'s "Only you" from before the default stays theirs (owner API 1.328)')
    except Refusal:
        return
    kv_set(POOL_KEPT_SEEDED, str(int(t0)))


def long_texts_seed(t0):
    """At the first pass of the timers of the release that brought a mark, one time for each database and each mark:
    one message to the manager that names each profile above PROFILE_LONG_MARK with its number (each one recorded,
    slice 1 of the design "An agent keeps its own rules"), and each agent whose standing items pass STANDING_MARK,
    with how many items the manager keeps itself (slice 2). Each part has its own kv mark, so a release that brings the
    second one after the first is live still names the items. Outside LOCK (timers): its one git read, at most 30
    seconds, holds nothing, and its writes take LOCK in their transaction. A revision or a read that git does not
    answer now leaves the profiles for the next start of the hub; a commit of the configuration between the read and
    the write (a profile saved then would keep an old number) leaves the whole pass, the items too; and a manager that
    may not write a plan now leaves both. A read that failed is never taken for profiles that are short. The manager's
    own profile is not named: only a card changes it (profile_long_after)."""
    if PROFILE_LONG_TRIED["start"]:
        return
    PROFILE_LONG_TRIED["start"] = True
    due = [k for k in (PROFILE_LONG_SEEDED, STANDING_LONG_SEEDED) if not kv_get(k)]
    if not due or team_manager_refusal():
        return
    mgr, names, long, crowded, long_rev = manager_name(), sorted(agents()), [], [], None
    if PROFILE_LONG_SEEDED in due:
        rev, others = kit_revision(fresh=True), [n for n in names if n != mgr]
        paths = [f"profiles/{n}.md" for n in others]
        read = kit_batch(kit_dir(), rev, paths) if rev else {}     # one git read: a missing file, a file, or no answer
        if not rev or any(path not in read for path in paths):
            due.remove(PROFILE_LONG_SEEDED)
        else:
            long_rev = rev
            for n in others:
                data = read[f"profiles/{n}.md"][1]
                if data is None:
                    continue
                free = profile_free_text(parse_profile(data.decode("utf-8", "replace")))
                if free > PROFILE_LONG_MARK:
                    long.append((n, free))
    if STANDING_LONG_SEEDED in due:
        crowded = [(n, fit) for n, fit in ((n, standing_fit(n)) for n in names) if fit > STANDING_MARK]
    said = []
    if long:
        said.append("These profiles are long, each above 6,000 characters of free text, and one section takes 8,000: "
                    + "; ".join(f"{shown_role(n)} (profiles/{n}.md) {free:,}" for n, free in long)
                    + f". Put each one in order, one plan for each profile. {PROFILE_LONG_RULE}")
    if crowded:
        mine = read_row("SELECT count(*) n FROM standing WHERE agent=? AND ended IS NULL", (mgr,))["n"]
        said.append("The standing items that steer these agents take more than 6,000 characters at each start: "
                    + "; ".join(f"{'you' if n == mgr else shown_role(n)} {fit:,}" for n, fit in crowded)
                    + f". You keep {mine} active item{'s' if mine != 1 else ''} yourself. Put yours in order: end one "
                    "that is done; pass one that is for one agent to that agent; write the rule of one duty into that "
                    "duty's words, and end the item with that place in why. Tell each lead that keeps items for others "
                    "to do the same. Ask the owner nothing about it: a wish of the owner's that still stands moves "
                    "whole into the place that its work reads, and its item ends with that place in why.")
    if not due:
        return
    with transaction():
        if long_rev and kit_revision(fresh=True) != long_rev:
            return              # a profile changed after the read: nothing is written, and the next start reads again
        for n, free in long:
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (PROFILE_LONG + n, str(free)))
        for k in due:
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(t0)))
        if said:
            event_rows([(mgr, "say", None, "[hub] " + "\n\n".join(said), None)], t0)
            log_row("hub", f"asked {mgr} to put in order {len(long)} long profiles and the standing items of "
                    f"{len(crowded)} agents: " + ", ".join(n for n, _ in long + crowded))


def masked_profile_refusal(data):
    """SPEC-V34 3.A1.3: a saved profile (its bytes, or None for none) that scrub() masks in part is no base that an AI
    session or a program may replace, as it reads that profile masked: 409 masked_profile_protected, whose answer
    holds no sha256 and none of the profile. The owner's own app writes it as before."""
    if data is None:
        return
    text = data.decode("utf-8", "replace")
    view = {"text": text, "sections": parse_profile(text)}
    if scrub(view) != view:
        raise Refusal(409, code="masked_profile_protected")


def profile_guard(agent):
    """masked_profile_refusal of the agent's profile at the hub's revision of now, for a tool's write before its claim
    (Handler.ui_profile_save). A profile that git does not give now is left to save_profile, which says so."""
    rev = kit_revision(fresh=True)
    try:
        data = kit_file(rev, f"profiles/{agent}.md") if rev else None
    except KitUnread:
        return
    masked_profile_refusal(data)


def save_profile(agent, base, sections):
    """The owner's profile, committed through the hub."""
    rev = kit_revision(fresh=True)
    if not rev:
        raise Refusal(503, code="revision_unreadable")
    path = f"profiles/{agent}.md"
    try:                                    # null is the base of an agent with no profile, never of a failed read
        old = kit_file(rev, path)
    except KitUnread:
        raise Refusal(503, code="profile_unread", names={"agent": shown_role(agent)}) from None
    if getattr(CALL, "hand", None) == "tool":
        masked_profile_refusal(old)         # before the base check, whose 409 would give the masked profile's sha256
    current = hashlib.sha256(old).hexdigest() if old is not None else None
    profile_orders_ended(agent)     # F15: also a retry of a save whose commit landed, and whose next steps a stop cut
    if base != current:
        raise Conflict("the profile changed meanwhile; reload it", sha256=current)
    new = render_profile(agent, sections).encode()
    if new == old:
        return {"agent": agent, "sha256": current, "commit": rev, "revision": rev, "unchanged": True, "updates_requested": []}
    commit = commit_kit_file(path, new, f"Owner changed the {agent} profile")
    hold_changes_keep()                         # B-1543: a profile can list a login, which is a hold of its own
    kv_set(PROFILE_CHANGED + agent, now())      # the head of the agent's notes compares it (notes_start_text)
    profile_orders_ended(agent)                 # F15: no order puts back a line that one took out before this save
    mgr = manager_name()
    whose, then = (("your profile", ": it replaces the profile in your start prompt.") if agent == mgr else
                   (f"the profile of {agent}", f", before you give {agent} new work."))
    long = profile_long_after(agent, sections, ask=True)       # after the commit: the profile as it stands now
    emit(mgr, "say", f"[hub] The owner changed {whose} ({path}, commit {commit[:12]}). Read {path} again now{then}"
         + (f" {long}" if long else ""))
    # Every machine, the manager's too: same_code counts a profile, so a machine left out stands "behind".
    updates = [name for name in agents() if request_update(name, commit) == "requested"]
    log("owner", f"changed {path} in {commit[:12]}")
    return {"agent": agent, "sha256": hashlib.sha256(new).hexdigest(), "commit": commit, "revision": commit,
            "unchanged": False, "updates_requested": updates}


# ---------------------------------------------------------------- Google Drive and Gmail (owner feature google)

GOOGLE_FILE = os.path.expanduser("~/.fleet/google.json")
# The key that seals the Google file at rest (UI-API.md 1.202): 32 random bytes. On a Linux hub whose central vault
# serves hub_key (the owner's choice of 16 November 2026: "Vault (recommended)"), the central vault keeps it, as its
# own OS user with no network; else, and on a Mac, a file of the hub's user outside ~/.fleet, which the hub makes once
# and which leaves once the vault has the key. Either way a copy of the hub's data folder does not open the file.
# CFG["google_key"] is a key file of its own (a test's, a tool's own hub: leftovers.hub_files).
GOOGLE_KEY_FILE = os.path.expanduser("~/.config/founderizer/google-file.key")
GOOGLE_SEALED = "chacha20-poly1305"     # the cipher of a sealed Google file (atrest.py, RFC 8439)
GOOGLE_HOLDERS = ("file", "vault")      # where a sealed file's key lives: the key file, or the central vault
GOOGLE_KEY_ID = re.compile(r"[0-9a-f]{16}")
# In this process only: the last sealed file that the hub read or wrote, with what it holds (the cipher then runs once
# for each new file, not at each read), and the key that it was sealed with; the central vault's key of the file once
# it gave it (google_vault_fetch), the status read that the central vault's thread last asked for it with, the
# last reason why that thread could not seal the file or remove the key file, and the status read of such a removal
# that failed. Each value is replaced whole, so that no reader takes the bytes of one file with the contents of another.
GOOGLE_OPENED = {"last": None, "key": None, "vault": None, "asked_for": None, "said": None, "dropped_for": None,
                 # each key that the vault gave before the one that it gave last, by its id, so that a file still sealed
                 # with one of them moves at a later pass (google_vault_fetch): the one map that changes in place, each
                 # of its values a whole key, never on a disk or in a log; and the status read for which the files were
                 # last found moved
                 "before": {}, "done_for": None}
GOOGLE_LEVELS = {"drive": ("read", "write", "write_shared"), "gmail": ("read", "write", "send")}
GOOGLE_NAMES = {"drive": "Drive", "gmail": "Gmail"}
GOOGLE_SCOPES = {"drive": "drive", "gmail": "gmail.modify"}        # the short name of the scope of each service
GOOGLE_TOOLS = {"drive_search": ("drive", "read"), "drive_read": ("drive", "read"), "drive_write": ("drive", "write"),
                "drive_sheet": ("drive", "write"), "drive_move": ("drive", "write"), "gmail_search": ("gmail", "read"),
                "gmail_read": ("gmail", "read"), "gmail_draft": ("gmail", "write"), "gmail_label": ("gmail", "write"),
                "gmail_send": ("gmail", "send")}
# Wave 5B: strictly thread-scoped Gmail tools offered ONLY to Shell-off tasks woken by a gmail_label read check.
FRONT_DESK_GMAIL_TOOLS = {"gmail_read_thread": ("gmail", "read"), "gmail_reply_in_thread": ("gmail", "send")}
TASK_GMAIL_THREADS = "task_gmail_threads:"   # kv keyed by integer task_id: {thread_id: [message_ids]}, oldest first
# The entry of that record that names the threads whose list was in this order from its first mail: {thread_id: 1}. A
# list without it can be from an older hub, which kept the mails of one check with the newest first. No list,
# so that such a hub drops it when it writes, and no thread id (GOOGLE_ID), so that no reader takes it for a thread.
TASK_GMAIL_IN_ORDER = "in order"
# kv keyed by integer task_id: {thread_id: {"shown": [message_ids that gmail_read_thread showed], "next": the place in
# the thread's ids where its next page starts}}
TASK_GMAIL_SHOWN = "task_gmail_shown:"
GMAIL_THREAD_PAGE = 20          # mails in one answer of gmail_read_thread
# The reads of the Google levels (GOOGLE_TOOLS). gmail_read_thread is no level's tool (FRONT_DESK_GMAIL_TOOLS): the
# read-only lists of tools_for and RAW_READ_TOOLS name it themselves, and answer_tool_names never offers it.
GOOGLE_READS = ("drive_search", "drive_read", "gmail_search", "gmail_read")
GOOGLE_ACCOUNT = re.compile(r"[!-?A-~]+@[!-?A-~]+")                 # one @, no space or control character
GOOGLE_REDIRECT = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})/")
GOOGLE_CLIENT_ID = re.compile(r"[!-~]+\.apps\.googleusercontent\.com")
GOOGLE_ID = re.compile(r"[A-Za-z0-9_-]{1,200}")
GOOGLE_PAGE = re.compile(r"[!-~]{1,2000}")
GOOGLE_EMAIL = re.compile(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+")
GOOGLE_PENDING = 900            # seconds that a Connect waits for its finish
GOOGLE_REFRESH = 300            # seconds: an access token with less time left is refreshed first
GOOGLE_TEXT_MAX = 50000         # characters of a text in a read's result
GOOGLE_CALL_KEEP = 4000         # characters of a done call's answer in the calls record (CALLS_KEPT_WHOLE)
GOOGLE_LINK_LIFE = 600          # seconds of a one-time download or upload link
GOOGLE_UPLOAD_MAX = 50 * 1024 * 1024
GMAIL_SYSTEM = ("INBOX", "UNREAD", "STARRED", "IMPORTANT")
GMAIL_REFUSED = ("SPAM", "TRASH", "SENT", "DRAFT", "CHAT")
DRIVE_FOLDER, DRIVE_DOC, DRIVE_SHEET, DRIVE_SLIDES, DRIVE_DRAWING = (
    "application/vnd.google-apps." + k for k in ("folder", "document", "spreadsheet", "presentation", "drawing"))
DRIVE_TYPES = {DRIVE_FOLDER: "folder", DRIVE_DOC: "Google Doc", DRIVE_SHEET: "Google Sheet",
               DRIVE_SLIDES: "Google Slides", DRIVE_DRAWING: "Google Drawing"}
DRIVE_EXPORTS = {DRIVE_DOC: ".md", DRIVE_SHEET: ".xlsx", DRIVE_SLIDES: ".pdf", DRIVE_DRAWING: ".png"}
DRIVE_KINDS = {"doc": "Google Doc", "sheet": "Google Sheet", "folder": "folder", "file": "file"}
DRIVE_TABS_SHOWN = 50                   # tabs of a Sheet that drive_read names; the others are counted
# Drive access to some folders only (the owner's "Yes, as drawn" of 20 November 2026 to
# ~/dev/founderizer-plans/drive-folder-access-design.md, version 2). team.json agents.<a>.drive_folders =
# {"account", "folders": {<folder id>: <level>}}: each folder and everything under it, beside the whole-Drive grant of
# agents.<a>.google.drive, which stays as it was. drive_get is the one door of the tools and links to a file.
DRIVE_ID = re.compile(r"[A-Za-z0-9_-]{10,200}")       # a folder id as Google gives it: never an alias such as root
DRIVE_FOLDERS_MOST = 500                # folders of one agent
DRIVE_GROUP = 40                        # folders in one "in parents" query: Google publishes no limit for q
DRIVE_PAGE_LIFE = 3600                  # seconds that the hub keeps the next page of a search inside some folders
DRIVE_PAGES = {}                        # the hub's own page tokens of those searches: token -> what the next page needs
DRIVE_NAMES = {}                        # (account, folder id) -> {"name", "shared", "at"}: for the owner's page only
DRIVE_NAME_LIFE = 600                   # seconds that DRIVE_NAMES keeps a name before it is read again
DRIVE_NAMES_BUSY = threading.Event()    # set while a thread reads the names of DRIVE_NAMES
DRIVE_FOLDER_LINK = "https://drive.google.com/drive/folders/{}"
DRIVE_FOLDER_WORD = "Google Drive folder"       # a folder grant in the owner's chat: this word, then its link, never its name
DRIVE_FOLDER_IN = re.compile(r"(?:/folders/|/drives/|[?&]id=)([A-Za-z0-9_-]{10,200})")
DRIVE_NOT_HELD = "No file with this id is in the Drive folders that you may use. Ask your requester."
DRIVE_ONLY_READ = "In this folder you may only read. Ask your requester."
DRIVE_NO_ROOT = ("You may use only some folders of the Drive of {email}: give folder_id, one of these folders or a "
                 "folder inside one: {links}.")
DRIVE_IMPORT = re.compile(r"importrange\s*\(", re.I)
DRIVE_IMPORTS = ("A formula with IMPORTRANGE reads another sheet, and you may use only some folders of this Drive: "
                 "write the values themselves.")
GOOGLE_PROBLEM = "Google refused the saved access. Connect again."
GOOGLE_TESTING = ("Google refused the saved access. If your Google Cloud client is in Testing, publish it, because "
                  "Google ends its sign-ins after 7 days. Then connect again.")
GOOGLE_TESTING_AGE = 7 * 86400 - 3600   # Google's refresh tokens for a client in Testing last 7 days
GOOGLE_STALE = refusal_words.words("connect_stale")
# A sealed Google file that its key no longer opens: a Connect sets it aside (google_set_aside) and starts a new one.
GOOGLE_LOST = refusal_words.words("google_file_lost")
GOOGLE_LOST_READ = "The hub's Google file no longer opens with its key. Connect each Google account again."
GOOGLE_NO_CLIENT = "The hub cannot read its Google file now: the owner must put it right. Ask your requester."
GOOGLE_NO_CONNECT = refusal_words.words("google_no_client")
GOOGLE_GONE_VIEW = "The hub no longer has the Google client that connected this account. Connect it again."
GOOGLE_NO_SECRET = refusal_words.words("google_no_secret")
GOOGLE_NO_SITE = "Not done: Founderizer's Google app cannot be read from founderizer.com now. Try again later."
GOOGLE_REVOKED = refusal_words.words("google_revoked_during")
GOOGLE_CLIENT_GONE = ("The hub no longer has the Google client that connected {email}: the owner must connect {email} "
                      "again. Ask your requester.")
GOOGLE_SHARED = ("This file or folder is shared with other people. A write to it reaches them, so it needs Drive "
                 "write_shared. Ask your requester.")
GOOGLE_UNKNOWN = ("The outcome of this write is not known: it can have reached Google. Check with drive_search or "
                  "gmail_search. A new write needs a new request_id.")
GMAIL_UNKNOWN = ("The outcome of this email is not known: it can have gone out. It is never sent again. Check the Sent "
                 "folder with gmail_search (in:sent) and record what you found with resolve_outcome. A new email needs "
                 "a new request_id.")
GOOGLE_LINK_ENDED = "This upload link has ended. A new upload needs a new request_id."
GOOGLE_SECRET_FILE = "This file holds a registered secret. It was not uploaded."
# Only in the hub's memory: each account's access token (with the SHA-256 of the refresh token that it came from), the
# problem of each account whose refresh Google refused (with the SHA-256 of the refused refresh token: problem_for), the pending Connect, the one-time links, the secret of
# Founderizer's Google app that founderizer.com gave or Google took (secrets: {client_id: secret}), when the hub last
# read the site for it and what the site gave then (read_at: {client_id: time.monotonic()}, site: {client_id: secret}),
# and how many revokes of each account (a Disconnect's, or a new try of one that Google did not confirm:
# google_revoke_again) started and ended (revokes and revoked: {email: count}), which a finish and a refresh of the same
# account compare. A restart ends them all.
GOOGLE = {"tokens": {}, "problems": {}, "problem_for": {}, "pending": None, "links": {}, "taken": set(), "secrets": {},
          "read_at": {}, "site": {}, "revokes": {}, "revoked": {}}
# Seconds: after Google refused Founderizer's secret, the hub reads founderizer.com again at most once a minute, so a
# site that gives a refused secret costs one small read a minute and not one at each tool call of each agent.
GOOGLE_READ_AGAIN = 60
# Seconds between two tries of the revokes that Google did not confirm at a Disconnect (google_revoke_again).
GOOGLE_REVOKE_AGAIN = 600
GOOGLE_LOCK = threading.Lock()
GOOGLE_READING = threading.Lock()   # one read of founderizer.com at a time: a call that comes meanwhile waits for it


def google_account(value):
    """True for an account's email as team.json keeps it: lower case, at most 254 characters, one @, no space."""
    return isinstance(value, str) and len(value) <= 254 and value == value.lower() and bool(GOOGLE_ACCOUNT.fullmatch(value))


def google_saved():
    """(the saved Google file, problem or None): {} before the first Connect. It must be a regular file of the hub user
    with mode 600. The hub reads it at each use, so a change needs no restart. Since 1.202 the file is sealed, and
    google_read opens it with its key; a plain file of a hub from before is read as it is until it is sealed."""
    return google_read()[:2]


def owner_file_bytes(path):
    """(bytes, fault) of a file that only the hub's user writes (the Google file, a Teams part's sealed file), read with
    no wait: (its bytes, None); (None, None) when there is no such name; (None, "mode") for a name that is no regular
    file of the hub's user with no bit for its group or for others, a symbolic link too, which is never followed; and
    (None, the OSError) for an open or a read that failed; an open that fails at a name that its lstat shows as no
    such file (a socket, another user's file) is "mode" too. The name is opened with O_NOFOLLOW and O_NONBLOCK and then
    checked by its own descriptor (fstat), never by a stat of the name before an open of it: a party that can write
    the folder and puts a FIFO at the name between the two would else stop the thread, under LOCK the whole hub, until
    a writer comes. The descriptor is closed on each path."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, None
    except OSError as e:
        if e.errno == errno.ELOOP:      # a symbolic link at the name, which is never followed
            return None, "mode"
        try:            # another error of the open (a socket: ENXIO or EOPNOTSUPP; another user's file: EACCES)
            st = os.lstat(path)
        except OSError:
            return None, e
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return None, "mode"
        return None, e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return None, "mode"
        with os.fdopen(fd, "rb") as f:
            fd = None           # the file object closes it now
            return f.read(), None
    except OSError as e:
        return None, e
    finally:
        if fd is not None:
            os.close(fd)


def google_read():
    """(the saved Google file, problem or None, form): form is "sealed", "plain" (the form of a hub from before 1.202,
    which google_seal_plain seals at the hub's start), or None for no file or a file that is neither."""
    path = CFG.get("google_file") or GOOGLE_FILE
    raw, fault = owner_file_bytes(path)
    if raw is None and fault is None:
        return {}, None, None
    if fault == "mode":
        return {}, refusal_words.words("google_file_mode"), None
    try:
        data = json.loads(raw) if raw is not None else None     # a read that failed: data None, as before
    except ValueError:
        data = None
    if isinstance(data, dict) and "sealed" in data:
        data, problem = google_opened(raw, data)
        if problem == refusal_words.words("google_file_lost"):
            # A write under LOCK can seal the file again with another key between this read of its bytes and the
            # read of its key (a move to the vault, a new key of the vault): such a file is read once more.
            again, _fault = owner_file_bytes(path)
            try:
                envelope = json.loads(again) if again is not None and again != raw else None
            except ValueError:
                envelope = None
            if isinstance(envelope, dict) and "sealed" in envelope:
                data, problem = google_opened(again, envelope)
        return (data, None, "sealed") if problem is None else ({}, problem, "sealed")
    if not isinstance(data, dict) or not isinstance(data.get("accounts", {}), dict):
        return {}, refusal_words.words("google_file_unreadable"), None
    return data, None, "plain"


def google_aad(holder, kid):
    """The associated bytes of a sealed Google file: what the file is, the form's version, and its key's holder and
    id. The tag covers them, so a sealed text of another file, or a changed header, does not open."""
    return sealed_aad("google.json", holder, kid)


def sealed_aad(name, holder, kid):
    """The associated bytes of one of the hub's sealed files: `name`, what the file is ("google.json", or the name of
    a Teams part's file, "links.key"), the form's version, and its key's holder and id. The tag covers them, so a
    sealed text of another file, or a changed header, does not open."""
    return f"founderizer {name}\x001\x00{holder}\x00{kid}".encode()


def sealed_plain(envelope, name, *, ask_vault=False):
    """(the plain bytes of a sealed file of the hub, problem): `envelope` is the file's JSON and `name` what the file is
    (sealed_aad). The file's own key opens it (google_key_of: the key of the Google file, in its key file or in the
    central vault). A file that its key does not open, also when the key is gone, is lost (google_file_lost); a key
    that cannot be read now is google_file_key; a header of another form is google_file_unreadable."""
    holder, kid, blob = envelope.get("key"), envelope.get("key_id"), envelope.get("data")
    if envelope.get("sealed") != GOOGLE_SEALED or envelope.get("v") != 1 or holder not in GOOGLE_HOLDERS or \
            not (isinstance(kid, str) and GOOGLE_KEY_ID.fullmatch(kid)) or not isinstance(blob, str):
        return None, refusal_words.words("google_file_unreadable")
    try:
        sealed = base64.b64decode(blob, validate=True)
    except ValueError:
        return None, refusal_words.words("google_file_unreadable")
    key, problem = google_key_of(holder, kid, ask_vault=ask_vault)
    if problem:
        return None, problem
    try:
        return atrest.decrypt(key, sealed, sealed_aad(name, holder, kid)), None
    except atrest.Unopened:
        return None, refusal_words.words("google_file_lost")


def google_opened(raw, envelope):
    """(what a sealed Google file holds, problem): `raw` is the file's bytes and `envelope` their JSON. The file's own
    key opens it (google_key_of). A file that its key does not open, also when the key is gone, is lost
    (google_file_lost); a key that cannot be read now is google_file_key."""
    last = GOOGLE_OPENED["last"]
    if last is not None and last[0] == raw:
        return json.loads(last[1]), None
    plain, problem = sealed_plain(envelope, "google.json")
    if problem:
        return None, problem
    try:
        data = json.loads(plain)
    except ValueError:
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("accounts", {}), dict):
        return None, refusal_words.words("google_file_unreadable")
    GOOGLE_OPENED["last"] = (raw, plain)
    return data, None


def google_holder(path):
    """The holder that a sealed Google file's header names ("vault" or "file"), or None for a plain file or one that
    cannot be read. Its header only: no key is read. Read with no follow of a link and no wait (owner_file_bytes): a
    copy of the backup reads it under LOCK."""
    raw, _fault = owner_file_bytes(path)
    try:
        envelope = json.loads(raw) if raw is not None else None
    except ValueError:
        return None
    holder = envelope.get("key") if isinstance(envelope, dict) and "sealed" in envelope else None
    return holder if holder in GOOGLE_HOLDERS else None


def google_key_path():
    """The key file of the Google file: the hub's own (GOOGLE_KEY_FILE), or a test's (CFG["google_key"])."""
    return CFG.get("google_key") or GOOGLE_KEY_FILE


def google_key_read():
    """The key in the key file, or None when there is no key file. An OSError when the hub cannot read it now, or when
    it is not a regular file of the hub's user with mode 600 that holds one key: the hub then reads it again at the
    next use, and never makes a key in the place of one that it could not read. A folder on the way to it that is a
    link to nothing (to a volume that is not mounted yet), or no folder, is such an OSError too, and not a missing key:
    the key can come back. An empty folder where a volume is not mounted yet cannot be told from a folder without the
    key (UI-API.md 1.202, "Limits"). The file is opened without blocking, so a pipe in its place stops nothing."""
    path = google_key_path()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        folder = os.path.dirname(path)
        while folder != os.path.dirname(folder):
            if os.path.lexists(folder) and not os.path.isdir(folder):
                raise OSError(f"{folder} is a link to nothing, or no folder") from None
            folder = os.path.dirname(folder)
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise OSError("the key file of the Google file must be a regular file of the hub's user with mode 600")
        text = f.read(4 * atrest.KEY_BYTES)
    try:
        key = bytes.fromhex(text.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        key = b""
    if len(key) != atrest.KEY_BYTES:
        raise OSError("the key file of the Google file does not hold one key")
    return key


def google_key_make():
    """A new key, in a new key file that nothing replaces: written to a temporary file and synced, then linked to its
    name only when no key file is there (a link fails over a file), and the folder synced, so that the key is on the
    disk before any file sealed with it is. Another process that made a key meanwhile wins, and its key is the one
    returned. Read back from the disk before it is used."""
    path = google_key_path()
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    key = atrest.new_key()
    tmp = os.path.join(folder, f".google-file.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(key.hex().encode() + b"\n")
            f.flush()
            google_sync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass                            # a key that another process made first: that one is the key
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp)
    google_folder_sync(folder)
    kept = google_key_read()
    if kept is None:
        raise OSError("the key file of the Google file was not kept")
    return kept


def google_sync(fd):
    """A file's bytes on the disk itself. On a Mac fsync leaves them in the drive's cache, with no order between two
    files, so the hub asks for F_FULLFSYNC there, and for fsync where the file system does not take that."""
    full = getattr(fcntl, "F_FULLFSYNC", None)
    if full is not None:
        try:
            fcntl.fcntl(fd, full)
            return
        except OSError:
            pass
    os.fsync(fd)


def google_folder_sync(folder):
    """The folder's entries on the disk: a rename or a link in it outlives a power cut."""
    fd = os.open(folder, os.O_RDONLY)
    try:
        google_sync(fd)
    finally:
        os.close(fd)


class GoogleKeyError(OSError):
    """A write of the Google file that found no key that it could use: its key file cannot be read, or none could be
    made. The file stays as it was (google_store)."""


def google_key_ready():
    """None when the hub can seal the Google file now: its key file holds a key, or there was none and the hub made one
    here, as the next write would. Else the problem google_file_key. Asked before a step that goes to Google (a Connect,
    the finish's exchange, a Disconnect's revoke), so that a key that the hub cannot use stops the step before anything
    leaves the hub, also while the hub opens its file with the key that it holds in memory."""
    if GOOGLE_OPENED["vault"] is not None:      # the next write seals with the central vault's key
        return None
    try:
        if google_key_read() is None:
            google_key_make()
    except OSError:
        return refusal_words.words("google_file_key")
    return None


def google_key_of(holder, kid, *, ask_vault=False):
    """(the key with the id `kid`, problem): the key that the hub last used, else the key file's. A key file that is
    gone or holds another key leaves the file lost (google_file_lost); one that cannot be read now is
    google_file_key."""
    held = GOOGLE_OPENED["key"]
    if held is not None and held[:2] == (holder, kid):
        return held[2], None
    if holder == "vault":
        # Only the key that the central vault gave this process: the vault is never asked under a lock
        # (central_call), so a hub that has not had its answer yet (its start, a vault that is down) waits for the
        # central vault's thread (google_vault_turn), unless an unlocked R03 reader (`ask_vault=True`) can ask now.
        if ask_vault and GOOGLE_OPENED["vault"] is None and not LOCK._is_owned():
            google_vault_ask()
        vault, before = GOOGLE_OPENED["vault"], GOOGLE_OPENED["before"].get(kid)
        if vault is None:
            return None, refusal_words.words("google_file_key")
        if before is not None:
            return before, None         # a file that a key of before of the vault sealed, until it moved
        if atrest.key_id(vault) != kid:
            return None, refusal_words.words("google_file_lost")
        GOOGLE_OPENED["key"] = ("vault", kid, vault)
        return vault, None
    try:
        key = google_key_read()
    except OSError:
        return None, refusal_words.words("google_file_key")
    if key is None or atrest.key_id(key) != kid:
        return None, refusal_words.words("google_file_lost")
    GOOGLE_OPENED["key"] = ("file", kid, key)
    return key, None


def google_file_refusal(bad):
    """The 409 of a Google file that the hub cannot use (google_saved's problem), with its code (refusal_words)."""
    if bad == refusal_words.words("google_file_unreadable"):
        return Refusal(409, code="google_file_unreadable")
    if bad == refusal_words.words("google_file_key"):
        return Refusal(409, code="google_file_key")
    if bad == refusal_words.words("google_file_lost"):
        return Refusal(409, code="google_file_lost")
    return Refusal(409, code="google_file_mode")


def google_entry(saved, email):
    """The saved entry of one connected account, or None."""
    entry = (saved.get("accounts") or {}).get(email)
    return entry if isinstance(entry, dict) and entry.get("refresh_token") else None


def google_release_client(saved=None):
    """Founderizer's Desktop client of a new Connect (google_founderizer_client), whose ID the release brings
    (google.CLIENT), or None for a release without it."""
    client = getattr(google, "CLIENT", None)
    return google_founderizer_client(client.get("client_id") if isinstance(client, dict) else None, saved)


def google_founderizer_client(cid, saved=None):
    """One of Founderizer's own Desktop clients by its ID: {client_id, client_secret}, or None for any other ID. They
    are the release's (google.CLIENT) and those of earlier releases (google.EARLIER), which serve only the accounts
    that they connected. The secret is in no public repository: it is the one that this hub holds in memory
    (GOOGLE["secrets"]: its first read of founderizer.com, or a secret that Google took since), else the one that its
    Google file keeps (`clients`, written at the first Connect), else None, and google_secret_of then reads it. Memory
    is never older than the file, so a file that could not be written does not bring an old secret back."""
    release = getattr(google, "CLIENT", None)
    release = release if isinstance(release, dict) else {}
    if not (isinstance(cid, str) and len(cid) <= 200 and GOOGLE_CLIENT_ID.fullmatch(cid)) or \
            cid != release.get("client_id") and cid not in google.EARLIER:
        return None
    secret = release.get("client_secret") if cid == release.get("client_id") else None
    kept = (saved or {}).get("clients") or {}
    if not (isinstance(secret, str) and secret):
        with GOOGLE_LOCK:
            secret = GOOGLE["secrets"].get(cid)
    if not secret:
        secret = kept.get(cid) if isinstance(kept, dict) and isinstance(kept.get(cid), str) else None
    return {"client_id": cid, "client_secret": secret or None}


def google_keep_secret(cid, secret):
    """Keep a secret of Founderizer's app from founderizer.com: in memory, and in the Google file (`clients`) when the
    file is not empty, so that a restart does not read the site again. A secret in the file gets its fingerprint, as
    at a Connect, so that every text check masks it. (A new hub's first finish writes the file.) A file that cannot be
    written now keeps what it had, and the call goes on."""
    with GOOGLE_LOCK:
        GOOGLE["secrets"][cid] = secret
    with LOCK:
        saved, bad = google_saved()
        kept = saved.get("clients") if isinstance(saved.get("clients"), dict) else {}
        if saved and not bad and kept.get(cid) != secret:
            try:
                google_store(dict(saved, clients=dict(kept, **{cid: secret})))
            except OSError as e:
                log("hub", f"could not keep the secret of Founderizer's Google app in the Google file "
                           f"({e.strerror or type(e).__name__})")
                return
            google_fingerprints("", None, secret)


def google_secret_of(client):
    """The client with its secret: Founderizer's from founderizer.com when the hub has none yet (google.client_secret,
    which takes only the secret of that client ID). One read at a time: a call that comes meanwhile waits and
    takes its answer. A GoogleError when the site cannot give it, also for a minute after a read that gave none, so
    that a site that is down costs one read a minute and not one at each call."""
    if client["client_secret"]:
        return client
    cid = client["client_id"]
    with GOOGLE_READING:
        with GOOGLE_LOCK:
            secret = GOOGLE["secrets"].get(cid)
            recent = time.monotonic() - GOOGLE["read_at"].get(cid, float("-inf")) < GOOGLE_READ_AGAIN
        if secret:                          # the read that this call waited for gave it
            return dict(client, client_secret=secret)
        if recent:
            raise google.GoogleError("founderizer.com gave no secret less than a minute ago")
        try:
            secret = google.client_secret(cid)
        finally:
            with GOOGLE_LOCK:               # the minute runs from the end of the read, however long it took
                GOOGLE["read_at"][cid] = time.monotonic()
        with GOOGLE_LOCK:
            GOOGLE["secrets"][cid] = GOOGLE["site"][cid] = secret
    google_keep_secret(cid, secret)
    log("hub", "read the secret of Founderizer's Google app from founderizer.com")
    return dict(client, client_secret=secret)


def google_secret_again(client):
    """After Google refused Founderizer's secret as invalid_client: the client with another secret to try once, else
    None, and Google's refusal stands. First the secret that the hub holds now, when it is another one (a call took a
    new one meanwhile); else the one that founderizer.com gives (Founderizer changed it): read at most once a minute,
    one read at a time, the minute counted from the read's end. Within that minute the site's last answer, so a call
    that comes during a read waits for it and tries its answer, also when the call that read it could not try it; an
    answer that Google refused too is not tried again until the next read. Nothing is kept here: the caller keeps a
    secret once Google took it (google_took), so a wrong one from the site replaces nothing, and nothing is kept as
    refused."""
    cid = client["client_id"]

    def other(secret):
        return dict(client, client_secret=secret) if secret and secret != client["client_secret"] else None

    def held():
        return (google_founderizer_client(cid, google_saved()[0]) or {}).get("client_secret")
    found = other(held())
    if found:
        return found
    failed = secret = None
    with GOOGLE_READING:
        with GOOGLE_LOCK:
            recent = time.monotonic() - GOOGLE["read_at"].get(cid, float("-inf")) < GOOGLE_READ_AGAIN
            last = GOOGLE["site"].get(cid)
        if recent:
            return other(last) or other(held())
        with GOOGLE_LOCK:
            GOOGLE["site"].pop(cid, None)
        try:
            secret = google.client_secret(cid)
        except google.GoogleError as e:
            secret, failed = None, e
        finally:
            with GOOGLE_LOCK:               # the minute runs from the end of the read, however long it took
                GOOGLE["read_at"][cid] = time.monotonic()
                if secret:
                    GOOGLE["site"][cid] = secret
    if failed is not None:                  # logged here: log takes LOCK, which no read of the site may wait for
        log("hub", f"Google refused the secret of Founderizer's app, and {failed}")
    elif secret == client["client_secret"]:
        log("hub", "Google refused the secret of Founderizer's app, and founderizer.com gives the same one")
    else:
        return dict(client, client_secret=secret)
    return other(held())                    # a secret that another call took meanwhile, or None


def google_took(client, refused, error=None):
    """What the second try with a secret that google_secret_again gave says of that secret. Google took the client
    (its call worked, or Google refused only the grant, invalid_grant, which it checks after the client: measured on
    15 November 2026, a wrong secret gets 401 invalid_client also with a grant that is no good): keep it, only while
    the hub still holds the refused secret, or none, so a newer one that another call took meanwhile stays. Google
    refused it too (invalid_client): the site's last answer is not offered again within the minute."""
    if error is not None and error.reason == "invalid_client":
        with GOOGLE_LOCK:
            if GOOGLE["site"].get(client["client_id"]) == client["client_secret"]:
                del GOOGLE["site"][client["client_id"]]
        return
    if error is None or error.reason == "invalid_grant":
        held = (google_founderizer_client(client["client_id"], google_saved()[0]) or {}).get("client_secret")
        if held in (None, refused) and held != client["client_secret"]:
            google_keep_secret(client["client_id"], client["client_secret"])
            log("hub", "Google took the new secret of Founderizer's app")


def google_refresh(saved, client, entry):
    """Google's refresh of one account's token: (access, expires). When Google refuses Founderizer's secret
    (invalid_client) and the hub has another one to try (google_secret_again), it tries once more with it, and keeps
    it once Google took the client."""
    try:
        return google.refresh(client["client_id"], client["client_secret"], entry["refresh_token"])[:2]
    except google.GoogleError as e:
        if e.reason != "invalid_client" or client == google_own_client(saved):
            raise
        fresh = google_secret_again(client)
        if not fresh:
            raise
    try:
        got = google.refresh(fresh["client_id"], fresh["client_secret"], entry["refresh_token"])[:2]
    except google.GoogleError as e:
        google_took(fresh, client["client_secret"], e)
        raise
    google_took(fresh, client["client_secret"])
    return got


def google_own_client(saved):
    """The hub's own Desktop client at the top of its Google file, which an owner put there before Founderizer had a
    Google app (the owner's own fleet does), or None. It serves only the accounts that it connected."""
    cid, secret = saved.get("client_id"), saved.get("client_secret")
    return {"client_id": cid, "client_secret": secret} if isinstance(cid, str) and cid and isinstance(secret, str) \
        and secret else None


def google_client_of(saved, entry):
    """The client that made an account's refresh token, which its refresh must use, or None when the hub no longer
    has it. An entry's client_id names it: Founderizer's of this release or of an earlier one, or the own client. An
    entry without one (every entry from before Founderizer's Google app) was made by the own client. Google ties a
    refresh token to its client, so no other client can refresh it."""
    cid, own = entry.get("client_id"), google_own_client(saved)
    if cid is None or own and cid == own["client_id"]:
        return own
    return google_founderizer_client(cid, saved)


def google_connect_client(saved):
    """(client, kind) of a new Connect: Founderizer's client, whose ID the release brings, for every hub and also
    where the file holds an own client (one system for every fleet), else the own client, else (None, None)."""
    release = google_release_client(saved)
    if release:
        return release, "founderizer"
    own = google_own_client(saved)
    return (own, "own") if own else (None, None)


def google_store(data):
    """Write the Google file sealed (since 1.202): its JSON, sealed with the key of the key file (made first when
    there is none: google_key_make), in a temporary file and a rename in its folder (mode 700), with mode 600. Never in
    the plain form: a key that cannot be read or made is an OSError, and the file stays as it was.

    The key is the key file's as it is now, not the one in memory, so a write after the key file was lost seals the
    file with a key that is on the disk. `accounts` is null in the sealed form, so that a hub from before 1.202 reads
    the file as one that it cannot use, and writes nothing over it, rather than as a file with no account."""
    path = CFG.get("google_file") or GOOGLE_FILE
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    plain = json.dumps(data).encode()
    envelope, (holder, kid, key) = sealed_envelope("google.json", plain, "the Google file")
    raw = (json.dumps(dict(envelope, accounts=None)) + "\n").encode()
    # a Teams part's sealed file (decision D10) and the hub's other sealed files (R03) on another key move to this one
    # first, while the key that sealed them still opens them. A file that did not move stops no write of the Google
    # file: each key of before of the vault stays in memory (GOOGLE_OPENED["before"]) and the key file stays
    # (google_key_drop), so a later pass moves it
    moved = sealed_parts_moved((holder, kid)) or sealed_hub_files_moved((holder, kid))
    if moved and GOOGLE_OPENED["said"] != moved:
        GOOGLE_OPENED["said"] = moved
        log("hub", moved)
    sealed_file_put(path, raw, ".google.")
    GOOGLE_OPENED["key"] = (holder, kid, key)
    GOOGLE_OPENED["last"] = (raw, plain)
    if holder == "vault":   # once the new file is on the disk, the key file opens nothing: google_key_drop
        google_key_drop()
    else:
        with contextlib.suppress(OSError):  # the rename is done: a folder not synced loses only its order on a power cut
            google_folder_sync(folder)


def sealed_envelope(name, plain, what):
    """(the JSON of a sealed file of the hub, (holder, key id, key)): `plain` sealed for the file `name` (sealed_aad)
    with the key that seals the hub's files now: the central vault's while the hub holds it, else the key of the key
    file, made when there is none (google_key_make). A GoogleKeyError, with `what` (the file's words) in it, when no key
    can be used: the caller then writes nothing, and its file stays as it was."""
    holder, key = "vault", GOOGLE_OPENED["vault"]
    if key is None:
        holder = "file"
        try:
            key = google_key_read()
            if key is None:
                key = google_key_make()
            # The key's folder on the disk before the file that needs it: a run that stopped after a key file's link
            # and before its sync left a key that this write would otherwise seal with while its link is only in
            # memory.
            google_folder_sync(os.path.dirname(google_key_path()))
        except OSError as e:
            raise GoogleKeyError(f"the key of {what} cannot be used ({e.strerror or e})") from None
    kid = atrest.key_id(key)
    sealed = atrest.encrypt(key, plain, sealed_aad(name, holder, kid))
    return ({"sealed": GOOGLE_SEALED, "v": 1, "key": holder, "key_id": kid,
             "data": base64.b64encode(sealed).decode("ascii")}, (holder, kid, key))


def open_plain_for_wipe(path, even_sealed=False):
    """An O_RDWR descriptor to `path` when it is a regular file of this user that holds plain bytes (or any bytes when
    even_sealed is True, for a delete), so its blocks are overwritten with zeros after os.replace or os.remove."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size <= 0:
            os.close(fd)
            return None
        if not even_sealed:
            head = os.pread(fd, min(st.st_size, 4096), 0) if hasattr(os, "pread") else b""
            if b'"sealed"' in head and b'"chacha20-poly1305"' in head:
                os.close(fd)
                return None
        return fd
    except OSError:
        with contextlib.suppress(OSError):
            os.close(fd)
        return None


def wipe_fd(fd, keep_path=None):
    """Overwrite an unlinked descriptor's bytes with zeros and sync before closing it."""
    if fd is None:
        return
    try:
        st = os.fstat(fd)
        if st.st_nlink != 0:
            return
        if keep_path is not None:
            with contextlib.suppress(OSError):
                cur = os.lstat(keep_path)
                if (cur.st_dev, cur.st_ino) == (st.st_dev, st.st_ino):
                    return
        left = st.st_size
        if left > 0:
            os.lseek(fd, 0, os.SEEK_SET)
            zeros = b"\x00" * min(left, 65536)
            while left > 0:
                wrote = os.write(fd, zeros if left >= len(zeros) else zeros[:left])
                if wrote <= 0:
                    break
                left -= wrote
            google_sync(fd)
            os.ftruncate(fd, 0)
            google_sync(fd)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def remove_secret_file(path):
    """Remove a credential file at `path` and zero its blocks before releasing its inode. True when a file went."""
    old_fd = open_plain_for_wipe(path, even_sealed=True)
    try:
        os.remove(path)
    except FileNotFoundError:
        wipe_fd(old_fd, keep_path=path)
        return False
    except BaseException:
        if old_fd is not None:
            with contextlib.suppress(OSError):
                os.close(old_fd)
        raise
    wipe_fd(old_fd)
    return True


def sealed_file_put(path, raw, prefix):
    """The bytes `raw` as the file `path`, whole or not at all: a temporary file (`prefix`, mode 600) beside it, synced,
    then renamed over it, and any plain inode that stood at `path` zeroed before its descriptor closes."""
    import tempfile
    old_fd = open_plain_for_wipe(path)
    replaced = False
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=prefix, suffix=".tmp")      # mode 600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            google_sync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        replaced = True
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
    finally:
        if replaced:
            wipe_fd(old_fd, keep_path=path)
        elif old_fd is not None:
            with contextlib.suppress(OSError):
                os.close(old_fd)


