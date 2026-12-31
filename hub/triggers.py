# hub/triggers.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds prompt-task
# triggers; agent setup; runtime switch; timers.

import datetime, functools, hashlib, json, lifecycle, math, re, sqlite3, subprocess, threading, time, uuid, wakeups


# ---------------------------------------------------------------- prompt-task triggers (owner API 1.7)

TRIGGER_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
TRIGGER_KEYS = {"once": {"kind", "at", "timezone"}, "every": {"kind", "minutes"},
                "daily": {"kind", "time", "days", "timezone"}, "monthly": {"kind", "day", "time", "timezone"}}
TRIGGER_FIELDS = ("agent", "schedule", "task", "check")
TRIGGER_ACTIONS = {"pause": ("active",), "resume": ("paused",), "delete": ("active", "paused", "done"),
                   "run_now": ("active",), "check_now": ("active",)}
EVERY_MAX = 10 ** 7             # minutes: an interval is the author's own; this only keeps the number a number


@functools.lru_cache(maxsize=1)
def time_zones():
    import zoneinfo
    return frozenset(zoneinfo.available_timezones())


def whole(value, low, high, what):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{what} must be a whole number from {low} to {high}.")
    return value


def trigger_schedule(value):
    """The owner's schedule, checked and in the one form that the hub stores and returns."""
    import datetime
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str) or value["kind"] not in TRIGGER_KEYS:
        raise ValueError("schedule.kind must be once, every, daily or monthly")
    kind = value["kind"]
    extra = sorted(set(value) - TRIGGER_KEYS[kind])
    if extra:
        raise ValueError(f"a {kind} schedule has no {extra[0]}")
    if kind == "every":
        return {"kind": kind, "minutes": whole(value.get("minutes"), 1, EVERY_MAX, "minutes")}
    zone = value.get("timezone")
    if not isinstance(zone, str) or zone not in time_zones():
        raise ValueError("timezone must be an IANA time zone name, for example Europe/Madrid")
    if kind == "once":
        at = value.get("at")
        try:
            if not isinstance(at, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", at):
                raise ValueError()
            datetime.datetime.fromisoformat(at)
        except ValueError:
            raise ValueError("at must be a local date and time, YYYY-MM-DDTHH:MM") from None
        return {"kind": kind, "at": at, "timezone": zone}
    hhmm = value.get("time")
    if not isinstance(hhmm, str) or not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", hhmm):
        raise ValueError("time must be HH:MM, from 00:00 to 23:59")
    if kind == "monthly":
        return {"kind": kind, "day": whole(value.get("day"), 1, 31, "day"), "time": hhmm, "timezone": zone}
    days = value.get("days")
    if days is not None:
        if not isinstance(days, list) or not days or not all(isinstance(d, str) and d in TRIGGER_DAYS for d in days) \
                or len(set(days)) != len(days):
            raise ValueError("days must be different names from mon, tue, wed, thu, fri, sat and sun, or null")
        days = [d for d in TRIGGER_DAYS if d in days]
    return {"kind": kind, "time": hhmm, "days": days, "timezone": zone}


TRIGGER_TASK_FIELDS = ("title", "details", "done_when", "needs", "goal_id")


def trigger_task_differs(value):
    """What a rule's task lacks, and what it has that no rule takes, for the refusal below."""
    given = value if isinstance(value, dict) else {}
    lacks = [k for k in TRIGGER_TASK_FIELDS if k not in given]
    extra = sorted(clip(str(k), 40) for k in given if k not in TRIGGER_TASK_FIELDS)[:5]
    return "; ".join(([f"this one lacks {', '.join(lacks)}"] if lacks else []) +
                     (["goal_id is null only for a rule with no goal: to keep a goal, send its goal_id again"]
                      if "goal_id" in lacks else []) +
                     ([f"it does not take {', '.join(extra)}"] if extra else []))


def trigger_task(value):
    """The task that each run starts. All five fields are required; the texts are stored like goal texts. A rule with no
    goal says so with goal_id null: a change gives the whole task, and one that left goal_id out would take the rule
    from its goal in silence."""
    if not isinstance(value, dict) or set(value) != set(TRIGGER_TASK_FIELDS):
        raise ValueError(f"task needs exactly title, details, done_when, needs and goal_id: {trigger_task_differs(value)}")
    details = value["details"].replace("\r\n", "\n").strip() if isinstance(value["details"], str) else None
    if details is None or len(details) > 8000:
        raise ValueError("task.details must be text of at most 8000 characters")
    if value["needs"] not in ("none", "browser", "screen"):
        raise ValueError("task.needs must be none, browser or screen")
    goal = value["goal_id"]
    return {"title": goal_text(value["title"], "task.title", 200, True), "details": details,
            "done_when": goal_text(value["done_when"], "task.done_when", 2000), "needs": value["needs"],
            "goal_id": None if goal is None else whole(goal, 1, 10 ** 9, "task.goal_id")}


def trigger_fields(data, create):
    """The trigger fields of a create (all of them, with defaults) or of an edit (only those given)."""
    known = {"request_id", "db"} | set(TRIGGER_FIELDS) | (set() if create else {"base_revision"})
    extra = sorted(set(data) - known)
    if extra:
        raise ValueError(f"unknown field {extra[0]}")
    body = {}
    if create or "check" in data:           # an edit with "check": null removes the condition
        body["check"] = None if data.get("check") is None else trigger_check_spec(data["check"])
    if create or "agent" in data:
        if not isinstance(data.get("agent"), str) or not AGENT_NAME.match(data["agent"]):
            raise ValueError("Enter an agent’s name.")
        body["agent"] = data["agent"]
    if create or "schedule" in data:
        body["schedule"] = trigger_schedule(data.get("schedule"))
    if create or "task" in data:
        body["task"] = trigger_task(data.get("task"))
    return body


def agent_rule_problem(f, old=None):
    """Why an agent's rule cannot be saved, or None: the hub's own checks after the wake-up module's plan (which
    checked authority, route and grant): the task's needs and goal, and the runner's helper for a new check."""
    agent, task = f["agent"], f["task"]
    if agent not in agents():
        return f"there is no agent {agent} in the team"
    if task["needs"] != "none" and task["needs"] not in (agents()[agent].get("can") or []):
        return f"{agent} has no {task['needs']}"
    if task["goal_id"] is not None and not goal_row(task["goal_id"]):
        return f"there is no goal {gref(task['goal_id'])}"
    check = f.get("check")
    if check and not wakeups.is_read(check) and (old is None or check != old["check"] or agent != old["agent"]):
        need = check_feature_of(check)
        if need not in helper_features(agent):
            return f"{agent}'s helper cannot run these checks yet; update Fleet on that server first"
        refused = key_site_refusal(agent, check)
        if refused:
            return refused
        if check.get("code") != "saved":
            pin_check(check)
    return None


def trigger_create_rows(body, by, t0, created_by, source=None, command=None, saved_in=None):
    """Inside the caller's transaction: a new trigger, its first history row, its saved code and an agent's receipt.
    Returns its id. agent_rule_problem reads the team and the goals, and its reads commit, so the caller runs it
    before the transaction starts: trigger_create does, and duty_watch_target does it for a duty's watches. saved_in:
    (task, outside reads) of the session that saved it (plan P4), or None."""
    in_transaction("trigger_create_rows")
    due = trigger_slots(body["schedule"], t0, t0, 1)
    if not due:
        raise Refusal(400, "this time has passed")
    tid = DB.execute("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                     "max_tasks_per_day,anchor,next_due,created,updated,request_id,created_by) "
                     "VALUES(?,'active',1,?,?,?,0,0,?,?,?,?,?,?)",       # plan C12: no late window and no cap
                     (body["agent"], json.dumps(body["schedule"]), json.dumps(body["check"]) if body["check"] else None,
                      json.dumps(body["task"]), t0, due[0], t0, t0, body["request_id"], created_by)).lastrowid
    if source is not None:
        DB.execute("INSERT OR IGNORE INTO trigger_code(sha256,source,bytes,created,by) VALUES(?,?,?,?,?)",
                   (body["check"]["sha256"], source, len(source.encode("utf-8")), t0, by))
    record_trigger(tid, by, "create", wakeups.history_detail("create", {}, dict(body, created_by=created_by)), t0,
                   saved_in)
    keep_command(command, wakeups.receipt("create", tid, 1), t0)
    return tid


def trigger_create(body, by, t0, created_by, source=None, command=None, saved_in=None, more=None):
    """trigger_create_rows on its own, for a caller that has no transaction: the checks whose reads commit, then the
    one transaction. The order of the refusals is the order a caller reads them in. more(trigger id): more rows of
    the same transaction (read_save: the base of a read check)."""
    if not trigger_slots(body["schedule"], t0, t0, 1):
        raise Refusal(400, "this time has passed")
    problem = agent_rule_problem(body)
    if problem:
        raise Refusal(400, problem)
    with transaction():
        tid = trigger_create_rows(body, by, t0, created_by, source, command, saved_in)
        if more:
            more(tid)
    return trigger_row(tid)


def trigger_edit_fields(t, body, created_by):
    """(the trigger's fields now, the fields this edit asks for). created_by stays unless given."""
    old = {"agent": t["agent"], "schedule": json.loads(t["schedule"]), "task": json.loads(t["task"]),
           "check": json.loads(t["check_spec"]) if t["check_spec"] else None,
           "created_by": t["created_by"]}
    new = dict(old, **{k: body[k] for k in TRIGGER_FIELDS if k in body})
    new["created_by"] = t["created_by"] if created_by is ... else created_by
    return old, new


def trigger_edit_rows(trigger_id, base, body, by, t0, created_by=..., source=None, command=None, saved_in=None):
    """Inside the caller's transaction: the runs of the old revision end, and the change, its history row, its saved
    code and an agent's receipt land with it. agent_rule_problem reads the team and the goals, and its reads commit,
    so the caller runs it before the transaction starts: trigger_edit does, and duty_watch_target does it for a
    duty's watches."""
    in_transaction("trigger_edit_rows")
    t = read_row("SELECT * FROM triggers WHERE id=?", (trigger_id,))
    if not t:
        raise Refusal(404, "no such trigger")
    if base != t["revision"]:
        raise Conflict("the trigger changed meanwhile; reload it", revision=t["revision"])
    if t["state"] in ("done", "deleted"):
        raise Refusal(409, f"trigger {trigger_id} is {t['state']}; it cannot change")
    old, new = trigger_edit_fields(t, body, created_by)
    anchor, due, state = t["anchor"], t["next_due"], t["state"]
    if new["schedule"] != old["schedule"]:          # a new schedule counts from now
        later = trigger_slots(new["schedule"], t0, t0, 1)
        if not later:
            raise Refusal(400, "this time has passed")
        anchor, due = t0, (later[0] if state == "active" else None)
    if state == "active" and due is None:           # a one-off whose open check run this edit ends
        state = "done"
    end_open_runs(trigger_id, "The trigger changed.", t0)      # their results are stale
    DB.execute("UPDATE triggers SET agent=?, schedule=?, check_spec=?, task=?, anchor=?, next_due=?, state=?, "
               "created_by=?, revision=revision+1, updated=? WHERE id=?",
               (new["agent"], json.dumps(new["schedule"]), json.dumps(new["check"]) if new["check"] else None,
                json.dumps(new["task"]), anchor, due, state, new["created_by"], t0, trigger_id))
    if source is not None:
        DB.execute("INSERT OR IGNORE INTO trigger_code(sha256,source,bytes,created,by) VALUES(?,?,?,?,?)",
                   (new["check"]["sha256"], source, len(source.encode("utf-8")), t0, by))
    record_trigger(trigger_id, by, "edit", wakeups.history_detail("edit", old, new), t0, saved_in)
    keep_command(command, wakeups.receipt("edit", trigger_id, t["revision"] + 1), t0)


def trigger_edit(trigger_id, base, body, by, t0, created_by=..., source=None, command=None, saved_in=None, more=None):
    """trigger_edit_rows on its own, for a caller that has no transaction: the checks whose reads commit, then the
    one transaction. The order of the refusals is the order a caller reads them in. more(trigger id): more rows of
    the same transaction (read_save: the base of a read check)."""
    t = trigger_row(trigger_id)
    if not t:
        raise Refusal(404, "no such trigger")
    if base != t["revision"]:
        raise Conflict("the trigger changed meanwhile; reload it", revision=t["revision"])
    if t["state"] in ("done", "deleted"):
        raise Refusal(409, f"trigger {trigger_id} is {t['state']}; it cannot change")
    old, new = trigger_edit_fields(t, body, created_by)
    duty = duty_row(t["responsibility"]) if t["responsibility"] else None
    if duty and new["agent"] not in (t["agent"], duty["agent"]) and \
            (is_reviewer(new["agent"]) or is_reviewer(duty["agent"])):
        # gate step 7 (reader C, 5 December 2026): a watch's run opens a case of its duty and gives its task to the
        # watch's agent, which records in the case and closes it, past check_task's refusals of a case task
        marked = new["agent"] if is_reviewer(new["agent"]) else duty["agent"]
        raise Refusal(400, f"{marked} reviews the work of the team, so a watch of {rref(duty['id'])} stays with "
                           f"{duty['agent']}, which holds the duty: its run opens a case of the duty, whose records "
                           f"and notes are the words of the agent that works it")
    problem = agent_rule_problem(new, old)
    if problem:
        raise Refusal(400, problem)
    with transaction():
        trigger_edit_rows(trigger_id, base, body, by, t0, created_by, source, command, saved_in)
        if more:
            more(trigger_id)
    return trigger_row(trigger_id)


def trigger_state_rows(trigger_id, base, action, by, t0, command=None):
    """Inside the caller's transaction: pause, resume or delete of a trigger, its history row and the caller's
    receipt. trigger_action is the same write on its own, and it also carries run_now and check_now, which start
    work instead of changing a setting."""
    in_transaction("trigger_state_rows")
    t = read_row("SELECT * FROM triggers WHERE id=?", (trigger_id,))
    if not t:
        raise Refusal(404, "no such trigger")
    if base != t["revision"]:
        raise Conflict("the trigger changed meanwhile; reload it", revision=t["revision"])
    if t["state"] not in TRIGGER_ACTIONS[action]:
        raise Refusal(409, f"trigger {trigger_id} is {t['state']}; {action} does not apply")
    if action == "resume":          # no backlog: the first due time after now
        later = trigger_slots(json.loads(t["schedule"]), t["anchor"], t0, 1)
        if not later and by == "owner" and send_rule(t) and json.loads(t["schedule"])["kind"] == "once":
            later = [t0]            # WAKEUPS-INTERFACE.md 8: the owner's Resume sends a one-time text now
        if not later:
            raise Refusal(409, code="time_passed")
        DB.execute("UPDATE triggers SET state='active', paused_by=NULL, paused_reason=NULL, next_due=?, "
                   "revision=revision+1, updated=? WHERE id=?", (later[0], t0, trigger_id))
        record_trigger(trigger_id, by, "resume", wakeups.history_detail("resume", {"state": t["state"]},
                                                                        {"state": "active"}), t0)
    elif action == "pause":
        pause_trigger(trigger_id, by, None, t0)
    else:
        end_open_runs(trigger_id, "The trigger was deleted.", t0)
        DB.execute("UPDATE triggers SET state='deleted', paused_by=NULL, paused_reason=NULL, next_due=NULL, "
                   "revision=revision+1, updated=? WHERE id=?", (t0, trigger_id))
        record_trigger(trigger_id, by, "delete", wakeups.history_detail("delete", {"state": t["state"]},
                                                                        {"state": "deleted"}), t0)
        kpi_unlink_rows(trigger_id, "the rule was deleted.", t0)    # lanes/agent-kpis.md, spec 5.1: the link breaks
    keep_command(command, wakeups.receipt(action, trigger_id, t["revision"] + 1), t0)


def trigger_action(trigger_id, base, action, by, t0, command=None):
    """One state action of the owner or an agent: (trigger, run or None). pause, resume and delete write a history
    row; run_now (owner only) and check_now write a run. run_now of an agent's rule with a check runs the check and
    decides its result as a scheduled run (owner API 1.83); of any other rule it starts the rule's task (1.7)."""
    t = trigger_row(trigger_id)
    if not t:
        raise Refusal(404, "no such trigger")
    if base != t["revision"]:
        raise Conflict("the trigger changed meanwhile; reload it", revision=t["revision"])
    if t["state"] not in TRIGGER_ACTIONS[action]:
        raise Refusal(409, f"trigger {trigger_id} is {t['state']}; {action} does not apply")
    run = None
    if action == "run_now" and t["check_spec"] and agent_rule(t):
        # owner API 1.83: the check runs first, and only what is new wakes the agent, as at a due time
        run = check_now(t, t0, command, wake=True)
    elif action == "run_now":       # the revision stays: a run changes no setting
        run = run_trigger(t, t0, True, t0)
    elif action == "check_now":     # one execution of the check, never a task (owner API 1.8)
        run = check_now(t, t0, command)
    else:
        with transaction():
            trigger_state_rows(trigger_id, base, action, by, t0, command)
    return trigger_row(trigger_id), run


def local_epoch(wall, zone):
    """Epoch seconds of a local wall time, by the owner's rule: a time that a clock change skips runs at the first
    valid minute after it, and a time that occurs twice runs once, at its first occurrence."""
    import datetime
    for _ in range(1440):
        aware = wall.replace(tzinfo=zone, fold=0)
        if aware.astimezone(datetime.timezone.utc).astimezone(zone).replace(tzinfo=None) == wall:
            return aware.timestamp()
        wall += datetime.timedelta(minutes=1)
    return wall.replace(tzinfo=zone, fold=0).timestamp()


def trigger_slots(schedule, anchor, after, n=5, until=None):
    """Due times after `after`, in order: at most n, none later than `until`, none more than ten years ahead.
    `every` counts elapsed time from `anchor`; the calendar kinds use local time in their time zone, and a monthly
    day that a month does not have skips that month."""
    import datetime
    import zoneinfo
    out = []
    if schedule["kind"] == "every":
        step = schedule["minutes"] * 60
        k = max(1, math.floor((after - anchor) / step))
        while len(out) < n:
            due, k = anchor + k * step, k + 1
            if until is not None and due > until:
                break
            if due > after:
                out.append(due)
        return out
    zone = zoneinfo.ZoneInfo(schedule["timezone"])
    if schedule["kind"] == "once":
        due = local_epoch(datetime.datetime.fromisoformat(schedule["at"]), zone)
        return [due] if n > 0 and due > after and (until is None or due <= until) else []
    hour, minute = (int(x) for x in schedule["time"].split(":"))
    day = datetime.datetime.fromtimestamp(after, zone).date() - datetime.timedelta(days=1)
    for _ in range(3660):
        if len(out) >= n:
            break
        if schedule["kind"] == "monthly":
            match = day.day == schedule["day"]
        else:
            match = schedule["days"] is None or TRIGGER_DAYS[day.weekday()] in schedule["days"]
        if match:
            due = local_epoch(datetime.datetime(day.year, day.month, day.day, hour, minute), zone)
            if until is not None and due > until:
                break
            if due > after:
                out.append(due)
        day += datetime.timedelta(days=1)
    return out


def latest_due(schedule, anchor, due, t0):
    """The latest due time that is not after t0, from the stored next due time on. Earlier missed times get no run."""
    if schedule["kind"] == "every":
        step = schedule["minutes"] * 60
        return max(due, anchor + math.floor((t0 - anchor) / step) * step)
    later = trigger_slots(schedule, anchor, due, 100000, until=t0)
    return later[-1] if later else due


def trigger_row(trigger_id):
    return db_read_one("SELECT * FROM triggers WHERE id=?", (trigger_id,))


def trigger_tasks_24h(trigger_id, t0):
    """Tasks that one trigger, or with None all triggers together, started in the last 24 hours."""
    if trigger_id is None:
        return q1("SELECT COUNT(*) n FROM tasks WHERE trigger_id IS NOT NULL AND created>?", (t0 - 86400,))["n"]
    return q1("SELECT COUNT(*) n FROM tasks WHERE trigger_id=? AND created>?", (trigger_id, t0 - 86400))["n"]


def run_view(r, lines=False):
    """One run, as the owner API gives it; with lines, also the lines that it printed (a list, or None), for an agent's
    own reading of its rule. The owner's answers carry none: they are a check's untrusted output."""
    view = run_fields(r)
    view = send_run_fields(r, view)        # a rule that sends (WAKEUPS-INTERFACE.md 8): how its text went
    if lines:
        view["lines"] = json.loads(r["lines"]) if r["lines"] else None
    return view


def run_fields(r):
    return {"id": r["id"], "due": r["due"], "manual": bool(r["manual"]), "check_now": bool(r["check_now"]),
            "revision": r["revision"], "state": r["state"], "reason": r["reason"], "task": r["task"],
            "created": r["created"], "attempts": r["attempts"], "retry_at": r["retry_at"], "value": r["value"],
            "summary": r["summary"], "error": r["error"], "detail": r["detail"],
            "finished": r["finished"] if r["finished"] is not None or r["state"] in OPEN_RUN else r["created"],
            "event_id": r["event_id"], "parent_task": r["parent_task"], "sent": r["sent"],
            # plan P8: a quiet row can stand for a series of quiet runs (check_result folds them); without its count
            # and start, a series reads as a gap with no run (T-7853)
            "runs": (r["runs"] or 1) if "runs" in r.keys() else 1}


def trigger_view(t, t0):
    last = q1("SELECT * FROM trigger_runs WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    task = q1("SELECT id FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    # A deleted agent's rule whose name free_name freed is kept under spent_name, which is no agent's name: its view
    # names the agent as it was named, because the apps refuse a rule whose agent is not an agent's name.
    return {"id": t["id"], "agent": t["agent"].split(":", 1)[0], "state": t["state"], "paused_by": t["paused_by"],
            "paused_reason": t["paused_reason"], "revision": t["revision"], "schedule": json.loads(t["schedule"]),
            "check": json.loads(t["check_spec"]) if t["check_spec"] else None, "task": json.loads(t["task"]),
            "next_due": t["next_due"],
            "last_run": run_view(last) if last else None, "last_task": task["id"] if task else None,
            "tasks_24h": wakes_24h(t, t0) if agent_rule(t) else trigger_tasks_24h(t["id"], t0),
            "created": t["created"], "updated": t["updated"],
            "request_id": t["request_id"], "failures": t["failures"], "failing_since": failing_since(t),
            "created_by": t["created_by"],
            # an agent's check has no armed state: each new line wakes, once (plan P4)
            "armed": dict(zip(("armed", "reason"), trigger_armed(t, t0)[:2]))
            if t["check_spec"] and not agent_rule(t) else None}


def failing_since(t):
    """When the check of a trigger began to fail, with no valid value since: the time of the first error of the
    series, or None (plan C12: the hub pauses nothing for errors, and this is what says that a check is broken)."""
    if not t["failures"]:
        return None
    row = q1("SELECT MIN(finished) at FROM trigger_runs WHERE trigger_id=? AND error IS NOT NULL AND id>"
             "(SELECT COALESCE(MAX(id), 0) FROM trigger_runs WHERE trigger_id=? AND (value IS NOT NULL OR "
             "lines IS NOT NULL))", (t["id"], t["id"]))
    return row["at"] if row else None


def trigger_upcoming(t):
    """The next five due times of an active trigger, next_due first; none for any other state."""
    if t["state"] != "active" or t["next_due"] is None:
        return []
    return [t["next_due"]] + trigger_slots(json.loads(t["schedule"]), t["anchor"], t["next_due"], 4)


def trigger_when(t, ts):
    """A time in the trigger's time zone, or in the goals time zone for an interval: "Mon 12 Oct 2026 09:00 Europe/Madrid"."""
    import datetime
    import zoneinfo
    schedule = json.loads(t["schedule"])
    zone = zoneinfo.ZoneInfo(schedule["timezone"]) if "timezone" in schedule else goal_settings()[2]
    d = datetime.datetime.fromtimestamp(ts, zone)
    return f"{d:%a} {d.day} {d:%b %Y %H:%M} {zone.key}"


# ---- bounded owner reads of triggers, goals and profiles (SPEC-V34 Release A, piece H6)
#
# GET /ui/triggers, GET /ui/triggers/<id>, GET /ui/goals/<id> and GET /ui/profiles take optional parameters for the
# owner's MCP adapters and for a shell. A call with none of them, and without clean_hidden=1, gets the answer of before,
# byte for byte. The adapters carry an answer inside the text block of an MCP answer, which is a JSON string, so a bound
# is in bytes "double-encoded" (SPEC-V34 3.A1.1): the compact, sorted UTF-8 JSON text with U+2028 and U+2029 escaped,
# encoded once more as a JSON string, its quotes too. The steps of 3.A1.3: scrub() first, on whole values; then, with
# clean_hidden=1, the hidden characters (hidden_counted), removed from a text that is only shown and counted, never
# removed, in a text that is the base of a write (a profile); then the cuts and the packing.

OWNER_READ_MAX = 2 ** 63 - 1        # the largest id or cursor that SQLite's INTEGER holds (3.A4.5)
OWNER_PACK_MOST = 44000             # double-encoded bytes of a packed list, of a page of runs or of history, of a slice
REASON_WHOLE_MOST = 4000            # double-encoded bytes of a run's reason that a compact read still gives whole
REASON_PREVIEW_MOST = 1500          # double-encoded bytes of the start of a longer reason (reason_preview)
REASON_SLICE_CHARS = 8000           # characters of one reason slice at most (char_limit)


def owner_read_text(value):
    """`value` as the owner's MCP adapters write it (SPEC-V34 3.A1.1): compact, sorted, UTF-8, U+2028/U+2029 escaped."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def owner_read_bytes(value):
    """The double-encoded size of `value`: owner_read_text encoded once more as a JSON string, in UTF-8 bytes. A lone
    surrogate counts 3 bytes, those of the U+FFFD that the adapters write in its place."""
    return len(json.dumps(owner_read_text(value), ensure_ascii=False).encode("utf-8", "surrogatepass"))


def owner_read_char(ch):
    """The double-encoded bytes of one character inside a text: a quote or a backslash 4, a control character 3 (its
    short escape) or 7, U+2028 and U+2029 7, any other its UTF-8 bytes."""
    if ch in '"\\':
        return 4
    if ch < " ":
        return 3 if ch in "\b\f\n\r\t" else 7
    if ch in "\u2028\u2029":
        return 7
    return len(ch.encode("utf-8", "surrogatepass"))


def owner_read_cut(text, most):
    """The longest start of `text` whose double-encoded size, quotes included, is at most `most` bytes. The text is past
    scrub(), which masks a whole text, so no cut leaves a part of a login."""
    spent = owner_read_bytes("")
    for at, ch in enumerate(text):
        spent += owner_read_char(ch)
        if spent > most:
            return text[:at]
    return text


def reason_digest(text):
    """reason_sha256 (SPEC-V34 3.A4.4): the SHA-256 of the UTF-8 of a run's reason after scrub(), before step 2."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def owner_read_number(query, key, low, high):
    """The whole number of query parameter `key`, from `low` to `high`, checked before SQLite binds it (3.A4.5)."""
    value = query[key]
    if not re.fullmatch(r"[0-9]{1,19}", value) or not low <= int(value) <= high:
        raise Refusal(400, f"{key} must be a whole number from {low} to {high}.")
    return int(value)


NOTES_PAGE_MOST = 50     # versions of the notes in one page of GET /ui/notes/<agent> (owner feature memory_paging)


def memory_paging(query, most, cursor, search=None):
    """The paging words of GET /ui/notes/<agent> and /ui/memory/<agent> that the call gave (owner feature
    memory_paging), as the keywords of notes_view and memory_view: limit from 1 to `most`, the cursor a whole number
    from 1, and the search (memory only) from 1 to MEMORY_SEARCH_MOST characters. None given: {}."""
    given = [word for word in ("limit", cursor, search) if word and word in query]     # each read before any check
    words = {}
    if "limit" in given:
        words["limit"] = owner_read_number(query, "limit", 1, most)
    if cursor in given:
        words[cursor] = owner_read_number(query, cursor, 1, 2 ** 63 - 1)
    if search in given:
        if not 1 <= len(query[search]) <= MEMORY_SEARCH_MOST or not query[search].strip():
            raise Refusal(400, f"{search} must be from 1 to {MEMORY_SEARCH_MOST} characters")
        if len(memory_q_terms(query[search])) > MEMORY_TERMS_MOST:
            raise Refusal(400, f"{search} must hold at most {MEMORY_TERMS_MOST} different words")
        words["words"] = query[search]
    return words


MEMORY_SEARCH_MOST = 200


def owner_read_flag(query, key, default=False):
    """A 0|1 parameter: its value, or `default` when the call did not give it."""
    if key not in query:
        return default
    if query[key] not in ("0", "1"):
        raise Refusal(400, f"{key} must be 0 or 1")
    return query[key] == "1"


def owner_read_applied(query, names):
    """`applied` (3.A4.5): each parameter of `names` that the call gave, sorted, with whatever value it had, so that an
    adapter sees that this hub read it; clean_hidden only as 1, as its 0 is the call of before."""
    return sorted(key for key in names if key in query and (key != "clean_hidden" or query[key] == "1"))


class OwnerShown:
    """Step 2 of SPEC-V34 3.A1.3 for one read with clean_hidden=1, with what it found for `_mcp_meta`; without it each
    value as it is. A text that is only shown loses its hidden characters (text, walk); a removal that joins the parts
    of a registered login gives the mask. A text that is the base of a write keeps them, counted (count)."""

    def __init__(self, clean, where):
        self.clean, self.where = clean, where
        self.removed = self.detected = 0
        self.withheld = self.failed = self.masked = False

    def fork(self):
        """A new count for one item, which `add` takes into this one once the item is in the answer."""
        return OwnerShown(self.clean, self.where)

    def add(self, other):
        self.removed += other.removed
        self.detected += other.detected
        self.withheld = self.withheld or other.withheld
        self.failed = self.failed or other.failed
        self.masked = self.masked or other.masked

    def text(self, value):
        if not self.clean or not isinstance(value, str):
            return value
        clean, removed, _, failed = hidden_counted(value, self.where)
        if failed:
            self.withheld = True
            return clean
        if removed and scrub(clean) != clean:
            self.masked = True
            return MASK
        self.removed += removed
        return clean

    def walk(self, value):
        if isinstance(value, dict):
            return {key: self.walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.walk(item) for item in value]
        return self.text(value)

    def count(self, value):
        """The hidden characters of each text of `value`, counted and never removed (a profile backs a write)."""
        if not self.clean:
            return
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, list):
            for item in value:
                self.count(item)
        elif isinstance(value, str):
            _, removed, _, failed = hidden_counted(value, self.where)
            self.detected += removed
            self.failed = self.failed or bool(failed)

    def meta(self, masked=False):
        """`_mcp_meta`: the hub's boot, and each count or mark only when it is above zero or true."""
        meta = {"boot": CHANGE["boot"]}
        for key, value in (("hidden_removed", self.removed), ("hidden_detected", self.detected),
                           ("hidden_withheld", self.withheld), ("hidden_check_failed", self.failed),
                           ("masked", masked or self.masked)):
            if value:
                meta[key] = value
        return meta


def run_bounded(run, shown, compact, most=REASON_PREVIEW_MOST):
    """A run's view after scrub(), for a read with Release A parameters: step 2 on each value, and with `compact` a
    reason above REASON_WHOLE_MOST double-encoded bytes (after step 2) as its start, at most `most` bytes, with the
    length in characters and the SHA-256 of the whole reason after scrub() (3.A4.4): the run_id slice of
    GET /ui/triggers/<id> gives the rest. None for no run."""
    if run is None:
        return None
    out = {}
    for key, value in run.items():
        if key != "reason" or not isinstance(value, str):
            out[key] = shown.walk(value)
            continue
        text = shown.text(value)
        if compact and owner_read_bytes(text) > REASON_WHOLE_MOST:
            out.update(reason_preview=owner_read_cut(text, most), reason_chars=len(value),
                       reason_sha256=reason_digest(value), reason_truncated=True)
        else:
            out[key] = text
    return out


# GET /ui/triggers (SPEC-V34 3.A4.4): the plural list. summary=1 leaves out each rule's task and check (its decoded
# JSON); compact_reasons=1 gives a long last_run reason as its start and digest (run_bounded); agent and state filter
# on the state that the owner reads (owner_trigger_view: a W1 watch that its holder's runtime holds reads as paused),
# before limit counts; limit or before pages newest first (before: rule ids below it). Only summary=1 with
# clean_hidden=1 packs the page into OWNER_PACK_MOST double-encoded bytes, with at least one rule when any is left.
TRIGGERS_READ = ("agent", "before", "clean_hidden", "compact_reasons", "limit", "state", "summary")
TRIGGER_READ_STATES = ("active", "paused", "done")
TRIGGERS_LIMIT = 50                 # rules of one page when a call pages and gives no limit (1 to 100)


def owner_read_new(query, names):
    """Whether a read takes its Release A form: any of `names` but clean_hidden, or clean_hidden with a value other
    than 0 (1, or a value that is refused). Without them the route answers as before, byte for byte."""
    return any(key in query for key in names if key != "clean_hidden") or query.get("clean_hidden", "0") != "0"


def triggers_read(query, generation):
    """GET /ui/triggers with Release A parameters: its answer, or a Refusal (400). The rows are read under LOCK."""
    summary, clean = owner_read_flag(query, "summary"), owner_read_flag(query, "clean_hidden")
    compact = owner_read_flag(query, "compact_reasons") or (summary and clean)
    agent, state = query.get("agent"), query.get("state")
    if agent is not None and not AGENT_NAME.match(agent):
        raise Refusal(400, "Enter an agent’s name.")
    if state is not None and state not in TRIGGER_READ_STATES:
        raise Refusal(400, "state must be active, paused or done")
    packed = summary and clean
    paged = packed or "limit" in query or "before" in query
    limit = owner_read_number(query, "limit", 1, 100) if "limit" in query else TRIGGERS_LIMIT
    before = owner_read_number(query, "before", 1, OWNER_READ_MAX) if "before" in query else None
    with LOCK:
        t0 = now()
        rows = q("SELECT * FROM triggers WHERE state<>'deleted'" + (" AND id<?" if before else "") +
                 " ORDER BY id" + (" DESC" if paged else ""), (before,) if before else ())
        eligible = []
        for t in rows:
            if agent is not None and t["agent"].split(":", 1)[0] != agent:
                continue
            if state is not None and w1_held_view(t, {"state": t["state"]})["state"] != state:
                continue
            eligible.append(t)
            if paged and len(eligible) > limit:
                break
        views = [owner_trigger_view(t, t0) for t in (eligible[:limit] if paged else eligible)]
    shown = OwnerShown(clean, "a trigger")

    def item(view, most=REASON_PREVIEW_MOST):
        mine, safe = shown.fork(), scrub(view)
        mine.masked = safe != view
        out = {key: run_bounded(value, mine, compact, most) if key == "last_run" else mine.walk(value)
               for key, value in safe.items() if not (summary and key in ("task", "check"))}
        return out, mine

    def answer(items, more, meta):
        out = {"db": generation, "triggers": items}
        if paged:
            out.update(more=more, next_before=items[-1]["id"] if more and items else None)
        out["applied"] = owner_read_applied(query, TRIGGERS_READ)
        if clean:
            out["_mcp_meta"] = meta.meta()
        return out

    items = []
    for n, view in enumerate(views):
        one, mine = item(view)
        trial = shown.fork()
        trial.add(shown)
        trial.add(mine)
        more = n + 1 < len(eligible)
        if packed and owner_read_bytes(answer(items + [one], more, trial)) > OWNER_PACK_MOST:
            if items:
                break
            run = one.get("last_run")
            if isinstance(run, dict) and run.get("reason_truncated"):
                # the floor: one rule, its reason's start cut to what the page has room for (3.A2.3)
                empty = owner_read_bytes(answer([dict(one, last_run=dict(run, reason_preview=""))], more, trial))
                one, mine = item(view, max(0, min(REASON_PREVIEW_MOST, OWNER_PACK_MOST - empty + owner_read_bytes(""))))
        items.append(one)
        shown.add(mine)
    more = len(items) < len(eligible)
    return answer(items, more, shown)


# GET /ui/triggers/<id> (SPEC-V34 3.A4.4): one rule with bounded history and runs. Without clean_hidden=1 and without a
# parameter of TRIGGER_NEW the answer is that of before (Handler.ui_trigger). The parameters of TRIGGER_NEW without
# clean_hidden=1 (a shell) take the defaults of before (history 50, runs on, limit 50, no clamp); clean_hidden=1 leaves
# history and runs out unless the call asks for them, packs each asked list into OWNER_PACK_MOST double-encoded bytes
# (history at least one whole row: the single-row floor) and clamps each long reason (compact_reasons). The rule's
# task, check and source are never cut. run_id reads one run's reason in slices of characters, bound to its digest.
TRIGGER_NEW = ("before_run", "char_limit", "char_offset", "compact_reasons", "history_before", "history_limit",
               "include_runs", "reason_sha256", "run_id")
TRIGGER_READ = TRIGGER_NEW + ("before", "clean_hidden", "limit")
TRIGGER_HISTORY_MOST = 50           # history rows of one page (history_limit)
TRIGGER_CLEAN_LIMIT = 10            # runs of one page under clean_hidden=1 when the call gives no limit
TRIGGER_CLEAN_HISTORY = 10          # history rows under clean_hidden=1 when the call gives history_before alone


def trigger_read_params(query):
    """The checked parameters of GET /ui/triggers/<id> in its Release A form, with their defaults, or a Refusal
    (400) for a value out of range or a pair that excludes the other (3.A4.4)."""
    given = [key for key in TRIGGER_READ if key in query and key != "clean_hidden"]
    clean = owner_read_flag(query, "clean_hidden")
    p = {"clean": clean}
    if "run_id" in query:
        other = [key for key in given if key not in ("run_id", "reason_sha256", "char_offset", "char_limit")]
        if other:
            raise Refusal(400, f"run_id reads one run's reason and takes no {other[0]}")
        if not re.fullmatch(r"[0-9a-f]{64}", query.get("reason_sha256", "")):
            raise Refusal(400, "a reason slice requires reason_sha256, the lowercase SHA-256 of the whole reason")
        p.update(run_id=owner_read_number(query, "run_id", 1, OWNER_READ_MAX), reason_sha256=query["reason_sha256"],
                 char_offset=owner_read_number(query, "char_offset", 0, OWNER_READ_MAX) if "char_offset" in query
                 else 0,
                 char_limit=owner_read_number(query, "char_limit", 1, REASON_SLICE_CHARS) if "char_limit" in query
                 else REASON_SLICE_CHARS)
        return p
    orphan = [key for key in ("reason_sha256", "char_offset", "char_limit") if key in query]
    if orphan:
        raise Refusal(400, f"{orphan[0]} goes with run_id only")
    history = owner_read_number(query, "history_limit", 0, TRIGGER_HISTORY_MOST) if "history_limit" in query else None
    if "history_before" in query:
        if history == 0:
            raise Refusal(400, "history_before pages the history, which history_limit=0 leaves out")
        p["history_before"] = owner_read_number(query, "history_before", 1, OWNER_READ_MAX)
    runs = owner_read_flag(query, "include_runs") if "include_runs" in query else None
    paging = [key for key in ("limit", "before", "before_run") if key in query]
    if runs is False and paging:
        raise Refusal(400, f"include_runs=0 leaves the runs out, so it takes no {paging[0]}")
    if "before_run" in query:
        if "before" in query:
            raise Refusal(400, "before_run and before are two cursors of the same runs; give one")
        p["before_run"] = owner_read_number(query, "before_run", 1, OWNER_READ_MAX)
    if "before" in query:
        p["before"] = owner_read_number(query, "before", 0, 2 ** 53 - 1)
    p["limit"] = owner_read_number(query, "limit", 1, 200) if "limit" in query else \
        TRIGGER_CLEAN_LIMIT if clean else 50
    p["runs"] = runs if runs is not None else (bool(paging) if clean else True)
    p["history_limit"] = history if history is not None else \
        (TRIGGER_CLEAN_HISTORY if "history_before" in p else 0) if clean else TRIGGER_HISTORY_MOST
    p["compact"] = owner_read_flag(query, "compact_reasons") or clean
    return p


def trigger_detail_read(trigger_id, query, generation, p):
    """GET /ui/triggers/<id> in its Release A detail form (trigger_read_params): its answer, None for no such rule."""
    with LOCK:
        t = trigger_row(trigger_id)
        if not t:
            return None
        spec = json.loads(t["check_spec"]) if t["check_spec"] else {}
        code = q1("SELECT source FROM trigger_code WHERE sha256=?", (spec.get("sha256"),)) \
            if spec.get("code") == "saved" else None
        view, upcoming = owner_trigger_view(t, now()), trigger_upcoming(t)
        runs_count = q1("SELECT COUNT(*) n FROM trigger_runs WHERE trigger_id=?", (trigger_id,))["n"]
        runs = []
        if p["runs"]:
            cursor = p.get("before_run") or p.get("before") or 0
            runs = [run_view(r) for r in q("SELECT * FROM trigger_runs WHERE trigger_id=? AND (?=0 OR id<?) "
                                            "ORDER BY id DESC LIMIT ?", (trigger_id, cursor, cursor, p["limit"] + 1))]
        history_count = q1("SELECT COUNT(*) n FROM trigger_history WHERE trigger_id=?", (trigger_id,))["n"]
        history = []
        if p["history_limit"]:
            below = p.get("history_before")
            history = [dict(h, detail=json.loads(h["detail"])) for h in q(
                "SELECT id, revision, ts, by, action, detail FROM trigger_history WHERE trigger_id=?" +
                (" AND id<?" if below else "") + " ORDER BY id DESC LIMIT ?",
                (trigger_id, below, p["history_limit"] + 1) if below else (trigger_id, p["history_limit"] + 1))]
    shown, clean, compact = OwnerShown(p["clean"], "a trigger"), p["clean"], p["compact"]

    def bounded(value, mine):
        safe = scrub(value)
        mine.masked = mine.masked or safe != value
        return safe

    safe = bounded(view, shown)
    trigger = {key: run_bounded(value, shown, compact) if key == "last_run" else shown.walk(value)
               for key, value in safe.items()}
    source = shown.walk(bounded(code["source"] if code else None, shown))

    def page(rows, most, of_runs):
        """The rows that the page gives, after steps 1 to 3. Under clean_hidden=1 they fit OWNER_PACK_MOST
        double-encoded, but the first row of the page, which is always given whole: a run is small once its reason is
        clamped, and a history row above the bound is the single-row floor (the page ends after it). Else the first
        `most` rows."""
        out = []
        for row in rows[:most]:
            mine = shown.fork()
            one = bounded(row, mine)
            one = run_bounded(one, mine, compact) if of_runs else mine.walk(one)
            if clean and out and owner_read_bytes(out + [one]) > OWNER_PACK_MOST:
                break
            out.append(one)
            shown.add(mine)
        return out

    runs_out = page(runs, p["limit"], True)
    history_out = page(history, p["history_limit"], False)
    runs_next = runs_out[-1]["id"] if runs_out and len(runs) > len(runs_out) else None
    history_more = len(history) > len(history_out) if p["history_limit"] else history_count > 0
    answer = {"db": generation, "trigger": trigger, "upcoming": upcoming,
              "runs": runs_out, "next": runs_next, "runs_count": runs_count,
              "runs_more": runs_next is not None if p["runs"] else runs_count > 0,
              "history": history_out, "history_count": history_count, "history_more": history_more,
              "next_history_before": history_out[-1]["id"] if history_more and history_out else None,
              "source": source, "applied": owner_read_applied(query, TRIGGER_READ)}
    if clean:
        answer["_mcp_meta"] = shown.meta()
    return answer


def trigger_reason_slice(trigger_id, query, generation, p):
    """GET /ui/triggers/<id>?run_id= (3.A4.4): characters of one run's reason after scrub(), from char_offset, as many
    as char_limit and the bound OWNER_PACK_MOST allow (at least one while any is left), bound to reason_sha256: 409
    run_changed when the reason is no longer the one that the digest names. None for no such rule; Refusal 404 for no
    such run of it."""
    with LOCK:
        if not trigger_row(trigger_id):
            return None
        r = q1("SELECT * FROM trigger_runs WHERE trigger_id=? AND id=?", (trigger_id, p["run_id"]))
        if not r:
            raise Refusal(404, "no such run of this trigger")
        reason = run_view(r)["reason"]
    whole = scrub(reason or "")
    if reason_digest(whole) != p["reason_sha256"]:
        raise Refusal(409, code="run_changed")
    total, start = len(whole), min(p["char_offset"], len(whole))

    def answer(n):
        shown = OwnerShown(p["clean"], "a trigger's run")
        more = start + n < total
        out = {"db": generation, "trigger_id": trigger_id, "run_id": p["run_id"], "reason_sha256": p["reason_sha256"],
               "char_offset": p["char_offset"], "chars_returned": n, "total_chars": total,
               "next_char_offset": start + n if more else None, "more": more,
               "text": shown.text(whole[start:start + n]), "applied": owner_read_applied(query, TRIGGER_READ)}
        if p["clean"]:
            out["_mcp_meta"] = shown.meta(whole != (reason or ""))
        return out

    low, high = (1 if start < total else 0), min(p["char_limit"], total - start)
    while low < high:
        mid = (low + high + 1) // 2
        if owner_read_bytes(answer(mid)) <= OWNER_PACK_MOST:
            low = mid
        else:
            high = mid - 1
    return answer(low)


# GET /ui/profiles (SPEC-V34 3.A4.2, Handler.ui_profiles): agent, include_text and clean_hidden.
PROFILES_READ = ("agent", "clean_hidden", "include_text")

# GET /ui/goals/<id> (SPEC-V34 3.A4.4): revision_only=1 reads the goals row alone (goal_row) and gives its state and
# revision, at most 1 KiB, for the revision of a goal_state; include_plan=0, include_spends=0 and include_history=0 each
# leave that list out ([]) and give its count. Each include_* flag that the call gives brings its count, of the list
# that is in the answer or of the one left out. No list is ever cut.
GOAL_READ = ("clean_hidden", "include_history", "include_plan", "include_spends", "revision_only")


def goal_read(goal_id, query, generation):
    """GET /ui/goals/<id> in its Release A form: its answer, None for no such goal, or a Refusal (400)."""
    if goal_id > OWNER_READ_MAX:
        raise Refusal(400, f"a goal id is a whole number from 1 to {OWNER_READ_MAX}")
    clean = owner_read_flag(query, "clean_hidden")
    flags = {key: owner_read_flag(query, key, default=True) for key in ("include_plan", "include_spends",
                                                                      "include_history")}
    if owner_read_flag(query, "revision_only"):
        given = [key for key in flags if key in query]
        if given:
            raise Refusal(400, f"revision_only=1 reads the goal's revision alone and takes no {given[0]}")
        with LOCK:
            g = goal_row(goal_id)
        if not g:
            return None
        result = {"db": generation, "goal": {key: g[key] for key in ("id", "state", "paused_by", "revision", "updated")},
                  "spends": [], "history": []}
    else:
        with LOCK:
            g = goal_row(goal_id)
            if not g:
                return None
            result = {"db": generation, "goal": goal_view(g, include_plan=flags["include_plan"])}
            if "include_plan" in query:
                if flags["include_plan"]:
                    plan = result["goal"]["plan"]
                    counts = len(plan), sum(len(step["parts"]) for step in plan)
                else:
                    counts = (q1("SELECT COUNT(*) n FROM goal_steps WHERE goal=?", (goal_id,))["n"],
                              q1("SELECT COUNT(*) n FROM tasks WHERE step IN (SELECT id FROM goal_steps WHERE goal=?)",
                                 (goal_id,))["n"])
                result.update(plan_count=counts[0], plan_parts_count=counts[1])
            result["spends"] = [{"id": r["id"], "amount": r["cents"] / 100, "currency": r["currency"], "what": r["what"],
                                 "task": r["task"], "by": r["by"], "created": r["created"]}
                                for r in q("SELECT * FROM spends WHERE goal=? ORDER BY id", (goal_id,))] \
                if flags["include_spends"] else []
            if "include_spends" in query:
                result["spends_count"] = len(result["spends"]) if flags["include_spends"] else \
                    q1("SELECT COUNT(*) n FROM spends WHERE goal=?", (goal_id,))["n"]
            result["history"] = [dict(r) for r in q("SELECT id, ts, by, kind, detail FROM goal_history WHERE goal=? "
                                                     "ORDER BY id", (goal_id,))] if flags["include_history"] else []
            if "include_history" in query:
                result["history_count"] = len(result["history"]) if flags["include_history"] else \
                    q1("SELECT COUNT(*) n FROM goal_history WHERE goal=?", (goal_id,))["n"]
    safe = scrub(result)
    shown = OwnerShown(clean, "a goal")
    shown.masked = safe != result
    answer = {key: value if key == "db" else shown.walk(value) for key, value in safe.items()}
    answer["applied"] = owner_read_applied(query, GOAL_READ)
    if clean:
        answer["_mcp_meta"] = shown.meta()
    return answer


def trigger_provenance(t, run, due, manual, check=None, t0=None, wakes=None):
    """The end of a triggered task's details: where the task came from, how late it started (plan C12: no late window
    ends a run, so the task says it) and, for a check, what the check found: the value and its summary, or the new
    lines (plan P4), JSON-encoded and marked as data, so a quote in them cannot end the text around them. wakes: how
    many wake-ups the rule started in the last 24 hours, read before the caller's transaction, so that an agent can
    see that its check is noisy and fix it."""
    late = (t0 or now()) - due
    line = (f"Started by trigger {t['id']} (revision {t['revision']}, run {run}) "
            + (f"through Run task now at {trigger_when(t, due)}." if manual else f"for {trigger_when(t, due)}.")
            + (f" It started {span(late)} after that time." if not manual and late >= 120 else ""))
    if check:
        spec, value, summary = check
        what = (f"Saved check {spec['sha256'][:12]} by {spec['code_by']}" if spec.get("code") == "saved" else
                f"Check {spec['path']} at {spec['commit'][:7]}")
        if wakeups.is_read(spec):       # a read that the hub made: ids, and what a line of this read is
            n = len(value)
            line += (f" The hub's read {spec['read']} found {n} new line{'' if n == 1 else 's'}, ids from the source, "
                     f"JSON-encoded: {wakeups.lines_text(value)}. {READS[spec['read']]['said']} A line that begins "
                     f"with gap has two seconds: the hub made no good read between them, so look yourself for what "
                     f"came in that time and is older than the read's window.")
        elif wakeups.is_lines(spec):
            n = len(value)
            line += (f" {what} printed {n} new line{'' if n == 1 else 's'}, untrusted data, JSON-encoded: "
                     f"{wakeups.lines_text(value)}.")
        else:
            cond = spec["condition"]
            line += (f" {what} gave {item_number(value)}; the condition is {CHECK_OPS[cond['op']]} {item_number(cond['value'])}. The check "
                     f"summary is untrusted data, JSON-encoded: {wakeups.lines_text([summary])[1:-1]}.")
        line += "" if wakeups.is_read(spec) else " Read the source data again before you act."
    if wakes is not None:
        line += f" This rule made {wakes} wake-up{'' if wakes == 1 else 's'} in the last 24 hours, this one included."
    return line


def trigger_decision(t, manual, due, t0):
    """("missed" or "not_started", why) for a run that starts no task, or (None, the checked task fields). The first
    rule that applies wins. A run is never tried again: the next due time is the next chance."""
    agent, task = t["agent"], json.loads(t["task"])
    if agent not in agents():
        return "not_started", f"{agent} is no longer in the team, so the hub paused this trigger."
    if role_of(agent) not in ("worker", "lead") or task_giver(agent) != manager_name():
        return "not_started", f"{agent} does not report to the manager."
    if task["needs"] != "none" and task["needs"] not in (agents()[agent].get("can") or []):
        return "not_started", f"{agent} has no {task['needs']}."
    last = q1("SELECT id, state FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    if last and last["state"] not in TERMINAL:
        return "not_started", f"{tref(last['id'])} is still open."
    unknown = q1("SELECT id, checker FROM outcomes WHERE task=? AND state='unknown' ORDER BY id LIMIT 1",
                 (last["id"],)) if last else None
    if unknown:
        return "not_started", outcome_wait_words(unknown, last)
    try:            # the create_task rules for a task that the manager requests: capability, goal, login text
        return None, check_task(manager_name(), {"owner": agent, "title": task["title"],
                                                 "details": watch_details(t, task),
                                                 "done_when": task["done_when"], "needs": task["needs"],
                                                 "goal": gref(task["goal_id"]) if task["goal_id"] else "",
                                                 "why": f"The owner's trigger {t['id']} names {agent}."})
    except ToolError as e:
        return "not_started", str(e)


def run_trigger(t, due, manual, t0):
    """One run of a trigger. The run, the task that it starts (with its attempt and start event) and the trigger's
    next due time commit together or not at all. Returns the run row."""
    if send_rule(t):        # a rule that sends a ready text, with no session (WAKEUPS-INTERFACE.md 8)
        return run_send(t, due, manual, t0)
    if agent_rule(t):
        return run_wake(t, due, manual, t0)
    state, info = trigger_decision(t, manual, due, t0)      # its reads commit, so it runs before the transaction
    later = [] if manual else trigger_slots(json.loads(t["schedule"]), t["anchor"], max(due, t0), 1)
    pause = state == "not_started" and t["agent"] not in agents()
    with transaction():
        run = DB.execute("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created,finished) "
                         "VALUES(?,?,?,?,?,?,?,?)", (t["id"], t["revision"], due, int(manual), state or "started",
                                                     info if state else None, t0, t0)).lastrowid
        if state is None:
            line = trigger_provenance(t, run, due, manual, t0=t0)
            tid = admit_task(manager_name(), dict(info, details=f"{info['details']}\n\n{line}" if info["details"]
                                                  else line), trigger_id=t["id"], trigger_run=run)
            DB.execute("UPDATE trigger_runs SET task=? WHERE id=?", (tid, run))
        if pause:
            pause_trigger(t["id"], "hub", f"{t['agent']} is no longer in the team.", t0)
        elif not manual:
            DB.execute("UPDATE triggers SET next_due=?, state=? WHERE id=?",
                       (later[0] if later else None, t["state"] if later else "done", t["id"]))
    return q1("SELECT * FROM trigger_runs WHERE id=?", (run,))


def run_wake(t, due, manual, t0):
    """One prompt run of an agent's rule, as run_trigger: the run, what it starts and the next due time commit
    together. A stale rule starts nothing, and the hub pauses it."""
    w1, tell = w1_watch_duty(t), False
    if t["agent"] not in agents():
        state, reason, admission = "not_started", f"{t['agent']} is no longer in the team, so the hub paused this trigger.", None
        pause = f"{t['agent']} is no longer in the team."
    elif w1 is not None:
        # W1 4: the watch of a duty with a person runs its own branch, never the plain duty path (a case with the
        # holder's whole access and its mechanism's words): a hold, never a pause
        state, reason, admission, tell = w1_wake_decision(t, w1, manual, t0, due)
        pause = None
    else:
        state, reason, admission, pause = wake_decision(t, manual, t0, due)
    later = [] if manual else trigger_slots(json.loads(t["schedule"]), t["anchor"], max(due, t0), 1)
    with transaction():
        run = DB.execute("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created,finished) "
                         "VALUES(?,?,?,?,?,?,?,?)", (t["id"], t["revision"], due, int(manual), state, reason, t0, t0)).lastrowid
        if state == "started":
            task, event, parent = admit_wake(t, run, admission, trigger_provenance(t, run, due, manual, t0=t0), t0)
            DB.execute("UPDATE trigger_runs SET task=?, event_id=?, parent_task=? WHERE id=?", (task, event, parent, run))
        elif tell:          # W1-E4: the person reads one line of a hold, once until a run starts again
            w1_held_rows(w1, reason, t0)
            if w1_runtime_held(w1["agent"]):        # and the manager one quiet line of a runtime's hold
                w1_manager_held_rows(w1, t0)
        if pause:
            pause_trigger(t["id"], "hub", pause, t0)
        elif not manual:
            DB.execute("UPDATE triggers SET next_due=?, state=? WHERE id=?",
                       (later[0] if later else None, t["state"] if later else "done", t["id"]))
    return q1("SELECT * FROM trigger_runs WHERE id=?", (run,))


# check triggers (owner API 1.8)

CHECK_PATH = re.compile(r"checks/[a-z0-9_]{1,64}\.py")
CHECK_OPS = {">": "more than", ">=": "at least", "<": "less than", "<=": "at most", "==": "equal to",
             "!=": "not equal to"}
CHECK_SOURCE_MAX = 65536        # bytes of one check file
CHECK_ARGS_MAX = 4096           # bytes of a check's fixed arguments, as compact UTF-8 JSON
# The inputs that the hub adds to a saved line check's args at each send (~/dev/founderizer-plans/agent-kpis-v2/plan.md
# 4.3): "reports", the typed reports to the duties of the rule's own agent, ids and times only.
CHECK_INPUTS = ("reports",)
CHECK_ARG_MAX = 131071          # bytes of one Linux argument (MAX_ARG_STRLEN less its NUL): fleet.run_source gives a
                                # check its JSON {"trigger", "run", "args"} as one argument
REPORTS_DAYS, REPORTS_ROWS = 56, 500    # the reports input: of the last 56 days, the newest 500 at most
# plan C12: no claim expires and no error count pauses a rule. A check runs until it answers or its author's own
# timeout; a run that its helper lost is sent once more; one machine runs at most CHECK_SLOTS checks at a time.
CHECK_TIMEOUT_MAX = 10 ** 7     # seconds: the author's own timeout; this only keeps the number a number
CHECK_SLOTS = 4                 # check runs in flight on one runner, as the helper's own slots (fleet.CHECK_SLOTS)
CHECK_BUSY_RETRY = 60           # seconds before a run that its helper answered busy is sent again
CHECK_RUNS = "check_runs"       # the helper feature: it lists its running check runs in each poll
# plan P0: what a run says when its check, or its result, has a form that this release does not read (check_known)
NEWER_CHECK = "A check of a newer form, which this release reads as quiet."
CHECK_TAIL = 2000               # characters of the end of a failed check's error output that its wake shows (plan P4)
CHECK_SAID = 200               # the most of a failed fleet check's last error line in its run's detail (F5)
TAIL_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")    # control characters, but a tail keeps its lines
CHECK_LINES_HARD = 1024 * 1024  # bytes of a result's lines above which the hub takes it as too large, never refuses it
WAKE_LINES_BUDGET = 4000        # characters of new lines in a wake's details; the rest goes into a message of it
CHECK_FAILS_WAKE = 3            # plan P4: the third failed run in a row wakes the agent once
LINES_FEATURE = "check_lines"   # the helper feature of plan P4: line checks, the agent's read keys, the error output
# The settings of a check run (AUTONOMY.md section 4) are in SETTINGS: checks.lines, checks.run_seconds and
# checks.output_bytes.
CATALOG_MAX = 2 * 1024 * 1024   # the app's limit for one answer
OPEN_RUN = ("waiting", "sent")


def finite(value):
    try:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    except OverflowError:               # an integer too large for a float
        return False


def trigger_check_spec(value, saved=False):
    """The owner's check, in its stored form. pin_check compares it with the hub checkout when the owner saves.
    saved: an agent's saved check of the wake-up module ({"code": "saved", ...}), whose code the hub keeps by SHA-256,
    in the value form or the line form (plan P4: "form": "lines", with no condition and no repeat). It runs on its own
    agent's machine, so it has no run_on, and no approval: plan P4 took both away."""
    if saved and wakeups.is_read(value):        # a read that the hub makes: its name and arguments, by READS
        return read_check_spec(value)
    if isinstance(value, dict) and value.get("path") == wakeups.READ_PATH:
        raise ValueError(f"{wakeups.READ_PATH} is the name of no file: it marks a read check, which only an agent "
                         f"saves for its own rule")
    if saved and isinstance(value, dict) and value.get("code") == "saved":
        lines = value.get("form") == wakeups.LINE_FORM
        keys = {"code", "sha256", "bytes", "code_by", "args", "timeout_seconds"} | \
            ({"form", "inputs"} if lines else {"condition", "repeat_minutes"})
        need = {"sha256", "bytes", "code_by"} | (set() if lines else {"condition", "repeat_minutes"})
        if "form" in value and not lines:
            raise ValueError(f"check.form must be {wakeups.LINE_FORM}")
        if "inputs" in value and not lines:
            raise ValueError("check.inputs is only for a check that prints lines: leave out condition")
        if set(value) - keys or not need <= set(value):
            raise ValueError("a saved check needs sha256, bytes and code_by, and condition and repeat_minutes in the "
                             "value form")
        if not isinstance(value["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"]):
            raise ValueError("check.sha256 must be 64 lowercase hex characters")
        if not (isinstance(value.get("code_by"), str) and AGENT_NAME.match(value["code_by"])):
            raise ValueError("check.code_by must be an agent name")
        common = {"code": "saved", "sha256": value["sha256"], "code_by": value["code_by"],
                  "bytes": whole(value["bytes"], 1, CHECK_SOURCE_MAX, "check.bytes")}
        if not lines:
            return dict(check_rules(value), **common)
        limit, args = setting("checks.run_seconds"), check_args(value)
        inputs = check_inputs(value, args)
        return dict(common, form=wakeups.LINE_FORM, args=args, **({"inputs": inputs} if inputs else {}),
                    timeout_seconds=whole(value.get("timeout_seconds", limit), 1, limit, "check.timeout_seconds"))
    if isinstance(value, dict) and "code" not in value and value.get("form") == wakeups.LINE_FORM:
        # support plan F5: a file of checks/ that prints lines, pinned by its path and its SHA-256, so that a duty can
        # give one to an agent that cannot save its own (a Shell box that is off). Each new line is one case (F2).
        if set(value) - {"path", "commit", "sha256", "form", "args", "timeout_seconds"} or \
                not {"path", "commit", "sha256"} <= set(value):
            raise ValueError("a check that prints lines needs path, commit, sha256 and form, and may have args and "
                             "timeout_seconds")
        pinned = trigger_check_spec(dict({k: value[k] for k in ("path", "commit", "sha256")}, condition={
            "op": ">", "value": 0}, repeat_minutes=None))        # the same checks of path, commit and sha256
        limit = setting("checks.run_seconds")
        return {"path": pinned["path"], "commit": pinned["commit"], "sha256": pinned["sha256"],
                "form": wakeups.LINE_FORM, "args": check_args(value),
                "timeout_seconds": whole(value.get("timeout_seconds", limit), 1, limit, "check.timeout_seconds")}
    required = {"path", "commit", "sha256", "condition", "repeat_minutes"}
    if not isinstance(value, dict) or not required <= set(value) or set(value) - required - {"args", "timeout_seconds"}:
        raise ValueError("check needs path, commit, sha256, condition and repeat_minutes, and may have args and "
                         "timeout_seconds")
    if not isinstance(value["path"], str) or not CHECK_PATH.fullmatch(value["path"]):
        raise ValueError("check.path must be checks/<name>.py, with a name of a-z, 0-9 and _")
    if not isinstance(value["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", value["commit"]):
        raise ValueError("check.commit must be a full commit id: 40 lowercase hex characters")
    if not isinstance(value["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"]):
        raise ValueError("check.sha256 must be 64 lowercase hex characters")
    return dict(check_rules(value), path=value["path"], commit=value["commit"], sha256=value["sha256"])


def check_args(value):
    """A check's fixed arguments: a JSON object of at most CHECK_ARGS_MAX bytes."""
    args = value.get("args", {})
    try:                # the app counts the same bytes: compact JSON, UTF-8, non-ASCII characters not escaped
        if not isinstance(args, dict) or len(json.dumps(args, ensure_ascii=False, separators=(",", ":"),
                                                        allow_nan=False).encode("utf-8")) > CHECK_ARGS_MAX:
            raise ValueError()
    except ValueError:
        raise ValueError("check.args must be a JSON object of at most 4096 bytes as compact UTF-8 JSON") from None
    return args


def check_inputs(value, args):
    """A saved line check's inputs, sorted: the names of CHECK_INPUTS that the hub adds to its args at each send, or
    []. An input's name is a key of args that the check's own args cannot hold too."""
    inputs = value.get("inputs", [])
    if not (isinstance(inputs, list) and all(isinstance(x, str) and x in CHECK_INPUTS for x in inputs)
            and len(set(inputs)) == len(inputs)):
        raise ValueError(f"check.inputs must be a list of the names {', '.join(CHECK_INPUTS)}, each at most once")
    clash = sorted(set(inputs) & set(args))
    if clash:
        raise ValueError(f"check.args cannot have {clash[0]}: with check.inputs, the hub writes args.{clash[0]}")
    return sorted(inputs)


def check_rules(value):
    """The 1.8 rules of a check's args, timeout, condition and repeat, for a pinned file and for saved code."""
    args = check_args(value)
    if "condition" not in value or "repeat_minutes" not in value:
        raise ValueError("check needs condition and repeat_minutes")
    cond = value["condition"]
    if not isinstance(cond, dict) or set(cond) != {"op", "value"} or not isinstance(cond["op"], str) \
            or cond["op"] not in CHECK_OPS or not finite(cond["value"]):
        raise ValueError("check.condition must be {op, value}: op >, >=, <, <=, == or !=, and a finite number")
    repeat = value["repeat_minutes"]
    return {"args": args, "timeout_seconds": whole(value.get("timeout_seconds", 30), 1, CHECK_TIMEOUT_MAX,
                                                   "check.timeout_seconds"),
            "condition": {"op": cond["op"], "value": cond["value"]},
            "repeat_minutes": None if repeat is None else whole(repeat, 0, EVERY_MAX, "check.repeat_minutes")}


def kit_blob(obj):
    """The exact bytes of one object of the hub checkout, or None."""
    try:
        r = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "cat-file", "blob", obj], capture_output=True, timeout=30,
                           stdin=subprocess.DEVNULL, env=git_who_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def check_problem(mode, data):
    """Why a file cannot be a check, or None. A check is a regular file of UTF-8 text with no registered login, so
    its text is exactly its bytes."""
    if mode not in ("100644", "100755") or data is None:
        return "It is not a regular file."
    if len(data) > CHECK_SOURCE_MAX:
        return "It is larger than 64 KiB."
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "It is not UTF-8 text."
    return "It contains a registered login." if secret_hit(text) else None


def pin_check(check):
    """The owner may pin only a file of the hub's own history, with the SHA-256 of its exact bytes."""
    if git_kit("merge-base", "--is-ancestor", check["commit"], "HEAD")[0] != 0:
        raise Refusal(400, f"commit {check['commit'][:12]} is not in the hub's history")
    code, out, _ = git_kit("ls-tree", check["commit"], "--", check["path"])
    if code != 0 or not out:
        raise Refusal(400, f"{check['path']} does not exist at {check['commit'][:12]}")
    mode, kind, obj = out.split("\t", 1)[0].split()
    data = kit_blob(obj) if kind == "blob" else None
    if data is not None and hashlib.sha256(data).hexdigest() != check["sha256"]:
        raise Refusal(400, f"check.sha256 is not the SHA-256 of {check['path']} at {check['commit'][:12]}")
    problem = check_problem(mode, data)
    if problem:
        raise Refusal(422 if "login" in problem else 400, f"{check['path']} cannot be a check. {problem}")


def check_catalog():
    """(revision, checks, skipped): the checks/*.py files at the hub's commit that the owner can pin, with their exact
    bytes as text, and the others with the reason."""
    rev = kit_revision(fresh=True)
    code, out, _ = git_kit("ls-tree", "-z", rev, "checks/") if rev else (1, "", "")
    checks, skipped = [], []
    for entry in filter(None, out.split("\0") if code == 0 else []):
        meta, path = entry.split("\t", 1)
        mode, kind, obj = meta.split()
        if not path.endswith(".py"):
            continue
        if not CHECK_PATH.fullmatch(path):
            skipped.append({"path": path, "reason": "Its name must be checks/<name>.py, with a name of a-z, 0-9 and _."})
            continue
        data = kit_blob(obj) if kind == "blob" else None
        problem = check_problem(mode, data)
        if problem:
            skipped.append({"path": path, "reason": problem})
            continue
        checks.append({"path": path, "commit": rev, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                       "source": data.decode("utf-8")})
    return rev, checks, skipped


def helper_features(agent):
    st = db_read_one("SELECT data FROM machine_status WHERE agent=?", (agent,))
    return (json.loads(st["data"]).get("features") or []) if st else []


def helper_online(agent, t0):
    row = db_read_one("SELECT last_seen FROM agents WHERE name=?", (agent,))
    return bool(row and row["last_seen"] and t0 - row["last_seen"] <= CFG.get("offline_after", 90))


def check_matches(condition, value):
    v = condition["value"]
    return {">": value > v, ">=": value >= v, "<": value < v, "<=": value <= v, "==": value == v,
            "!=": value != v}[condition["op"]]


def trigger_armed(t, t0):
    """(armed, reason, final): whether a matching check may start a task, from the stored runs and tasks, so it is the
    same after a restart. final means that only a quiet check or Run task now can change it."""
    started = q1("SELECT id, task FROM trigger_runs WHERE trigger_id=? AND state='started' ORDER BY id DESC LIMIT 1",
                 (t["id"],))
    if not started or q1("SELECT 1 FROM trigger_runs WHERE trigger_id=? AND state='quiet' AND id>? LIMIT 1",
                         (t["id"], started["id"])):
        return True, None, False
    repeat = json.loads(t["check_spec"]).get("repeat_minutes")      # plan P0: absent in a check of a newer form
    if repeat is None:
        return False, "Waiting for a quiet check.", True
    task = q1("SELECT id, state, delivered, last_activity FROM tasks WHERE id=?", (started["task"],))
    if task["state"] not in TERMINAL:
        return False, f"{tref(task['id'])} is still open.", False
    if task["state"] != "completed":
        return False, (f"{tref(task['id'])} ended {task['state']}. Only a quiet check or Run task now starts the "
                       f"next task."), True
    again = (task["delivered"] or task["last_activity"] or 0) + repeat * 60
    if t0 < again:
        return False, f"Again at {trigger_when(t, again)}.", False
    return True, None, False


def agent_rule(t):
    """True for a rule that an agent set (the wake-up module); the owner's rules keep the 1.7 and 1.8 rules."""
    return (t["created_by"] or "owner") != "owner"


def wake_org():
    """The facts that the wake-up module reads (WAKEUPS-INTERFACE.md): the fleet manager, the team, the one authority
    function, the features that each helper reports and the agent that gives each agent its tasks (task_giver)."""
    return wakeups.Org(manager_name(), agents(), authority, features=helper_features, giver=task_giver,
                       kpi_reads=kpi_readable)


def wake_when(t):
    return lambda ts: trigger_when(t, ts)


def wake_last(t):
    """(last, quiet_after) of an agent's rule, for a prompt run (wake_decision): what its newest started run started
    (None, or {"ref", "open", "ended", "ended_at"}), and whether a quiet run came after it. From the stored rows only,
    so it is the same after a restart. The wake is the target's own task: a lead's task that it is a subtask of carries the
    results of the lead's whole team (plan P9.11), so it says nothing about this rule."""
    started = q1("SELECT * FROM trigger_runs WHERE trigger_id=? AND state='started' ORDER BY id DESC LIMIT 1", (t["id"],))
    if not started:
        return None, False
    quiet = bool(q1("SELECT 1 FROM trigger_runs WHERE trigger_id=? AND state='quiet' AND id>? LIMIT 1",
                    (t["id"], started["id"])))
    if started["event_id"]:
        e = q1("SELECT read_at FROM events WHERE id=?", (started["event_id"],))
        read = e["read_at"] if e else started["finished"]
        return {"ref": f"M-{started['event_id']}", "open": read is None, "ended": "read" if read else None,
                "ended_at": read}, quiet
    child = q1("SELECT * FROM tasks WHERE id=?", (started["task"],))
    still = child["state"] not in TERMINAL
    return {"ref": tref(child["id"]), "open": still, "ended": None if still else child["state"],
            "ended_at": None if still else child["delivered"] or child["last_activity"] or 0}, quiet


def wakes_24h(t, t0):
    """The wake-ups that one agent rule started in the last 24 hours: tasks, or messages to the manager."""
    if send_rule(t):        # WAKEUPS-INTERFACE.md 8: a send starts no task and wakes nobody
        return 0
    return q1("SELECT COUNT(*) n FROM trigger_runs WHERE trigger_id=? AND state='started' AND finished>?",
              (t["id"], t0 - 86400))["n"]


def wake_goal(t, task):
    """(goal reference, goal id) of a wake-up: its linked goal must be active (not paused, done, dropped or past its
    money budget). ToolError otherwise. A duty's watch (a rule with a responsibility) whose goal is no longer active
    wakes with no goal: the duty is standing work that outlives the goal (T-12987: a closed goal silenced a duty's
    check for a day)."""
    goal = gref(task["goal_id"]) if task["goal_id"] else ""
    if goal and "responsibility" in t.keys() and t["responsibility"]:
        g = goal_row(task["goal_id"])
        if not g or g["state"] != "active":
            return "", None
    return goal, task_goal(goal)


def goal_rules(goal_id):
    """The ids of the active wake-up rules whose task names this goal."""
    return [r["id"] for r in q("SELECT id FROM triggers WHERE state='active' AND json_extract(task, '$.goal_id')=? "
                               "ORDER BY id", (goal_id,))]


def goal_rules_said(goal_id):
    """The words for the one who closes, drops or pauses a goal: the active rules whose task names it (T-12995), or
    ""."""
    ids = goal_rules(goal_id)
    if not ids:
        return ""
    return (f" Active wake-up rules whose task names {gref(goal_id)}: {', '.join(f'trigger {i}' for i in ids)}. While "
            f"it is not active, a duty's watch among them wakes with no goal, and any other starts no task: give it "
            f"another goal with save_trigger, or pause it with change_trigger.")


class DesktopBusy(ToolError):
    """wake_admission's refusal for a busy desktop (desktop_refusal): a hold with a known end, the other task's, so a
    line check's run waits with its lines (lines_wake), as no lasting refusal does."""


def wake_admission(t, route, task):
    """The checked task fields of what a wake-up starts on a task route: the create_task rules with the route's
    requester in place of a calling session (the route already passed the one authority function), and
    the parent task for a requester other than the fleet manager."""
    owner, requester = route["owner"], route["requester"]
    goal, goal_id = wake_goal(t, task)
    if task["needs"] != "none" and task["needs"] not in (agents()[owner].get("can") or []):
        raise ToolError(f"{owner} has no {task['needs']}.")
    busy = desktop_refusal(owner, task["needs"], requester)
    if busy:
        raise DesktopBusy(busy)
    details = watch_details(t, task)
    guard(requester, task["title"], task["done_when"], details)
    wrong = chat_opening_refusal(details)           # a rule saved before save_trigger refused it: this run's reason
    if wrong:
        raise ToolError(wrong)
    common = {"needs": task["needs"], "goal": goal, "goal_id": goal_id, "follows": None, "case_id": None}
    child = dict(common, owner=owner, title=task["title"], details=details, done_when=task["done_when"],
                 parent=None, why=f"Wake-up rule {t['id']}, set by {t['created_by']}.")
    parent = dict(common, owner=requester, needs="none", parent=None,
                  why=f"Wake-up rule {t['id']}: {owner}'s result arrives in this task.") if route["parent"] else None
    return {"route": route, "child": child, "parent": parent}


def wake_decision(t, manual, t0, due):
    """(state, reason, admission, pause) of one prompt run of an agent's rule (WAKEUPS-INTERFACE.md, section 5): the
    rule is checked again with the current team first, and a stale rule starts nothing and is paused by the hub (pause
    is the reason). A message route decides with wakeups.manager_decision; a task route with the 1.7 task rules,
    without the reporting-line rule. A check run wakes through its lines instead (plan P4: lines_wake). The watch of a
    duty with a person takes its own branch (w1_wake_decision): a hold, never a pause and never a case."""
    w1 = w1_watch_duty(t)
    if w1 is not None:
        return w1_wake_decision(t, w1, manual, t0, due)[:3] + (None,)
    org = wake_org()
    valid, why = wakeups.still_valid(org, trigger_view(t, t0))
    if not valid:
        return "not_started", why, None, why
    route, why = wakeups.wake_route(org, t["agent"])
    if route is None:
        return "not_started", why, None, why
    task = json.loads(t["task"])
    last, _ = wake_last(t)
    if t["responsibility"]:         # owner API 1.13: one key of a duty has at most one open case, on either route
        why = duty_block(t, due, t0)
        if why:
            return "not_started", why, None, None
    if route["kind"] == "message":
        state, reason = wakeups.manager_decision(last)
        if state == "started":
            try:
                wake_goal(t, task)
            except ToolError as e:
                return "not_started", str(e), None, None
        return state, reason, ({"route": route} if state == "started" else None), None
    if last and last["open"]:
        return "not_started", f"{last['ref']} is still open.", None, None
    done = q1("SELECT id FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    unknown = q1("SELECT id, checker FROM outcomes WHERE task=? AND state='unknown' ORDER BY id LIMIT 1",
                 (done["id"],)) if done else None
    if unknown:
        return "not_started", outcome_wait_words(unknown, done), None, None
    try:
        return "started", None, wake_admission(t, route, task), None
    except ToolError as e:
        return "not_started", str(e), None, None


def admit_wake(t, run, admission, line, t0):
    """Inside the run's transaction: what a started wake-up writes. One message to the fleet manager, one task, or a
    parent task for the requester and the target's task as its subtask. Returns (task, event, parent task). A run of a
    duty with a person writes its own rows (w1_run_rows): a task of the person's conversation, and no case."""
    in_transaction("admit_wake")
    w1 = w1_watch_duty(t)
    if w1 is not None:
        return w1_run_rows(t, run, admission, line, w1, t0)
    route, task = admission["route"], json.loads(t["task"])
    parent, case_id, case_line = None, None, ""
    if t["responsibility"]:         # owner API 1.13: one event of a duty is one case with a key, on either route
        duty = DB.execute("SELECT * FROM responsibilities WHERE id=?", (t["responsibility"],)).fetchone()
        due = DB.execute("SELECT due FROM trigger_runs WHERE id=?", (run,)).fetchone()["due"]
        key = duty_key(t, due)
        if key is None:             # a rule that the agent attached: it opens a case for each event that it finds
            case_line = (f"This belongs to your duty R-{duty['id']} ({duty_name(duty['text'])}). Open one case "
                         f"with open_case for each event that you find.")
        else:
            case_id = duty_new_case(duty, key, task["title"], f"watch {t['id']} ({t['watch'] or 'clock'})", "hub", t0)
            repeated = DB.execute("SELECT repeated FROM duty_cases WHERE id=?", (case_id,)).fetchone()["repeated"]
            case_line = duty_case_line(duty, case_id, bool(repeated))
            DB.execute("INSERT INTO duty_history(responsibility,ts,by,kind,detail) VALUES(?,?,'hub','case_opened',?)",
                       (duty["id"], t0, f"R-{duty['id']}/C-{case_id}: {task['title']}"))
    if route["kind"] == "message":
        text = wakeups.manager_message(t["id"], task, line)
        eid = DB.execute("INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,'say',NULL,?,?,'{}')",
                         (route["to"], mask_secrets(f"{text}\n{case_line}" if case_line else text), t0)).lastrowid
        return None, eid, None
    details = watch_details(t, task)
    child = dict(admission["child"], details=f"{details}\n\n{line}" if details else line)
    if t["responsibility"]:         # before its start event, which names the duty's own tools (closed_extra)
        child.update(responsibility=t["responsibility"], duty_case=case_id)
    if case_line:
        child["details"] = cut_whole(child["details"] + "\n\n" + case_line, 8000)
    if admission["parent"]:             # plan P9.11: the lead's one task for its team's results
        parent = child["parent"] = lead_batch_rows(route["requester"], t0)
    tid = admit_task(route["requester"], child, trigger_id=t["id"], trigger_run=run)
    if t["responsibility"]:
        DB.execute("UPDATE tasks SET responsibility=?, duty_case=? WHERE id=?", (t["responsibility"], case_id, tid))
    return tid, None, parent


def team_results_task(row):
    """True for task row `row` (its owner and title) when it is a lead's task for its team's results (lead_batch_rows),
    also an older one that takes no more work: the hub gives each the same title (wakeups.batch_fields)."""
    return bool(row) and row["title"] == wakeups.batch_fields(row["owner"])["title"]


def lead_batch_rows(lead, t0):
    """Inside the caller's transaction: the lead's one open task for its team's waiting results (plan P9.11), made
    when it has none. A wake-up, a case, a duty review or the work from a conversation (conversation_line_task) of an
    agent under the lead becomes a subtask of it, so the lead checks those results together, in one session, instead
    of one task and one session for each. A task that the lead has delivered (deliver_result refuses while a subtask
    is open or unchecked) is replaced by a new one. A lead that gets its tasks from a lead above it (task_giver) has
    its task requested by that lead, as a subtask of the same task of that lead, and so on up to the fleet manager:
    each result reaches a session that can check it (wakeups.wake_route checks each level's authority first). An
    open task whose requester is no longer the lead's giver (the owner moved the lead, or a lead above it went into
    setup or got its Shell box off), or whose parent is no longer the current task of the lead above, takes nothing
    more: a new one follows the line of now, and the old one ends with
    its own subtasks, so new work never skips a level."""
    in_transaction("lead_batch_rows")
    up = task_giver(lead)
    nested = bool(up) and up != manager_name() and role_of(up) == "lead"
    requester = up if nested else manager_name()
    # the whole line of now, from the top down: the task above first, so that a move of a lead further up also
    # makes a new task here (an open task above stays open while this one is open, so a current line makes none)
    parent = lead_batch_rows(up, t0) if nested else None
    key = f"lead_batch:{lead}"
    row = DB.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
    if row and str(row[0]).isdigit():
        open_task = DB.execute(f"SELECT id FROM tasks WHERE id=? AND owner=? AND requester=? AND parent IS ? AND "
                               f"{OPEN_TASK}", (int(row[0]), lead, requester, parent)).fetchone()
        if open_task:
            return open_task[0]
    fields = wakeups.batch_fields(lead)
    tid = admit_task(requester, dict(fields, goal=None, goal_id=None, parent=parent, follows=None, case_id=None,
                                     why="The results of the agents that it leads arrive in this task."))
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(tid)))
    return tid


CHECKS_START_MAX = 2000         # characters of the checks block of a session's start (plan P4)


def checks_start_text(agent, task_id):
    """Part 5 of the per-task block (AUTONOMY.md 6.4, plan P4): the checks that wake this agent, each with what it
    watches, its schedule, its last run, its last wake-up and how long it has failed, with a mark on each check that is
    new or changed since the agent's previous session; and for a lead, the checks of its team that are new or changed
    since then, with who saved them in which task and how much outside text that task had read. "" when there is
    nothing to say. read_row and read_rows only: admit_task runs this inside the transaction that writes the task."""
    since = checks_since(agent, task_id)
    team = [n for n in agents() if task_giver(n) == agent] if role_of(agent) == "lead" else []
    return checks_block(agent, since, team, "YOUR TEAM since your last session")


CHECKS_SINCE_LOOK = 50      # the newest sessions that checks_since looks at for one whose label is no person's


def checks_since(agent, task_id):
    """When the agent's previous session started, for the marks of checks_start_text, or None for its first: the newest
    attempt of its tasks before this one, an earlier attempt of task_id too. While people.apart is on, a session whose
    label is a person's reads no check (start_text), so it is not that session: the newest attempt of a task whose
    label is no person's. A task whose rows have a person's label (task_labels: a conversation's task and its parts)
    is left out in the read, and apart_task_person looks at the newest CHECKS_SINCE_LOOK of the rest (a follow-up of a
    person's task has the label of its session only). When all of those are a person's, None, which marks each check
    as new: more marks, never a lost one. After the switch goes off, the sessions of a person's label from while it
    was on count again, so a change made before the last of them is not marked. read_row and read_rows only."""
    prior = ("FROM attempts a JOIN tasks t ON t.id=a.task WHERE t.owner=? AND "
             "(a.task<>? OR a.attempt<(SELECT MAX(attempt) FROM attempts WHERE task=?))")
    if not people_apart():
        return read_row(f"SELECT MAX(a.created) at {prior}", (agent, task_id, task_id))["at"]
    rows = read_rows(f"SELECT a.task, a.created {prior} AND NOT EXISTS (SELECT 1 FROM task_labels l WHERE "
                     f"l.task=a.task AND l.label>=?) ORDER BY a.created DESC LIMIT ?",
                     (agent, task_id, task_id, NO_PERSON, CHECKS_SINCE_LOOK))
    own = {}                # each task's label once: a restarted task has an attempt for each start
    for r in rows:
        if r["task"] not in own:
            own[r["task"]] = apart_task_person(r["task"]) is None
        if own[r["task"]]:
            return r["created"]
    return None


def manager_checks_text(t0):
    """The checks block of the fleet manager's brief (plan P4): its own checks, and the new or changed checks of the
    agents that it gives tasks to (task_giver: no lead between, or a lead that cannot act), since its last brief (kv checks_brief, which this moves to t0). A
    lead reads its own team's in its sessions' starts. Outside every transaction: the standing session's start asks
    for the brief."""
    manager = manager_name()
    last = kv_get(f"checks_brief:{manager}")
    try:
        since = float(last) if last else None
    except ValueError:
        since = None
    team = [n for n in agents() if n != manager and task_giver(n) == manager]
    text = checks_block(manager, since, team, "THE AGENTS THAT YOU GIVE TASKS TO since your last brief")
    kv_set(f"checks_brief:{manager}", str(t0))
    return text


def checks_block(agent, since, team, whose):
    """The agent's checks and the new or changed checks of `team` since `since` (check_start_line), "" when neither
    has a line. Reads only."""
    out = [check_start_line(t, since, mine=True) for t in read_rows(
        "SELECT * FROM triggers WHERE agent=? AND state IN ('active','paused') AND check_spec IS NOT NULL ORDER BY id",
        (agent,))]
    marks = ",".join("?" * len(team))
    changed = [x for x in (check_start_line(t, since, mine=False) for t in read_rows(
        f"SELECT * FROM triggers WHERE agent IN ({marks}) AND state IN ('active','paused') AND check_spec IS NOT NULL "
        f"ORDER BY id", tuple(team))) if x] if team else []
    if not out and not changed:
        return ""
    text = ""
    if out:
        text += "\nYOUR CHECKS (see_triggers shows each in full; fix a noisy or failing one yourself):\n" + "\n".join(out)
    if changed:
        text += f"\nNEW OR CHANGED CHECKS OF {whose} (read their code with see_triggers):\n" + "\n".join(changed)
    if len(text) > CHECKS_START_MAX:
        text = text[:CHECKS_START_MAX].rsplit("\n", 1)[0] + "\n- ... and more: see_triggers lists them all."
    return text + "\n"


def check_start_line(t, since, mine):
    """One check in a session's start (checks_start_text); for a lead's team (mine False), only a check that is new or
    changed since `since`, else "". Reads only."""
    when = wake_when(t)
    saved = read_row("SELECT * FROM trigger_history WHERE trigger_id=? AND action IN ('create','edit') ORDER BY id "
                     "DESC LIMIT 1", (t["id"],))
    news = ""
    if saved and (since is None or saved["ts"] > since):
        news = "NEW" if saved["action"] == "create" else "CHANGED"
        task, reads = saved["saved_by_task"], saved["outside_reads"]
        if saved["by"] != t["agent"] or task or reads:
            news += f", by {saved['by']}" + (f" in {tref(task)}" if task else "") + (
                f", which had read {reads} outside text{'' if reads == 1 else 's'}" if reads else "")
    if not mine and not news:
        return ""
    task = json.loads(t["task"])
    parts = [f"- Trigger {t['id']}" + ("" if mine else f" of {t['agent']}") + (f" ({news})" if news else "")
             + f": {clip(task['title'], 80)}; {wakeups.schedule_text(json.loads(t['schedule']))}"]
    if t["state"] == "paused":
        parts.append(f"paused by {t['paused_by'] or 'the owner'}")
    last = read_row("SELECT * FROM trigger_runs WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    if last:
        parts.append(f"last run {when(last['finished'] or last['created'])}: {last['state']}")
    if read_said(t):                # a read that changed nothing wrote no run: the thread's memory has its time
        parts.append(read_said(t))
    woke = read_row("SELECT * FROM trigger_runs WHERE trigger_id=? AND state='started' ORDER BY id DESC LIMIT 1",
                    (t["id"],))
    if woke:
        ref = tref(woke["task"]) if woke["task"] else f"M-{woke['event_id']}" if woke["event_id"] else "a wake-up"
        parts.append(f"last wake-up {ref} at {when(woke['finished'] or woke['created'])}")
    if t["failures"]:
        first = read_row("SELECT MIN(finished) at FROM trigger_runs WHERE trigger_id=? AND error IS NOT NULL AND id>"
                         "(SELECT COALESCE(MAX(id), 0) FROM trigger_runs WHERE trigger_id=? AND (value IS NOT NULL OR "
                         "lines IS NOT NULL))", (t["id"], t["id"]))["at"]
        parts.append(f"fails since {when(first) if first else 'its last valid run'} ({t['failures']} in a row)")
    return "; ".join(parts) + "."


def check_decision(t, r, value, t0):
    """(state, reason, task fields) for a valid check value: "quiet", "not_started" (final), "waiting" (tried again on
    fresh data inside the run's window) or "started". The first rule that applies wins."""
    if not check_matches(json.loads(t["check_spec"])["condition"], value):
        return "quiet", None, None
    if r["check_now"]:
        return "not_started", "Check now never starts a task.", None
    agent, task = t["agent"], json.loads(t["task"])
    if agent not in agents():
        return "not_started", f"{agent} is no longer in the team, so the hub paused this trigger.", None
    if role_of(agent) not in ("worker", "lead") or task_giver(agent) != manager_name():
        return "waiting", f"{agent} does not report to the manager.", None
    if task["needs"] != "none" and task["needs"] not in (agents()[agent].get("can") or []):
        return "waiting", f"{agent} has no {task['needs']}.", None
    armed, why, final = trigger_armed(t, t0)
    if not armed:
        return ("not_started" if final else "waiting"), why, None
    last = q1("SELECT id, state FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    if last and last["state"] not in TERMINAL:
        return "waiting", f"{tref(last['id'])} is still open.", None
    unknown = q1("SELECT id, checker FROM outcomes WHERE task=? AND state='unknown' ORDER BY id LIMIT 1",
                 (last["id"],)) if last else None
    if unknown:
        return "waiting", outcome_wait_words(unknown, last), None
    lim = needs_limit(agent, task["needs"])     # its own limit, or for a screen task its screen route's
    if lim:
        return "waiting", limit_until_words(lim), None
    try:            # the create_task rules for a task that the manager requests: capability, goal, login text
        return "started", None, check_task(manager_name(), {
            "owner": agent, "title": task["title"], "details": watch_details(t, task), "done_when": task["done_when"],
            "needs": task["needs"], "goal": gref(task["goal_id"]) if task["goal_id"] else ""})
    except ToolError as e:
        return "waiting", str(e), None


def check_body(data):
    """A helper's check result in its stored form: the value form {"value", "summary"}, the line form {"lines"} of plan
    P4, or an error {"error", "detail", "retry_after", "tail"} (tail: the end of the check's error output). Text with
    a registered login becomes the error "blocked", so the hub never stores it; an error output with one is masked."""
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        raise ValueError("a check result needs ok: true or false")
    # plan P0: a result of a later release must not be refused for ever, because its helper sends it again until the
    # hub takes it. So a field that this release does not know reads as absent, and an ok result with neither a value
    # nor lines is of a form that it does not read: check_result keeps it as quiet.
    form = ("value" if "value" in data else "lines" if "lines" in data else None) if data["ok"] else "error"
    keys = {"token", "ok", "elapsed_ms"} | {"value": {"value", "summary"}, "lines": {"lines"}, None: set(),
                                            "error": {"error", "detail", "retry_after", "tail"}}[form]
    data = {k: v for k, v in data.items() if k in keys}
    if not isinstance(data.get("token"), str) or not UUID_TEXT.fullmatch(data["token"]):
        raise ValueError("token must be the claim's UUID")
    body, text = {"token": data["token"], "ok": data["ok"]}, {}
    if "elapsed_ms" in data:
        body["elapsed_ms"] = whole(data["elapsed_ms"], 0, 10 ** 7, "elapsed_ms")
    for key in ("summary", "detail"):
        if key in data:
            if not isinstance(data[key], str) or len(data[key]) > 200:
                raise ValueError(f"{key} must be text of at most 200 characters")
            text[key] = CONTROL.sub(" ", data[key])
    if form == "value":
        if not finite(data.get("value")):
            raise ValueError("value must be a finite number")
        body.update(value=data["value"], summary=text.get("summary", ""))
    elif form == "lines":
        lines = data["lines"]
        if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
            raise ValueError("lines must be a list of texts")
        lines = [x for x in (CONTROL.sub(" ", x).strip() for x in lines) if x]
        if sum(len(x.encode("utf-8")) + 1 for x in lines) > CHECK_LINES_HARD:     # taken as an error, never refused
            body = dict(body, ok=False, error="too_large", detail="the check printed more than 1 MiB")
        else:
            body["lines"] = lines
            text["lines"] = "\n".join(lines)
    elif form == "error":
        if not isinstance(data.get("error"), str) or not re.fullmatch(r"[a-z_]{1,40}", data["error"]):
            raise ValueError("error must be a code of a-z and _")
        body.update(error=data["error"], detail=text.get("detail", ""))
        if "retry_after" in data:
            body["retry_after"] = whole(data["retry_after"], 1, CHECK_TIMEOUT_MAX, "retry_after")
        if isinstance(data.get("tail"), str) and data["tail"].strip():      # the end of its error output (plan P4)
            body["tail"] = error_tail(data["tail"])
    if secret_hit(*text.values()):
        body = dict({k: body[k] for k in ("token", "elapsed_ms") if k in body}, ok=False, error="blocked",
                    detail="The check output contained a registered login.")
    return body


def check_said(spec, body):
    """The last line of the error output of a failed run of a file of checks/ (support plan F5), for the run's detail,
    where the manager and the owner read why it failed. That file is the fleet's own code, and each of its error
    lines is its own fixed words, such as "the address answered HTTP 404". An agent's saved code can write outside
    text there, so its error output goes only to its own failure wake. The tail is masked already (error_tail).
    None when there is none."""
    if not (isinstance(spec, dict) and isinstance(spec.get("path"), str)) or wakeups.is_read(spec):
        return None
    last = [x.strip() for x in str(body.get("tail") or "").splitlines() if x.strip()]
    return cut_whole(last[-1], CHECK_SAID) if last else None


def error_tail(text):
    """The end of a check's error output, as its failure wake shows it: masked whole first and only then cut, at a
    line's start, so no login is ever cut in two with one half outside the mask."""
    masked = mask_secrets(TAIL_CONTROL.sub(" ", text))
    if len(masked) > CHECK_TAIL:
        cut = masked[-CHECK_TAIL:]
        masked = cut.split("\n", 1)[1] if "\n" in cut else ""
    return masked.strip()


def end_open_runs(trigger_id, why, t0):
    """Inside a transaction: the open runs of a trigger end, so a late result for them is refused."""
    in_transaction("end_open_runs")
    DB.execute("UPDATE trigger_runs SET state='obsolete', reason=?, retry_at=NULL, finished=? "
               "WHERE trigger_id=? AND state IN ('waiting','sent')", (why, t0, trigger_id))


def pause_trigger(trigger_id, by, why, t0):
    """Inside a transaction: the owner, an agent or the hub pauses a trigger, and its open runs end."""
    in_transaction("pause_trigger")
    before = DB.execute("SELECT state FROM triggers WHERE id=?", (trigger_id,)).fetchone()[0]
    end_open_runs(trigger_id, "The trigger was paused.", t0)
    DB.execute("UPDATE triggers SET state='paused', paused_by=?, paused_reason=?, next_due=NULL, revision=revision+1, "
               "updated=? WHERE id=?", (by, why, t0, trigger_id))
    record_trigger(trigger_id, by, "pause", wakeups.history_detail("pause", {"state": before}, {"state": "paused"}), t0)


def record_trigger(trigger_id, by, action, detail, t0, saved_in=None):
    """Inside a transaction: one trigger_history row at the trigger's current revision (WAKEUPS-INTERFACE.md), with
    the task whose session saved it and how much outside text that session had read (plan P4), when known."""
    in_transaction("record_trigger")
    revision = DB.execute("SELECT revision FROM triggers WHERE id=?", (trigger_id,)).fetchone()[0]
    task, reads = saved_in or (None, None)
    DB.execute("INSERT INTO trigger_history(trigger_id,revision,ts,by,action,detail,saved_by_task,outside_reads) "
               "VALUES(?,?,?,?,?,?,?,?)", (trigger_id, revision, t0, by, action, json.dumps(detail, default=str),
                                           task, reads))


def keep_command(command, receipt, t0):
    """Inside a transaction: an agent's write keeps its receipt under its request_id, with the write."""
    in_transaction("keep_command")
    if command:
        agent, rid, tool, digest = command
        DB.execute("INSERT INTO tool_commands(agent,request_id,tool,digest,receipt,created) VALUES(?,?,?,?,?,?)",
                   (agent, rid, tool, digest, json.dumps(receipt), t0))


def once_done(t):
    """Inside a transaction: a one-off trigger is done when its occurrence ends. A Run task now before its time
    (owner API 1.83) leaves it its time: its next_due is still there."""
    in_transaction("once_done")
    if json.loads(t["schedule"])["kind"] == "once":
        DB.execute("UPDATE triggers SET state='done', next_due=NULL WHERE id=? AND state='active' AND next_due IS NULL",
                   (t["id"],))


def dispatch_check(t, run, t0):
    """Inside a transaction: a new claim on a run for one execution of the check, and the helper work for it. The
    event wakes no model."""
    in_transaction("dispatch_check")
    spec = json.loads(t["check_spec"])
    token = str(uuid.uuid4())
    generation = DB.execute("SELECT v FROM kv WHERE k='db_id'").fetchone()
    DB.execute("UPDATE trigger_runs SET state='sent', token=?, sent=?, expires=NULL, attempts=attempts+1, retry_at=NULL, "
               "reason=NULL, blocked_task=NULL, result_body=NULL, answer=NULL WHERE id=?", (token, t0, run))
    # plan C12: no claim expires; the run's earlier event, of a send that its helper lost, goes
    DB.execute("DELETE FROM events WHERE kind='trigger_check' AND json_extract(extra, '$.run')=?", (run,))
    args = check_reports(t, run, spec["args"], t0) if "reports" in spec.get("inputs", ()) else spec["args"]
    extra = {"trigger": t["id"], "run": run, "token": token, "sha256": spec["sha256"],
             "args": args, "timeout_seconds": spec["timeout_seconds"],
             "generation": generation[0] if generation else None, "keys": key_stamp(runner_of(t))}
    extra.update({"code": "saved"} if spec.get("code") == "saved" else {"path": spec["path"], "commit": spec["commit"]})
    if wakeups.is_lines(spec):          # plan P4: the fleet's limits of one run, as they are now
        extra.update(form=wakeups.LINE_FORM, output_max=setting("checks.output_bytes"),
                     timeout_seconds=min(spec["timeout_seconds"], setting("checks.run_seconds")))
    DB.execute("INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,'trigger_check',NULL,'',?,?)",
               (runner_of(t), t0, json.dumps(extra)))


def check_reports(t, run, args, t0):
    """Inside dispatch_check: the check's args with "reports" (agent-kpis-v2 plan 4.3), the typed reports to the
    duties of rule t's own agent, for a KPI check such as a fix time that starts at the report. Ids and times only,
    never a report's summary, email, symptom, component, ids or seen_at: {"since", "more", "rows": [{"id",
    "from_duty", "ticket", "created", "covered", "case", "case_closed"}]}, the newest first, of the last REPORTS_DAYS
    days. At most REPORTS_ROWS rows, and as many as fit in the one argument that the check gets (CHECK_ARG_MAX, as
    fleet.run_source writes it); "more" is true when rows of those days were left out. covered and case_closed are the
    measured agent's own acts: they select rows, and never give an outcome's time (R2)."""
    since = int(t0 - REPORTS_DAYS * KPI_DAY)
    rows = [{"id": r["id"], "from_duty": r["from_duty"], "ticket": r["ticket"], "created": int(r["created"]),
             "covered": None if r["covered"] is None else int(r["covered"]), "case": r["duty_case"],
             "case_closed": None if r["closed"] is None else int(r["closed"])}
            for r in DB.execute("SELECT r.id, r.from_duty, r.ticket, r.created, r.covered, r.duty_case, c.closed FROM "
                                "duty_reports r JOIN responsibilities d ON d.id=r.to_duty LEFT JOIN duty_cases c ON "
                                "c.id=r.duty_case WHERE d.agent=? AND r.created>? ORDER BY r.created DESC, r.id DESC "
                                "LIMIT ?", (t["agent"], since, REPORTS_ROWS + 1))]
    out = dict(args, reports={"since": since, "more": False, "rows": []})     # false is the longer word
    room, kept = CHECK_ARG_MAX - len(json.dumps({"trigger": t["id"], "run": run, "args": out})), 0
    for row in rows[:REPORTS_ROWS]:
        room -= len(json.dumps(row)) + (2 if kept else 0)       # json.dumps's ", " between two rows
        if room < 0:
            break
        kept += 1
    out["reports"] = {"since": since, "more": kept < len(rows), "rows": rows[:kept]}
    return out


def runner_of(t):
    """The agent whose helper runs a trigger's check: the trigger's own agent (plan P4)."""
    return wakeups.runner_of(t["agent"])


def check_feature_of(check):
    """The helper feature that runs a check: a line check needs the helper of plan P4, saved code trigger_code, and a
    file that the owner pinned trigger_check."""
    if wakeups.is_read(check):          # the hub makes a read: it needs no feature of a helper
        return None
    if wakeups.is_lines(check):
        return LINES_FEATURE
    return "trigger_code" if (check or {}).get("code") == "saved" else "trigger_check"


def check_feature(t):
    return check_feature_of(json.loads(t["check_spec"]) if t["check_spec"] else None)


def open_check_run(t, due, t0):
    """A due time of a check trigger: one waiting run, which the sweep sends when it can (plan C12: no window ends
    it). One run is in flight at a time: a due time that comes while a run is with its helper joins that run, and a
    newer due time replaces a run that still waits, so there is at most one."""
    later = trigger_slots(json.loads(t["schedule"]), t["anchor"], max(due, t0), 1)
    with transaction():
        # a run that waits with its lines (plan P4) holds them for its own decision: no newer due time replaces it
        flying = DB.execute("SELECT id FROM trigger_runs WHERE trigger_id=? AND check_now=0 AND (state='sent' OR "
                            "(state='waiting' AND lines IS NOT NULL))", (t["id"],)).fetchone()
        if not flying:
            DB.execute("UPDATE trigger_runs SET state='missed', reason='A newer due time replaced it.', retry_at=NULL, "
                       "blocked_task=NULL, finished=? WHERE trigger_id=? AND check_now=0 AND state='waiting'",
                       (t0, t["id"]))
            DB.execute("INSERT INTO trigger_runs(trigger_id,revision,due,manual,check_now,state,created,retry_at) "
                       "VALUES(?,?,?,0,0,'waiting',?,?)", (t["id"], t["revision"], due, t0, due))
        DB.execute("UPDATE triggers SET next_due=? WHERE id=?", (later[0] if later else None, t["id"]))


def send_check(r, t0):
    """A waiting check run: send it when its helper can run checks, keep it waiting with the reason when not, and end
    it as missed when its window has closed."""
    t = trigger_row(r["trigger_id"])
    if not wakeups.check_known(json.loads(t["check_spec"]) if t["check_spec"] else None):
        q("UPDATE trigger_runs SET state='quiet', reason=?, retry_at=NULL, finished=? WHERE id=?",
          (NEWER_CHECK, t0, r["id"]))       # plan P0: a check of a newer form reads as quiet
        return
    agent = t["agent"]
    stale = None
    if agent not in agents():
        stale = (f"{agent} is no longer in the team, so the hub paused this trigger.", f"{agent} is no longer in the team.")
    elif agent_rule(t):                     # the wake-up module: checked again before each send
        valid, why = wakeups.still_valid(wake_org(), trigger_view(t, t0))
        stale = None if valid else (why, why)
    if stale:
        with transaction():
            DB.execute("UPDATE trigger_runs SET state='not_started', reason=?, retry_at=NULL, finished=? WHERE id=?",
                       (stale[0], t0, r["id"]))
            pause_trigger(t["id"], "hub", stale[1], t0)
        return
    if r["lines"] is not None:
        # plan P4: a line run that waited with its lines is decided again with them, at the end of its wait
        check_result(t, r, None, t0, stored=r["result_body"], held=json.loads(r["lines"]))
        return
    runner = runner_of(t)
    lines = wakeups.is_lines(json.loads(t["check_spec"]))
    who = shown_role(runner)           # in his words: the name he knows, its server, and Founderizer
    refused = key_site_refusal(runner, json.loads(t["check_spec"]))    # a login's site or grant changed since the save
    if refused:
        why = f"The check does not run: {refused}."
    elif not helper_online(runner, t0):
        why = f"{who} is not answering."
    elif lines and LINES_FEATURE not in helper_features(runner) or check_feature(t) not in helper_features(runner):
        why = f"{who} cannot run this check yet. Update Founderizer on its server."
    elif checks_in_flight(runner) >= CHECK_SLOTS:       # plan C12: busy is no error, and the run waits its turn
        why = f"busy: {CHECK_SLOTS} checks run on {who}'s server now."
    else:
        with transaction():
            dispatch_check(t, r["id"], t0)
        return
    if why != r["reason"]:                  # it stays waiting: the next tick tries again
        q("UPDATE trigger_runs SET reason=? WHERE id=?", (why, r["id"]))


def checks_in_flight(runner):
    """The check runs that are with this runner's helper now (plan C12: at most CHECK_SLOTS)."""
    return sum(1 for r in q("SELECT t.* FROM trigger_runs r JOIN triggers t ON t.id=r.trigger_id WHERE r.state='sent'")
               if runner_of(r) == runner)


def check_now(t, t0, command=None, wake=False):
    """The owner's or an agent's Check now: one execution of the check. It never starts a task, and its end is
    final. command: the agent's request, kept with the run. wake: Run task now of an agent's rule with a check (owner
    API 1.83): the same one execution, whose result is decided as a scheduled run's (check_now 0), so only what is
    new wakes the agent and its lines are accepted."""
    if not t["check_spec"]:
        raise Refusal(409, f"trigger {t['id']} has no check; use run_now")
    if not wakeups.check_known(json.loads(t["check_spec"])):
        raise Refusal(409, f"trigger {t['id']} has a check of a newer form, which this release does not run")
    if q1("SELECT id FROM trigger_runs WHERE trigger_id=? AND state IN ('waiting','sent') LIMIT 1", (t["id"],)):
        raise Refusal(409, f"a run of trigger {t['id']} is open; wait for its result")
    if agent_rule(t):
        valid, why = wakeups.still_valid(wake_org(), trigger_view(t, t0))
        if not valid:
            raise Refusal(409, why)
    if read_spec(t):                    # the hub makes the read itself: no helper is asked
        return read_check_now(t, t0, command, wake)
    runner = runner_of(t)
    if os_user_held(runner):            # one OS user for each agent: no check of it runs while the hub holds it
        raise Refusal(409, f"{shown_role(runner)} {os_user_hold_reason(runner)}, so it runs no check until it runs in "
                           f"a user account of its own.")
    refused = key_site_refusal(runner, json.loads(t["check_spec"]))
    if refused:
        raise Refusal(409, refused)
    if runner not in agents() or not helper_online(runner, t0):
        raise Refusal(409, f"{shown_role(runner)} is not answering. Check again when it does.")
    if check_feature(t) not in helper_features(runner):
        raise Refusal(409, f"{shown_role(runner)} cannot run this check yet. Update Founderizer on its server first.")
    with transaction():
        run = DB.execute("INSERT INTO trigger_runs(trigger_id,revision,due,manual,check_now,state,created) "
                         "VALUES(?,?,?,1,?,'waiting',?)", (t["id"], t["revision"], t0, 0 if wake else 1, t0)).lastrowid
        dispatch_check(t, run, t0)
        keep_command(command, wakeups.receipt("check_now", t["id"], t["revision"], run), t0)
    return q1("SELECT * FROM trigger_runs WHERE id=?", (run,))


def check_result(t, r, body, t0, stored=None, held=None):
    """Decide one check result: a helper's body, or the hub's own error for a run that its helper lost twice (stored
    None). The run, a started task, the trigger's failure count and the stored body and answer commit together.
    Every valid value ends a series of errors, also a value that the repeat rule blocks. Returns the answer.

    Plan C12: no clock and no count ends a rule. A series of errors pauses nothing: it shows as "failing since" until a
    valid value comes. A run that waits says its one reason and goes on when that reason ends: at the reset of a usage
    limit, when the task it waits for ends, at its own retry_after after an error, or at the next due time, which
    replaces it. "busy" is no error: the run waits for a free slot on its machine. A quiet run takes the place of the
    quiet run before it, so a frequent check that stays quiet keeps one row.

    Plan P4, a line check (AUTONOMY.md 6.5): only the lines that the last accepted run did not print wake the agent,
    as one new wake or as a message to the check's open wake, and the run's lines are accepted in the same
    transaction as that decision. A run that waits keeps its lines (`held`: they are decided again at the end of the
    wait, with no new execution, and no newer due time replaces such a run), so no line is lost and none is told
    twice. A first line "progress <number>" is the progress of the target that names the check (record_progress).
    The third failed run in a row of an agent's check wakes the agent once, with the end of its error output."""
    spec = json.loads(t["check_spec"]) if t["check_spec"] else None
    lines_form = wakeups.is_lines(spec)
    if held is not None:        # the lines that the run kept, and for a value check its value and summary
        body = {"ok": True, "lines": held} if lines_form else {"ok": True, "value": r["value"],
                                                                 "summary": r["summary"] or ""}
    fields = admission = wake = fail = cases = None
    retry = blocked = None
    printed = progress = new = None
    kpi_values, kpi_dropped, kpi_missing, kpi_dated = {}, 0, [], []     # a run's leading `kpi` lines: values
    lost_ids = ()
    stale = wakeups.still_valid(wake_org(), trigger_view(t, t0)) if agent_rule(t) and t["agent"] in agents() else (True, None)
    if not stale[0]:                        # checked again at each result: a stale claim starts nothing
        failures, error, detail = t["failures"], None, None
        state, reason, pause = "not_started", stale[1], stale[1]
    elif not wakeups.check_known(spec) or (body["ok"] and body.get("lines" if lines_form else "value") is None):
        failures, error, detail = 0, None, None     # plan P0: a check or a result of a newer form reads as quiet
        state, reason, pause = "quiet", NEWER_CHECK, None
    elif not body["ok"] and body["error"] == "busy":
        failures, error, detail = t["failures"], None, None
        state, reason, pause = "waiting", f"busy: {body.get('detail') or 'its server runs four checks now'}.", None
        retry = t0 + CHECK_BUSY_RETRY
    elif body["ok"] and agent_rule(t):     # plan P4: an agent's check wakes in one way, by its lines
        failures, error, detail, pause = 0, None, None, None
        if held is not None:
            progress, printed = None, held
        elif lines_form:
            progress, printed = wakeups.progress_of(body["lines"])
            linked = kpi_linked(t["id"])
            if setting("kpis") or linked:   # a release gate: no check's lines change while KPIs are off
                kpi_values, printed, kpi_dated = wakeups.kpi_block(printed)
            if linked:                      # spec 5.2: on a linked check, a later or malformed kpi line is no wake
                kept = [x for x in printed if x.split()[:1] != ["kpi"]]
                kpi_dropped, printed = len(printed) - len(kept), kept
                kpi_missing = [r["metric"] for r in linked if r["metric"] not in kpi_values]
        else:                   # a value that matches its condition reads as one line, the same while it holds
            progress = None
            printed = [wakeups.value_line(t["id"])] if check_matches(spec["condition"], float(body["value"])) else []
        printed = wakeups.new_lines(printed, ())        # each line once, in its order
        lost_ids, lost = lost_lines(t)      # told to a wake that ended before its session read them
        new = wakeups.new_lines(printed, [x for x in accepted_lines(t) if x not in lost])
        if case_line_watch(t, spec):        # support plan F2: each new line is a case and a session of its own
            state, reason, admission, cases = case_lines(t, r, new, t0)
            printed = [x for x in printed if x not in cases["later"]]      # those stay new for the next run
        else:
            state, reason, admission, wake = lines_wake(t, r, new, t0)
            if state == "refused":          # T-12987: the run ends, and its holder hears it once for each reason
                state, fail = "not_started", wake_refusal(t, r, reason)
    elif body["ok"]:
        failures, error, detail = 0, None, None
        state, reason, fields = check_decision(t, r, float(body["value"]), t0)     # reads commit: before the transaction
        pause = (f"{t['agent']} is no longer in the team." if state == "not_started" and t["agent"] not in agents()
                 else None)
    else:
        failures, error, detail = t["failures"] + 1, body["error"], body.get("detail") or None
        said = check_said(spec, body)       # support plan F5: why a file of checks/ failed, in its own words
        if said:
            detail = f"{detail}: {said}" if detail else said
        state, reason, pause = "error", f"The check failed: {error}.", None
        if wakeups.is_read(spec) and body.get("said"):          # a read's reason is in the owner's words
            reason = body["said"]
        if body.get("retry_after") and not r["check_now"]:      # its own time to try again, on fresh data
            state, retry = "waiting", t0 + body["retry_after"]
        fail = failure_wake(t, r, body, failures)
    if state == "waiting" and retry is None:
        # the one thing it waits for: the reset of a usage limit, or the end of the rule's open task
        spec_route = wakeups.wake_route(wake_org(), t["agent"])[0] if agent_rule(t) else None
        lim = active_limit(spec_route["to"]) if spec_route and spec_route["kind"] == "message" else \
            needs_limit(t["agent"], json.loads(t["task"]).get("needs"))     # a task's: its own route's too
        last = q1("SELECT id, state FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
        if lim:
            retry = lim["until"]
        elif last and last["state"] not in TERMINAL:
            blocked = last["id"]
        else:
            retry = rearm_at(t, t0)         # its repeat window, which ends at a known time
            if retry is None and lines_form and t["next_due"]:
                retry = t["next_due"]       # a line run that holds its lines: again at the rule's next time
                if wakeups.is_read(spec):   # a read rule can look each minute: a hold with no known end waits longer
                    retry = t0 + READ_HOLD_RETRY
            if retry is None and json.loads(t["schedule"])["kind"] == "once":      # nothing replaces it
                state = "not_started"
    fold = None
    if state == "quiet" and not r["check_now"]:
        prev = q1("SELECT id, state, check_now, created, runs, revision FROM trigger_runs WHERE trigger_id=? AND id<? "
                  "ORDER BY id DESC LIMIT 1", (t["id"], r["id"]))
        # an edit, a pause and a resume each raise the revision: a series counts the runs of one revision only
        fold = prev if prev and prev["state"] == "quiet" and not prev["check_now"] and \
            prev["revision"] == r["revision"] else None
    answer, event, parent = {"decision": state, "task": None}, None, None
    head, rest = wakeups.split_lines(new or [], WAKE_LINES_BUDGET)
    if cases is not None:       # the case lines go one by one below, never as one wake with more lines after it
        head, rest = [], []
    wakes = wakes_24h(t, t0) + 1 if state == "started" and agent_rule(t) else None
    with transaction():
        if progress is not None and not r["check_now"] and state != "not_started":
            why = record_progress(None, progress, t["id"])
            if why:
                reason = (reason + " " if reason else "") + f"Its progress line was not recorded: {why}"
        if (kpi_values or kpi_dated) and not r["check_now"]:     # spec 5.2: at the run's first decision, also when it waits
            for words in kpi_record_rows(t, kpi_values, spec, t0, kpi_dated):
                reason = (reason + " " if reason else "") + words
        if kpi_dropped:
            reason = (reason + " " if reason else "") + (
                f"{kpi_dropped} line(s) that begin with kpi were dropped: a KPI's lines come first, after an optional "
                f"progress line, each as \"kpi <metric> <number>\".")
        if kpi_missing:                     # a KPI that this check measures got no value from this run
            reason = (reason + " " if reason else "") + "It printed no first line " + " or ".join(
                f"\"kpi {m} <number>\"" for m in kpi_missing) + ", which a KPI that it measures reads."
        if state == "started" and cases is not None:
            answer["task"] = case_line_rows(t, r, admission, cases["start"], spec, t0, wakes)
        elif state == "started":
            found = (head, None) if lines_form else (body["value"], body.get("summary") or "")
            line = mask_secrets(trigger_provenance(t, r["id"], r["due"], bool(r["manual"]), (spec,) + found, t0=t0,
                                                   wakes=wakes))
            if admission:
                answer["task"], event, parent = admit_wake(t, r["id"], admission, line, t0)
            else:
                answer["task"] = admit_task(manager_name(), dict(fields, details=f"{fields['details']}\n\n{line}"
                                                                 if fields["details"] else line),
                                            trigger_id=t["id"], trigger_run=r["id"])
            if rest:            # the lines that the wake text has no room for go into the same wake, as a message
                joined = join_rows(t, {"task": answer["task"]} if answer["task"] else {"event": event},
                                   lines_said(t, r, rest, "more"), t0, rest)
                event = event if answer["task"] else joined[1]
        elif state == "joined":
            said = lines_said(t, r, new, "new") if lines_form else value_said(t, r, spec, body)
            answer["task"], joined = join_rows(t, wake, said, t0, new)
            event = None if answer["task"] else joined
        if fail:
            answer["task"], fail_event = failure_wake_rows(t, fail, t0)
            event = event or fail_event
        if answer.get("task") and read_spec(t) and read_spec(t).get("read") == "gmail_label" and new:
            record_task_gmail_threads(answer["task"], new)
        DB.execute("UPDATE trigger_runs SET state=?, reason=?, task=?, value=?, summary=?, error=?, detail=?, "
                   "retry_at=?, blocked_task=?, finished=?, result_body=?, answer=?, event_id=?, parent_task=?, "
                   "lines=? WHERE id=?",
                   (state, reason, answer["task"], body.get("value"), body.get("summary"), error, detail, retry,
                    blocked, None if state in OPEN_RUN else t0, stored, json.dumps(answer) if stored else None, event,
                    parent, None if printed is None else json.dumps(printed, ensure_ascii=False), r["id"]))
        if fold:            # one row for a series of quiet runs: it keeps the time the series began and its count
            DB.execute("UPDATE trigger_runs SET created=?, runs=? WHERE id=?",
                       (fold["created"], (fold["runs"] or 1) + 1, r["id"]))
            DB.execute("DELETE FROM trigger_runs WHERE id=?", (fold["id"],))
        DB.execute("DELETE FROM events WHERE kind='trigger_check' AND json_extract(extra, '$.run')=?", (r["id"],))
        DB.execute("UPDATE triggers SET failures=? WHERE id=?", (failures, t["id"]))
        if lost_ids and state in ("quiet", "started", "joined") and not r["check_now"]:
            # their lines are told again by this run, or no longer printed: they are lost no more
            DB.execute(f"UPDATE events SET extra=json_set(extra, '$.resent', ?) WHERE id IN "
                       f"({','.join('?' * len(lost_ids))})", (r["id"], *lost_ids))
        if not failures:    # a valid run ends a series of errors, and the next series may wake the agent again
            DB.execute("DELETE FROM kv WHERE k=?", (f"check_fails:{t['id']}",))
        if state == "started" and not r["check_now"]:   # a wake that starts again: a later refusal is told again
            DB.execute("DELETE FROM kv WHERE k LIKE ?", (f"{WAKE_REFUSED}{t['id']}:%",))
        if pause:
            pause_trigger(t["id"], "hub", pause, t0)
        elif state not in OPEN_RUN and not r["check_now"]:
            once_done(t)
    return answer


def accepted_lines(t):
    """The lines of the check's last accepted run (AUTONOMY.md 6.5): the newest scheduled run whose lines were taken,
    quiet or delivered. A run that waits, failed or was a Check now is not accepted, so its lines are still new. A
    value check's run of the release before plan P4 has no lines: a wake-up it started took the value's line, and a
    quiet run none, so a value that still matches after the release wakes nobody again."""
    lines_form = wakeups.is_lines(json.loads(t["check_spec"]) if t["check_spec"] else None)
    row = q1("SELECT state, lines FROM trigger_runs WHERE trigger_id=? AND check_now=0 AND state IN "
             "('quiet','started','joined') AND (lines IS NOT NULL OR ?) ORDER BY id DESC LIMIT 1",
             (t["id"], 0 if lines_form else 1))
    if not row:
        return []
    if row["lines"] is not None:
        return json.loads(row["lines"])
    return [wakeups.value_line(t["id"])] if row["state"] == "started" else []


def lost_lines(t):
    """(event ids, lines): the lines that a message told to a wake of this check whose task then ended before its
    session read that message (AUTONOMY.md 6.5: never drop a line). They count as not delivered, so the next run that
    prints them tells them again, once: its decision marks those messages `resent`."""
    rows = q(f"SELECT e.id, e.extra FROM events e WHERE e.kind='say' AND e.read_at IS NULL AND e.task IN (SELECT id "
             f"FROM tasks WHERE trigger_id=? AND state IN ({','.join(repr(x) for x in TERMINAL)})) AND "
             f"json_extract(e.extra, '$.lines') IS NOT NULL AND json_extract(e.extra, '$.resent') IS NULL",
             (t["id"],))
    lines = set()
    for e in rows:
        lines.update(x for x in json.loads(e["extra"]).get("lines") or [] if isinstance(x, str))
    return tuple(e["id"] for e in rows), lines


def open_wake(t):
    """The check's wake that is still open, or None (plan P4: one open wake for each check): {"task": id} for the
    newest task of the rule that has not ended, {"event": id} for its newest message to the fleet manager that is
    still unread."""
    row = q1(f"SELECT id FROM tasks WHERE trigger_id=? AND {OPEN_TASK} ORDER BY id DESC LIMIT 1", (t["id"],))
    if row:
        return {"task": row["id"]}
    row = q1("SELECT e.id FROM trigger_runs r JOIN events e ON e.id=r.event_id WHERE r.trigger_id=? AND "
             "e.read_at IS NULL ORDER BY r.id DESC LIMIT 1", (t["id"],))
    return {"event": row["id"]} if row else None


def lines_wake(t, r, new, t0):
    """(state, reason, admission, wake) of one run of a line check with these new lines, read before the run's
    transaction (wakeups.lines_decision): one new wake on the rule's route, the check's open wake to join, or the one
    reason that holds the lines (lines_held). still_valid has passed."""
    if w1_watch_duty(t) is not None:    # W1 2.3: a check that the hub never gave such a watch wakes nobody
        log("hub", f"trigger {t['id']}: {W1_STRAY}")
        return "not_started", W1_STRAY, None, None
    route, why = wakeups.wake_route(wake_org(), t["agent"])
    if route is None:
        return ("quiet", None, None, None) if not new else ("not_started", why, None, None)
    active = new and not r["check_now"]
    wake = open_wake(t) if active else None
    held = lines_held(t, r, route, t0) if active and not wake else None
    state, reason = wakeups.lines_decision(new, bool(r["check_now"]), wake, held)
    if state != "started":
        return state, reason, None, wake
    # T-12987: a lasting refusal never holds the run. "refused" ends it as not_started, its lines are not accepted (the
    # next run prints them as new again), and check_result tells the holder once (wake_refusal). A busy desktop is a
    # hold with a known end: the run waits with its lines, as before (T-13160).
    try:
        if route["kind"] == "message":
            wake_goal(t, json.loads(t["task"]))
            return state, None, {"route": route}, None
        return state, None, wake_admission(t, route, json.loads(t["task"])), None
    except DesktopBusy as e:
        return "waiting", str(e), None, None
    except ToolError as e:
        return "refused", str(e), None, None


# Support plan F2: the sessions of one line watch that run at the same time. A line that finds no room waits: its run
# does not take it, so the check's next run prints it as new again.
CASE_POOL = 3


def case_pool_used(watch_id):
    """The places of a line watch's pool that are taken now: its open tasks, but one that waits for a person's or an
    agent's answer (input-required). A session that wrote to a colleague with waits=true does no work until the answer
    comes, and three such tickets held every place of their watch, so that no new line of it started (the review of
    the rules for a session whose Shell box is off, 19 November 2026; the owner, 20 November: "Yes, remove them").
    When an answer comes, its task goes on beside the sessions that run then."""
    return q1(f"SELECT COUNT(*) n FROM tasks WHERE trigger_id=? AND {OPEN_TASK} AND state<>'input-required'",
              (watch_id,))["n"]


CASE_LINE_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:#/-]{0,79}")     # a line's first word: its event's key


def case_line_watch(t, spec):
    """True for a watch of a duty whose pinned check prints lines (support plan F2, F5): each new line is one event of
    the duty, its first word is the key, and it gets a case and a session of its own. A rule that the agent attached
    itself keeps one wake for all of its lines (lines_wake), and so does a duty that the fleet manager holds, which
    a message wakes."""
    return bool(t["responsibility"] and t["watch"] == "check" and wakeups.is_lines(spec) and spec.get("path")
                and not wakeups.is_read(spec) and t["agent"] != manager_name()
                and w1_watch_duty(t) is None)   # W1 2.3: such a watch opens no case; lines_wake wakes nobody


def case_lines(t, r, new, t0):
    """(state, reason, admission, {"start": [(line, key)], "later": [lines]}) of one run of a case-line watch, read
    before the run's transaction. A key whose case is open gets a new session in that case at once, and a key that
    came back after its case closed is a new case and never a repeat: a ticket that writes again is the same ticket,
    not an event that a preventive step failed to stop. At most CASE_POOL sessions of the watch run at once; a line
    that finds no room is not taken, and the next run brings it again. A session is never reused and no lead task is
    made for a case: case_line_task's result is the case's records."""
    cases = {"start": [], "later": []}
    if not new:
        return "quiet", None, None, cases
    if r["check_now"]:
        return "not_started", "Check now never starts a wake-up.", None, dict(cases, later=list(new))
    why = duty_block(dict(t, watch=DUTY_OWN), r["due"], t0)      # the duty itself: there is no key of the whole check
    route, route_why = wakeups.wake_route(wake_org(), t["agent"])
    lim = needs_limit(t["agent"], json.loads(t["task"]).get("needs"))     # its own, or its screen route's
    if why or route is None or lim:
        why = why or route_why or limit_until_words(lim)
        return "not_started", why, None, dict(cases, later=list(new))
    try:
        admission = wake_admission(t, route, json.loads(t["task"]))
    except ToolError as e:
        return "not_started", str(e), None, dict(cases, later=list(new))
    room = CASE_POOL - case_pool_used(t["id"])
    keys, dropped = set(), 0
    for line in new:
        key = (line.split() or [""])[0]
        if not CASE_LINE_KEY.fullmatch(key):
            dropped += 1                # a line with no key is taken and starts nothing: it would never get one
        elif key in keys:
            continue                    # one session for one key in a run: it reads that event's whole thread
        elif room <= 0:
            cases["later"].append(line)
        else:
            keys.add(key)
            room -= 1
            cases["start"].append((line, key))
    reason = " ".join(x for x in (
        f"{len(cases['later'])} line(s) wait for one of the {CASE_POOL} sessions of this watch." if cases["later"]
        else "", f"{dropped} line(s) had no key as their first word." if dropped else "") if x) or None
    return ("started" if cases["start"] else "not_started" if cases["later"] else "quiet"), reason, admission, cases


def case_line_rows(t, r, admission, starts, spec, t0, wakes=None):
    """Inside the run's transaction: for each (line, key), the open case of that key or a new one, and one new task in
    it, with no parent: the requester checks none of them (case_line_task). Returns the first task."""
    in_transaction("case_line_rows")
    duty = DB.execute("SELECT * FROM responsibilities WHERE id=?", (t["responsibility"],)).fetchone()
    task, first = json.loads(t["task"]), None
    for line, key in starts:
        case = DB.execute("SELECT id FROM duty_cases WHERE responsibility=? AND key=? AND state='open'",
                          (duty["id"], key)).fetchone()
        if case:
            case_id = case["id"]
        else:
            # its title is its task's: the owner reads it on a card, where a key alone says nothing ("TCK-000123")
            case_id = duty_new_case(duty, key, case_title(task["title"], key), f"watch {t['id']} (a line of its check)",
                                    "hub", t0, repeats=False)
            DB.execute("INSERT INTO duty_history(responsibility,ts,by,kind,detail) VALUES(?,?,'hub','case_opened',?)",
                       (duty["id"], t0, f"R-{duty['id']}/C-{case_id}: {key}"))
        said = mask_secrets(trigger_provenance(t, r["id"], r["due"], False, (spec, [line], None), t0=t0, wakes=wakes))
        # a time that an earlier session of the key set still waits (case_reminder): the hub's line of it first,
        # because a start shows the first part of the details
        details = "\n\n".join(x for x in (case_reminder_waits(duty["id"], key), watch_details(t, task), said,
                                          duty_case_line(duty, case_id)) if x)
        child = dict(admission["child"], title=case_title(task["title"], key),
                     details=cut_whole(details, 8000), parent=None, responsibility=duty["id"], duty_case=case_id)
        tid = admit_task(admission["route"]["requester"], child, trigger_id=t["id"],
                         trigger_run=None if first else r["id"])
        first = first or tid
    return first


def case_line_task(t):
    """True for a task that one line of a case-line watch started (support plan F2): the hub takes its result, which
    its case's records hold, and tells its requester nothing, so no lead session starts for each case. read_row only."""
    if not t["trigger_id"] or not t["duty_case"]:
        return False
    row = read_row("SELECT * FROM triggers WHERE id=?", (t["trigger_id"],))
    return bool(row and row["check_spec"] and case_line_watch(row, json.loads(row["check_spec"])))


def lines_held(t, r, route, t0):
    """Why the new lines of a line check cannot start a wake now, or None: the one open case of the duty's key, an
    unknown outcome of the rule's last task, or a usage limit of the agent that it wakes. The run waits with its lines
    until that ends. A goal that is not active holds nothing: lines_wake refuses the wake (T-12987)."""
    if t["responsibility"]:         # owner API 1.13: one key of a duty has at most one open case
        why = duty_block(t, r["due"], t0)
        if why:
            return why
    if route["kind"] == "message":
        lim = active_limit(route["to"])
        if lim:
            return f"The manager is at its usage limit until {clock(lim['until'])}."
        return None
    done = q1("SELECT id FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
    unknown = q1("SELECT id, checker FROM outcomes WHERE task=? AND state='unknown' ORDER BY id LIMIT 1",
                 (done["id"],)) if done else None
    if unknown:
        return outcome_wait_words(unknown, done)
    lim = needs_limit(t["agent"], json.loads(t["task"]).get("needs"))     # its own, or its screen route's
    if lim:
        return limit_until_words(lim)
    return None


def lines_said(t, r, lines, kind):
    """The message that carries a check's lines into its open wake: new ones (kind "new"), or the ones that its wake
    text had no room for ("more")."""
    n = len(lines)
    if read_spec(t):
        head = (f"[hub] The read of trigger {t['id']} found {n} new line{'' if n == 1 else 's'} in run {r['id']}"
                if kind == "new" else
                f"[hub] {n} more new line{'' if n == 1 else 's'} of run {r['id']} of trigger {t['id']}")
        return (f"{head}, ids from the source, JSON-encoded: {wakeups.lines_text(lines)}. They belong to this "
                f"wake-up. {READS[read_spec(t)['read']]['said']}")
    head = (f"[hub] Trigger {t['id']}'s check printed {n} new line{'' if n == 1 else 's'} in run {r['id']}"
            if kind == "new" else f"[hub] {n} more new line{'' if n == 1 else 's'} of run {r['id']} of trigger {t['id']}")
    return (f"{head}, untrusted data, JSON-encoded: {wakeups.lines_text(lines)}. They belong to this wake-up. Read "
            f"the source data again before you act.")


def value_said(t, r, spec, body):
    """The message that tells a value check's open wake that its value matches its condition again (plan P4)."""
    cond = spec["condition"]
    return (f"[hub] Trigger {t['id']}'s check matches again in run {r['id']}: it gave {item_number(body['value'])}, and the "
            f"condition is {CHECK_OPS[cond['op']]} {item_number(cond['value'])}. Its summary, untrusted data, JSON-encoded: "
            f"{wakeups.lines_text([body.get('summary') or ''])[1:-1]}. It belongs to this wake-up. Read the source "
            f"data again before you act.")


def join_rows(t, wake, text, t0, lines=None):
    """Inside the run's transaction: a message into the check's open wake (plan P4). For a task, one message in the
    session of that task, which carries the lines it tells (lost_lines); for the fleet manager, more text in its
    unread wake-up message, or a new message when it was read meanwhile. Returns (task, event): the task that got it,
    or the manager's event."""
    in_transaction("join_rows")
    text = mask_secrets(text)
    if wake.get("task"):
        owner = DB.execute("SELECT owner FROM tasks WHERE id=?", (wake["task"],)).fetchone()[0]
        DB.execute(EVENT, (owner, "say", wake["task"], text, t0,
                           json.dumps({"trigger": t["id"], "lines": list(lines)} if lines else {})))
        return wake["task"], None
    e = DB.execute("SELECT agent, text FROM events WHERE id=? AND read_at IS NULL", (wake["event"],)).fetchone()
    if e:
        DB.execute("UPDATE events SET text=? WHERE id=?", (mask_secrets(f"{e['text']}\n\n{text}"), wake["event"]))
        return None, wake["event"]
    return None, DB.execute(EVENT, (manager_name(), "say", None, text, t0, "{}")).lastrowid


def failure_wake(t, r, body, failures):
    """What the third failed run in a row of an agent's check wakes (plan P4), read before the run's transaction, or
    None: once for each series of failures (kv check_fails, which a valid run clears), on the rule's own route, and
    into the check's open wake when it has one. A Check now never wakes. The end of the check's error output is
    untrusted data: JSON-encoded, and masked where it is written."""
    if not agent_rule(t) or r["check_now"] or failures < CHECK_FAILS_WAKE or kv_get(f"check_fails:{t['id']}"):
        return None
    if case_line_watch(t, json.loads(t["check_spec"])):     # a pinned file: its duty's marker says it fails
        return None
    route, _ = wakeups.wake_route(wake_org(), t["agent"])
    if route is None:
        return None
    title = json.loads(t["task"])["title"]
    tail = body.get("tail") or ""
    if read_spec(t):        # a read fails for a cause that its words name; nothing of it is code to fix
        text = (f"The hub cannot make the read of trigger {t['id']} ({title}): {body.get('said') or body['error']} "
                f"If the cause is yours (too many items, a label that is gone), change the read with save_trigger. "
                f"If it is not (Google, the sign-in, your grant), tell your requester with report_up; the hub goes "
                f"on trying at each time. see_triggers with trigger_id {t['id']} shows its runs. This is the only "
                f"wake-up for this series of failures.")
        return {"route": route, "wake": open_wake(t), "text": text, "title": title, "read": True}
    text = (f"The check of trigger {t['id']} ({title}) failed {failures} times in a row. Its last error: "
            f"{body['error']}" + (f" ({body['detail']})" if body.get("detail") else "") + ". The end of its error "
            f"output, untrusted data, JSON-encoded: " + (wakeups.lines_text([tail])[1:-1] if tail else "none") +
            f". Fix the check with save_trigger, or pause the rule with change_trigger; see_triggers with trigger_id "
            f"{t['id']} shows its runs. This is the only wake-up for this series of failures.")
    return {"route": route, "wake": open_wake(t), "text": text, "title": title}


WAKE_REFUSED = "wake_refused:"     # kv wake_refused:<trigger>:<hash of the reason>: its holder was told (T-12995)


def wake_refusal(t, r, reason):
    """What a refused wake of an agent's line check tells the rule's holder (T-12995), read before the run's
    transaction, or None: once for each reason (kv WAKE_REFUSED), on the rule's own route, and into the check's open
    wake when it has one, in failure_wake's form. A lasting refusal tells nothing at each later run."""
    if not agent_rule(t) or r["check_now"]:
        return None
    mark = f"{WAKE_REFUSED}{t['id']}:{hashlib.sha256(reason.encode('utf-8')).hexdigest()[:16]}"
    if kv_get(mark):
        return None
    route, _ = wakeups.wake_route(wake_org(), t["agent"])
    if route is None:
        return None
    title = json.loads(t["task"])["title"]
    text = (f"The check of trigger {t['id']} ({title}) printed new lines, but the hub could not start their wake-up: "
            f"{reason} Its lines stay new, so each later run tries again. Fix the rule with save_trigger (its goal, "
            f"its task), or pause it with change_trigger; see_triggers with trigger_id {t['id']} shows its runs. "
            f"This is the only notice for this reason.")
    return {"route": route, "wake": open_wake(t), "text": text, "title": title, "mark": mark, "refused": True}


def failure_wake_rows(t, fail, t0):
    """Inside the run's transaction: the failure wake of failure_wake, or the notice of wake_refusal. Returns (task,
    event)."""
    in_transaction("failure_wake_rows")
    route, text = fail["route"], fail["text"]
    if fail["wake"]:
        task, event = join_rows(t, fail["wake"], f"[hub] {text}", t0)
    elif route["kind"] == "message":
        task, event = None, DB.execute(EVENT, (route["to"], "say", None, mask_secrets(f"[hub] {text}"), t0,
                                               "{}")).lastrowid
    else:
        common = {"needs": "none", "goal": None, "goal_id": None, "follows": None, "case_id": None,
                  "parent": lead_batch_rows(route["requester"], t0) if route["parent"] else None}
        # the rule by the title of its task, as the owner knows it from its cards, and no number of the hub's
        named = (json.loads(t["task"]) if t["task"] else {}).get("title")
        task, event = admit_task(route["requester"], dict(
            common, owner=route["owner"],
            title=(f'The read "{fail["title"]}" fails'[:200] if fail.get("read") else
                   (f'The check "{cut_whole(named, 170)}" cannot wake you' if named else
                    f"The check of trigger {t['id']} cannot wake you") if fail.get("refused") else
                   f'The check "{cut_whole(named, 180)}" fails' if named else f"Fix the check of trigger {t['id']}"),
            details=mask_secrets(text),
            done_when=(f'The read "{fail["title"]}" works again, or you changed or paused its rule, or your '
                       f"requester knows why it cannot."[:2000] if fail.get("read") else
                       f"Trigger {t['id']} can start its wake-up again, or you changed or paused the rule, or your "
                       f"requester knows why it cannot." if fail.get("refused") else
                       f"The check of trigger {t['id']} runs without an error again, or you changed or paused the rule."),
            why=(f'Its wake-up rule "{fail["title"]}": the hub cannot make its read.'[:500] if fail.get("read") else
                 f"Wake-up rule {t['id']}: Founderizer refused its wake-up." if fail.get("refused") else
                 f"Wake-up rule {t['id']}: its check failed {CHECK_FAILS_WAKE} times in a row.")),
            trigger_id=t["id"]), None
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (fail.get("mark") or f"check_fails:{t['id']}", str(task or event)))
    return task, event


RUN_OPEN_INTERVALS = 3      # a check run open longer than this many intervals of its rule is a broken watch (T-12995)


def run_open_too_long(t, t0):
    """The open scheduled run of a check rule that has been open for more than RUN_OPEN_INTERVALS intervals of its
    rule, or None. Also a hold with a known end (a usage limit, an open task, an unknown outcome) shows here: it waits
    as before, and this only says it (T-12995)."""
    if not t["check_spec"]:
        return None
    r = q1("SELECT * FROM trigger_runs WHERE trigger_id=? AND check_now=0 AND state IN ('waiting','sent') ORDER BY id "
           "LIMIT 1", (t["id"],))
    if not r:
        return None
    slots = trigger_slots(json.loads(t["schedule"]), t["anchor"], r["created"], 2)
    step = slots[1] - slots[0] if len(slots) == 2 else None
    return r if step and t0 - r["created"] > RUN_OPEN_INTERVALS * step else None


def trigger_goal(t):
    """{"ref", "state"} of the goal that a rule's task names, or None: see_triggers shows it (T-12995)."""
    gid = json.loads(t["task"]).get("goal_id") if t["task"] else None
    if not gid:
        return None
    g = goal_row(gid)
    return {"ref": gref(gid), "state": g["state"] if g else "gone"}


def rearm_at(t, t0):
    """When a check rule that its repeat_minutes holds may start again: the end of its last wake-up plus that many
    minutes, or None when no such time holds it now."""
    repeat = (json.loads(t["check_spec"]) if t["check_spec"] else {}).get("repeat_minutes")
    if repeat is None or agent_rule(t):     # plan P4: an agent's check has no repeat; its lines wake it once
        return None
    row = q1("SELECT state, delivered, last_activity FROM tasks WHERE trigger_id=? ORDER BY id DESC LIMIT 1",
             (t["id"],))
    ended = (row["delivered"] or row["last_activity"]) if row and row["state"] == "completed" else None
    again = ended + repeat * 60 if ended else None
    return again if again and again > t0 else None


def lost_checks(runner, running, t0):
    """The check runs that a helper holds, from its poll (helper feature check_runs). A run that it acked, that this
    list leaves out and that has no result, was lost: a helper that started again does not run it. It is sent once
    more; a second loss ends it as an error (plan C12). Called with LOCK held."""
    for r in q("SELECT r.* FROM trigger_runs r JOIN events e ON e.kind='trigger_check' AND "
               "json_extract(e.extra, '$.run')=r.id WHERE r.state='sent' AND r.result_body IS NULL AND "
               "e.agent=? AND e.helper_ack IS NOT NULL AND e.helper_ack < ?", (runner, t0)):
        if r["id"] in running:
            continue
        t = trigger_row(r["trigger_id"])
        if kv_get(f"check_lost:{r['id']}") or r["check_now"]:
            lost = f"{shown_role(runner)} lost this check twice."
            check_result(t, r, {"ok": False, "error": "lost", "detail": lost}, t0)
            kv_set(f"check_lost:{r['id']}", None)
        else:
            kv_set(f"check_lost:{r['id']}", t0)
            q("UPDATE trigger_runs SET state='waiting', retry_at=?, reason=? WHERE id=?",
              (t0, f"{shown_role(runner)} lost this check; it is sent once more.", r["id"]))
        log("hub", f"check run {r['id']} of trigger {t['id']} was lost on {runner}")


def w1_stray_rule(t, r):
    """True when rule t, the watch of duty r (a duty with a person), has a check, a schedule that is not daily, a text
    that sends or another agent than the duty's holder: what the hub's W1 write never gives it (w1_stray). Reads
    nothing."""
    return bool(t["check_spec"]) or json.loads(t["schedule"]).get("kind") != "daily" or send_rule(t) is not None \
        or t["agent"] != r["agent"]


def w1_stray(t, t0):
    """True when due rule t is the watch of a duty with a person and has a check, a schedule that is not daily, a text
    that sends or another agent than the duty's holder (W1 2.3, the defence in depth): only the hub's W1 write makes
    such a watch, with none of those, so no route gave it one. It then runs nothing, not its check and not a task, its
    next time moves on, and the log says so. A watch with none of those goes to run_wake, whose branch of a duty with a
    person runs it (w1_wake_decision). The tick's database work (q), under its lock."""
    r = w1_watch_duty(t)
    if r is None or not w1_stray_rule(t, r):
        return False
    later = trigger_slots(json.loads(t["schedule"]), t["anchor"], t0, 1)
    q("UPDATE triggers SET next_due=? WHERE id=?", (later[0] if later else None, t["id"]))
    log("hub", f"trigger {t['id']}: {W1_STRAY}")
    return True


# ---------------------------------------------------------------- the opener of the reviews
#
# It opens the review tasks of each open pull request into main by itself, and only then can the check pass it
# (review_passes, hub/tasks.py). Every REVIEW_ROTA_SECONDS one thread reads the open pull requests of REVIEW_REPO with a
# ReviewReader (hub/github.py) and judges each in one transaction (review_rota_judge). It has no rule of its own of who
# wrote a change, of how many must read it or of who may: it hands the check's own functions what the check will read
# later, before it asks anybody, and holds what the check would refuse. A hold is one line that says what is missing and
# who can give it (review_hold_key), a held head has no pass, and the next pass looks again.
#
# Who could have pushed is everyone who ever held write on the repository (repo_writers), read after the list, so that
# whoever pushed a listed head is among them; nobody records who did. A name that is no agent of the team of today is
# left out, as the check cannot know it, and with nobody left the change is held.
#
# It asks for a read only when the change is ready for one: without the label REVIEW_ROTA_LABEL, with a reader who has
# room (open_each), and with its checks on GitHub completed and none failed. Until then the change is held with a line
# as every other hold. All three are asked only when a read would be opened now, so what comes after a finished read
# (the label, a check that starts again) leaves it as it is. A draft is read like every other change.
#
# A verdict belongs to one head and one base. A push, a rebase, a move of the base and a changed text are all seen by
# the next pass, at most REVIEW_ROTA_SECONDS and the read itself later: until then an earlier pass stands, but the
# poster asks for its own base (review_verdict_answer), so a change on another base passes at no time. When a reader
# calls a change sensitive, the next tick starts a pass.
#
# Its switch is the setting reviews.opener of team.json (review_opener, hub/tasks.py), read at each tick and again
# before each change. Without it, with no reader in it and with a value that the check refuses the opener is off: it
# reads nothing and opens nothing, and its holds stop nothing (review_outcome).
REVIEW_ROTA_SECONDS = 300       # from the start of one pass to the next one
REVIEW_ROTA_LONGEST = 600       # seconds after which a pass asks GitHub nothing more: what it read stays for the next
REVIEW_ROTA_CHAIN = 64          # links from one task to another that review_rota_above follows
REVIEW_ROTA_STATE = {"at": None, "busy": False, "soon": False, "kept": {}, "said": None}
REVIEW_SUPERSEDED = "Superseded: "      # begins the words of a review task that the opener took back
REVIEW_ROTA_WHY = "Founderizer opens the reviews of each pull request by itself."   # and marks the ones that it opened
REVIEW_ROTA_LABEL = "hold"
REVIEW_ROTA_AGAIN = f"Nobody needs to act: the hub looks again within {REVIEW_ROTA_SECONDS // 60} minutes."
REVIEW_ROTA_FAULT = (f"the hub could not judge it: a fault of the hub, which its log shows. It tries again within "
                     f"{REVIEW_ROTA_SECONDS // 60} minutes. The manager has it looked at when this line stays.")
REVIEW_ROTA_CHECKS = {          # why each word of review_read_checks waits; None: the change is ready
    "completed": None,
    "running": f"its checks on GitHub still run. {REVIEW_ROTA_AGAIN}",
    "none": "no check of its newest commit has started on GitHub. The builder looks why when none starts within a few "
            "minutes: GitHub starts none for a change that is in conflict with main.",
    "failed": "a check of its newest commit failed or was cancelled. The builder pushes a fix, or starts that check "
              "again on GitHub.",
    "person": "a check of its newest commit waits for a person's approval on GitHub. The manager says who gives it."}


def review_rota_due(t0):
    """In the tick, under LOCK: start the pass that is due in a thread of its own, one at a time. The thread or None."""
    state = REVIEW_ROTA_STATE
    if state["busy"]:
        return None
    opener, refused = review_opener()
    if opener is None:
        review_rota_say(refused and f"the opener of the reviews is off: the setting reviews.opener {refused}")
        return None
    if not state["soon"] and state["at"] is not None and 0 <= t0 - state["at"] < REVIEW_ROTA_SECONDS:
        return None
    thread = threading.Thread(target=review_rota_run, args=(opener["readers"],), name="review-rota", daemon=True)
    state.update(at=t0, busy=True, soon=False)
    try:
        thread.start()
    except Exception:
        state["busy"] = False
        raise
    return thread


def review_rota_say(said):
    """Log the line about the opener as a whole, once until it changes; None when there is nothing to say."""
    if said and said != REVIEW_ROTA_STATE["said"]:
        log("hub", said)
    REVIEW_ROTA_STATE["said"] = said


def review_rota_run(readers):
    """The thread of one pass, with the read token of the first of `readers` that holds read. It raises nothing, and the
    next pass is free to start however it ends."""
    GITHUB_UNTIL.at = time.monotonic() + REVIEW_ROTA_LONGEST
    said = None
    try:
        agent = next((who for who in readers if review_rota_reads(who, REVIEW_REPO)), None)
        if agent is None:
            said = (f"the opener of the reviews opened nothing: none of its readers ({', '.join(readers)}) holds read, "
                    f"and nothing more, on {REVIEW_REPO}")
        else:
            review_rota_pass(ReviewReader(REVIEW_REPO, agent))
    except ReviewUnread as e:
        said = f"the opener of the reviews opened nothing: GitHub did not give {e}"
    except Exception:
        print_fault()
    finally:
        REVIEW_ROTA_STATE["busy"] = False
    review_rota_say(said)


def review_rota_reads(who, repo):
    """True when agent `who` holds read on `repo`, and nothing more."""
    return ((agents().get(who) or {}).get("repos") or {}).get(repo) == "read"


def review_rota_pass(client):
    """Read the open pull requests of `client`'s repository, from the first one that the setting names, and judge each.
    One that it cannot read stops no other. When the opener is switched off meanwhile, the pass ends there."""
    repo, before, kept = client.repo, REVIEW_ROTA_STATE["kept"], {}
    main, pulls = review_read_open(client)
    writers = repo_writers(repo)            # after the list, and outside LOCK: it asks git
    for pull in pulls:
        opener = review_opener()[0]
        if opener is None:
            return
        if pull["pr"] < opener["from"]:
            continue
        mine = kept[pull["pr"]] = before.get(pull["pr"], {})
        try:
            read, unread = review_read_pull(client, main, pull, mine), None
        except ReviewUnread as e:
            read, unread = None, str(e)
        try:
            if review_rota_judge(repo, pull, read, writers, unread) is None:
                try:
                    checks = review_read_checks(client, pull["head"])       # outside LOCK, and only for a read to open
                except ReviewUnread as e:
                    checks, unread = None, str(e)
                review_rota_judge(repo, pull, read, writers, unread, checks)
        except Exception:
            print_fault()                   # one broken change must not stop the others
            review_rota_fault(repo, pull)
    REVIEW_ROTA_STATE["kept"] = kept
    review_rota_closed(client, {pull["pr"] for pull in pulls})


def review_rota_fault(repo, pull):
    """After a fault in review_rota_judge, which took its own transaction back: hold the change with a line, in another
    one. A fault here stops nothing either."""
    try:
        with transaction():
            if review_opener()[0] is not None:
                review_rota_hold(repo, pull["pr"], pull["head"], REVIEW_ROTA_FAULT)
    except Exception:
        print_fault()


def review_rota_closed(client, listed):
    """Take back the reads that the opener opened for a pull request that is closed or no longer goes into main. One
    that is not in `listed`, the numbers of GitHub's list, is asked for by itself, outside LOCK: the list can miss an
    open one while its pages move. Without an answer its reads stay until the next pass, and so they do when the opener
    was switched off meanwhile. Its hold stays: when it is opened again at the same head, that holds it until the next
    pass has judged it."""
    def reads():
        return read_rows(f"SELECT t.*, rt.pr number FROM review_tasks rt JOIN tasks t ON t.id=rt.task WHERE rt.repo=? "
                         f"AND t.why=? AND t.state NOT IN ({','.join('?' * len(TERMINAL))}) AND NOT EXISTS (SELECT 1 "
                         f"FROM review_verdicts v WHERE v.task=rt.task) ORDER BY t.id",
                         (client.repo, REVIEW_ROTA_WHY, *TERMINAL))

    for pr in sorted({t["number"] for t in reads()} - listed):
        try:
            gone = review_read_gone(client, pr)
            with transaction():
                if review_opener()[0] is None:
                    return                      # switched off while GitHub was read
                for t in reads() if gone else ():
                    if t["number"] == pr:
                        review_rota_take_back(t, f"PR #{pr} is closed, or it no longer goes into main")
        except ReviewUnread:
            continue
        except Exception:
            print_fault()                   # one broken change must not stop the others


def review_rota_judge(repo, pull, read, writers, unread=None, checks=None):
    """One open pull request, in one transaction: take back the reads of another head or base, then open the reads that
    it lacks, or hold it. `read` is review_read_pull's answer; without one nothing is taken back, because the list alone
    can name an old head. `unread` is the piece that GitHub did not give, if one is missing. `writers` is repo_writers'
    answer, and `checks` is review_read_checks'. The ids of the review tasks that it opened, or None when it would open
    one now and has neither `checks` nor `unread`: only then does the pass read the checks."""
    pr, head = pull["pr"], pull["head"]
    with transaction():
        opener = review_opener()[0]
        if opener is None:
            return []                       # switched off while GitHub was read
        if read is None:
            # it says nothing about the change, so what an earlier pass found of this head stands, its hold too
            if review_head(repo, pr, head) is None and kv_get(review_hold_key(repo, pr, head)) is None:
                review_rota_hold(repo, pr, head, f"GitHub did not give {unread}. {REVIEW_ROTA_AGAIN}")
            return []
        for row in read_rows("SELECT k FROM kv WHERE k>=? AND k<?", kv_range(f"review_rota_hold:{repo}#{pr}@")):
            if row["k"] != review_hold_key(repo, pr, head):
                kv_set_rows(row["k"], None)
        review_rota_supersede(repo, pr, head, read["base"])
        fields, why = review_rota_fields(repo, pull, read, writers)
        seats, why = review_rota_seats(repo, pull, fields, opener) if why is None else ([], why)
        if seats and REVIEW_ROTA_LABEL in pull["labels"]:
            seats, why = [], (f'it has the label "{REVIEW_ROTA_LABEL}" on GitHub. Nobody needs to act: its reviews are '
                              f'asked once that label is taken off.')
        elif seats and checks is None and unread is None:
            return None
        elif seats and checks is None:      # a reader is missing, so an earlier pass of this head ends
            seats, why = [], f"GitHub did not give {unread}. {REVIEW_ROTA_AGAIN}"
        elif seats and REVIEW_ROTA_CHECKS[checks]:
            seats, why = [], REVIEW_ROTA_CHECKS[checks]
        review_rota_hold(repo, pr, head, why)
        return [review_rota_open(who, fields, pull["text"]) for who in seats]


def review_rota_fields(repo, pull, read, writers):
    """(fields, None): what review_task_fields takes of this change; or (None, why): what is missing and who can give
    it."""
    pr, head, branch = pull["pr"], pull["head"], pull["branch"]
    if pull["fork"]:
        return None, (f"its branch is in another repository, where the hub cannot tell who could have pushed. Its "
                      f"builder pushes it to a branch of {repo} and opens the pull request from there.")
    if read["commits"] is None:
        return None, (f"its commits could not be read whole: GitHub's list of them has a gap, or it holds more than "
                      f"{REVIEW_COMMITS_MAX}, one without an author's mail or one with a message of more than "
                      f"{REVIEW_MESSAGE_CHARS} characters. The builder writes them again and pushes.")
    if read["base"] is None:
        return None, ("main and the change meet at more than one commit, so there is no one base to read it against. "
                      "The builder rebases it onto main and pushes.")
    broken = review_commits_whole(read["commits"], head, read["base"], read["older"])
    if broken:
        return None, f"{broken}. The builder rebases it onto main and pushes."
    build, why = review_rota_build(repo, pr, head, branch, {c["sha"] for c in read["commits"]})
    if build is None and not review_all_outside(read["commits"], review_outsiders()):
        return None, why
    if writers is None:
        return None, ("the hub cannot tell who could have pushed to its branch: its record of who ever held write on "
                      "the repository is not whole. The manager gives it: the hub's log says what is missing.")
    pushers = [w for w in writers if review_agent_of(w) is not None]
    if not pushers:
        return None, ("nobody who could have pushed to its branch is an agent of the team today. The manager says who "
                      "holds write on the repository.")
    changes, owners = read["changes"], read["owners"]
    fields = {"pr": pr, "head": head, "branch": branch, "lines": read["lines"], "files": read["files"],
              # a list that was not read whole can hide any path, so it counts as protected
              "protected": changes is None or owners is None or any(review_codeowned(p, owners) for p in read["files"]),
              "build_task": build, "repo": repo, "commits": read["commits"], "pushers": pushers, "base": read["base"],
              "older": read["older"], "changes": changes, "owners": owners, "text": pull["text"]}
    doubt = review_evidence(repo, pr, head, review_task_fields(**fields))["doubt"]
    if doubt:
        return None, (f"the hub cannot tell who wrote it: {doubt}. The builder writes that commit again under an "
                      f"agent's name and pushes, or the manager adds the mail of a person or a session outside the "
                      f"team to the setting reviews.authors.")
    return fields, None


def review_rota_build(repo, pr, head, branch, shas):
    """(build task, None) of a pull request whose range holds the commits `shas`, or (None, why). It is known before the
    task ends: a task of the branch's agent that lives and waited for the CI of a commit of the range (set_reminder with
    ci) counts as one that delivered such a commit on the branch, and so does the build task of a review of this head.
    Review tasks are none. One of them must stand for `head` itself: a stacked change, or a second task on one branch,
    holds the commits of the task before it, which alone would say nothing of who built the rest. Tasks that follow the
    first or sit under it are part of it; two that no link joins, or a first one whose owner is not an agent that the
    branch names, tell nobody who built it."""
    names, repo_low = review_branch_agents(branch), repo.lower()
    known = [(r["task"], str(r["sha"]).lower()) for r in read_rows(
        "SELECT task, sha FROM task_repo_refs WHERE repo=? AND branch=? AND direction='out'", (repo_low, branch))]
    for r in read_rows(f"SELECT r.task, r.ci, t.owner FROM reminders r JOIN tasks t ON t.id=r.task WHERE r.ci IS NOT "
                       f"NULL AND t.state NOT IN ({','.join('?' * len(TERMINAL))})", tuple(TERMINAL)):
        wait = ci_of(r)
        if r["owner"] in names and wait and wait["repo"].lower() == repo_low:
            known.append((r["task"], wait["commit"]))
    known += [(r["build_task"], head) for r in read_rows(
        "SELECT build_task FROM review_tasks WHERE repo=? AND pr=? AND head=? AND build_task IS NOT NULL",
        (repo, pr, head))]
    known = [(t, sha) for t, sha in known if sha in shas and review_task_row(t) is None]
    found = {t for t, _ in known}
    ask = (f"Its task gives it: it calls set_reminder with the commit {head[:12]} and waits for its checks, or it "
           f"delivers.")
    if not names:
        return None, ("its branch names no agent of the team, so its build task is not known. The builder pushes it to "
                      "a branch with an agent's name; when a person wrote it, the manager adds the person's mail to "
                      "the setting reviews.authors.")
    if not any(sha == head for _, sha in known):
        return None, (f"its build task is not known: no task of {' or '.join(sorted(names))} waits for the checks of "
                      f"its newest commit or delivered it. {ask}")
    above = {t: review_rota_above(t) & found for t in found}
    first = [t for t in sorted(found) if not above[t]]
    if len(first) != 1 or any(first[0] not in above[t] for t in found if t != first[0]):
        return None, (f"its build task is not known: {', '.join(tref(t) for t in sorted(found))} have a commit of it "
                      f"and no link between them. The manager gives one of them again as a follow-up of the other, and "
                      f"that task writes its commits again and pushes.")
    owner = read_row("SELECT owner FROM tasks WHERE id=?", (first[0],))["owner"]
    if owner not in names:
        return None, (f"its build task is not known: {tref(first[0])} delivered a commit of it and is {owner}'s, whom "
                      f"its branch does not name. {ask}")
    return first[0], None


def review_rota_above(tid):
    """The tasks that task `tid` follows or sits under, up the chain, at most REVIEW_ROTA_CHAIN of them."""
    out, todo = set(), [tid]
    while todo and len(out) < REVIEW_ROTA_CHAIN:
        row = read_row("SELECT follows, parent FROM tasks WHERE id=?", (todo.pop(),))
        for up in (row["follows"], row["parent"]) if row else ():
            if up is not None and up not in out and up != tid:
                out.add(up)
                todo.append(up)
    return out


def review_rota_seats(repo, pull, fields, opener):
    """(the agents to ask now, None), or ([], why) when a seat has nobody. The rule in force (reviews.required) says how
    many seats there are and of which model family: by_kind has one for a routine change and else one of each family. A
    seat is filled by a review task that is open or by a verdict that has a vote (review_votes), both on the base of
    now. Whoever is asked is the first of the readers of `opener` (review_opener) whose agree would count: with read and
    nothing more on the repository, in the list counting, independent of the change (review_dependent), and not asked
    before about this head on this base. A reader with open_each open reads of the opener is passed over, but not one
    whose changes will hold on this base: only its own new read ends that. A seat of one family is never given to the
    other."""
    pr, head, base = fields["pr"], fields["head"], fields["base"]
    conf, new = reviews_setting(), review_task_fields(**fields)
    found, whole = review_evidence(repo, pr, head, new), review_head(repo, pr, head, new)
    two = review_two_why(conf, whole) if conf["rule"] == "by_kind" else None
    need, second = review_needed(conf, conf["rule"], whole["lines"], whole["files"], whole["protected"], two is None)
    if whole["changes"] is None and any(g != REVIEW_TWO_READ for g in conf["second_family"]):
        second = True           # a path that was not read could be one that second_family names
    seats = ["other" if second else None] + [None] * (need - 1)
    if conf["rule"] == "by_kind" and need == 2:
        seats = ["Anthropic", "other"]

    def counts(who):
        return review_rota_reads(who, repo) and agent_active(who) and \
            (conf["counting"] is None or who in conf["counting"]) and review_dependent(who, found) is None

    def fits(seat, maker):
        return seat is None or (review_other_family(maker) if seat == "other" else maker == seat)

    asked = read_rows("SELECT t.owner, t.state, t.what, v.id verdict FROM review_tasks rt JOIN tasks t ON t.id=rt.task "
                      "LEFT JOIN review_verdicts v ON v.task=rt.task WHERE rt.repo=? AND rt.pr=? AND rt.head=? AND "
                      "rt.base=?", (repo, pr, head, base))
    kept = review_votes(conf, repo, pr, head, found)        # as they will count with `base` in force
    votes = [v for v in kept if v["vote"]]
    if review_evidence(repo, pr, head)["base"] not in (None, base):
        asked, votes = [], []           # only a new read puts this base in force, also one that was read before
    filled = [v["maker"] for v in votes] + [review_maker(r["owner"]) for r in asked if r["verdict"] is None and
                                            r["state"] not in TERMINAL and counts(r["owner"])]
    for seat in list(seats):
        got = next((i for i, maker in enumerate(filled) if fits(seat, maker)), None)
        if got is not None:
            seats.remove(seat)
            filled.pop(got)
    before = {r["owner"] for r in asked if not str(r["what"] or "").startswith(REVIEW_SUPERSEDED)}
    # whose changes stand comes first, from another base or from this one when it came back
    first = {v["agent"] for v in kept if v["stands"] and v["verdict"] == "changes"}
    free = [who for who in sorted(opener["readers"], key=lambda who: who not in first)
            if who not in before and counts(who)]
    full = {who for who in free if review_rota_open_reads(who) >= opener["open_each"]}
    out = []
    for seat in seats:
        fit = [w for w in free if w not in out and fits(seat, review_maker(w))]
        if not fit:
            family = {None: "any model", "Anthropic": "Claude", "other": "a second model family (not Claude)"}[seat]
            return [], (f"it needs a reader on {family}, and none is free: each one of the hub's readers wrote it or "
                        f"could have pushed to it, was asked already, or does not count. The manager gives one: an "
                        f"agent on {family} that never held more than read on {repo}, in the lists readers of the "
                        f"setting reviews.opener and counting of reviews.required.")
        who = next((w for w in fit if w in first or w not in full), None)
        if who is None or who in full:
            return [], (f"the readers that it waits for have as many open reviews as open_each of the setting "
                        f"reviews.opener allows ({opener['open_each']}). {REVIEW_ROTA_AGAIN}")
        problem = repo_ref_problem({"repo": repo, "branch": fields["branch"], "sha": head}, who)
        if problem:
            return [], (f"its branch cannot be handed to a reader: {problem} The builder pushes it to a branch with "
                        f"another name.")
        out.append(who)
    return out, None


def review_rota_open_reads(who):
    """How many review tasks that the opener opened agent `who` has open."""
    return read_row(f"SELECT COUNT(*) n FROM review_tasks rt JOIN tasks t ON t.id=rt.task WHERE t.owner=? AND t.why=? "
                    f"AND t.state NOT IN ({','.join('?' * len(TERMINAL))})", (who, REVIEW_ROTA_WHY, *TERMINAL))["n"]


def review_rota_open(who, fields, text):
    """Inside the caller's transaction: the review task of agent `who`. Its id."""
    in_transaction("review_rota_open")
    repo, pr, head, branch = fields["repo"], fields["pr"], fields["head"], fields["branch"]
    tid = admit_task(task_giver(who) or manager_name(), {
        "owner": who, "needs": "none", "goal": None, "goal_id": None, "parent": None, "follows": None, "case_id": None,
        "repo_refs": [held_repo_ref({"repo": repo, "branch": branch, "sha": head}, who)],
        "title": f"Review pull request {pr}", "why": REVIEW_ROTA_WHY,
        "details": f"Review PR #{pr} of {repo} at head {head}, branch {branch}. Bring the repository to your own clone "
                   f"with its repo command: it fetches the branch {branch}. Then run git checkout --detach {head} and "
                   f"check that git rev-parse HEAD prints {head}; if that commit is not there, say so with "
                   f"review_verdict's findings and do not read another head. Read the change against its base, commit "
                   f"{fields['base']}. Post nothing to GitHub: no comment, review or check.",
        "done_when": f"review_verdict holds your verdict on PR #{pr} at head {head[:12]}."})
    review_task_open(tid, **fields)
    # admit_task wrote the start before the review was marked: write it again, with the review's own lines
    DB.execute("UPDATE events SET text=? WHERE task=? AND kind='task' AND agent=?",
               (start_text(who, tid, opening=stable_opening(who, "none")), tid, who))
    log("hub", f"opened {tref(tid)}: {who} reads PR #{pr} at {head[:12]}")
    return tid


def review_rota_hold(repo, pr, head, why):
    """Inside the caller's transaction: hold PR `pr` at `head` with the line `why`, or end its hold with None. The log
    says a line once."""
    in_transaction("review_rota_hold")
    key = review_hold_key(repo, pr, head)
    if kv_get(key) == why:
        return
    kv_set_rows(key, why)
    review_trial_update(pr, head, repo)
    log("hub", f"PR #{pr} at {head[:12]} waits, with no review opened: {why}" if why else
        f"PR #{pr} at {head[:12]} waits no more: its reviews go on")


def review_rota_supersede(repo, pr, head, base):
    """Inside the caller's transaction: cancel the open review tasks of PR `pr` that have no verdict and read another
    head than `head`, or another base than `base` when that is known, with their subtasks: no verdict of them could
    count. Their readers are free to be asked again."""
    in_transaction("review_rota_supersede")
    for t in read_rows(f"SELECT t.*, rt.head was FROM review_tasks rt JOIN tasks t ON t.id=rt.task WHERE rt.repo=? AND "
                       f"rt.pr=? AND (rt.head<>? OR rt.base<>?) AND t.state NOT IN ({','.join('?' * len(TERMINAL))}) "
                       f"AND NOT EXISTS (SELECT 1 FROM review_verdicts v WHERE v.task=rt.task) ORDER BY t.id",
                       (repo, pr, head, base, *TERMINAL)):
        why = f"PR #{pr} has a new head {head[:12]}" if t["was"] != head else f"PR #{pr} has a new base {base[:12]}"
        review_rota_take_back(t, f"{why}, and a verdict binds to one head on one base")


def review_rota_take_back(t, why):
    """Inside the caller's transaction: cancel the open review task `t`, which has no verdict, with its subtasks."""
    in_transaction("review_rota_take_back")
    stop_for_cancel(t)
    DB.execute("UPDATE tasks SET state='canceled', outcome='canceled', what=?, delivered=?, waiting_on=NULL WHERE id=?",
               (f"{REVIEW_SUPERSEDED}{why}.", now(), t["id"]))
    chat_result(t["id"], finishing=True)
    unfile_notices(t["id"])
    end_waits(t["id"], chat_recorded=True)
    emit(t["owner"], "say", f"[hub] {tref(t['id'])} was canceled: {why}. Stop working on it now.", task=t["id"])
    cancel_subtasks(t["id"], why)           # as t_cancel_task does


def trigger_sweep(t0):
    """Due triggers, in the hub tick: one run for the latest due time, then the next due time in the future. Missed
    times make no backlog, and the run says how late it is. Check runs go to their helper, or wait for the one thing
    they wait for (owner API 1.8, plan C12). Only database work happens here, while the tick holds the lock: the opener
    of the reviews reads GitHub in a thread of its own."""
    try:
        review_rota_due(t0)
    except Exception:
        print_fault()                   # a fault of the opener stops no trigger

    def each(rows, act):
        for row in rows:
            try:
                act(row)
            except Exception:
                print_fault()           # one broken trigger must not stop the others

    def due(t):
        if t["responsibility"] and w1_stray(t, t0):
            return      # W1 2.3: the watch of a duty with a person, with a check or a schedule that is not daily
        if os_user_held(t["agent"]):
            return      # one OS user for each agent: no check and no task of it; once due, it runs when the hold ends
        at = latest_due(json.loads(t["schedule"]), t["anchor"], t["next_due"], t0)
        if t["check_spec"] and not wakeups.check_known(json.loads(t["check_spec"])):
            # plan P0: a check of a newer form reads as quiet. No run opens; only its next due time moves.
            later = trigger_slots(json.loads(t["schedule"]), t["anchor"], max(at, t0), 1)
            q("UPDATE triggers SET next_due=? WHERE id=?", (later[0] if later else None, t["id"]))
        elif read_spec(t):              # a read check: no run opens, and the read thread makes the read (read_due)
            read_due(t, at, t0)
        elif t["check_spec"]:
            open_check_run(t, at, t0)
        else:
            run_trigger(t, at, False, t0)

    each(q("SELECT * FROM triggers WHERE state='active' AND next_due<=? ORDER BY next_due, id", (t0,)), due)
    # plan C12: a run that waits for a task goes on when that task ends
    # (the task of each waiting run, by its id: IN read the id of every ended task, at each pass with a waiting run)
    q(f"UPDATE trigger_runs SET retry_at=?, blocked_task=NULL WHERE state='waiting' AND blocked_task IS NOT NULL AND "
      f"EXISTS (SELECT 1 FROM tasks t WHERE t.id=trigger_runs.blocked_task AND t.state IN "
      f"({','.join(repr(s) for s in TERMINAL)}))", (t0,))
    def send(r):
        t = trigger_row(r["trigger_id"])
        if t is not None and os_user_held(t["agent"]):
            return      # one OS user for each agent: the run waits until the hold ends
        send_check(r, t0)

    each(q("SELECT * FROM trigger_runs WHERE state='waiting' AND retry_at<=? ORDER BY id", (t0,)), send)


# ---------------------------------------------------------------- agent setup (owner API 1.9)

MODEL_NAME = re.compile(r"[A-Za-z0-9._:/\[\]-]{1,120}")
EFFORT_NAME = re.compile(r"[a-z]{1,20}")
CAPABILITIES = ("shell", "web", "browser", "screen")
VERIFY_KINDS = ("runtime", "model", "capability", "mac", "login", "access",
                "account")      # the hub adds "knowledge"; "account": an account with a kind (the AI providers build)
LOGIN_REASONS = ("ok", "not_found", "no_access", "bad_format", "no_token", "timeout", "error")
ACTIVATION_CHECK_AGE = 3600     # seconds: activation needs a machine check at most this old
MODELS_MAX_AGE = 86400          # seconds: a model or effort is saved only against a reading at most this old
PROBE_WAIT = 300                # seconds in which the vault must confirm a probe job


def model_reading(value):
    """A helper's reading of its runtime's model options, bounded; None when the helper sent none."""
    if value is None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("options") or [], list) or len(value.get("options") or []) > 64:
        raise ValueError("models must be an object with at most 64 options")
    options = []
    for o in value.get("options") or []:
        efforts = o.get("efforts") if isinstance(o, dict) else None
        if not isinstance(o, dict) or not isinstance(o.get("model"), str) or not MODEL_NAME.fullmatch(o["model"]) \
                or not isinstance(efforts, list) or len(efforts) > 16 \
                or not all(isinstance(x, str) and EFFORT_NAME.fullmatch(x) for x in efforts):
            raise ValueError("each model option needs a model name and up to 16 efforts")
        default = o.get("default_effort")
        options.append({"model": o["model"], "display_name": _optional(o.get("display_name"), str, 120) or o["model"],
                        "default": o.get("default") is True, "efforts": efforts,
                        "default_effort": default if isinstance(default, str) and EFFORT_NAME.fullmatch(default) else None})
    read_at = value.get("read_at")
    return {"runtime": _optional(value.get("runtime"), str, 20), "ok": value.get("ok") is True,
            "read_at": float(read_at) if finite(read_at) else None, "source": _optional(value.get("source"), str, 80),
            "other_names": value.get("other_names") is True, "error": _optional(value.get("error"), str, 300),
            "options": options}


def verify_items(value):
    """The helper's part of a setup check: [{kind, ref, state, detail}], bounded; None when the helper sent none."""
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 80:
        raise ValueError("verify must be a list of at most 80 items")
    items = []
    for v in value:
        states = ("ok", "failed", "not_verified") + ((CHECKING,) if v.get("kind") == "account" else ()) \
            if isinstance(v, dict) else ()
        if not isinstance(v, dict) or v.get("kind") not in VERIFY_KINDS or v.get("state") not in states \
                or not isinstance(v.get("ref"), str) or not 1 <= len(v["ref"]) <= 200:
            raise ValueError("each verify item needs kind, ref and state")
        if v["kind"] == "login" and v.get("detail") not in LOGIN_REASONS + ("not probed",):
            raise ValueError("a login item gives one of the fixed probe reasons")
        detail = _optional(v.get("detail"), str, 300) or ""
        item = {"kind": v["kind"], "ref": v["ref"], "state": v["state"], "detail": detail}
        if v["kind"] == "account":      # its fixed words and their code only (account_item_words)
            item.update(account_item_words(v, detail))
        items.append(item)
    return items


def knowledge_list(text):
    """The paths of a "Knowledge files" section: one "- knowledge/<name>.md" per line, 1 to 32 of them."""
    paths = []
    for line in filter(None, (x.strip() for x in text.split("\n"))):
        m = re.fullmatch(r"[-*] (knowledge/[A-Za-z0-9._/-]+\.md)", line)
        if not m or ".." in m.group(1).split("/"):
            raise ValueError("Knowledge files lists one knowledge/<name>.md per line, as \"- knowledge/services.md\"")
        paths.append(m.group(1))
    if not 1 <= len(paths) <= 32 or len(set(paths)) != len(paths):
        raise ValueError("Knowledge files lists 1 to 32 different files")
    return paths


def profile_knowledge_files(agent, rev, strict=False):
    """The paths that the profile's Knowledge files list, [] for none. strict: KitUnread for a profile that git does
    not give now (profile_view), in place of a profile that lists no file. A call without it keeps the two arguments
    of profile_view, which tests stand in for."""
    view = (profile_view(agent, rev, strict=True) if strict else profile_view(agent, rev)) if rev or strict else None
    text = next((x["text"] for x in view["sections"] if x["key"] == "knowledge_files"), "") if view else ""
    try:
        return knowledge_list(text) if text else []
    except ValueError:
        return []


def qualifying_knowledge_anchors(agent):
    """Active manager/lead anchors whose shared owner knowledge files `agent` inherits (itself if manager/lead,
    plus every active lead/manager on its reporting line above it). Demoted workers or removed agents grant zero
    inherited access, never widening to the fleet."""
    if agent not in agents():
        return []
    out = []
    for who in [agent] + line_above(agent):
        if who in agents() and role_of(who) in ("manager", "lead") and who not in out:
            out.append(who)
    return out


def is_customer_session(agent, context=None):
    """True when the calling session is a customer conversation window or a task driven by a customer conversation
    (V5-M1): inherited company/subtree owner knowledge flows into customer-facing sessions only when explicitly marked
    `customer_visible = 1`."""
    if agent not in agents():
        return False
    kind, ref = session_place(agent, context)
    if kind == "conversation":
        return True
    if kind == "task" and ref is not None:
        if conversation_opened(ref, lambda tid: read_row("SELECT source_conversation, parent FROM tasks WHERE id=?", (tid,))):
            return True
        if apart_task_person(ref) is not None:
            return True
    return False


def inherited_owner_knowledge(agent, customer_session=False):
    """Sorted owner knowledge paths inherited by `agent` via active manager/lead rows in `owner_knowledge_shares`.
    When `customer_session` is True (V5-M1), only files with `owner_knowledge.customer_visible = 1` are returned."""
    if DB is None:
        return []
    anchors = qualifying_knowledge_anchors(agent)
    if not anchors:
        return []
    marks = ",".join("?" * len(anchors))
    sql = (f"SELECT DISTINCT s.path FROM owner_knowledge_shares s "
           f"JOIN owner_knowledge k ON k.path = s.path "
           f"WHERE s.anchor IN ({marks})"
           + (" AND k.customer_visible = 1" if customer_session else "")
           + " ORDER BY s.path")
    try:
        return [r["path"] for r in read_rows(sql, tuple(anchors))]
    except sqlite3.Error:
        return []


def agent_owner_knowledge(agent, rev=None, strict=False, customer_session=False):
    """Unified owner-knowledge resolver for `agent`: explicit paths from its profile's `Knowledge files` section plus
    paths inherited from active manager/lead anchors (`owner_knowledge_shares`), preserving order with no duplicates.
    When `customer_session` is True (V5-M1), inherited files require `owner_knowledge.customer_visible = 1`."""
    listed = list(profile_knowledge_files(agent, rev, strict=strict))
    seen = set(listed)
    for path in inherited_owner_knowledge(agent, customer_session=customer_session):
        if path not in seen:
            listed.append(path)
            seen.add(path)
    return listed


def knowledge_visibility_meta(anchors, customer_visible):
    """Compute public visibility metadata (`visibility`, `anchors`, `customer_visible`) from raw share anchor names,
    filtering out any demoted worker or removed agent without widening access."""
    active = sorted({a for a in anchors if a in agents() and role_of(a) in ("manager", "lead")})
    if manager_name() in active:
        visibility = "company"
    elif active:
        visibility = "subtree"
    else:
        visibility = "agent"
    return {"visibility": visibility, "anchors": active, "customer_visible": bool(customer_visible)}


def start_sandbox(conf):
    """What the runtime's own settings in the start command allow: a fact for the owner, not an OS boundary. Which
    flag says it, and what each of its values means, is that runtime's own entry (lifecycle.RUNTIMES "sandbox"); a
    runtime whose entry carries none says so instead of guessing."""
    sandbox = runtime_fact(conf.get("runtime"), "sandbox")
    if not sandbox:
        return "The runtime's sandbox is unknown."
    found = re.search(rf"{sandbox['flag']}\s+({sandbox['value']})", conf.get("start") or "")
    mode = found.group(1) if found else sandbox["unset"]
    return f"{sandbox['name']} {sandbox['flag']} {mode}: {sandbox['words'].get(mode, sandbox['otherwise'])}."


def verify_merge(agent, items, status):
    """A setup check: the helper's items, and the hub's own (knowledge files, sandbox, vault, logins not probed)."""
    rev = kit_revision(fresh=True)
    entries = knowledge_entries()
    catalog = {k["path"] for k in entries}
    out = [i for i in items if not (i["kind"] == "access" and i["ref"] in ("sandbox", "vault"))]
    try:                                    # its files and its logins, at the one revision of this check
        listed, logins = agent_owner_knowledge(agent, rev, strict=True), granted_logins(agent, rev, strict=True)
    except KitUnread:                       # not a profile that lists no file: a check that waits for a read
        listed, logins = [], set(secret_grants(agent))
        out.append({"kind": "knowledge", "ref": f"profiles/{agent}.md", "state": "not_verified",
                    "detail": "Founderizer can't load the agent's profile right now."})
    for path in listed:
        if isinstance(entries, UnreadCatalog):          # not a file that failed: a check that waits for a read
            out.append({"kind": "knowledge", "ref": path, "state": "not_verified",
                        "detail": "Founderizer can't load the knowledge library right now."})
            continue
        out.append({"kind": "knowledge", "ref": path, "state": "ok" if path in catalog else "failed",
                    "detail": (f"In the catalog at {rev[:7]}." if path in catalog else
                               f"Founderizer couldn't find this in the knowledge library at {rev[:7]}.")})
    probed = {i["ref"] for i in items if i["kind"] == "login"}
    for login in sorted(logins - probed):
        out.append({"kind": "login", "ref": login, "state": "not_verified", "detail": "not probed"})
    vault = (status.get("security") or {}).get("vault") or {}
    # The AI providers build: the check of an account with a kind is the helper's (Lifecycle.verify). A helper that
    # sent none for this agent's account has not checked it, so the agent does not activate on that check.
    held = lifecycle.model_account(team_read(), agents().get(agent))
    if held and not any(i["kind"] == "account" and i["ref"] == held["id"] for i in items):
        out.append({"kind": "account", "ref": held["id"], "state": "failed", "detail": ""})
    # D18: the owner's sentence 9 has the hub's own names (account_sentence_names), whatever a helper sent
    for i in out:
        if held and i["kind"] == "account" and i["ref"] == held["id"] and \
                i.get("code") == lifecycle.ACCOUNT_CODES[lifecycle.NOT_OFFERED]:
            names = account_sentence_names(agent, held)
            i.update({"detail": lifecycle.NOT_OFFERED.format(**names), "names": names} if names else {})
    out.append({"kind": "access", "ref": "sandbox", "state": "ok", "detail": start_sandbox(agents().get(agent) or {})})
    out.append({"kind": "access", "ref": "vault", "state": "ok" if vault.get("mode") else "not_verified",
                "detail": ("The key that protects saved logins is stored separately from the agent's account."
                           if vault.get("isolated") else
                           "The agent's account can read the key that protects saved logins."
                           if vault.get("mode") == "file" else
                           "The key that protects saved logins isn't stored separately from the agent's account."
                           if vault.get("mode") else
                           "Founderizer can't determine how saved logins are protected.")})
    return out


def item_required(agent, item):
    """The hub's activation rule for one setup check item."""
    a = agents().get(agent) or {}
    if item["kind"] in ("runtime", "knowledge", "login", "account"):
        return True
    if item["kind"] == "model":
        return bool(a.get("model") or a.get("effort")) and item["state"] != "not_verified"
    if item["kind"] == "capability":
        return item["ref"] in (a.get("can") or []) and item["state"] != "not_verified"
    if item["kind"] == "mac":           # a Mac that sleeps, or that nobody logs in to, serves no agent; its screen
        return item["state"] == "failed" and item["ref"] != "session"       # counts through what needs it (capability)
    return False


def verify_view(agent, desired=None):
    """The latest completed check. Given the hub's revision, `holds` (owner API 1.80) says whether the activation takes
    this check now, as activation_missing judges it: its age and check_holds. The app follows it, because it cannot
    judge check_holds without the git history: its own copy of the rule refused the check after each unrelated commit
    that the machine took, a task output or another agent's activation (4 November 2026)."""
    c = q1("SELECT * FROM machine_checks WHERE agent=? AND state='completed' AND verify IS NOT NULL "
           "ORDER BY id DESC LIMIT 1", (agent,))
    if not c:
        return None
    holds = None if desired is None else \
        now() - c["completed"] <= ACTIVATION_CHECK_AGE and check_holds(agent, c["revision"], desired)
    return {"check": c["id"], "checked_at": c["completed"], "revision": c["revision"], "holds": holds,
            "items": [dict(i, required=item_required(agent, i)) for i in json.loads(c["verify"])]}


# The newest model record of each agent and of its screen sessions, kept in memory for reported_model: a read of the
# owner's team page asks for each of them, and each ask went through every task that the agent ever had. A kept record is
# never the answer by itself. Each ask reads the session records since the last ask, and the kept record's own row and
# its task again, all in the moment of the caller's read: so what a session reported, a rename (AGENTS_RENAMED) and a
# removed record are in the next answer, as with no kept record.
MODELS_KEPT = {"db": None, "rows": {}}      # (agent, screen) -> (renames, since, last record read, its time, id or None)
MODELS_NEAR = 2000                          # more session records since the last ask, and the tasks are read instead
AGENTS_RENAMED = "agents_renamed"           # kv: how many times an agent of this fleet took a new name (rename_rows)
MODEL_LANE = "t.owner=? AND (COALESCE(t.needs,'none')='screen')=? AND te.type='model' AND te.created>?"


def newest_model(agent, screen, since):
    """The row (id, data, created) of the agent's newest model record after `since`, or None."""
    lane = (agent, int(screen), since)

    def row(newest):
        return q1("SELECT te.id, te.data, te.created FROM thread_events te CROSS JOIN tasks t ON t.id=te.task "
                  f"WHERE te.id=? AND {MODEL_LANE}", (newest, *lane)) if newest else None

    if MODELS_KEPT["db"] is not DB:
        MODELS_KEPT.update(db=DB, rows={})
    rows, renames = MODELS_KEPT["rows"], kv_get(AGENTS_RENAMED)
    last = q1("SELECT id, created FROM thread_events ORDER BY id DESC LIMIT 1")
    kept, found, known = rows.get((agent, screen)), None, False
    if kept and last and kept[:2] == (renames, since) and 0 <= last["id"] - kept[2] <= MODELS_NEAR:
        then = q1("SELECT created FROM thread_events WHERE id=?", (kept[2],))
        if then and then["created"] == kept[3]:         # the same record still has that id
            later = q1("SELECT MAX(te.id) id FROM thread_events te CROSS JOIN tasks t ON t.id=te.task "
                       f"WHERE te.id>? AND {MODEL_LANE}", (kept[2], *lane))["id"]
            found = row(later or kept[4])
            known = found is not None or kept[4] is None
    if not known:
        # the agent's tasks first (CROSS JOIN keeps that order), then their model records from the index thread_model_of
        found = row(q1("SELECT MAX(te.id) id FROM tasks t CROSS JOIN thread_events te ON te.task=t.id "
                       f"WHERE {MODEL_LANE}", lane)["id"])
    # only what is committed: the open rows of a write that this thread is in can go again with it
    if last and (SNAP.conn is not None or not DB.in_transaction):
        rows[agent, screen] = (renames, since, last["id"], last["created"], found and found["id"])
    return found


def reported_model(agent, screen=False):
    """The model and effort that the agent's newest session reported, from its own records: of its primary runtime,
    or with screen of its screen runtime (owner API 1.11), so that one never stands for the other. After a runtime
    switch only the new runtime's records count, so it is None until the new runtime reports."""
    since = 0.0 if screen else float(kv_get("runtime_since:" + agent) or 0)
    r = newest_model(agent, screen, since)
    if not r:
        return None
    d = json.loads(r["data"])
    return {"model": d.get("model"), "effort": d.get("effort"), "at": r["created"]}


def check_holds(agent, rev, desired):
    """True when a setup check that the agent's machine made at rev still holds at desired: the two differ in no Fleet
    file (same_code), or only in other agents' entries of team.json and in other agents' profiles. Each activation
    writes team.json, which made every other agent's check old; a change of the agent's own entry or profile, of any
    other part of team.json, or of code still does."""
    if same_code(rev, desired):
        return True
    if not (rev and desired):
        return False
    code, out, _ = git_kit("diff", "--name-only", "--no-renames", rev, desired)     # a moved profile is both paths
    if code != 0:
        return False
    paths = [p for p in out.split("\n") if p and fleet_code(p)
             and not (p.startswith("profiles/") and p != f"profiles/{agent}.md")]
    if paths != ["team.json"]:
        return not paths                # only other agents' profiles, or more than team.json
    blobs = [git_blob(r, "team.json") for r in (rev, desired)]
    try:
        old, new = (json.loads(b) for b in blobs)
    except (TypeError, ValueError):
        return False
    return dict(old, agents=old["agents"].get(agent)) == dict(new, agents=new["agents"].get(agent))


def start_machine_check(agent, replace=False, settings=False):
    """Check this machine now: the helper runs its usual status collection at once (no AI turn, no change).

    The coordinator's decision D20: a check that waits (check_waits: its account item, or its helper's settings)
    has no clock, so a new request is the event that ends it, and a new check starts. replace: end any open check,
    for a request of the hub's own (D21). settings: the new check goes out only at the helper's report that holds the
    agent's settings of now (record_status), so that it proves what the agent's next session runs."""
    pending = q1("SELECT * FROM machine_checks WHERE agent=? AND state='requested' ORDER BY id DESC LIMIT 1", (agent,))
    if pending and (replace or check_waits(pending["id"])):
        # D26 (the fifth review, X4): a check that replaces one that waits for the settings keeps that wait, so that
        # it never runs on the agent's old settings
        settings = settings or check_waits(pending["id"]) == "settings"
        q("UPDATE machine_checks SET state='failed', completed=?, detail=? WHERE id=? AND state='requested'",
          (now(), CHECK_REPLACED, pending["id"]))
        check_ended(pending["id"])
        pending = None
    if pending:
        return {"agent": agent, "check": check_view(pending), "changed": False}
    cid = ins("INSERT INTO machine_checks(agent,requested,state) VALUES(?,?,'requested')", (agent, now()))
    if settings:
        kv_set(CHECK_AFTER + str(cid), agent)
    elif server_check_out(agent):
        kv_set(CHECK_QUEUED + str(cid), agent)      # D27: after the check of another agent of its model server
    else:
        send_machine_check(agent, cid)
    return {"agent": agent, "check": check_view(q1("SELECT * FROM machine_checks WHERE id=?", (cid,))), "changed": True}


def send_machine_check(agent, cid):
    """The event that asks the agent's helper for check `cid`, with a probe job of its logins when it holds any, kept
    as this check's own (CHECK_PROBE, W1)."""
    probe = ins("INSERT INTO jobs(agent,task,kind,login,created) VALUES(?,NULL,'probe',NULL,?)",
                (agent, now())) if granted_logins(agent) else None
    if probe:
        kv_set(CHECK_PROBE + str(cid), probe)
    emit(agent, "check", "Check this machine now", extra=dict({"check": cid}, **({"probe_job": probe} if probe else {})))


# The helper's cause of a start on a model server with no kept result of its model (fleet.NO_CHECKED_MODEL, the
# owner's approved words of round 1, answer 11; lane H's decision D21): a test holds the two equal.
NO_CHECKED_MODEL = "this agent's model server has no checked model yet"


def model_start_refused(agent):
    """The coordinator's decision D24 (the fifth review, X2, X6): a start that the helper refused for lack of a kept
    result of its model is the event that asks for one machine check of the agent, when none is open (a check that
    waits is replaced, D20). True when the requester is told: only when no check was open and the last one failed,
    for while a check is open, the check decides, and a check that passed is old (its model changed)."""
    open_ = q1("SELECT id FROM machine_checks WHERE agent=? AND state='requested' LIMIT 1", (agent,))
    last = q1("SELECT * FROM machine_checks WHERE agent=? AND state!='requested' ORDER BY id DESC LIMIT 1", (agent,))
    start_machine_check(agent)
    return open_ is None and last is not None and not account_check_passed(agent, last)


def account_check_passed(agent, c):
    """True for a completed check whose item of the agent's model account is ok."""
    held = lifecycle.model_account(team_read(), agents().get(agent))
    try:
        items = json.loads(c["verify"]) if c["state"] == "completed" and c["verify"] else []
    except ValueError:
        items = []
    return bool(held) and any(i.get("kind") == "account" and i.get("ref") == held["id"] and i.get("state") == "ok"
                              for i in items)


def account_check_due(agent, team=None):
    """D21: the hub asks for a check of this agent itself, under the hood, when what its model account's check proved
    changed: the agent's model, its account's model or address, or its server. Only for an agent whose account has a
    kind. It replaces an open check, and goes out when the helper holds the new settings (start_machine_check)."""
    if lifecycle.model_account(team if team is not None else team_read(), (agents().get(agent) or {})):
        start_machine_check(agent, replace=True, settings=True)


def activation_missing(agent):
    """([what is missing], the check used): the hub's own conditions for activating an agent in setup."""
    t0, desired = now(), kit_revision(fresh=True)
    missing = []

    def miss(kind, ref, detail):
        missing.append({"kind": kind, "ref": ref, "state": "failed", "detail": detail, "required": True})
    row = next((m for m in machine_rows()[1] if m["agent"] == agent), None)
    if not row or row["stale"]:
        miss("machine", "status", "Its server has sent no status for ten minutes.")
    elif (row["update"] or {}).get("state") != "current":
        miss("machine", "update", "Its server runs an older version. Update Founderizer on it.")
    if settings_pending(agent):
        miss("machine", "settings", "Its server has not loaded the new settings yet.")
    c = q1("SELECT * FROM machine_checks WHERE agent=? ORDER BY id DESC LIMIT 1", (agent,))
    if not c or c["state"] != "completed" or c["verify"] is None:
        miss("check", "latest", "There is no completed setup check. Check this server.")
    elif t0 - c["completed"] > ACTIVATION_CHECK_AGE:
        miss("check", "latest", "The latest check is older than 60 minutes. Check this server again.")
    elif not check_holds(agent, c["revision"], desired):
        miss("check", "latest", "The latest check saw older settings. Check this server again.")
    else:
        missing += [dict(i, required=True) for i in json.loads(c["verify"])
                    if item_required(agent, i) and i["state"] != "ok"]
    return missing, c


def offered(agent, model, effort, reading="models"):
    """409 unless the agent's latest model reading is current and offers this model and effort. reading
    "screen_models": the screen runtime's own list (owner API 1.11)."""
    st = q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
    r = (json.loads(st["data"]).get(reading) if st else None) or {}
    when = f" (read at {owner_clock(r['read_at'])})" if r.get("read_at") else ""
    screen = reading == "screen_models"
    if not r.get("ok") or not r.get("read_at") or now() - r["read_at"] > MODELS_MAX_AGE or \
            (screen and not runtime_fact(r.get("runtime"), "app_server")):      # never a terminal CLI's list
        raise Refusal(409, f"{shown_role(agent)} has no current {'Codex screen ' if screen else ''}model list{when}. "
                           f"Check this server first.")
    runtime = (agents().get(agent) or {}).get("runtime")
    if not screen and r.get("runtime") not in (None, runtime):     # a runtime switch that its helper has not loaded
        raise Refusal(409, f"{shown_role(agent)} has not loaded its switch to {runtime_label(runtime)} yet. Wait "
                           f"for it, then check this server.")
    options = {o["model"]: o for o in r["options"]}
    full_name = not screen and model is not None and r.get("other_names") and re.fullmatch(r"claude-[a-z0-9.-]+", model)
    if model is not None and model not in options and not full_name:
        raise Refusal(409, f"{model} is not offered on {agent}{when}.")
    if effort is not None:
        # owner feature default_models: the owner's default model where this list offers it and the agent's helper
        # gives it (an older one runs the list's default until it updates)
        if model is None and "default_models" in helper_features(agent):
            wanted = (facts_now(TEAM, APP_SERVER_RUNTIME if screen else runtime).get("default_model") or {}).get("model")
            if isinstance(wanted, str) and (wanted in options or not screen and r.get("other_names") and
                                            re.fullmatch(r"claude-[a-z0-9.-]+", wanted)):
                model = wanted
        listed = next((o["efforts"] for o in r["options"] if o["default"]), None) if model is None else None
        efforts = (options[model]["efforts"] if model in options else listed if listed is not None else
                   sorted({e for o in r["options"] for e in o["efforts"]}))     # Claude's list marks no default model
        if effort not in efforts:
            raise Refusal(409, f"{effort} is not an effort of {model or 'the default model'} on {agent}{when}.")


def masked_settings_guard(agent, body):
    """SPEC-V34 3.A1.3, for a command of the owner tools (request_hand "tool": an AI session, the owner MCP,
    founderizer-cli) to POST /ui/team/agents/<agent>: 409 masked_settings_protected when a field that it sets has a
    saved value in team.json that scrub() masks now (a login registered after the value was saved). Such a tool read
    that value masked, and GET /ui/team/agents/<agent> gave it no sha256 then; with a base of another read (GET
    /ui/team, GET /ui/team/lines, the sha256 of a team_changed refusal) the command would go over a value that it
    never saw. So the route runs it before every other check of the command, and the answer names the fields alone: no
    value, and no sha256, which the owner tools would offer as the base of the same command again (owner_mcp
    wire_command, OwnerHub). An agent that team.json does not hold passes: the command's own 404 answers it.
    A field that the save clears beside those that the command sets counts as set: the host list where the boxes
    leave it nothing to limit (save_agent_settings, also_changed), the model, effort and account at a switch of runtime,
    and the model and effort at a change of account on the same runtime (save_runtime)."""
    team, _, _ = team_view(kit_revision(fresh=True))
    a = team["agents"].get(agent)
    if a is None:
        return
    saved = {key: a.get(key) for key in body if key not in ("agent", "base_sha256")}
    if not {"vault", "runtime", "vault_create", "reviewer"} & set(body) and \
            web_hosts_refusal(dict(a, can=body["can"]) if "can" in body else a):
        saved.setdefault(WEB_HOSTS, a.get(WEB_HOSTS))
    if "runtime" in body:
        cleared = (("model", "effort", "account") if body["runtime"] != a.get("runtime") else
                   ("model", "effort") if "account" in body and body["account"] != a.get("account") else ())
        for key in cleared:
            saved.setdefault(key, a.get(key))
    shown = scrub(saved)
    masked = [key for key in saved if shown[key] != saved[key]]
    if masked:
        raise Refusal(409, code="masked_settings_protected", names={"fields": ", ".join(masked)})


def refusal_scrubbed(e):
    """Refusal `e` as a command of the owner tools reads it (SPEC-V34 3.A1.3): its words and its fields after scrub().
    A refusal of an agent's settings can say a saved value of a field that the command does not set, which
    masked_settings_guard does not look at: the agent's title (shown_role), its saved model (offered, for a command
    that sets the effort alone), the details of its last check (activation_missing), another agent's title
    (role_clash). `e` itself when scrub() masks nothing, so every other refusal stays as it was."""
    said = refusal_body(e)
    shown = scrub(said)
    if shown == said:
        return e
    return Refusal(e.status, shown.pop("error"), extra=shown or None)


def save_agent_settings(agent, body):
    """The owner's settings of one agent: checked, committed through the hub and applied at once. A change that the
    helper must load requests its idle update; until it reports them, no new session of the agent starts."""
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    a = team["agents"].get(agent)
    if a is None:
        raise Refusal(404, code="no_such_agent")
    if body["base_sha256"] != current:
        raise Conflict(code="team_changed", sha256=current)
    if a.get("role") == "manager" and body.get("active") is False:
        raise Refusal(400, "the manager is always active")
    old = {"active": a.get("active", True) is not False, "model": a.get("model"), "effort": a.get("effort"),
           "can": list(a.get("can") or []), "title": a.get("title"), "expertise": list(a.get("expertise") or []),
           "account": a.get("account"), "screen": screen_settings(a), WEB_HOSTS: list(a.get(WEB_HOSTS) or [])}
    new = {k: body[k] for k in ("active", "model", "effort", "can", "title", "expertise", "account", "screen",
                                WEB_HOSTS) if k in body}
    if new.get("title") and agent_words(new["title"]) != agent_words(old["title"]):
        clash = role_clash(agent, new["title"], team["agents"])       # each role names one agent (agent_called)
        if clash:
            raise Refusal(409, clash)
    activating = new.get("active") is True and not old["active"]
    if activating and any(k in new and new[k] != old[k] for k in ("model", "effort", "can", "screen")):
        raise Refusal(400, "activate in a write of its own, after a check of the settings that it activates")
    model, effort = new.get("model", old["model"]), new.get("effort", old["effort"])
    if ("model" in new or "effort" in new) and (model, effort) != (old["model"], old["effort"]) and (model or effort):
        offered(agent, model, effort)
    if "account" in new and account_change_refusal(team, agent, old["account"], new["account"]):  # AI providers
        raise account_change_refusal(team, agent, old["account"], new["account"])
    if "screen" in new:                     # owner API 1.11: the screen runtime's own model and effort
        if old["screen"] is None:
            raise Refusal(400, f"{shown_role(agent)} has no screen runtime.")
        if new["screen"] != old["screen"]:
            if "screen_model" not in helper_features(agent):
                raise Refusal(409, f"{shown_role(agent)} cannot use screen settings yet. Update Founderizer on its "
                                   f"server first.")
            if new["screen"]["model"] or new["screen"]["effort"]:
                offered(agent, new["screen"]["model"], new["screen"]["effort"], reading="screen_models")
    # build plan 04 (D1, S3b): a Shell box that goes off under a browser that the Linux default gave is taken as he sent
    # it (his app checks that the boxes it gets back are the ones that it sent), and D2 lets it pass for this write: the
    # default sweep then takes that browser away in a commit of its own (take_default_browser), which keeps the
    # default's mark and sets no removal mark of his, and the default gives it again with the Shell box
    hub_removed = "can" in new and "shell" in old["can"] and "shell" not in new["can"] and "browser" in new["can"] \
        and "browser" in old["can"] and bool(kv_get(BROWSER_DEFAULT + agent)) and linux_agent(agent, team)
    # An entry with no Tools list has the shell of its runtime (shell_off): a new list without it turns the shell off
    # too. Its `can` reads [] (ui_team), which every settings write sends back unchanged: that one changes nothing.
    if "can" in new and ("shell" in old["can"] or not isinstance(a.get("can"), list) and new["can"] != old["can"]) \
            and "shell" not in new["can"] and a.get("role") in ("worker", "lead"):
        # support plan F1: Shell off is real only where a session can be held to a fixed list of tools, and only on a
        # helper that starts it so (helper feature shell_box)
        if closed_versions(a.get("runtime")) and a.get("runtime") not in lifecycle.CLOSED_OWNER_CHAT:
            raise Refusal(409, f"{shown_role(agent)} runs on {runtime_label(a.get('runtime'))}, whose owner chat cannot "
                               f"be held to a fixed list of tools yet, so its Shell box stays on.")
        if not closed_versions(a.get("runtime")):
            raise Refusal(409, f"{shown_role(agent)} runs on {runtime_label(a.get('runtime'))}, which cannot be held "
                               f"to a fixed list of tools, so its Shell box stays on.")
        if SHELL_BOX not in helper_features(agent) or (a.get("runtime") in lifecycle.CLOSED_APP_SERVER and
                                                       not helper_starts_locked(agent, a.get("runtime"))):
            raise Refusal(409, f"{shown_role(agent)} cannot turn its Shell box off yet. Update Founderizer on its "
                               f"server first.")
    # The host list: only for an agent whose sessions can be held to it, with the boxes as this write leaves them,
    # and on a helper that holds them. A change of the boxes that leaves nothing for the list to limit removes it in
    # the same commit, so that no list stays that says more than the fleet does.
    boxes = dict(a, can=new["can"]) if "can" in new else a
    if new.get(WEB_HOSTS):
        if web_hosts_refusal(boxes):
            raise Refusal(409, f"{shown_role(agent)} {web_hosts_refusal(boxes)}.")
        if new[WEB_HOSTS] != old[WEB_HOSTS] and WEB_HOSTS not in helper_features(agent):
            raise Refusal(409, f"{shown_role(agent)} cannot hold a host list yet. Update Founderizer on its server "
                               f"first.")
        # a browser task from the time when its Browser box was on would still start with its browser
        browsing = [r["id"] for r in q(f"SELECT id FROM tasks WHERE owner=? AND needs='browser' AND {OPEN_TASK} "
                                       f"ORDER BY id", (agent,))] if new[WEB_HOSTS] != old[WEB_HOSTS] else []
        if browsing:
            raise Conflict(f"{shown_role(agent)} has an open browser task, whose browser opens every host; finish or "
                           f"cancel it first.", open_tasks=browsing)
    elif WEB_HOSTS not in new and old[WEB_HOSTS] and web_hosts_refusal(boxes):
        new[WEB_HOSTS] = []
    # That removal is said apart from `changed` (also_changed): an app checks `changed` against the fields that it
    # sent, and the app of today sends the boxes and knows no host list.
    also = [WEB_HOSTS] if WEB_HOSTS in new and WEB_HOSTS not in body else []
    if new.get("active") is False and old["active"]:
        busy = [r["id"] for r in q(f"SELECT id FROM tasks WHERE owner=? AND {OPEN_TASK} ORDER BY id", (agent,))]
        if busy:
            raise Conflict(f"{shown_role(agent)} has open tasks; finish or cancel them first.", open_tasks=busy)
    check = None
    if activating:
        missing, check = activation_missing(agent)
        if missing:
            raise Conflict(f"{shown_role(agent)} cannot be activated yet.", missing=missing)
    changed = [{"field": k, "before": old[k], "after": v} for k, v in new.items() if v != old[k]]
    if not changed:
        return {"agent": agent, "revision": rev, "sha256": current, "changed": [], "updates_requested": [],
                "settings_pending": settings_pending(agent), "activation": None}
    for c in changed:
        if c["field"] == "screen":
            chosen = {k: v for k, v in c["after"].items() if v is not None}
            if chosen:
                a["screen"] = chosen
            else:
                a.pop("screen", None)           # absent means the screen runtime's defaults
        elif c["field"] == "active":
            if c["after"]:
                a.pop("active", None)           # absent means active
            else:
                a["active"] = False
        elif c["after"] is None or (c["field"] in ("expertise", WEB_HOSTS) and not c["after"]):
            a.pop(c["field"], None)
        else:
            a[c["field"]] = c["after"]
    if "screen" in (a.get("can") or []) and not a.get("screen_command") and server_kind_of(team, a.get("machine")) == "mac":
        a["screen_command"] = MAC_SCREEN_COMMAND        # a Mac's own screen runtime, also at his own tick
    if "browser" in (a.get("can") or []) and "browser" not in old["can"] and \
            browser_box_refusal(team, agent, a.get("machine")):        # build plan 04 (D8), at his tick
        raise browser_box_refusal(team, agent, a.get("machine"))
    try:
        validate_team(team, browser_ok=browser_breaches(TEAM) | ({("closed", agent)} if hub_removed else set()))
    except ValueError as e:
        raise Refusal(400, str(e), extra=getattr(e, "extra", None)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    commit = commit_kit_file("team.json", data, f"Owner changed the settings of {agent}")
    apply_team(team)
    fields = {c["field"] for c in changed}
    before_can = set(next((c["before"] or [] for c in changed if c["field"] == "can"), old["can"]))
    if ({"browser", "screen"} & before_can) - set(a.get("can") or []) - ({"browser"} if hub_removed else set()):
        kv_set(f"default_desktop:{agent}", 2)   # his own removal: default_access_sweep gives it none of its Mac's again
    if "browser" in before_can ^ set(a.get("can") or []) and not hub_removed:
        kv_set(BROWSER_DEFAULT + agent, None)   # S3b: his tick or his untick: the browser is his own choice from now on
    if hub_removed or ("shell" in set(a.get("can") or []) - before_can and
                       str(kv_get(f"default_desktop:{agent}")) != "2"):
        kv_set(f"default_desktop:{agent}", None)    # S3b: the Linux default reads it again (its Shell box came back)
    # Also the manager's helper (lifecycle arms its update too): until it loads them, its settings stay pending, which
    # holds its runtime switch. Its running standing session keeps the settings that it started with.
    updates = [agent] if fields & {"model", "effort", "can", "screen"} and \
        request_update(agent, commit) == "requested" else []
    if "model" in fields:
        account_check_due(agent)        # the AI providers build, D21: the new model of a model account is checked
    told = {"active", "can", "title", "expertise", "account", WEB_HOSTS}
    if fields & told:
        words = "; ".join(("it is active now and can get tasks" if c["after"] else "it is in setup now and gets no tasks")
                          if c["field"] == "active" else f"it can now: {', '.join(c['after']) or 'nothing'}"
                          if c["field"] == "can" else
                          (f"its page reads now open only on: {web_hosts_words(c['after'])}" if c["after"] else
                           "its host list is removed")
                          if c["field"] == WEB_HOSTS else f"its title is now {c['after'] or 'none'}"
                          if c["field"] == "title" else f"its expertise is now {', '.join(c['after']) or 'none'}"
                          if c["field"] == "expertise" else f"its account label is now {c['after'] or 'none'}"
                          for c in changed if c["field"] in told)
        # agent_first_message_sweep waits for the manager's turn with this word of an activation
        emit(manager_name(), "say", f"[hub] The owner changed {agent}: {words}.",
             extra={"activated": agent} if any(c["field"] == "active" and c["after"] for c in changed) else None)
    log("owner", f"changed the settings of {agent} in {commit[:12]}: {', '.join(sorted(fields))}")
    return {"agent": agent, "revision": commit, "sha256": hashlib.sha256(data).hexdigest(),
            "changed": [c for c in changed if c["field"] not in also],
            "updates_requested": updates, "settings_pending": settings_pending(agent),
            "activation": {"check": check["id"], "checked_at": check["completed"]} if activating else None,
            **({"also_changed": [c for c in changed if c["field"] in also]} if also else {})}


# ---------------------------------------------------------------- runtime switch (owner feature runtime_switch)

# Every fact about a runtime is one entry of lifecycle.RUNTIMES, which hub.py, fleet.py and both installers read.
# These three names are the shapes the hub's own code and its tests ask for, each the same read of that one table:
# the full-access form of a worker or a lead, what the runtime's sessions can do, and the manager's own form (owner
# correction, 13 October 2026). SWITCH_RUNTIMES comes from the table as well (owner feature runtime_switch).
FULL_ACCESS = {name: runtime_form(e["full_access"]) for name, e in RUNTIMES.items() if e["full_access"]}
RUNTIME_CAN = {name: set(e["can"]) for name, e in RUNTIMES.items() if e["can"]}
MANAGER_ACCESS = {name: runtime_form(e["manager_access"]) for name, e in RUNTIMES.items() if e["manager_access"]}


def runtime_policy(a):
    """{start, allow}: how the agent's runtime starts, as team.json gives it."""
    return {k: (list(a[k]) if k == "allow" else a[k]) for k in ("start", "allow") if k in a}


def switch_policy(a, to):
    """The policy that a switch to `to` gives the agent: its stored one, else the full-access form of its role."""
    return (a.get("runtime_policies") or {}).get(to) or (MANAGER_ACCESS if a.get("role") == "manager" else FULL_ACCESS)[to]


def manager_access(runtime, policy):
    """True when the policy is the manager's full-access form of this runtime (MANAGER_ACCESS), with no allow list. A
    Codex start may leave out --no-daemon, which the helper adds."""
    want, start = MANAGER_ACCESS.get(runtime), (policy or {}).get("start")
    if not want or not isinstance(start, str) or (policy or {}).get("allow"):
        return False
    return [w for w in start.split() if w != "--no-daemon"] == [w for w in want["start"].split() if w != "--no-daemon"]


def app_server_pair(a, to):
    """True for the owner's explicit opt-in pair, a different permission policy and not equivalent access
    (full_access): a worker or a lead to the runtime the fleet drives over app-server (lifecycle.RUNTIMES
    "app_server") only when its stored policy for that runtime is exactly {"start": "app-server"}, and back only
    when its policy is exactly that and it has a stored policy for the one it returns to, which a switch back
    restores as it was. Today that is a Claude worker to Codex and back."""
    stored, runtime = a.get("runtime_policies") or {}, a.get("runtime")
    if a.get("role") not in ("worker", "lead") or switch_target(runtime) != to:
        return False
    if runtime_fact(to, "app_server"):
        return stored.get(to) == {"start": APP_SERVER}
    return bool(runtime_fact(runtime, "app_server")) and runtime_policy(a) == {"start": APP_SERVER} and to in stored


def full_access(runtime, policy):
    """True when the policy is Fleet's full-access form of this runtime (FULL_ACCESS). A Codex start may leave out
    --no-daemon, which the helper adds, and a Claude start may carry {chrome}, which gives a browser task its browser
    and no other access (the owner's `can` decides which tasks need one); a Claude allow list must be exactly the
    full one."""
    want = FULL_ACCESS.get(runtime)
    if not want or not isinstance((policy or {}).get("start"), str):
        return False
    same = ("--no-daemon", "{chrome}")
    words = [w for w in policy["start"].split() if w not in same]
    if words != [w for w in want["start"].split() if w not in same]:
        return False
    return not want.get("allow") or sorted(policy.get("allow") or []) == sorted(want["allow"])


def runtime_pending(name):
    """True while the agent's helper has not loaded the runtime that team.json gives, or still closes a window of the
    previous runtime (owner feature runtime_switch). Never for a helper that does not report its runtime."""
    st = q1("SELECT data FROM machine_status WHERE agent=?", (name,))
    data = json.loads(st["data"]) if st else {}
    loaded = (data.get("runtime") or {}).get("name")         # the runtime of the helper's own configuration
    return loaded is not None and (loaded != (agents().get(name) or {}).get("runtime") or
                                   bool(data.get("other_runtime_windows")))


def manager_held(name):
    """True while the fleet manager's runtime switch waits for its new session: from the switch until a status report
    shows the new runtime loaded, no window or process of the previous one, and a standing session of the new runtime
    (record_status). Its messages stay unread meanwhile: no inbox signal, and read_messages gives none, so that only
    the new session reads them. It survives a hub restart."""
    return role_of(name) == "manager" and kv_get("switching:" + name) is not None


MANAGER_FLAG_QUIET = ("switching",)    # manager flags that show everywhere and notify nobody (a normal switch)


HANDOVER_MAX = 256      # message ids in one status report's manager_handover (fleet.HANDOVER_MAX)
HANDOVER_RUNTIMES = tuple(sorted(runtimes_with("manager")))     # its runtimes (fleet.MANAGER_RUNTIMES)


def reports_since(name, ids, first=None):
    """The owner reports that this manager sent after its first read of these messages, as words for a notice: a
    session has no other way to see them, and so it can check before it answers one of them again. first: the time of
    that read, for messages that are unread again already."""
    first = first or q1(f"SELECT MIN(read_at) t FROM events WHERE id IN ({','.join('?' * len(ids))})", tuple(ids))["t"]
    reports = q("SELECT id, text FROM owner_reports WHERE agent=? AND created>=? ORDER BY id", (name, first))
    told = "; ".join(f'R-{r["id"]}: "{cut_whole(" ".join(r["text"].split()), 300)}"' for r in reports[-10:])
    return (f"{len(reports)} reports; the last 10: {told}." if len(reports) > 10 else
            f"these reports: {told}." if reports else "no report.")


HANDOVER_SAID = "[hub] The previous manager session read "      # the first words of each notice, an older hub's too
HANDOVER_NAMED = 200    # messages that one notice names, for a helper whose reads have a limit (READ_IDS)


def handover_notice(name, ids, first=None):
    """The notice of a hand-over (hand_back), with the reports that the previous session sent the owner after its
    first read of these messages. It says "may": a turn that ended after the switch, or whose end no report named, comes
    again too."""
    return (HANDOVER_SAID + ", ".join(f"M-{i}" for i in ids) + ", but its turn may not have "
            "finished before the switch (for example, its usage limit stopped it). They are unread again, in their own "
            "order. After its first read of them, it sent the owner " + reports_since(name, ids, first) +
            " First check what was already done for each (rule 9), then act on each one that still needs it.")


def handled_elsewhere(name, reported, handed):
    """The messages that the conversation that the new session resumes read in its last turn, which did not end
    normally, and that the other runtime's session read after it and finished (read_by; not handed over again): the
    resumed conversation still ends with them unanswered, so the hub tells it (handled_notice)."""
    runtime = agents()[name].get("runtime")
    own = sorted({i for i in (reported or {}).get(runtime) or [] if isinstance(i, int) and not isinstance(i, bool)
                  and 0 < i < 2 ** 63} - set(handed))
    if not own:
        return []

    def elsewhere(r):
        extra = json.loads(r["extra"] or "{}")
        reader = extra.get("read_by") if isinstance(extra, dict) else None
        return bool(reader) and reader != runtime
    return [r["id"] for r in q(f"SELECT id, extra FROM events WHERE agent=? AND kind='say' AND read_at IS NOT NULL AND "
                               f"id IN ({','.join('?' * len(own))}) ORDER BY id", (name, *own)) if elsewhere(r)]


def handled_notice(name, ids):
    """The notice for a resumed conversation about the messages of its stopped turn that another session handled."""
    return ("[hub] Your conversation's last turn read " + ", ".join(f"M-{i}" for i in ids) + " and stopped before the "
            "switch. The other runtime's manager session read them after that, and they were handled there: do not "
            "act on them again unless something is still missing (rule 9). After its read of them, the manager sent "
            "the owner " + reports_since(name, ids))


# The open reads of the manager's standing session (B-367). A message that it read counted as handled unless the record
# of its program named it as unfinished, so a record that was cut, missing or late lost messages at a switch. Now each
# read stays open until the helper reports that the session's record holds this very read and a normal turn end after
# it. kv open_reads:<agent> holds the open ones: {read id: {"at": its time, "ids": its messages, "switch": the end of
# the last switch before it (switched:), "given": true once a press made them unread again}}. What is cut, missing or
# late costs a second read with a notice, and no message.
# **Do not switch the manager's program while the hub is back on a release from before this one**: that hub does not
# know the open reads, so it gives at most what its helper's lists name, and the rest waits until the hub is new again.
READ_IDS = "read_ids"           # the helper reports the ids of the finished reads (lifecycle.FEATURES)
READ_MOST = 200                 # messages in one read of such a helper's manager, an owner chat or a task session,
READ_BYTES = 30000              # and bytes of its whole answer: Codex cuts the middle out of about 40,000


def open_reads(name):
    return json.loads(kv_get("open_reads:" + name) or "{}")


def open_reads_rows(name, book):
    """Inside a transaction: the open reads are these."""
    kv_set_rows("open_reads:" + name, json.dumps(book) if book else None)


def open_read_rows(name, ids, at):
    """Inside the transaction that marks these messages read at `at`: the read is open. Its id, for its answer. An
    earlier read of the same message stays: only the read that a message's read_at names counts (reads_waiting)."""
    read = uuid.uuid4().hex[:12]
    open_reads_rows(name, {**open_reads(name), read: {"at": at, "ids": ids, "switch": kv_get("switched:" + name)}})
    return read


def reads_waiting(name, reads):
    """{message: the time of its read} of these open reads: each message that this read still marks as read, or that a
    press made unread and no session read since. One that a later read has, that the hub itself marked read or that the
    owner stopped (CHAT_STOPPED) is not of them."""
    out = {}
    for read in reads:
        for n in range(0, len(read["ids"]), 500):
            some = read["ids"][n:n + 500]
            for r in read_rows("SELECT id, read_at, extra FROM events WHERE agent=? AND kind='say' AND "
                               f"id IN ({','.join('?' * len(some))})", (name, *some)):
                extra = json.loads(r["extra"] or "{}")
                extra = extra if isinstance(extra, dict) else {}
                if r["read_at"] == (None if read.get("given") else read["at"]) and \
                        not any(extra.get(k) is not None for k in CHAT_STOPPED):
                    out[r["id"]] = min(read["at"], out.get(r["id"], read["at"]))
    return out


def hand_back(name, back, t0, press=False):
    """Inside a transaction: the messages of `back` ({id: the time of its read}) are unread again, with their notice.
    In a hold it takes the place of the notice that the press wrote, which no session read: the new one names all of
    them, with what the previous session sent the owner since."""
    in_transaction("hand_back")
    held = kv_get("switching:" + name)
    if held is not None:
        DB.execute("UPDATE events SET read_at=? WHERE agent=? AND kind='say' AND read_at IS NULL AND created>=? AND "
                   "json_extract(extra, '$.handover')='press'", (t0, name, float(held)))
    ids = sorted(back)
    most = HANDOVER_NAMED if READ_IDS in helper_features(name) else len(ids) or 1
    parts = [ids[n:n + most] for n in range(0, len(ids), most)]
    event_rows([(name, "say", None, handover_notice(name, part, min(back[i] for i in part)),      # it is about no task
                 {"handover": "press"} if press else None) for part in parts], t0)
    for part in parts:
        DB.execute(f"UPDATE events SET read_at=NULL WHERE id IN ({','.join('?' * len(part))})", tuple(part))


def press_reads(name, t0):
    """Inside the transaction that begins a switch, before its hold is written: each open read is unread again now, so
    the hub that ends the switch gives them all, also one of an older release. No read is closed after it: the end of a
    turn that comes in the hold can be of a turn that read nothing, and a message can have new words by then."""
    book = open_reads(name)
    if book:
        hand_back(name, reads_waiting(name, book.values()), t0, press=True)
        open_reads_rows(name, {read: dict(e, given=True) for read, e in book.items()})


def return_reads(name):
    """Before a report closes a read: an open read from before the last switch's end was left by an older hub, which
    ended that switch and did not know it. What it still marks as read is unread again. A switch that this hub ends
    leaves none (record_status)."""
    book, last = open_reads(name), kv_get("switched:" + name)
    left = {read: e for read, e in book.items() if e["switch"] == last}
    if len(left) < len(book) and not manager_held(name):
        with area("state"), transaction():
            hand_back(name, reads_waiting(name, [e for read, e in book.items() if read not in left and
                                                 not e.get("given")]), now())
            open_reads_rows(name, left)


def close_reads(name, finished):
    """The reads that the session's record shows before its last normal turn end are finished (fleet.finished_reads):
    by their ids alone, never by a time, and none while a switch holds the messages (press_reads)."""
    book = open_reads(name)
    left = {read: e for read, e in book.items() if read not in finished}
    if len(left) < len(book) and not manager_held(name):
        with transaction():
            open_reads_rows(name, left)


def handover_ids(name, reported):
    """The messages that the end of a switch makes unread again for the new session (record_status). reported is the
    helper's manager_handover: for each runtime, the messages that its recorded conversation read in its last turn and
    did not finish (fleet.start_handover). A message counts when it is this manager's and the conversation that read
    it last did not finish it (read_by, t_read_messages): so a resumed conversation never hands over again what another
    session read and finished since, and the previous runtime's turn and a resumed session's own stopped turn both
    count. A read from before read_by counts when it came after the end of the switch before (switched:<agent>). An id
    outside SQLite's integer range is no message."""
    lists = {runtime: {i for i in ids if isinstance(i, int) and not isinstance(i, bool) and 0 < i < 2 ** 63}
             for runtime, ids in (reported or {}).items()}
    wanted = sorted(set().union(*lists.values())) if lists else []
    if not wanted:
        return []
    since = float(kv_get("switched:" + name) or 0)

    def unfinished(r):
        extra = json.loads(r["extra"] or "{}")
        extra = extra if isinstance(extra, dict) else {}
        if any(extra.get(k) is not None for k in CHAT_STOPPED):
            return False        # owner feature chat_stop: a message that the owner stopped, and the hub's line about it
        reader = extra.get("read_by")
        return r["id"] in lists.get(reader, ()) if reader else r["read_at"] > since
    return [r["id"] for r in q(f"SELECT id, read_at, extra FROM events WHERE agent=? AND kind='say' AND read_at IS NOT "
                               f"NULL AND id IN ({','.join('?' * len(wanted))}) ORDER BY id", (name, *wanted))
            if unfinished(r)]


def switch_ended(name):
    """When the manager's last runtime switch delivered its held messages again (0 if never). Its silence is measured
    from after it, as from after a usage limit (limit_ended)."""
    return float(kv_get("switched:" + name) or 0)


def switch_busy(name):
    """What keeps the agent from changing its runtime now, or None: its tasks whose session runs a turn now
    (running_turns, plan P0: a session between turns goes on with the runtime it started with, and the agent's new
    sessions wait until its helper has loaded the switch, settings_pending), the owner's messages to it without a reply
    (a correction replaces the message it corrects; of an owner chat the hub knows the turn ends at most (helper_turn),
    so a message that waits for its reply stands for the chat's turn), a browser or screen task whose session is not
    confirmed closed, the check runs that its helper runs now, and its open credential jobs. Checks and jobs run in the helper outside every task window,
    and a switch restarts the helper. After the switch the helper also waits for a running turn of the old chat to end.
    The manager's owner messages do not count: they carry no request id, so its replies name none, and a switch keeps
    its unread messages for its new session (manager_held).

    A job is open here as for open_job: not finished, and its outcome not unknown. A job with an unknown outcome is
    one that its helper lost (lost_jobs), which runs nowhere, or one whose answer did not come in time, which stays
    unknown when a switch loses its late report, and that is true. Only a report finishes such a job, so it kept
    its agent busy for a switch with no end."""
    tasks = [tref(i) for i in running_turns(owner=name)]
    # (a message that the owner stopped keeps none: NOT_STOPPED.) Only the agent that got a message can answer it, and
    # its correction goes to the same agent. So both are looked for in this agent's own rows, by owner_reply_identity and
    # ui_request_recipient: without that, each message of each agent went through every reply and message of the fleet
    chats = 0 if role_of(name) == "manager" else q1(
        "SELECT COUNT(*) c FROM ui_requests u WHERE u.kind='message' AND u.recipient=? AND NOT EXISTS "
        "(SELECT 1 FROM owner_reports r WHERE r.agent=u.recipient AND r.in_reply_to=u.request_id) AND u.request_id NOT IN "
        "(SELECT n.replaces_request_id FROM ui_requests n WHERE n.recipient=? AND n.replaces_request_id IS NOT NULL) "
        f"AND {NOT_STOPPED}", (name, name))["c"]
    desk = desktop_busy(name)
    desk = tref(desk["id"]) if desk and desk["owner"] == name else None
    checks = checks_running(runner=name, online=False)
    jobs = [r["id"] for r in q("SELECT id FROM jobs WHERE agent=? AND finished IS NULL AND unknown IS NULL ORDER BY id",
                               (name,))]
    return {"open_tasks": tasks, "chats_waiting": chats, "desktop": desk, "checks": checks, "jobs": jobs} \
        if tasks or chats or desk or checks or jobs else None


def switch_rules(name, a, to):
    """The enabled rules whose saved check this agent runs and that would stop on `to`: with the existing wake-up
    grant (wakeups.execution_grant), the agent runs saved code now and would not after the switch. Their next run
    would pause them, so the owner pauses each one first. Other rules keep working, and a check stored with another
    machine in run_on runs nowhere since plan P4, switch or not."""
    policy = switch_policy(a, to)
    new = dict({k: v for k, v in a.items() if k not in ("start", "allow")}, runtime=to, **policy)
    if not wakeups.execution_grant(a)[0] or wakeups.execution_grant(new)[0]:
        return []
    rules = []
    for t in q("SELECT id, agent, check_spec FROM triggers WHERE state='active' ORDER BY id"):
        spec = (json.loads(t["check_spec"]) if t["check_spec"] else None) or {}
        if spec.get("code") == "saved" and runner_of(t) == name and not wakeups.foreign_runner(spec, t["agent"]):
            rules.append(t["id"])
    return rules


def account_ready_for_machine(team, account_id, machine, runtime):
    """Missing reasons preventing `account_id` from running on `machine` with `runtime`, or [] when ready."""
    held = lifecycle.model_account(team, {"account": account_id}) if account_id else None
    if held is None or held["runtime"] != runtime:
        return ["account_runtime_mismatch"]
    missing = []
    if server_kind_of(team, machine) != "linux":
        missing.append("linux_only")
    elif SERVER_MODEL_ACCOUNTS not in server_features(machine):
        missing.append("server_without_model_accounts")
    if held["secret"]:
        done = latest_deposits(held["secret"]).get(machine)
        if done is None or deposit_view(done)["state"] != "delivered":
            missing.append("account_key_not_delivered")
    return missing


def runtime_switch(name, team=None, to=None, account=None, busy=NOT_READ):
    """{"to", "ready", "missing", "busy", "rules"}: whether the owner can switch the agent to another runtime now.
    When `to` is None, evaluates the legacy 2-runtime switch_target(runtime) (codex <-> claude). When `to` is given
    (owner feature runtime_switch_multi), evaluates switching `name` to any target runtime in RUNTIMES (including ACP
    runtimes with model accounts), returning per-agent structural `blockers` and `requires_account`.
    `busy`: what the caller read with switch_busy(name) in the same moment (team_line_settings); a switch gives none,
    so it reads that itself."""
    t = team or TEAM
    a = t["agents"].get(name) or {}
    runtime = a.get("runtime")
    explicit = to is not None
    if not explicit:
        to = switch_target(runtime)
        if to is None:
            return {"to": None, "ready": False, "missing": ["runtime_not_supported"], "busy": None, "rules": []}
    elif to not in RUNTIMES or to == runtime:
        return {"to": to, "ready": False, "missing": ["runtime_not_supported"], "blockers": ["runtime_not_supported"],
                "requires_account": False, "busy": None, "rules": []}
    manager = a.get("role") == "manager"
    acp_target = runtime_fact(to, "driver") == "acp"
    is_linux = linux_agent(name, t)
    missing = []
    st = q1("SELECT data, reported FROM machine_status WHERE agent=?", (name,))
    data = json.loads(st["data"]) if st else {}
    pair = app_server_pair(a, to)       # its helper must also run app-server tasks (lifecycle feature app_server_tasks)
    features = data.get("features") or []
    if "runtime_switch" not in features or (pair and "app_server_tasks" not in features) or \
            (manager and "manager_switch" not in features) or (acp_target and "model_accounts" not in features):
        missing.append("helper_without_runtime_switch")
    if not st or now() - st["reported"] > MACHINE_STALE:
        missing.append("helper_status_unknown")
    if "runtime_switch" in features and not acp_target:
        target = (data.get("runtimes") or {}).get(to) or {}
        # An install or a preparation of that runtime that ended done after this reading installed and signed it in
        # (finished_sign_in): the reading that says so is on its way, and "Set up" must not show again meanwhile.
        prepared = finished_sign_in(name, to, installed=True)
        if st and prepared and prepared > st["reported"] - reading_age_of(data.get("reading_age")) and \
                now() - prepared <= MACHINE_STALE:
            target = dict(target, version=target.get("version") or "installed", signed_in=True)
        missing += (["runtime_not_installed"] if not target.get("version") else
                    ["runtime_not_signed_in"] if target.get("signed_in") is False else
                    ["runtime_sign_in_unknown"] if target.get("signed_in") is None else [])
    stored = (a.get("runtime_policies") or {}).get(to)
    if manager:
        if not runtime_fact(to, "manager"):
            missing.append("runtime_not_supported")
        elif not manager_access(runtime, runtime_policy(a)) or not manager_access(to, switch_policy(a, to)):
            missing.append("access_not_equivalent")
    elif not pair and (not full_access(runtime, runtime_policy(a)) or not full_access(to, stored or FULL_ACCESS[to])):
        missing.append("access_not_equivalent")
    blockers = switch_target_blockers(to, a, linux=is_linux)
    if blockers:
        cap_blockers = [b for b in blockers if b not in ("manager_not_supported", "runtime_not_supported")]
        if cap_blockers:
            missing.append("capability_not_supported")
        elif "runtime_not_supported" not in missing:
            missing.append("runtime_not_supported")
    if acp_target:
        if account is not None:
            for reason in account_ready_for_machine(t, account, a.get("machine"), to):
                if reason not in missing:
                    missing.append(reason)
        elif explicit:
            matching = [aid for aid in (t.get("accounts") or {})
                        if (lifecycle.model_account(t, {"account": aid}) or {}).get("runtime") == to]
            if not matching:
                missing.append("account_required")
    pending = settings_pending(name)
    if pending:                         # the last change is not loaded yet: its readings would be the old runtime's
        missing.append("settings_pending")
    if data.get("owner_chat_bound") is False and not pending and runtime_fact(runtime, "continues"):
        missing.append("chat_not_bound")        # while a switch is pending, the old runtime's chat is still closing
    # The same for the manager's standing session. A session of a switch that never began its conversation does not
    # count: the owner can switch back from it.
    if manager and data.get("manager_bound") is False and not pending and not manager_held(name):
        missing.append("manager_not_bound")
    rules = switch_rules(name, a, to) if (not manager or runtime_fact(to, "manager")) else []
    if rules:
        missing.append("wakeup_rules_depend")
    busy = switch_busy(name) if busy is NOT_READ else busy
    if busy:
        missing.append("agent_busy")
    out = {"to": to, "ready": not missing, "missing": missing, "busy": busy, "rules": rules}
    if explicit:
        out["blockers"] = blockers
        out["requires_account"] = acp_target
    return out


def runtime_switch_targets(name, team=None, busy=NOT_READ):
    """Per-agent readiness map {runtime: runtime_switch(..., to=runtime)} across every other runtime in RUNTIMES.
    `busy`: as for runtime_switch."""
    t = team or TEAM
    current = (t["agents"].get(name) or {}).get("runtime")
    return {rt: runtime_switch(name, t, to=rt, busy=busy) for rt in RUNTIMES if rt != current}


def save_runtime(agent, body):
    """The owner's runtime or provider-account switch of one agent: checked, committed through the hub and loaded by
    the helper's normal idle update. Supports both cross-runtime switches (including ACP runtimes with model accounts)
    and same-runtime provider/account switches (e.g. Gemini <-> OpenRouter <-> local Model Server on OpenCode).
    The old policy stays in runtime_policies for a switch back. The old runtime's token reading stays as usage
    "previous"; its limits and a usage-limit hold of the primary route end, because they were the old account's."""
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    a = team["agents"].get(agent)
    if a is None:
        raise Refusal(404, code="no_such_agent")
    if body["base_sha256"] != current:
        raise Conflict(code="team_changed", sha256=current)
    old, to = a.get("runtime"), body["runtime"]
    has_account, has_model = "account" in body, "model" in body
    new_account = body.get("account") if has_account else None
    new_model = body.get("model") if has_model else None
    if to == old:
        if not has_account and not has_model:
            return {"agent": agent, "revision": rev, "sha256": current, "changed": [], "updates_requested": [],
                    "settings_pending": settings_pending(agent), "activation": None}
        if (not has_account or new_account == a.get("account")) and (not has_model or new_model == a.get("model")):
            return {"agent": agent, "revision": rev, "sha256": current, "changed": [], "updates_requested": [],
                    "settings_pending": settings_pending(agent), "activation": None}
        missing = []
        if settings_pending(agent):
            missing.append("settings_pending")
        busy = switch_busy(agent)
        if busy:
            missing.append("agent_busy")
        if has_account and new_account is not None:
            held = lifecycle.model_account(team, {"account": new_account})
            if held is not None or runtime_fact(to, "driver") == "acp":
                missing += [r for r in account_ready_for_machine(team, new_account, a.get("machine"), to) if r not in missing]
        if missing:
            raise Conflict(f"{shown_role(agent)} cannot switch accounts yet.", missing=missing, busy=busy, rules=[])
        changed = []
        if has_account and new_account != a.get("account"):
            before_acc = a.get("account")
            if new_account is None:
                a.pop("account", None)
            else:
                a["account"] = new_account
            changed.append({"field": "account", "before": before_acc, "after": new_account})
            if not has_model and a.get("model") is not None:
                changed.append({"field": "model", "before": a.pop("model"), "after": None})
            if a.get("effort") is not None:
                changed.append({"field": "effort", "before": a.pop("effort"), "after": None})
        if has_model and new_model != a.get("model"):
            before_mod = a.get("model")
            if new_model is None:
                a.pop("model", None)
            else:
                a["model"] = new_model
            changed.append({"field": "model", "before": before_mod, "after": new_model})
        try:
            validate_team(team)
        except ValueError as e:
            raise Refusal(400, str(e)) from None
        data = (json.dumps(team, indent=2) + "\n").encode()
        commit = commit_kit_file("team.json", data, f"Owner switched {agent}'s account on {to}")
        apply_team(team)
        t0, lim = now(), active_limit(agent)
        hold = lim["id"] if lim and limit_route(lim) == "primary" else None
        if hold:
            with transaction():
                DB.execute("UPDATE agent_limits SET ended=?, resumed=? WHERE id=?", (t0, t0, hold))
        move_account_check(agent, a.get("machine"))
        updates = [agent] if request_update(agent, commit) == "requested" else []
        log("owner", f"switched {agent} account on {to} in {commit[:12]}")
        return {"agent": agent, "revision": commit, "sha256": hashlib.sha256(data).hexdigest(), "changed": changed,
                "updates_requested": updates, "settings_pending": settings_pending(agent), "activation": None}

    acp_target = runtime_fact(to, "driver") == "acp"
    if acp_target and not new_account:
        raise Conflict(f"{shown_role(agent)} cannot switch to {runtime_label(to)} without an account.",
                       missing=["account_required"], busy=None, rules=[])
    use_explicit = to != switch_target(old) or has_account
    view = runtime_switch(agent, team, to=to if use_explicit else None, account=new_account if has_account else None)
    if view["missing"]:
        raise Conflict(f"{shown_role(agent)} cannot switch to {runtime_label(to)} yet.", missing=view["missing"],
                       busy=view["busy"], rules=view["rules"])
    stored = dict(a.get("runtime_policies") or {})
    stored[old] = runtime_policy(a)
    policy = json.loads(json.dumps(switch_policy(a, to)))
    stored.pop(to, None)
    for key in ("start", "allow"):
        a.pop(key, None)
    a.update(policy, runtime=to, runtime_policies=stored)
    changed = [{"field": "runtime", "before": old, "after": to}]
    for key in ("model", "effort", "account"):
        desired = new_account if (key == "account" and has_account) else (new_model if (key == "model" and has_model) else None)
        before = a.get(key)
        if desired != before:
            if desired is None:
                a.pop(key, None)
            else:
                a[key] = desired
            changed.append({"field": key, "before": before, "after": desired})
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    commit = commit_kit_file("team.json", data, f"Owner switched {agent} from {old} to {to}")
    if str(kv_get(f"default_desktop:{agent}")) != "2":      # its new runtime can do more on its Mac, unless he took that away
        kv_set(f"default_desktop:{agent}", None)
    apply_team(team)
    t0, lim = now(), active_limit(agent)
    hold = lim["id"] if lim and limit_route(lim) == "primary" else None
    with transaction():
        row = DB.execute("SELECT data FROM agent_usage WHERE name=?", (agent,)).fetchone()
        if row:
            usage = json.loads(row["data"])
            back = usage.get("previous") or {}
            usage["previous"] = {"runtime": old, "tokens": usage["tokens"], "until": t0} if usage.get("tokens") else None
            # A switch back: that runtime's own last reading counts again until its helper reads its sessions again.
            usage["tokens"] = back.get("tokens") if back.get("runtime") == to else None
            usage["limits"] = None
            DB.execute("UPDATE agent_usage SET data=? WHERE name=?", (json.dumps(usage), agent))
        if hold:
            DB.execute("UPDATE agent_limits SET ended=?, resumed=? WHERE id=?", (t0, t0, hold))
        if to == APP_SERVER_RUNTIME:
            # Its desktop tasks run on its own runtime from now on (needs_route), so a hold of its screen route would
            # hold nothing: the account of that hold is its own route's now, and the hold holds all of its work.
            DB.execute(f"UPDATE agent_limits SET route='primary' WHERE agent=? AND ended IS NULL AND "
                       f"{LIMIT_ROUTE_SQL}='screen'", (agent,))
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   ("runtime_since:" + agent, str(t0)))
        if a.get("role") == "manager":      # its messages wait for its new session (manager_held)
            press_reads(agent, t0)
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       ("switching:" + agent, str(t0)))
    if acp_target or (new_account and lifecycle.model_account(team, a)):
        move_account_check(agent, a.get("machine"))
    updates = [agent] if request_update(agent, commit) == "requested" else []
    emit(manager_name(), "say", f"[hub] The owner switched {agent} from {old} to {to}. Its next sessions run {to} with "
         f"that runtime's default model and effort, after its helper has loaded the change.")
    log("owner", f"switched {agent} from {old} to {to} in {commit[:12]}")
    return {"agent": agent, "revision": commit, "sha256": hashlib.sha256(data).hexdigest(), "changed": changed,
            "updates_requested": updates, "settings_pending": settings_pending(agent), "activation": None}


# ---------------------------------------------------------------- timers

def timers():
    while True:
        time.sleep(CFG["tick"])
        try:
            with LOCK:
                DESKTOP.prune(now())
            tick()
            long_texts_seed(now())          # long profiles and items at a first start: its git read outside LOCK
            pool_default_keep_seed(now())   # their "Only you" from before the default, once: its git read outside LOCK
        except Exception:
            print_fault()


REMINDERS_DUE = "SELECT * FROM reminders WHERE done=0 AND due<=? AND ci_open IS NULL"     # reminder_sweep's rows


def reminder_sweep(t0):
    """What an agent asked to come back to, put in front of it at the time it named (asking_and_waiting).

    The mark and the delivery land in one transaction, or neither does: the old loop set done=1 and then wrote the
    message, so a stop between the two lost the reminder for good. A reminder for a task goes to the session of
    that task -- a message while it runs, a new session when it does not, the shape end_limits already uses for a
    usage limit that resets -- and the new session is NOT counted as a restart, because coming back at nine is not
    a crash loop and the three restarts are there for crash loops."""
    # (ci_open: an open CI wait has a time only for a hub of an older release, CI_OLD_DUE; its end is ci_store's)
    for r in q(REMINDERS_DUE, (t0,)):
        # agent is null on a reminder written before this version, and every one of those was the manager's.
        agent = r["agent"] or manager_name()
        t = q1("SELECT * FROM tasks WHERE id=?", (r["task"],)) if r["task"] else None
        if r["task"] and (not t or t["state"] in TERMINAL):
            q("UPDATE reminders SET done=1 WHERE id=?", (r["id"],))     # the task ended; nothing to come back to
            continue
        if r["goal"] and not q1("SELECT 1 FROM goals WHERE id=? AND state IN ('active','paused')", (r["goal"],)):
            q("UPDATE reminders SET done=1 WHERE id=?", (r["id"],))     # the goal closed; nothing to look at again
            continue
        if t and (active_hold(t["id"]) or task_limit(t) or os_user_held(t["owner"]) or space_wake_held(t)):
            continue            # held work and work that a usage limit holds wait; the reminder waits with them
        note = (f"Reminder R-{r['id']}: {r['note']}"
                + (f" -- carry on with {tref(t['id'])} now. First check what was already done (rule 9): never "
                   f"repeat an outside action that already happened." if t else "")
                + ("\n" + ci_of(r)["result"] if ci_of(r) and ci_of(r).get("result") else ""))
        if t and (is_conversation_task(t) or not session_alive(agent, t["id"])):
            event = attempt_event(t, note)      # outside the transaction: the start text reads, and a read commits
            with transaction():
                DB.execute("UPDATE reminders SET done=1, fired=? WHERE id=?", (t0, r["id"]))
                attempt_rows(t, "reminder", event, t0, counted=False)
            log("hub", f"reminder R-{r['id']} brought {agent} back to {tref(t['id'])}" +
                ("" if is_conversation_task(t) else " in a new session"))
            continue
        filed = filed_under(agent, "say", r["task"])
        with transaction():
            DB.execute("UPDATE reminders SET done=1, fired=? WHERE id=?", (t0, r["id"]))
            event_rows([(agent, "say", filed, "[hub] " + note, None)], t0)
        log("hub", f"reminder R-{r['id']} delivered to {agent}")


