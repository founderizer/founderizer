# hub/project_dispatch.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the
# one namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file).
#
# Project work goes through the routing of project_routing.py (goal G-19 step 9, T-13494 and T-13534): a create_task
# that names a project (a project's first task, or a lead's delegated part of one), a create_task that follows a
# routed task (a handoff), and a restart_task of a routed task (a retry). The readiness record that the routing reads
# is the hub's own (readiness.py, T-13493), parsed by project_routing.load_rows: one parser, not two. A create_task or
# a restart that names no project, and follows no routed task, goes exactly the way it went before.
#
# What the routing never does: it gives no new authorization (each candidate passes the hub's own authority rule for
# the requester, as if the requester had named it), it never goes to the owner (a held request goes to the manager),
# and one request keeps one case across every fallback, handoff and retry (PROJECT_CASE).

import datetime, json, project_routing, uuid

PROJECT_CASE = "project_case:"      # kv + request key: the request, its routing case and each attempt
PROJECT_TASK = "project_task:"      # kv + task id: the request key of a routed task
PROJECT_BEFORE = "project_before:"  # kv + task id of a redacted handoff: the task that it takes over, which its own row
                                    # and its agent's texts never name as follows
PROJECT_OFFLINE = 600               # seconds since a helper last checked in after which its agent is not available


def project_record(project, job=None):
    """(rows, reads, changes) of `project` from the hub's readiness record, or None when this hub has none. rows are
    project_routing.load_rows' dicts; reads are (agent, environment, job, time) of each recorded successful check, bound
    to its job, with each build read that is not of its row's current build target left out (readiness_current_reads:
    the same check that certification makes, so creation and restart never pick a reader of an obsolete build);
    changes are (kind, time, environment, agent) of each service, holder or grant change; with job, without the
    holder changes of the project's other jobs, as certification reads them (readiness_change_list)."""
    rows_of, reads_of, current, changes_of = (globals().get(n) for n in ("readiness_rows", "readiness_reads",
                                                                         "readiness_current_reads",
                                                                         "readiness_changes"))
    if not (rows_of and reads_of and current and changes_of):
        return None
    return list(rows_of(project)), current(project, list(reads_of(project))), list(changes_of(project, job))


def route_may(agent, name):
    """"" when `agent` may give `name` a task by the hub's own rules (authority, or a peer task from a session of its
    own task), else why not: the same rule check_task applies to an owner that the requester names."""
    allowed, reason = authority(agent, name, "task")
    if allowed:
        return ""
    if name in agents() and name != agent and reports_to(name) == reports_to(agent):
        allowed, reason = peers(agent, name)
        if allowed:
            refusal = peer_task_refusal(agent, lead_task(agent))
            return refusal or ""
    return reason or "not yours to task"


def route_busy(name, needs):
    """True when `name` cannot take work now: a usage limit, an OS user hold, a signed-out runtime, or a helper that has
    not checked in for PROJECT_OFFLINE seconds."""
    if needs_limit(name, needs) or os_user_held(name):
        return True
    if runtime_signed_out(name) and own_runtime_task(agents()[name], needs):
        return True
    seen = q1("SELECT last_seen FROM agents WHERE name=?", (name,))
    return not seen or now() - (seen["last_seen"] or 0) > PROJECT_OFFLINE


def project_lacks(name, needs):
    """What a task of these `needs` asks of a machine and `name` does not have ("browser" or "screen"), else "": the
    rule that check_task applies to the owner, for each candidate, so that one without it is passed over."""
    return needs if needs in ("browser", "screen") and needs not in agents()[name].get("can", []) else ""


def project_router(agent, project, rows, reads, changes, needs, environment=""):
    """A project_routing.Router over the hub's record of `project`, for requests of `agent` in `environment`. The
    project's team is each agent named in its rows and the agent that each of them reports to; an agent that is in
    setup, has its Shell box off or is not a worker or lead takes no project work. Its grant check is readiness_holds
    for this project and environment, so a service's proof is never taken from another, and its row check has
    certification's own block of a row whose repositories are not mapped or not named (readiness_repo_held)."""
    team, meta = agents(), readiness_meta(project) or {}
    jobs = {}                       # agent -> the jobs of the rows that name it: an agent takes no other job
    for r in rows:
        for c in ("responsible agent", "backup agent"):
            who = project_routing.agent_of(r[c])
            if who:
                jobs.setdefault(who, set()).add(r["job"])
    named = set(jobs)
    scope = named | {reports_to(n) for n in named if n in team}
    for n in named:                 # a lead takes the jobs of its own team's rows, as their fallback
        up = reports_to(n)
        if up:
            jobs.setdefault(up, set()).update(jobs[n])
    people = []
    for name in sorted(n for n in scope if n in team):
        active = agent_active(name) and role_of(name) in ("worker", "lead") and not shell_off(name)
        people.append(project_routing.Agent(name, businesses=(project,), jobs=tuple(sorted(jobs.get(name, ()))),
                                            lead=reports_to(name) or "", active=active,
                                            busy=active and route_busy(name, needs),
                                            lacks=project_lacks(name, needs)))
    return project_routing.Router(
        rows, people,
        reads=[project_routing.Read(a, project, env, job, at) for a, env, job, at in reads],
        changes=[project_routing.Change(kind, at, project, env or "", who or "") for kind, at, env, who in changes],
        maintainers=maintainers_of(rows), may=lambda name: route_may(agent, name),
        now=datetime.datetime.fromtimestamp(now(), datetime.timezone.utc),
        holds=project_holds(project, environment), fleet=list(team),
        row_held=lambda row, status, why: readiness_repo_held(row, status, why, meta))


def project_holds(project, environment):
    """readiness_holds bound to one project and environment; None for every grant when this hub has no record."""
    check = globals().get("readiness_holds")
    if not check:
        return lambda name, access, job, action=False: None
    return lambda name, access, job, action=False: check(name, access, job, action, project, environment)


def maintainers_of(rows):
    """component -> its maintainer: the responsible agent of the first row of that environment that is not n/a."""
    out = {}
    for r in rows:
        who = project_routing.agent_of(r["responsible agent"])
        if who and not r["state"].strip().lower().startswith("n/a"):
            out.setdefault(r["environment"], who)
    return out


def project_case(key):
    raw = kv_get(PROJECT_CASE + key)
    return json.loads(raw) if raw else None


PROJECT_SCOPED = ("project_job", "environment", "fault", "diagnostic")     # create_task fields of project work only


def project_origin(agent, a):
    """The request key of the routed work that a new request of `agent` comes from, without anyone retyping its
    project: the session's own task when it is routed work of `agent` (a lead's delegated part, a worker's fault), or
    job=<id> of routed work, in each form that task_job takes. None for work outside a project. Refused when the two
    are routed work of different cases: the hub picks neither."""
    context = getattr(CALL, "context", None)
    found = []
    if context and len(context) == 3 and str(context[1]).startswith("T-"):
        own = parse_task(context[1])
        t = get_task(own) if own else None
        if t and t["owner"] == agent:
            found.append((kv_get(PROJECT_TASK + str(own)), own))
    found.append(project_job_origin(a))
    found = [(key, tid) for key, tid in found if key]
    if len({key for key, _tid in found}) > 1:
        raise ToolError(f"Your own task {tref(found[0][1])} and job {tref(found[1][1])} are routed work of two cases, "
                        f"{project_case(found[0][0])['case']} and {project_case(found[1][0])['case']}, and new work "
                        f"comes from one. Leave out job, or give the work from a session of the other case.")
    return found[0] if found else (None, None)


def project_job_origin(a):
    """(request key or None, task) of create_task's `job`, read as task_job reads it: "T-7", "t-7", "7" and 7 are one
    task. (None, None) with no job."""
    if a.get("job") in (None, "", 0, "0"):
        return None, None
    tid = parse_task(a["job"])
    return kv_get(PROJECT_TASK + str(tid)), tid


def project_case_above(key, other):
    """True when case `other` is case `key`, or one that it came from (of_case)."""
    seen = set()
    while key and key not in seen:
        if key == other:
            return True
        seen.add(key)
        key = (project_case(key) or {}).get("of_case")
    return False


def project_latest(key, tid):
    """Refuses, before anything is written, a handoff or restart of case `key` from any task but its latest, or while
    another task of the case is still open: a case has one worker at a time."""
    case = project_case(key)
    latest = case["tasks"][-1] if case["tasks"] else tid
    if tid != latest:
        raise ToolError(f"{tref(tid)} was handed over already: {tref(latest)} is the latest task of {case['case']}, so "
                        f"only {tref(latest)} is handed over or restarted. Nothing changed.")
    live = q1(f"SELECT id FROM tasks WHERE id IN ({','.join('?' * len(case['tasks']))}) AND id<>? AND state NOT IN "
              f"{ENDED_STATES} ORDER BY id DESC LIMIT 1", (*case["tasks"], tid)) if case["tasks"] else None
    if live:
        raise ToolError(f"{tref(live['id'])} of {case['case']} is still open, so {tref(tid)} is not handed over or "
                        f"restarted: one agent at a time does this work. Nothing changed.")


def project_request_of(agent, a, f_follows):
    """The routing request that create_task's arguments `a` name, or None for work outside a project. A handoff
    (follows of routed work) keeps its request and case; a request that names its project, or comes from routed work
    (project_origin), is a new request with a case of its own, so two similar customer cases never share one."""
    follows = f_follows
    key = kv_get(PROJECT_TASK + str(follows)) if follows else None
    project = " ".join(str(a.get("project") or "").split())
    origin, origin_task = (None, None) if key else project_origin(agent, a)
    base = project_case(key or origin) if (key or origin) else None
    if not project and not base:
        scoped = [f for f in PROJECT_SCOPED if str(a.get(f) or "").strip()]
        if scoped:
            raise ToolError(f"{', '.join(scoped)} {'is' if len(scoped) == 1 else 'are'} for project work, and this "
                            f"task names no project and comes from no routed work: give project too. Work is never "
                            f"quietly made unscoped.")
        return None
    if base and project and project != base["project"]:
        raise ToolError(f"{tref(follows or origin_task)} is work of the project {base['project']}: work from it keeps "
                        f"its project.")
    project = project or base["project"]
    given = {f: " ".join(str(a.get(arg) or "").split())
             for f, arg in (("job", "project_job"), ("fault", "fault"), ("environment", "environment"))}
    done_when = " ".join(str(a.get("done_when") or "").split())
    if key:                         # a handoff carries the same work: its reference stays bound to it
        joined, job_task = project_job_origin(a)
        if joined and not project_case_above(key, joined):
            raise ToolError(f"{tref(follows)} and job {tref(job_task)} are routed work of two cases, {base['case']} and "
                            f"{project_case(joined)['case']}. Leave out job: a handoff stays in its own case.")
        project_latest(key, follows)
        changed = [f for f, v in given.items() if v and v != base[f]]
        if base.get("done_when") and not base.get("diagnostic") and done_when != base["done_when"]:
            changed.append("done_when")
        if changed:
            raise ToolError(f"{tref(follows)} is routed work of {base['case']}, and a handoff carries the same work: "
                            f"its {', '.join(changed)} differ. Changed work is a new request, with no follows.")
        given = {f: v or base[f] for f, v in given.items()}
    elif base:                      # new work from routed work: its project, environment and job unless it names others
        given["environment"] = given["environment"] or (base["environment"] if not given["job"] or
                                                        given["job"] == base["job"] else "")
        given["job"] = given["job"] or base["job"]
    job, fault, environment = given["job"], given["fault"], given["environment"]
    if not job and not fault:
        raise ToolError("Project work names its project_job (a job of the project's readiness record), or the "
                        "component at fault in fault.")
    req = {"key": key or "R" + uuid.uuid4().hex[:16], "project": project, "environment": environment, "job": job,
           "fault": fault, "done_when": (base or {}).get("done_when") if key else done_when}
    if key:                         # the case that this work came from: a new maintainer may not read it either
        req["of_case"] = base.get("of_case")
    elif base:
        req["of_case"] = origin
        req["of_task"] = origin_task
    return req


def route_project_task(agent, a, follows=None, needs="none"):
    """create_task's routing (T-13534): None for work outside a project, which goes as it went; else the routing's
    decision as {"owner", "request", "decision"}, or a ToolError when the request is held for the manager. The attempt
    is written with the task (project_admitted), in its one transaction; a held one is written here, with its notice."""
    req = project_request_of(agent, a, follows)
    if req is None:
        return None
    return route_request(agent, req, needs, persist=False)


def project_diagnostic_done_when(fault):
    """The done_when of a redacted fault task: the hub's own words, so the caller's done_when, which can name the
    original action or customer data, never reaches the maintainer (gap 4 of T-14283)."""
    return f"The fault in {fault} is fixed, or its cause is named, from the redacted diagnostic alone."[:400]


def route_request(agent, req, needs, persist=True):
    """The routing's decision for request `req`: {"owner", "request", "decision", "why", "case", "redacted"}. A held
    request writes its attempt and the manager's notice in one transaction, then raises (project_held). Else, with
    `persist`, the attempt is written now (a restart); without it, "case" is the case as it will be, written by
    project_admitted inside the transaction that admits the task."""
    try:
        record = project_record(req["project"], req["job"] or None)
    except ValueError as e:         # an ambiguous record shape (project_routing.load_rows): held, never a guess
        record, refused = False, f"the readiness record is refused: {e}"
    if not record:
        decision = None
        why = refused if record is False else "this hub keeps no readiness record yet"
    else:
        rows, reads, changes = record
        rows = [r for r in rows if r["project"] == req["project"]]
        env = req["environment"]
        if not env and req["job"]:
            envs = sorted({r["environment"] for r in rows if r["job"] == req["job"]})
            if len(envs) > 1:
                raise ToolError(f"The project {req['project']} has the job {req['job']} in {', '.join(envs)}: name "
                                f"one in environment.")
            env = req["environment"] = envs[0] if envs else ""
        by_repo = globals().get("readiness_repo_changes")
        if by_repo:     # a grant change of a repository touches each row that names it, as in certification
            changes = by_repo(req["project"], changes, rows, req["job"] or None)
        router = project_router(agent, req["project"], rows, reads, changes, needs, env)
        old = project_case(req["key"])
        if old:
            router.cases[req["key"]] = {"case": old["case"], "attempts": []}
        request = project_routing.Request(req["key"], req["project"], req["project"], req["fault"] or env,
                                          req["job"], kind="fault" if req["fault"] else "work",
                                          component=req["fault"])
        decision = router.route(request)
        why = decision.reason
        if decision.via == "maintainer":
            # A maintainer gets the original work only when that job's row routes work now and the maintainer may take
            # it itself (the check of ordinary work); else a redacted diagnostic, never the original action or data.
            orig = project_routing.Request(req["key"], req["project"], req["project"], env, req["job"])
            role = router.eligible(decision.agent, orig) if req["job"] and env else "no job of the work is named"
            req["redacted"] = role
    if req.get("redacted") or (project_case(req["key"]) or {}).get("diagnostic"):
        req["done_when"], req["diagnostic"] = project_diagnostic_done_when(req["fault"] or req["job"]), True
    if decision is None or decision.agent is None:
        project_held(agent, req, decision, why)
    case = project_case_write(req, decision, why, write=persist)
    return {"owner": decision.agent, "request": req, "decision": decision, "why": why, "case": case,
            "redacted": req.get("redacted", "")}


PROJECT_FAULT_KEEPS = ("owner", "done_when", "needs", "goal", "step", "project", "project_job", "environment",
                       "fault")        # the fields that a redacted fault task keeps; title and details are the hub's


def project_redacted(route, a, follows):
    """create_task's arguments for a fault whose maintainer may not take the original job. Every field that can carry
    the original action or customer data stays with the requester: details, why, ask, case_id, job and follows (whose
    title, result and notes its start would show); the title is the hub's own and the details are `diagnostic` alone.
    A handoff keeps follows here for check_task's rules alone: project_sealed takes it out of the task that is written."""
    if route and route["request"].get("diagnostic") and not route["redacted"]:
        return dict(a, done_when=route["request"]["done_when"])     # a diagnostic case keeps the hub's done_when
    if not route or not route["redacted"]:
        return a
    req = route["request"]
    if follows and kv_get(PROJECT_TASK + str(follows)) != req["key"]:
        raise ToolError(f"{route['owner']} maintains {req['fault']} but may not take the original work "
                        f"({route['redacted']}): it gets a redacted diagnostic, so give no follows, whose result "
                        f"it would read.")
    diagnostic = str(a.get("diagnostic") or "").strip()
    if not diagnostic:
        raise ToolError(f"{route['owner']} maintains {req['fault']} but may not take the original work "
                        f"({route['redacted']}): give a redacted diagnostic in diagnostic (what failed, where and "
                        f"when, with no customer data and not the original action); details stay with you.")
    joined = project_job_origin(a)[1]
    if space_wake_over((joined,)):      # asked before the job goes: task_job, which refuses it, does not see it then
        raise ToolError(space_wake_refusal(joined))
    kept = dict({k: v for k, v in a.items() if k in PROJECT_FAULT_KEEPS}, done_when=req["done_when"])
    return dict(kept, title=f"Fix a fault in {req['fault']}"[:TITLE_CHARS],
                follows=a.get("follows") if follows else None,
                details="Redacted diagnostic (the original work and its data are not yours to read): " + diagnostic)


def project_sealed(route, f):
    """check_task's fields as admit_task writes them: a redacted handoff has no follows, so no text of its agent's reads
    the earlier task, and names that task in project_before, which the hub's own rules read (project_before_sql)."""
    if not route or not route["redacted"] or not f.get("follows"):
        return f
    return dict(f, follows=None, project_before=f["follows"])


def project_before_sql(task="t"):
    """The task that row `task` follows, or takes over as a redacted handoff: for the walks that decide whose work a
    task is (task_person, duty_person), so a person's work stays locked when its handoff shows no follows."""
    return (f"COALESCE({task}.follows, (SELECT CAST(v AS INTEGER) FROM kv WHERE k='{PROJECT_BEFORE}' || {task}.id))")


def project_case_write(req, decision, why, write=True):
    """Adds this attempt to the request's one case, made at its first attempt; returns the case. Without `write`, the
    case as it would be, written by nobody (project_admitted writes it with the task)."""
    case = project_case(req["key"]) or {"case": f"case:{req['key']}", "project": req["project"],
                                        "environment": req["environment"], "job": req["job"],
                                        "fault": req["fault"], "done_when": req.get("done_when", ""),
                                        "of_case": req.get("of_case"), "tasks": [], "attempts": []}
    if req.get("diagnostic") and not case.get("diagnostic"):   # the caller's done_when is never kept for a diagnostic
        case["done_when"], case["diagnostic"] = req["done_when"], True
    case["environment"] = req["environment"] or case["environment"]
    case["attempts"].append({"at": now(), "agent": decision.agent if decision else None,
                             "via": decision.via if decision else "manager",
                             "passed_over": [list(p) for p in decision.passed_over] if decision else [],
                             "reason": why})
    if write:
        kv_set(PROJECT_CASE + req["key"], json.dumps(case))
    return case


def project_rename(old, new):
    """Inside rename_rows' transaction: each attempt and action of a project case names the agent by its new name."""
    in_transaction("project_rename")
    for row in DB.execute("SELECT k, v FROM kv WHERE substr(k, 1, ?)=? AND v LIKE ?",
                          (len(PROJECT_CASE), PROJECT_CASE, f'%"{old}"%')).fetchall():
        case = json.loads(row["v"])
        for at in case["attempts"]:
            at["agent"] = new if at["agent"] == old else at["agent"]
            at["passed_over"] = [[new if p[0] == old else p[0], *p[1:]] for p in at["passed_over"]]
        for e in case.get("effects") or []:
            e["agent"] = new if e["agent"] == old else e["agent"]
        DB.execute("UPDATE kv SET v=? WHERE k=?", (json.dumps(case), row["k"]))


def project_held(agent, req, decision, why):
    """A held request goes to the manager, never to the owner: its attempt and the manager's notice (unless it asked
    itself) are written in one transaction, then the requester's call is refused with the reason. No task is
    created."""
    what = f"{req['project']}, {req['fault'] and 'fault of ' + req['fault'] or req['job']}"
    manager = manager_name()
    with transaction():
        case = project_case_write(req, decision, why)
        if agent != manager:
            emit(manager, "say", f"[hub] Project routing held a request of {agent} for you ({what}; {case['case']}): "
                                 f"{why}. Decide who takes it, or what makes the record ready.")
    raise ToolError(f"Held for {manager}: no agent can take this project work now ({what}): {why}." +
                    ("" if agent == manager else f" {manager} has it, with this reason; nothing was created."))


def project_admitted(route, tid):
    """Inside admit_task's transaction: the routing's attempt, and the routed task joins its request's one case, its
    link and, for a redacted diagnostic, what its maintainer may not read: all with the task, or none of them."""
    if not route:
        return ""
    in_transaction("project_admitted")
    req = route["request"]
    case = route["case"] = project_case_write(req, route["decision"], route["why"], write=False)
    case["tasks"].append(tid)
    kv_set(PROJECT_CASE + req["key"], json.dumps(case))
    kv_set(PROJECT_TASK + str(tid), req["key"])
    if route["redacted"]:
        project_redacted_add(route["owner"], req, tid, case["tasks"][:-1])
    d = route["decision"]
    said = f" Project routing gave it to {d.agent} ({d.via}"
    if d.passed_over:
        said += "; passed over: " + "; ".join(f"{n}: {r}" for n, r in d.passed_over)
    return said + f"), in {case['case']}."


def project_handoff_line(follows, owner, redacted=False):
    """The line that a handoff's task gets: the work it takes over, which was stopped, and repeats nothing. redacted: for
    a maintainer that may not read that work."""
    if redacted:
        return (f"\n\nProject routing: {tref(follows)}, the work that this fault is of, is stopped. It is not yours to "
                f"read or to do: fix the fault only, and ask your requester what else you need.")
    return (f"\n\nProject routing: this task takes over {tref(follows)}, whose agent could no longer take it. "
            f"{tref(follows)} is stopped. Read what it did first, and repeat nothing that already left the building.")


def project_key_line(route):
    """The line of every routed task about its actions that leave the building: what the hub itself enforces
    (project_effect), and what it cannot see."""
    return (f"\n\nProject routing: this work is {route['case']['case']}. The hub does each action of this case once, "
            f"across every retry and handoff: a call_api request other than GET, an email, a message to a person, a "
            f"post to a chat, a new Drive item and added Sheet rows. It compares what you send, not your words for "
            f"it, refuses a repeat, and gives a call_api request the case's own idempotency key. What it cannot "
            f"settle it refuses, and {manager_name()} decides. It does not see what you send from a shell, a browser "
            f"or another server's tool: check there yourself, before you act, that it was not done already.")


def project_restart_refusal(agent, t):
    """restart_task of a routed task (a retry): the routing again, for the same request and case. None when its owner
    still gets it, so the restart goes on; else a ToolError naming the agent that gets it now (a handoff, with
    create_task follows) or that the request is held for the manager."""
    key = kv_get(PROJECT_TASK + str(t["id"]))
    case = project_case(key) if key else None
    if not case:
        return None
    if t["id"] not in case["tasks"] or (case.get("done_when") and
                                        " ".join(str(t["done_when"] or "").split()) != case["done_when"]):
        raise ToolError(f"{tref(t['id'])} does not carry the work of {case['case']} any more: a restart keeps the "
                        f"original work. Give changed work as a new request.")
    project_latest(key, t["id"])
    req = {"key": key, "project": case["project"], "environment": case["environment"], "job": case["job"],
           "fault": case["fault"], "done_when": case.get("done_when", "")}
    # a held request raises here, the manager told; else the attempt is written below, once the restart may go on
    route = route_request(agent, req, t["needs"] or "none", persist=False)
    if route["request"].get("diagnostic") and not case.get("diagnostic"):
        # the original work's maintainer may not take it now: the task that it holds carries the original action and
        # its data, so it never goes on, and the case stays as it was (T-14308 finding 1)
        raise ToolError(f"{t['owner']} maintains {case['fault'] or case['environment']} but may no longer take the "
                        f"original work ({route['redacted'] or 'a diagnostic case'}): {tref(t['id'])} is not "
                        f"restarted. Hand it over with create_task follows={tref(t['id'])} and a redacted diagnostic "
                        f"in diagnostic (what failed, where and when, with no customer data and not the original "
                        f"action).")
    d = route["decision"]
    project_case_write(route["request"], d, route["why"])
    if d.agent == t["owner"]:
        return None
    raise ToolError(f"Project routing gives this work to {d.agent} now ({d.via}; passed over: " +
                    "; ".join(f"{n}: {r}" for n, r in d.passed_over) + f"), not to {t['owner']}. Hand it over with "
                    f"create_task follows={tref(t['id'])}: the hub stops {tref(t['id'])} and the "
                    f"work stays in {case['case']}.")


PROJECT_HIDDEN = "project_hidden:"      # kv + agent (hub.AGENT_KV, so a rename moves it): {"tasks", "cases"} that a
                                        # diagnostics-only maintainer may not read; a case covers each of its tasks


def project_hidden(agent):
    raw = kv_get(PROJECT_HIDDEN + agent)
    got = json.loads(raw) if raw else {}
    return {"tasks": set(got.get("tasks") or ()), "cases": set(got.get("cases") or ())}


def project_redacted_add(maintainer, req, tid, before=()):
    """`maintainer` got fault task `tid` as a redacted diagnostic: the original work stays out of its reads, now and as
    it gets more tasks, in a handoff too: the case that the fault came from (of_case), that work's task, and tid's
    parent and `before`, the earlier tasks of tid's own case, with their parents."""
    hidden = project_hidden(maintainer)
    parents = {t["parent"] for t in map(get_task, (tid, *before)) if t}
    for x in {req.get("of_task"), *parents, *before} - {None, tid}:
        if get_task(x) and get_task(x)["owner"] != maintainer:
            hidden["tasks"].add(int(x))
    if req.get("of_case"):
        hidden["cases"].add(req["of_case"])
    kv_set(PROJECT_HIDDEN + maintainer, json.dumps({k: sorted(v) for k, v in hidden.items()}))


def project_task_hidden(agent, tid):
    """True when `agent` is a diagnostics-only maintainer that may not read task `tid`'s words or files."""
    if tid is None or not agent:
        return False
    hidden = project_hidden(agent)
    return int(tid) in hidden["tasks"] or kv_get(PROJECT_TASK + str(tid)) in hidden["cases"]


def project_hidden_sql(agent):
    """(condition, args) on history rows `h` that leaves out the tasks that `agent` may not read (project_hidden)."""
    k = PROJECT_HIDDEN + str(agent)
    return ("(h.task IS NULL OR (h.task NOT IN (SELECT value FROM json_each(COALESCE((SELECT v FROM kv WHERE k=?), "
            "'{}'), '$.tasks')) AND NOT EXISTS (SELECT 1 FROM kv p WHERE p.k='" + PROJECT_TASK + "' || h.task AND p.v "
            "IN (SELECT value FROM json_each(COALESCE((SELECT v FROM kv WHERE k=?), '{}'), '$.cases')))))", (k, k))


# ---- One effect for each action of a case. Each tool with which the hub itself sends something out of the building
# ---- asks project_effect, under LOCK and just before it sends (t_call_api, google_begin, t_message_contact,
# ---- t_post_to_chat). An action is what the hub sends, never the agent's words for it: its digest leaves out the
# ---- request_id and the idempotency key. The record is the one that each tool already keeps: a request's jobs row with
# ---- its outcome, and any other write's receipt (tool_commands), which the case names in its "effects".
PROJECT_KEY_HEADERS = ("idempotency-key", "x-idempotency-key", "paypal-request-id")     # the hub's own value goes there
PROJECT_WORD_HEADERS = PROJECT_KEY_HEADERS + ("x-request-id", "request-id", "x-correlation-id")   # name a call only
# For each other tool: the fields that say where its action goes, or None for a call that makes no second thing when it
# is repeated (new content of one file, the same cells again).
PROJECT_TOOLS = {
    "gmail_send": lambda f: [project_mailboxes(f["to"] + f["cc"] + f["bcc"]), f["reply_to"]],
    "gmail_reply_in_thread": lambda f: [f["thread_id"]],
    "message_contact": lambda f: [f["person"]],
    "post_to_chat": lambda f: [f["chat"]],
    "drive_write": lambda f: None if f["file_id"] else [f["kind"], f["folder_id"], f["name"]],
    "drive_sheet": lambda f: [f["file_id"], f["range"]] if f["append"] else None,
}


def project_action_key(key, digest):
    """The idempotency key that the hub sends with an API request of case `key`: the same for the same request in every
    retry and handoff, and never the same in two cases."""
    return f"project:{key}:{digest[:32]}"


def project_mailboxes(values):
    """The mailboxes of a list that g_addresses took, in one form: no display name, no order, no repeat, no case."""
    import email.utils
    return sorted({address.lower() for _name, address in email.utils.getaddresses(values)})


def project_same_fields(tool, fields):
    """The fields of an action of another tool in one form: an email goes to mailboxes, however they are written."""
    return dict(fields, **{k: project_mailboxes(fields[k]) for k in ("to", "cc", "bcc")}) if tool == "gmail_send" \
        else fields


def project_json_body(headers):
    """True when an API request with `headers` has a JSON body: its media type says so, or it names none (the vault
    then sends application/json)."""
    kind = next((v for n, v in headers.items() if n.lower() == "content-type"), "application/json")
    kind = kind.split(";")[0].strip().lower()
    return kind in ("application/json", "text/json") or kind.endswith("+json")


def project_request(login, method, path, body, headers):
    """(digest, target) of an API request: the request itself, with a JSON body in one form (any other body stays
    exactly as it is) and without the headers that only name the call; and where it goes, without its query and its
    body."""
    if body and project_json_body(headers):
        try:
            body = json.dumps(json.loads(body), sort_keys=True)
        except (ValueError, RecursionError):
            pass                        # no JSON after all: its text as it is
    kept = sorted([n.lower(), v] for n, v in headers.items() if n.lower() not in PROJECT_WORD_HEADERS)
    return (command_digest("call_api", [login, method, path, body, kept]),
            command_digest("call_api", [login, method, path.split("?")[0]]))


def project_request_headers(tid, login, method, path, body, headers, auth, stored=False):
    """The headers of an API request as the hub sends them: for a request of a routed task that is no GET, with the
    case's idempotency key in place of the agent's own. Any other request keeps its headers. One that has no place for
    the key is refused before it is queued; stored: it is queued already, so only its headers are asked for."""
    key = kv_get(PROJECT_TASK + str(tid)) if method != "GET" else None
    if not key:
        return headers
    value = project_action_key(key, project_request(login, method, path, body, headers)[0])
    names = [n for n in headers if n.lower() in PROJECT_KEY_HEADERS]
    if not names and auth.lower() != "header:idempotency-key" and len(headers) < API_HEADERS_MAX:
        names = ["Idempotency-Key"]
    if not names and not stored:
        why = ("auth puts the login's key in Idempotency-Key" if auth.lower() == "header:idempotency-key" else
               f"it has {len(headers)} headers of its own, the most that a request can have")
        raise ToolError(f"Not sent: a request of project work carries its case's idempotency key, and this one has no "
                        f"place for it: {why}. Leave out a header that the service does not need, or name the header "
                        f"that the service reads the key from ({', '.join(PROJECT_KEY_HEADERS)}) in headers: the hub "
                        f"puts the key there.")
    return dict(sorted({**headers, **{n: value for n in names}}.items()))


def project_request_state(job):
    """"done", "free" (it took no effect, so it may go again) or "unsettled" for the jobs row of a request."""
    if job["finished"]:
        if not job["ok"]:
            return "free"               # the vault never sent it
        status = job["status"] or 0
        if 200 <= status < 300:
            return "done"
        return "free" if 400 <= status < 500 and status not in (408, 409) else "unsettled"
    o = q1("SELECT state FROM outcomes WHERE task=? AND attempt=? AND tool_call_id=?",
           (job["task"], job["attempt"], f"request-{job['request_id']}"))
    return {"done": "done", "not_done": "free"}.get(o["state"] if o else "", "unsettled")


def project_receipt_state(e):
    """project_request_state for an action of another tool, from its receipt (agent_write), and that receipt."""
    row = q1("SELECT receipt FROM tool_commands WHERE agent=? AND request_id=?", (e["agent"], e["request"]))
    kept = json.loads(row["receipt"]) if row else {"state": "unknown"}
    state = kept.get("state")
    if state in (None, "done"):         # a message and a post have no state: they were queued with their receipt
        return "done", kept
    if state == "failed" or state == "link" and google_link_unused(e["agent"], e["request"]):
        return "free", kept
    o = q1("SELECT state FROM outcomes WHERE task=? AND tool_call_id=?", (e["task"], f"gmail-{e['request']}"))
    return {"done": "done", "not_done": "free"}.get(o["state"] if o else "", "unsettled"), kept


def project_effects(case):
    """Each action of `case` that took effect or can have: {digest, target, task, attempt, state, answer}."""
    out = []
    for job in q(f"SELECT * FROM jobs WHERE kind='request' AND method<>'GET' AND action IS NULL AND task IN "
                 f"({','.join('?' * len(case['tasks']))}) ORDER BY id", case["tasks"]):
        digest, target = project_request(job["login"], job["method"], job["path"], job["body"],
                                         json.loads(job["headers"] or "{}"))
        out.append({"digest": digest, "target": target, "task": job["task"], "attempt": job["attempt"],
                    "state": project_request_state(job), "answer": api_text(job)})
    for e in case.get("effects") or []:
        state, kept = project_receipt_state(e)
        out.append(dict(e, state=state, answer=kept.get("text") if kept.get("state") else None))
    return [e for e in out if e["state"] != "free"]


def project_effect(agent, tid, tool, request, fields):
    """With LOCK held, just before the hub sends an action of task `tid` out of the building: None for work outside a
    project, a read or a call that makes no second thing; else the action, which the caller gives to
    project_effect_row with its own record (an API request's jobs row is that record). Refused, with nothing sent:
    - the same action as an earlier one of the case that took effect: it is done;
    - the same action as one whose outcome is not known, and, in a retry or a handoff, another content for the place
      that an earlier attempt already sent something to: the hub cannot tell whether that is the same action in other
      words. The manager decides (project_effect_held)."""
    key = kv_get(PROJECT_TASK + str(tid)) if tid is not None else None
    case = project_case(key) if key else None
    if not case:
        return None
    if tool == "call_api":
        if fields["method"] == "GET":
            return None
        digest, target = project_request(**fields)
        what = f"call_api {fields['method']} {api_path(fields)}"
    else:
        place = PROJECT_TOOLS[tool](fields) if tool in PROJECT_TOOLS else None
        if place is None:
            return None
        digest, target = command_digest(tool, project_same_fields(tool, fields)), command_digest(tool, place)
        what = tool
    attempt = get_task(tid)["attempt"]
    before = [e for e in project_effects(case) if e["target"] == target]
    same = [e for e in before if e["digest"] == digest]
    done = [e for e in same if e["state"] == "done"]
    if done:
        e = done[-1]
        answer = e["answer"] if not project_task_hidden(agent, e["task"]) else None
        raise ToolError(f"Not sent: {tref(e['task'])} already did this exact action ({what}) in {case['case']}, so "
                        f"it is done. Go on with the next step, and do not send it another way. If your work needs it "
                        f"a second time, your requester gives that as a new request." +
                        (f" Its answer then:\n{answer}" if answer else ""))
    if same:
        project_effect_held(agent, tid, key, digest, what, f"{tref(same[-1]['task'])} sent this exact action, and "
                                                           f"it is not known whether it took effect")
    other = [e for e in before if (e["task"], e["attempt"]) != (tid, attempt)]
    if other:
        project_effect_held(agent, tid, key, digest, what,
                            f"{tref(other[-1]['task'])} (attempt {other[-1]['attempt']}) already sent something else "
                            f"to the same place, and the hub cannot tell whether this is that action in other words")
    return {"key": key, "digest": digest, "target": target, "agent": agent, "request": request, "task": tid,
            "attempt": attempt}


def project_effect_held(agent, tid, key, digest, what, why):
    """An action that the hub cannot settle is not sent: the manager gets it, once for each action and attempt, and the
    agent's call is refused."""
    manager, mark = manager_name(), [digest, tid, get_task(tid)["attempt"]]
    with transaction():
        case = project_case(key)
        if mark not in case.setdefault("held", []):
            case["held"].append(mark)
            kv_set_rows(PROJECT_CASE + key, json.dumps(case))
            if agent != manager:
                emit(manager, "say", f"[hub] Project routing held an action of {agent} for you ({what}; {tref(tid)}, "
                                     f"{case['case']}): {why}. Nothing was sent. Find out what the earlier one did. If "
                                     f"this one is a step of its own, or the earlier one took no effect, have it given "
                                     f"as a new request, with no follows; else tell {agent} that it is done.")
    raise ToolError(f"Not sent, and held for {manager}: {why} ({what}, {case['case']}). Do not send it again or another "
                    f"way: check with a read what the earlier one did, and go on with what does not depend on it, or "
                    f"ask your requester.")


def project_effect_row(effect):
    """Inside the transaction of the tool's own receipt: the case names the action that goes out now."""
    if effect:
        in_transaction("project_effect_row")
        case = project_case(effect["key"])
        case.setdefault("effects", []).append(dict({k: v for k, v in effect.items() if k != "key"}, at=now()))
        kv_set_rows(PROJECT_CASE + effect["key"], json.dumps(case))


def project_open_receipts(tid):
    """The actions of task `tid` with another tool that run now: a write that Google has not answered, and an upload
    link that can still take its file. A receipt that a stop of the hub left started runs no more: an email's outcome
    is then not known and becomes one that resolve_outcome settles (gmail_unknown), and a Drive write goes the way of
    one whose answer was lost (no outcome row: project_effect holds its repeat for the manager)."""
    key, out = kv_get(PROJECT_TASK + str(tid)), []
    for e in ((project_case(key) if key else None) or {}).get("effects") or []:
        if e["task"] != tid:
            continue
        settled, kept = project_receipt_state(e)
        if settled != "unsettled" or kept.get("state") not in ("started", "link"):
            continue
        tool = q1("SELECT tool FROM tool_commands WHERE agent=? AND request_id=?", (e["agent"], e["request"]))["tool"]
        if kept["state"] == "link" or e["at"] >= STARTED:
            out.append(f"{tool} {e['request']}")
        elif tool.startswith("gmail_"):
            gmail_unknown({**get_task(tid), "attempt": e["attempt"]}, e["request"],
                          f"{tool}: the hub stopped while it sent it, so the email can have gone out")
    return out


def project_still_running(tid):
    """What of task `tid` can still leave the building or has an unknown outcome: its API requests that have not
    finished, its other actions that run, and its actions whose outcome nobody has settled."""
    receipts = project_open_receipts(tid)       # first: it can write an unknown outcome, which is read below
    # (a request with an unknown outcome stays unfinished also after resolve_outcome settled it)
    sent = q("SELECT id FROM jobs j WHERE kind='request' AND task=? AND finished IS NULL AND NOT EXISTS (SELECT 1 FROM "
             "outcomes o WHERE o.task=j.task AND o.attempt=j.attempt AND o.tool_call_id='request-' || j.request_id AND "
             "o.state<>'unknown')", (tid,))
    unknown = q("SELECT id FROM outcomes WHERE task=? AND state='unknown'", (tid,))
    return ([f"API request {r['id']}" for r in sent] + receipts +
            [f"action {r['id']} with an unknown outcome" for r in unknown])


def open_subtasks(tid):
    """The open subtasks of task `tid`, and theirs: what cancel_subtasks stops with it."""
    out = []
    for sub in q(f"SELECT * FROM tasks WHERE parent=? AND {OPEN_TASK} ORDER BY id", (tid,)):
        out += [sub] + open_subtasks(sub["id"])
    return out


def handoff_held(t):
    """Refuses to take over open task row `t`, whose stop would end what restart_task honors too: a hold that is not
    its requester's own (the owner's, the hub's) on it or on an open subtask of it, and any hold above it; a restart
    of it that waits; a permission prompt that nobody decided; and a goal that is not active."""
    tid, above, seen = t["id"], t["parent"], set()
    while above and above not in seen:
        seen.add(above)
        h = active_hold(above)
        if h:
            raise ToolError(f"{tref(above)}, above {tref(tid)}, is {held_word(h)}: {tref(tid)} is handed over only "
                            f"after {holder(h['by'])} resumes {tref(above)}. Nothing was created.")
        row = get_task(above)
        above = row["parent"] if row else None
    for x in [t] + open_subtasks(tid):
        part = "" if x["id"] == tid else f", a part of {tref(tid)},"
        h = active_hold(x["id"])
        if h and h["by"] != x["requester"]:
            raise ToolError(f"{tref(x['id'])}{part} is {held_word(h)}: only {holder(h['by'])} resumes it, and "
                            f"{tref(tid)} is handed over after that. Nothing was created.")
        # (a part's restart that waits is its requester's own, and ends with the part)
        if h and not part and q1("SELECT 1 FROM restart_holds WHERE hold=? AND state='pending'", (h["id"],)):
            raise ToolError(f"A restart of {tref(tid)} already waits (H-{h['id']}): hand it over when that has started. "
                            f"Nothing was created.")
        p = q1("SELECT id FROM prompts WHERE task=? AND decision IS NULL AND kind<>'code' ORDER BY id", (x["id"],))
        if p:                           # the stop would answer it with no
            raise ToolError(f"{tref(x['id'])}{part} waits for the decision of permission prompt P-{p['id']}. Decide it "
                            f"first: a handoff is no way around a permission decision. Nothing was created.")
    g = q1("SELECT id, state FROM goals WHERE id=?", (t["goal_id"],)) if t["goal_id"] else None
    if g and g["state"] != "active":
        raise ToolError(f"{tref(tid)} belongs to G-{g['id']}, which is {g['state']}: its work is not handed over now. "
                        f"Nothing was created.")


def handoff_task(agent, follows):
    """The open task that a handoff of `agent` takes over, or None when it has ended already. Only its own requester
    hands an open task over, and a lead only from the session of the task above it (in_scope): the handoff stops it,
    as cancel_task would, but its work goes on, so what holds it holds its handoff too (handoff_held)."""
    t = get_task(follows)
    ended = t["state"] in TERMINAL
    if not ended:
        if t["requester"] != agent:
            raise ToolError(f"{tref(follows)} is open and was not requested by you: only {t['requester']} hands it "
                            f"over.")
        in_scope(agent, t)
        handoff_held(t)
    running = [r for x in [t] + ([] if ended else open_subtasks(follows)) for r in project_still_running(x["id"])]
    if running:                         # the old worker is still finishing: its work could leave the building twice
        raise ToolError(f"{tref(follows)} is still finishing ({', '.join(running)}): hand it over when these end or "
                        f"their outcome is settled (resolve_outcome), so nothing leaves the building twice. Nothing "
                        f"was created.")
    return None if ended else t


def handoff_stop(t, owner, tid):
    """Stops task row `t`, which `tid` took over: no duplicated effect, as cancel_task stops a task."""
    stop_for_cancel(t)
    q("UPDATE tasks SET state='canceled', outcome='canceled', what=?, delivered=?, waiting_on=NULL WHERE id=?",
      (f"Handed over to {owner} as {tref(tid)} by project routing.", now(), t["id"]))
    unfile_notices(t["id"])
    end_waits(t["id"])
    emit(t["owner"], "say", f"[hub] {tref(t['id'])} was handed over to {owner} as {tref(tid)} by project routing. "
                            f"Stop working on it now.", task=t["id"])
    cancel_subtasks(t["id"], f"handed over to {owner}")
