# hub/readiness.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It keeps the readiness record
# of each project (G-19 step 5): one row for each (project, environment, job), in the nine columns of the readiness CSV
# (project_routing.COLUMNS, exported byte for byte), and the tool `readiness`.
#
# One format, one parser: a team's CSV is read only by project_routing.load_rows, and every state decision is
# project_routing.row_status with strict=True (the state forms, a check named beside the time, the stale limits and a
# time in the future, a denied read, a refusal check, an authorized holder) and check_rows for a file (unrelated
# project, duplicates, owner-only conflicts, the default jobs). This part stores and exports rows, and gives
# row_status what only the hub knows: the clock, team.json's grants (readiness_holds) and the changes of a project.
#
# A project is a name, never a repository: a company can have billing, an inbox or a website and no source repository.
# Each repository of a project (its name in lower case) and each of its services is one environment of it, with one row
# for each default job; a project with neither has the environment "production". The hub holds many projects; a
# repository belongs to one of them, and their rows and agents never mix.
#
# readiness_open opens a project's record, or adds environments to it, runs the hub's own checks at once and tells the
# manager which rows wait. Its routes: the door made a repository (door_sweep, "create"); the owner gave an agent access
# to one ("import"); a service connected ("connect"). The hub's checks are reads only, on the row "repository record
# match" of each repository: the GitHub App reaches it; the responsible agent holds a grant to it; no agent outside the
# project holds one. Every other row starts blocked with its next step: a DevOps job waits for the lead of the owning
# team (its readiness.csv comes back through write_rows, readiness_import), and support, billing and mail wait for the
# manager to name them. Nothing here writes to a provider: write_rows writes only the hub's own record.
#
# A row passes only as a full pass: ready, and its holder verified by team.json. A ready row whose holder the hub cannot
# verify is "ready (diagnostic)" and never passes; a repository grant verifies only a repository's checks, and every
# other job waits for its service's proof (readiness_service_holds). The project is "ready" (certified) only when each
# of its environments has a row of every default job, every row is a full pass or n/a, and each full pass, the hub's
# own check included, has the own current reads of two agents that the row names (readiness_readers): one person's
# word, the hub's own check or an imported file above all, certifies nothing. Else it is "onboarded, blocked".
#
# An agent's own read is written only by the tool's action "record" (readiness_record_read): the row's responsible or
# backup agent asks, one of the project's agents or one that holds the row's access by team.json, and the hub makes the
# read itself at that moment with a read token of that agent's own grant, and stamps it with its own clock. A caller's
# words, evidence or time are no read. Only the jobs of READINESS_HUB_READS have such a read; every other job stays
# uncertified until its own proof is plugged in.
#
# A build read is bound to its target: the workflow that the row named, its id and the commit that it built. It counts
# only while that is still the target (readiness_target_problem): the row names the same workflow, the hub's newest
# reading of the repository (readiness_target:<repo>, which each read that GitHub answers updates, a failed one too)
# has the same workflow id and head, that workflow's newest run seen there is a success at that head, and no run of it
# failed after the read. A changed workflow on the row, a newer head with no successful build seen, or a failed build
# holds the job, "ready, not certified" with why, until two agents read the new target. A call that meets no answer or a
# 5xx changes nothing, and what GitHub answered before it in the same read (the head, the workflow's id) is kept. A read that stops counting stays in the record, and a read that a newer one replaces goes to
# readiness_read_history:<project>. Only a read sees the head: no recheck, import or state calls GitHub for it.
#
# For other parts: readiness_open, readiness_set_row, readiness_job_state, readiness_rows, readiness_projects,
# readiness_projects_with, readiness_projects_of, readiness_project_of_repo, readiness_reads, readiness_changes and
# readiness_change_add. kv holds a project's repositories, services, route and agents (readiness:<project>), its changes
# (readiness_changes:<project>), each team file whole (readiness_file:<project>:<sha256>), each repository's build target
# as the hub last saw it (readiness_target:<repo>) and the replaced reads (readiness_read_history:<project>), whose agent
# follows readiness_agent_reads: a rename moves it and the agent's removal deletes it, and GitHub's numbered denials
# (readiness_denials:<project>), whose agent a rename moves and a removal clears (readiness_history_agents). No card,
# reminder or scheduled job: a recheck is a call of the tool.

import base64, csv, datetime, hashlib, http.client, io, json, re, time
import urllib.error, urllib.parse, urllib.request
import project_routing

READINESS_TOOLS = ("readiness",)
READINESS_HEADER = project_routing.COLUMNS
# the table's column of each of the record's columns, in their order
READINESS_COLUMNS = ("project", "environment", "job", "responsible", "backup", "access", "evidence", "state",
                     "owner_only")
READINESS_JOBS = project_routing.DEFAULT_JOBS
READINESS_REPO_JOB = "repository record match"
# the rows that only a source repository has: an environment with none has them "n/a: no source repository"
READINESS_REPO_JOBS = ("repository record match", "build/CI health", "vulnerabilities")
READINESS_NO_REPO = "n/a: no source repository"
READINESS_NOT_SERVED = "n/a: not served by this service"
# the jobs that a service serves when readiness_open names it with no jobs of its own
READINESS_SERVICE_JOBS = ("support inbox", "billing status", "outbound mail")
READINESS_ENVIRONMENT = "production"            # the environment of a project with no repository and no service
# what the manager names for each job that is no DevOps job; every other default job is the owning team's lead's
READINESS_MANAGER_NAMES = {"support inbox": "the support inbox and who reads it",
                           "billing status": "the billing account and who may read it",
                           "outbound mail": "the outbound mail sender and who holds its account"}
READINESS_ROUTES = {"create": "made by the door", "import": "given to the fleet", "connect": "a service connected"}
READINESS_HUB = "hub"                           # checked_by of the hub's own check
READINESS_FIELD_MOST = 2000     # characters of one field
READINESS_CSV_MOST = 512 * 1024     # characters of one team file
READINESS_PROJECT_MOST = 140    # characters of a project's or an environment's name: a repository is one by its own
                                # owner/name, which GITHUB_FULL_NAME takes up to 39 + 1 + 100
READINESS_NAMED_MOST = 5        # projects that the one message of a change of many names
READINESS_SAY_MOST = 8          # rows that the manager's message names one by one
READINESS_WORDS_MOST = 20       # rows that a project's line names one by one
READINESS_CHANGES_MOST = 1000   # changes kept for one project, the newest, with the last of each (readiness_change_add)


def readiness_clock():
    """The time by which the record judges its rows (stale, future): now. A test pins it."""
    return now()


def readiness_aware(t):
    """An epoch as an aware UTC datetime."""
    return datetime.datetime.fromtimestamp(float(t), datetime.timezone.utc)


def readiness_stamp(t):
    """An epoch as the record's UTC time: "2026-12-21 11:24 UTC"."""
    return readiness_aware(t).strftime("%Y-%m-%d %H:%M UTC")


# ---- projects

def readiness_meta(project):
    """{repos, services, route, agents, holders, opened, scopes} of a project that readiness_open opened, or None."""
    try:
        meta = json.loads(kv_get(f"readiness:{project}") or "null")
    except ValueError:
        return None
    return meta if isinstance(meta, dict) else None


def readiness_metas():
    """{project: meta} of every project that readiness_open opened."""
    out = {}
    for r in read_rows("SELECT k, v FROM kv WHERE k >= ? AND k < ?", kv_range("readiness:")):
        try:
            meta = json.loads(r["v"] or "null")
        except ValueError:
            continue
        if isinstance(meta, dict):
            out[r["k"][len("readiness:"):]] = meta
    return out


def readiness_scopes(meta):
    """{scope: [repository]} that a project's record declares (readiness_map_scope): each service scope (an environment
    such as "production", as its rows write it) and the project's own repositories that it runs, in lower case."""
    scopes = (meta or {}).get("scopes")
    if not isinstance(scopes, dict):
        return {}
    return {str(s): [str(r).lower() for r in repos] for s, repos in scopes.items()
            if isinstance(repos, list) and repos}


def readiness_environments(project):
    """The environments of a project: its repositories, its services, its declared scopes (readiness_scopes), and
    "production" when it has none of them."""
    meta = readiness_meta(project) or {}
    named = list(meta.get("repos") or []) + list(meta.get("services") or []) + list(readiness_scopes(meta))
    return list(dict.fromkeys(named)) or [READINESS_ENVIRONMENT]


def readiness_spelling(name, declared):
    """The spelling of `name` that `declared` (names of a project's record) holds: name itself when it is one of them,
    else the one that differs from it only in case; None when none does, or when two do (the hub picks none). Routing
    and changes compare names exactly (project_routing.Change.touches), so a record keeps one spelling of each."""
    name = str(name or "")
    if name in declared:
        return name
    found = {d for d in declared if str(d).lower() == name.lower()}
    return found.pop() if len(found) == 1 else None


def readiness_project_of_repo(repo):
    """The project that holds this repository (by its name in any case), or None."""
    want = str(repo or "").strip().lower()
    return next((p for p, m in readiness_metas().items() if want in (m.get("repos") or [])), None)


def readiness_projects():
    """The name of every project that has a row or that readiness_open opened, in order."""
    names = {r["project"] for r in read_rows("SELECT DISTINCT project FROM readiness_rows")}
    return sorted(names | set(readiness_metas()))


def readiness_projects_with(environment):
    """The projects that have rows in this environment (a repository's name in lower case, or a service's name)."""
    return [r["project"] for r in read_rows("SELECT DISTINCT project FROM readiness_rows WHERE environment=? ORDER BY "
                                            "project", (environment,))]


def readiness_projects_of(agent):
    """The projects whose agents (readiness_open's agents) hold this agent, by name."""
    return sorted(p for p, m in readiness_metas().items() if agent in (m.get("agents") or []))


# ---- rows

def readiness_record_row(r):
    """A stored row as the record's row: a dict keyed by project_routing.COLUMNS."""
    return dict(zip(READINESS_HEADER, (r[c] for c in READINESS_COLUMNS)))


def readiness_stored_row(row):
    """A record's row (keyed by project_routing.COLUMNS) as a stored row's columns."""
    return {c: row.get(h, "") for c, h in zip(READINESS_COLUMNS, READINESS_HEADER)}


def readiness_row_problem(row):
    """None for a stored row (a dict of READINESS_COLUMNS) that the record takes; else what is wrong, in words: text of
    at most READINESS_FIELD_MOST characters with no control character, the record's form (project_routing.form_problem),
    and a ready row whose evidence carries a UTC time."""
    for column in READINESS_COLUMNS:
        value = row.get(column)
        if not isinstance(value, str):
            return f"{column} must be text"
        if len(value) > READINESS_FIELD_MOST:
            return f"{column} is longer than {READINESS_FIELD_MOST} characters"
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            return f"{column} holds a line break or another control character"
    if len(row["project"]) > READINESS_PROJECT_MOST:
        return f"the project's name is longer than {READINESS_PROJECT_MOST} characters"
    problem = project_routing.form_problem(readiness_record_row(row))
    if problem:
        return problem
    if row["state"] == "ready" and project_routing.evidence_time(row["evidence"]) is None:
        return ("the evidence of a ready row must carry the time of its last successful check in UTC, and each of its "
                "times must be a real date and clock")
    return None


def readiness_put(row, t0, checked_by="", source="", read=True):
    """Inside the caller's transaction: one checked row (READINESS_COLUMNS), which replaces the row of its key. A new
    responsible or backup agent of a row is a holder change of its project (readiness_change_add). read=False (an
    import): checked_by is who wrote the row, as words, and no agent's read is written or moved."""
    in_transaction("readiness_put")
    problem = readiness_row_problem(row)
    if problem:
        raise ValueError(problem)
    old = read_rows(f"SELECT {','.join(READINESS_COLUMNS)} FROM readiness_rows WHERE project=? AND environment=? AND "
                    "job=?", (row["project"], row["environment"], row["job"]))
    if old:
        # a read is of the repository that the row resolved to when it was made: a row that resolves to another one
        # now, or to none (a step to another one through an unresolved value), keeps no earlier read (T-14308
        # finding 2)
        meta = readiness_meta(row["project"]) or {}
        if readiness_row_repo_set(readiness_record_row(dict(old[0])), meta) != \
                readiness_row_repo_set(readiness_record_row(row), meta):
            readiness_reads_drop(row["project"], row["environment"], row["job"], t0)
    DB.execute(f"INSERT INTO readiness_rows({','.join(READINESS_COLUMNS)}, checked_by, source, updated) "
               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(project, environment, job) DO UPDATE SET "
               "responsible=excluded.responsible, backup=excluded.backup, access=excluded.access, "
               "evidence=excluded.evidence, state=excluded.state, owner_only=excluded.owner_only, "
               "checked_by=excluded.checked_by, source=excluded.source, updated=excluded.updated",
               (*(row[c] for c in READINESS_COLUMNS), checked_by, source, t0))
    seen = project_routing.evidence_time(row["evidence"]) if row["state"] == "ready" else None
    if read and seen is not None and checked_by and checked_by != READINESS_HUB and \
            checked_by in readiness_row_agents(row):
        # the read of the agent that ran the check, its own: another agent's later write never replaces it. A set
        # row names no build target, so it keeps none of an earlier read's (readiness_target_problem): of a row that
        # the hub reads on GitHub, it replaces the agent's read of each repository that the row covers
        for repo in readiness_read_needs(row, readiness_meta(row["project"]) or {}) or [""]:
            readiness_read_put(row["project"], row["environment"], row["job"], checked_by, seen.timestamp(), t0,
                               repo=repo if row["job"] in READINESS_HUB_READS else "")
    if old:
        for column in ("responsible", "backup"):
            was, new = old[0][column], row[column]
            if was and new != was:
                readiness_change_add(row["project"], "holder", row["environment"],
                                     project_routing.agent_of(new) or project_routing.agent_of(was) or "", t0,
                                     job=row["job"])


def readiness_stored(project):
    """The stored rows of one project, as dicts of READINESS_COLUMNS with checked_by and source, in the record's order:
    by environment, the default jobs in their order, then the others by name."""
    order = {job: n for n, job in enumerate(READINESS_JOBS)}
    rows = [dict(r) for r in read_rows(f"SELECT {','.join(READINESS_COLUMNS)}, checked_by, source FROM readiness_rows "
                                       "WHERE project=?", (project,))]
    return sorted(rows, key=lambda r: (r["environment"], order.get(r["job"], len(order)), r["job"]))


def readiness_rows(project):
    """The rows of one project as the record's rows: dicts keyed by project_routing.COLUMNS, as load_rows gives them."""
    return [readiness_record_row(r) for r in readiness_stored(project)]


def readiness_csv(project):
    """The rows of one project as CSV: the header of project_routing.COLUMNS byte for byte, then one line for each row,
    with CRLF line ends, as Python's csv writes and as the record of T-13468 is."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(READINESS_HEADER)
    for r in readiness_stored(project):
        writer.writerow([r[c] for c in READINESS_COLUMNS])
    return out.getvalue()


# ---- what only the hub knows: grants, changes, reads

READINESS_REPO_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")


def readiness_holds(agent, access, job="", action=False, project="", environment=""):
    """row_status's holds: does team.json give this agent the access that the row names, at the level that checking
    the job needs (read), or with action=True taking its work (project_routing.job_level: a read grant starts and
    ships nothing)? False for a name that is no agent of this fleet, or for an agent without a grant, or with a grant
    below that level, to a repository that the access names; True when it holds each of them at that level; None when
    the access names no repository, or names one that the hub does not know beside the ones it knows (a mixed target),
    or for an action that no repository grant authorizes (DNS, billing, mail), or for a check of runs where the App's
    installation is not known to hold Actions (readiness_actions): the hub cannot verify it, and the row is
    "diagnostic", or the candidate is passed over, and no work is routed on it. A job that no repository grant
    proves (project_routing.job_level is None: support inbox, billing, mail, backup, monitoring, DNS, any other) is
    readiness_service_holds' answer for this project and environment, never the repository grant's."""
    known = agents()
    if agent not in known:
        return False
    if project_routing.job_level(job, action) is None:
        return readiness_service_holds(agent, access, job, action, project, environment)
    named = {w.lower().rstrip(".") for w in READINESS_REPO_WORD.findall(access or "")}
    every = {str(r).lower() for a in known.values() if isinstance(a, dict) for r in (a.get("repos") or {})}
    every |= {str(r).lower() for m in readiness_metas().values() for r in (m.get("repos") or [])}
    if not named or not named <= every:
        return None
    held = {str(r).lower(): str(lv) for r, lv in ((known.get(agent) or {}).get("repos") or {}).items()}
    if not all(r in held and project_routing.level_covers(held[r], job, action) for r in named):
        return False
    if not action and job in project_routing.RUN_CHECKS and not all(readiness_actions(r) for r in named):
        return None
    return True


def readiness_service_holds(agent, access, job, action=False, project="", environment=""):
    """The seam where a service's own check plugs in (B-318's checks of the support inbox, billing, mail and the
    others): True when that check proves that this agent reads (action=True: may act on) this job's service in this
    project and environment, False when it proves that the agent does not, None when no check says. A repository grant
    is never such proof, and an empty project or environment is not known (None). Today no service check is plugged
    in: None for every job, so such a row is "diagnostic" and certifies no project."""
    return None


def readiness_actions(repo):
    """Whether the hub's last reading of what its GitHub App reaches (GITHUB_REACH) says that the installation of this
    repository holds Actions, so that a token of the repository reads its runs (github_permissions). The installation is
    the one whose token reads the repository: that of the repository's own App where it has one ("actions_own", a
    door's), else its account's, which must hold this repository too. It reads nothing from GitHub: no reading, or a
    door's reading that does not say, is not known (False)."""
    reach = GITHUB_REACH.get("reach")
    if not isinstance(reach, dict):
        return False
    repo = repo.lower()
    account, own = repo.split("/")[0], reach.get("actions_own") or {}
    if repo in own:
        return own[repo] is True
    held = repo in (reach.get("repos") or ()) or \
        (account in (reach.get("all") or ()) and account not in (reach.get("many") or ()))
    return held and account in (reach.get("actions") or ())


def readiness_change_add(project, kind, environment="", agent="", at=None, job=""):
    """One change of a project ("service": a connection refused, expired or removed; "holder": a row's responsible or
    backup agent changed; "grant": an agent's grant to its repository changed), at a UTC epoch (now when left out). A
    ready row whose evidence is older than a change that touches it is stale (project_routing.row_status). It changes no
    row. job: the row of a holder change, which touches that row only. The list keeps its newest READINESS_CHANGES_MOST
    and, however old, the last change of each kind, environment, agent and job: the one that cancels a read. Joins the
    caller's transaction when there is one."""
    if kind not in project_routing.CHANGE_KINDS:
        raise ValueError(f"a change is one of {', '.join(project_routing.CHANGE_KINDS)}, not {kind!r}")
    key = f"readiness_changes:{project}"
    with LOCK, transaction():
        try:
            kept = json.loads(kv_get(key) or "[]")
        except ValueError:
            kept = []
        kept = kept if isinstance(kept, list) else []
        kept.append([kind, float(at if at is not None else now()), str(environment or ""), str(agent or ""),
                     str(job or "")])
        if len(kept) > READINESS_CHANGES_MOST:
            last = {}
            for i, (what, t, *whose) in enumerate(kept):
                last[(what, *whose)] = max(last.get((what, *whose), (t, i)), (t, i))
            stay = {i for _t, i in last.values()}
            kept = [c for i, c in enumerate(kept) if i in stay or i >= len(kept) - READINESS_CHANGES_MOST]
        kv_set_rows(key, json.dumps(kept))


def readiness_changes(project, job=None):
    """[(kind, UTC datetime, environment, agent)] of the project's changes, oldest first; with job, without the holder
    changes of the project's other rows (readiness_change_add's job). Certification and routing both take them here,
    with a change now for each grant that is in force and that the record's holders do not have yet: a read made
    between readiness_grants_ahead and the team change counts for nothing, also when the record after it failed."""
    meta = readiness_meta(project) or {}        # before the changes: one that is written between the two is in both
    try:
        kept = json.loads(kv_get(f"readiness_changes:{project}") or "[]")
    except ValueError:
        kept = []
    kept = kept if isinstance(kept, list) else []
    kept += [["grant", now(), repo, name] for repo, name in readiness_grants_unseen(meta)]
    return [(k, readiness_aware(t), e, a) for k, t, e, a, *rest in kept
            if job is None or not rest or not rest[0] or rest[0] == job]


def readiness_change_list(project, job=None, rows=()):
    """The project's changes as project_routing.Change, for row_status: with job, without the holder changes of the
    project's other rows. A grant change of a repository touches each row that resolves to it, whatever its
    environment (readiness_repo_changes, over the stored rows and `rows`, record rows of a file being read)."""
    found = readiness_changes(project, job)
    rows = [readiness_record_row(r) for r in readiness_stored(project)] + list(rows or ())
    return [project_routing.Change(k, t, project=project, environment=e, agent=a)
            for k, t, e, a in readiness_repo_changes(project, found, rows, job)]


def readiness_repo_changes(project, changes, rows, job=None):
    """changes ((kind, time, environment, agent), as readiness_changes gives them) with, for each grant change of a
    repository, the same change in the environment of each row (record rows; of `job` when it is given) that resolves
    to that repository (readiness_row_repos) in another environment: a production row whose scope maps
    <owner/name> is touched by a grant change of that repository as its own environment's row is (T-14308 finding 3).
    Certification and routing both take them from here."""
    meta = readiness_meta(project) or {}
    by_repo = {}
    for r in rows:
        if r.get("project") != project or (job and r.get("job") != job):
            continue
        for repo in readiness_row_repo_set(r, meta) or ():
            if str(r.get("environment") or "") != repo:     # exact: Change.touches compares names exactly
                by_repo.setdefault(repo, set()).add(r["environment"])
    out = list(changes)
    for kind, at, environment, agent in changes:
        if kind == "grant":
            out += [(kind, at, e, agent) for e in sorted(by_repo.get(str(environment or "").lower(), ()))]
    return out


def readiness_row_agents(r):
    """The agents that a row names (stored columns): its responsible agents, then its backup agent, each once."""
    names = [n.lower() for n in project_routing.holders_of(r.get("responsible", ""))]
    backup = project_routing.agent_of(r.get("backup", ""))
    return list(dict.fromkeys(names + ([backup] if backup else [])))


def readiness_read_repo(environment, job, repo):
    """The repository that a recorded read is of, as readiness_read_needs names it: "" for a job whose read the hub
    does not make, else the read's own repository, or the environment in lower case for a read that names none (a set
    row's, of a row whose environment is the repository)."""
    if job not in READINESS_HUB_READS:
        return ""
    return str(repo or "") or environment.lower()


def readiness_read_needs(row, meta):
    """The repositories that one agent's read of a record's row covers, each with its own read: [""] for a job whose
    read the hub does not make (one read of the agent's), and the row's own (readiness_row_repos) for one that it
    makes: each repository that the row's scope maps, never one read for the group. None when the row names none."""
    if row["job"] not in READINESS_HUB_READS:
        return [""]
    repos, problem = readiness_row_repos(row, meta)
    return None if problem else repos


def readiness_repo_reads(project):
    """[(agent, environment, job, repo, UTC datetime)] of each agent's own recorded read of the project, one for each
    repository that it read (readiness_read_repo), while the row is ready and still names that agent."""
    rows = {(r["environment"], r["job"]): r for r in readiness_stored(project)}
    out = []
    for k in read_rows("SELECT environment, job, agent, repo, at FROM readiness_agent_reads WHERE project=? "
                       "ORDER BY environment, job, agent, repo", (project,)):
        r = rows.get((k["environment"], k["job"]))
        if r and r["state"] == "ready" and k["agent"] in readiness_row_agents(r):
            out.append((k["agent"], k["environment"], k["job"],
                        readiness_read_repo(k["environment"], k["job"], k["repo"]), readiness_aware(k["at"])))
    return out


def readiness_reads(project):
    """[(agent, environment, job, UTC datetime)] of each agent's own recorded successful check of the project: each
    agent's read is kept apart (readiness_agent_reads), so the primary's read and the backup's survive in either write
    order. A read binds its job (a read of the support inbox is none of billing) and counts only while the row is ready
    and still names that agent. A grant alone is no read, the hub's own check is none, and an import gives none, not
    even to an importer that the row names. A row of a scope that maps several repositories has an agent's read only
    when the agent read each of them (readiness_read_needs), as old as the oldest of those reads."""
    meta = readiness_meta(project) or {}
    rows = {(r["environment"], r["job"]): readiness_record_row(r) for r in readiness_stored(project)}
    got = {}
    for agent, environment, job, repo, at in readiness_repo_reads(project):
        got.setdefault((environment, job, agent), {})[repo] = at
    out = []
    for (environment, job, agent), ats in sorted(got.items()):
        need = readiness_read_needs(rows[(environment, job)], meta)
        if need and all(n in ats for n in need):
            out.append((agent, environment, job, min(ats[n] for n in need)))
    return out


def readiness_current_reads(project, reads=None):
    """readiness_reads (or `reads`, its tuples) with each build/CI health read left out that is not a read of its
    row's current build target (readiness_target_problem): a read of an obsolete head, workflow or run, or one made
    before a failed or missing run, routes nothing, as it certifies nothing (gap 1 of T-14283). A build read whose row
    is gone counts neither, and neither does one of a row of several repositories that is not current for each of
    them (readiness_read_needs), as readiness_readers asks."""
    reads = readiness_reads(project) if reads is None else list(reads)
    if not any(job == READINESS_BUILD_JOB for _a, _e, job, _at in reads):
        return reads
    rows = {(r["environment"], r["job"]): r for r in readiness_rows(project)}
    targets = readiness_read_targets(project)
    meta = readiness_meta(project) or {}
    out = []
    for agent, environment, job, at in reads:
        if job == READINESS_BUILD_JOB:
            row = rows.get((environment, job))
            need = readiness_read_needs(row, meta) if row is not None else None
            if not need or any(readiness_target_problem(row, targets.get((environment, job, agent, repo)) or {}, repo)
                               for repo in need):
                continue
        out.append((agent, environment, job, at))
    return out


READINESS_BUILD_JOB = "build/CI health"
READINESS_TARGET_HISTORY = 100      # readings of a repository's build target kept for history, the newest


def readiness_read_put(project, environment, job, agent, at, t0, evidence="", target=None, repo=""):
    """Inside the caller's transaction: one agent's read of a row (readiness_agent_reads) and of one repository of it
    (repo: the one that the hub read; "" for a read that names none), at a UTC epoch, with its evidence and its build
    target ({"workflow", "workflow_id", "sha", "run", "reading"}, or none). The read that it replaces is kept in
    readiness_read_history:<project>, the newest READINESS_CHANGES_MOST. A read of the row's environment itself, when
    that is the repository, is kept with repo "", as a read that names none."""
    in_transaction("readiness_read_put")
    target = target or {}
    repo = "" if str(repo or "").lower() == environment.lower() else str(repo or "")
    old = read_rows("SELECT at, updated, evidence, workflow, workflow_id, sha, run, reading FROM readiness_agent_reads "
                    "WHERE project=? AND environment=? AND job=? AND agent=? AND repo=?",
                    (project, environment, job, agent, repo))
    if old:
        readiness_history_add(project, [dict(dict(old[0]), environment=environment, job=job, agent=agent, replaced=t0,
                                             **({"repo": repo} if repo else {}))])
    DB.execute("INSERT INTO readiness_agent_reads(project, environment, job, agent, repo, at, updated, evidence, "
               "workflow, workflow_id, sha, run, reading) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(project, "
               "environment, job, agent, repo) DO UPDATE SET at=excluded.at, updated=excluded.updated, "
               "evidence=excluded.evidence, workflow=excluded.workflow, workflow_id=excluded.workflow_id, "
               "sha=excluded.sha, run=excluded.run, reading=excluded.reading",
               (project, environment, job, agent, repo, at, t0, evidence, str(target.get("workflow") or ""),
                target.get("workflow_id"), str(target.get("sha") or ""), target.get("run"), target.get("reading")))


def readiness_history_add(project, entries):
    """Inside the caller's transaction: these replaced or lost reads join readiness_read_history:<project> after the
    ones that it holds, and the list keeps its newest READINESS_CHANGES_MOST, cut after they joined it, so that
    neither a long list nor a batch of that many or more ever passes the bound (T-14394 finding 6)."""
    key = f"readiness_read_history:{project}"
    try:
        kept = json.loads(kv_get(key) or "[]")
    except ValueError:
        kept = []
    kept = (kept if isinstance(kept, list) else []) + list(entries)
    kv_set_rows(key, json.dumps(kept[-READINESS_CHANGES_MOST:], sort_keys=True))


def readiness_reads_drop(project, environment, job, t0):
    """Inside the caller's transaction: every agent's read of one row ends; each goes to
    readiness_read_history:<project>, as a replaced read does, and counts for nothing any more."""
    in_transaction("readiness_reads_drop")
    old = read_rows("SELECT agent, repo, at, updated, evidence, workflow, workflow_id, sha, run, reading FROM "
                    "readiness_agent_reads WHERE project=? AND environment=? AND job=? ORDER BY agent, repo",
                    (project, environment, job))
    if not old:
        return
    readiness_history_add(project, [{k: v for k, v in dict(dict(r), environment=environment, job=job, replaced=t0).items()
                                     if k != "repo" or v} for r in old])
    DB.execute("DELETE FROM readiness_agent_reads WHERE project=? AND environment=? AND job=?",
               (project, environment, job))


def readiness_read_lost(project, environment, job, agent, repo, what, status, t0, workflow=None, workflow_id=None):
    """Inside the caller's transaction: GitHub answered `status` (READINESS_DENIED) to the agent's read of `repo`, for
    its repository itself (what "repository": each of the agent's reads of that repository in the project, of any row
    and job) or for the row's workflow ("workflow": its read of this row's job on that repository, and each of its
    build reads of the same workflow of that repository on any row of the project, by the workflow's name or its id,
    the one that this read resolved or the hub's newest reading of the name's). Each such read goes to
    readiness_read_history:<project> with why it was lost, as a replaced read does, and counts for nothing until the
    agent's next successful read; the other agents' reads and the agent's reads of other repositories and other
    workflows stay. The denial is also kept (readiness_denial_add), with no read to lose too, so that a read that was
    on its way when GitHub denied it is never written after it (T-14394 findings 2 and 3)."""
    in_transaction("readiness_read_lost")
    repo = str(repo).lower()
    ids = readiness_workflow_ids(repo, workflow, workflow_id) if what != "repository" else set()
    readiness_denial_add(project, agent, repo, what, workflow, ids, t0)
    if what == "repository":
        where, args = "project=? AND agent=? AND (lower(repo)=? OR (repo='' AND lower(environment)=?))", \
            (project, agent, repo, repo)
    else:
        kept = "" if repo == environment.lower() else repo
        names = [str(workflow)] if workflow else []
        same = " OR ".join(["workflow=?"] * len(names) + ["workflow_id=?"] * len(ids)) or "0"
        where = ("project=? AND agent=? AND ((environment=? AND job=? AND repo=?) OR (job=? AND (lower(repo)=? OR "
                 f"(repo='' AND lower(environment)=?)) AND ({same})))")
        args = (project, agent, environment, job, kept, READINESS_BUILD_JOB, repo, repo, *names, *sorted(ids))
    old = read_rows("SELECT environment, job, agent, repo, at, updated, evidence, workflow, workflow_id, sha, run, "
                    f"reading FROM readiness_agent_reads WHERE {where} ORDER BY environment, job, repo", args)
    if not old:
        return
    lost = f"GitHub answered {status} to {agent}'s read of the {what} of {repo}"
    readiness_history_add(project, [{k: v for k, v in dict(dict(r), replaced=t0, lost=lost).items()
                                     if k != "repo" or v} for r in old])
    DB.execute(f"DELETE FROM readiness_agent_reads WHERE {where}", args)


def readiness_workflow_ids(repo, workflow, workflow_id=None):
    """{int} of the workflow ids that name this workflow of the repository: the id that a read resolved, the name
    itself when it is a number, and the id of the name in the hub's newest reading of the repository's build target.
    Only ids in SQLite's integer range, as they are bound in SQL: a longer number of digits still matches by its name
    (T-14404 finding 1)."""
    ids = {workflow_id} if isinstance(workflow_id, int) and not isinstance(workflow_id, bool) else set()
    name = str(workflow or "")
    if name.isdigit() and name.isascii():
        ids.add(int(name))
    flow = ((readiness_target(repo).get("flows") or {}).get(name) or {}) if name else {}
    found = flow.get("id") if isinstance(flow, dict) else None
    if isinstance(found, int) and not isinstance(found, bool):
        ids.add(found)
    return {i for i in ids if -2 ** 63 <= i < 2 ** 63}


READINESS_DENIALS_KEPT = 500     # denials that readiness_denials:<project> keeps, the newest


def readiness_denials(project):
    """{"seq": the number of the newest denial of the project, "kept": [{"seq", "agent", "repo", "what", "workflow",
    "ids"}], the newest READINESS_DENIALS_KEPT}."""
    try:
        kept = json.loads(kv_get(f"readiness_denials:{project}") or "{}")
    except ValueError:
        kept = {}
    kept = kept if isinstance(kept, dict) else {}
    seq = kept.get("seq") if isinstance(kept.get("seq"), int) else 0
    return {"seq": seq, "kept": [k for k in kept.get("kept") or [] if isinstance(k, dict)]}


def readiness_denial_add(project, agent, repo, what, workflow, ids, t0):
    """Inside the caller's transaction: one denial of GitHub's to the agent's read of the repository or of one of its
    workflows, numbered after the project's last one, whether or not a read of it was kept."""
    in_transaction("readiness_denial_add")
    kept = readiness_denials(project)
    seq = kept["seq"] + 1
    entry = {"seq": seq, "agent": agent, "repo": str(repo).lower(), "what": what, "workflow": str(workflow or ""),
             "ids": sorted(ids), "at": t0}
    kv_set_rows(f"readiness_denials:{project}",
                json.dumps({"seq": seq, "kept": (kept["kept"] + [entry])[-READINESS_DENIALS_KEPT:]}, sort_keys=True))


def readiness_denied_since(project, since, agent, repo, job, target):
    """True when GitHub denied, after the denial numbered `since`, what this pending read of the agent's read: its
    repository, or for a build read its workflow (by name or id). True also when denials after `since` are no longer
    kept, as the hub cannot tell them apart."""
    kept = readiness_denials(project)
    if kept["seq"] <= since:
        return False
    newer = [k for k in kept["kept"] if isinstance(k.get("seq"), int) and k["seq"] > since]
    if not newer or newer[0]["seq"] != since + 1:
        return True
    target = target or {}
    name, wid = str(target.get("workflow") or ""), target.get("workflow_id")
    for k in newer:
        if k.get("agent") != agent or k.get("repo") != str(repo).lower():
            continue
        if k.get("what") == "repository":
            return True
        if job == READINESS_BUILD_JOB and ((name and k.get("workflow") == name) or wid in (k.get("ids") or [])):
            return True
    return False


def readiness_read_history(project):
    """[dict] of each read of the project that a newer read of the same agent replaced, oldest first."""
    try:
        kept = json.loads(kv_get(f"readiness_read_history:{project}") or "[]")
    except ValueError:
        return []
    return [k for k in kept if isinstance(k, dict)] if isinstance(kept, list) else []


def readiness_history_agents(old, new=None):
    """Inside rename_rows' or remove_rows' transaction: the agent of each replaced read in every project's
    readiness_read_history follows readiness_agent_reads (AGENT_COLUMNS, AGENT_REMOVAL "delete"). A rename (new) moves
    it to the new name; the agent's removal (no new) deletes its replaced reads, so that a new agent of the name never
    has an earlier agent's read. So does the agent of each kept denial in readiness_denials:<project>, but a removal
    clears it and keeps the numbered denial, as a missing number holds every pending read of the project
    (readiness_denied_since; T-14404 finding 2). Another agent's read or denial, the words of each evidence and a value
    that is not the hub's stay as they are. The caller of a repository that waits for its record goes the same way
    (door_openings_agents)."""
    in_transaction("readiness_history_agents")
    door_openings_agents(old, new)
    for row in read_rows("SELECT k, v FROM kv WHERE k >= ? AND k < ?", kv_range("readiness_denials:")):
        try:
            kept = json.loads(row["v"] or "{}")
        except ValueError:
            continue
        if not isinstance(kept, dict) or not isinstance(kept.get("kept"), list):
            continue
        mine = [isinstance(k, dict) and k.get("agent") == old for k in kept["kept"]]
        if any(mine):
            kept["kept"] = [dict(k, agent=new or "") if m else k for k, m in zip(kept["kept"], mine)]
            kv_set_rows(row["k"], json.dumps(kept, sort_keys=True))
    for row in read_rows("SELECT k, v FROM kv WHERE k >= ? AND k < ?", kv_range("readiness_read_history:")):
        try:
            kept = json.loads(row["v"] or "[]")
        except ValueError:
            continue
        if not isinstance(kept, list):
            continue
        mine = [isinstance(k, dict) and k.get("agent") == old for k in kept]
        if not any(mine):
            continue
        kept = [dict(k, agent=new) if m else k for k, m in zip(kept, mine)] if new else \
            [k for k, m in zip(kept, mine) if not m]
        kv_set_rows(row["k"], json.dumps(kept, sort_keys=True))


def readiness_read_targets(project):
    """{(environment, job, agent, repo): {"workflow", "workflow_id", "sha", "run", "reading"}} of each agent's read of
    the project, repo as readiness_read_repo gives it."""
    return {(k["environment"], k["job"], k["agent"], readiness_read_repo(k["environment"], k["job"], k["repo"])):
            {c: k[c] for c in ("workflow", "workflow_id", "sha", "run", "reading")}
            for k in read_rows("SELECT environment, job, agent, repo, workflow, workflow_id, sha, run, reading FROM "
                               "readiness_agent_reads WHERE project=?", (project,))}


def readiness_target(repo):
    """The hub's newest reading of this repository's build target: {"branch", "head", "at", "seq": the number of its
    last reading, "flows": {name: {"id", "at"}}, "builds": {workflow id: {"run", "sha", "status", "conclusion", "at",
    "failed": the last run seen completed with another conclusion than success, or run None where GitHub listed no
    run on the branch, and the number of that reading}},
    "history": [...]}; {} for none."""
    try:
        kept = json.loads(kv_get(f"readiness_target:{str(repo).lower()}") or "{}")
    except ValueError:
        return {}
    return kept if isinstance(kept, dict) else {}


def readiness_target_observe(repo, seen):
    """Inside the caller's transaction: what one read of the hub's saw of the repository (readiness_hub_read's `seen`):
    its default branch's head, the row's workflow's id and that workflow's newest run there. Each part replaces the
    hub's reading only when it is not older; every reading has its number, in the order of the record, and goes to its
    history. A read that saw no head changes nothing. A call that met no answer or a 5xx (seen["transport"]) gives no
    part, and each part that GitHub answered before it in the same read is kept: a moved head that GitHub proved holds
    the job even when the runs' read then fails. Returns the number of this reading, None for none."""
    in_transaction("readiness_target_observe")
    if not seen.get("head"):
        return None
    repo, at = str(repo).lower(), float(seen["at"])
    kept = readiness_target(repo)
    seq = kept["seq"] = int(kept.get("seq") or 0) + 1
    branch, head = seen["head"]
    entry = dict({"at": at, "branch": branch, "head": head, "seq": seq}, **({"transport": True} if seen.get("transport")
                                                                          else {}))
    if at >= float(kept.get("at") or 0):
        kept.update(branch=branch, head=head, at=at)
    if seen.get("flow"):
        name, wid = seen["flow"]
        entry["flow"] = [name, wid]
        flows = kept.setdefault("flows", {})
        if at >= float((flows.get(name) or {}).get("at") or 0):
            flows[name] = {"id": wid, "at": at}
    if seen.get("build"):
        build = dict(seen["build"], at=at)
        entry["build"] = build
        builds = kept.setdefault("builds", {})
        was = builds.get(str(build["workflow_id"])) or {}
        failed = was.get("failed")
        if build.get("run") is None:        # GitHub listed no run on the branch: no read before it counts again
            failed = {"run": None, "sha": "", "conclusion": "none", "seq": seq}
        elif build["status"] == "completed" and build["conclusion"] != "success":     # a re-run keeps its run's id
            failed = {"run": build["run"], "sha": build["sha"], "conclusion": build["conclusion"], "seq": seq}
        if at >= float(was.get("at") or 0):
            builds[str(build["workflow_id"])] = dict(build, failed=failed) if failed else build
        elif failed:
            was["failed"] = failed
    kept["history"] = (list(kept.get("history") or []) + [entry])[-READINESS_TARGET_HISTORY:]
    kv_set_rows(f"readiness_target:{repo}", json.dumps(kept, sort_keys=True))
    return seq


# the repositories of a row whose read the hub makes: its environment when that is one of the project's repositories,
# else the ones that the record maps to its scope (readiness_scopes: an environment is where the work runs, such as
# production, and it keeps its own text). A "repo:<owner/name>" in the row's evidence or access must be one of those:
# it never maps a scope by itself
READINESS_REPO_NAMED = re.compile(r"(?<![A-Za-z0-9_-])repo:([A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100})"
                                  r"(?![A-Za-z0-9_/-])")
READINESS_NAME_REPO = "name the repository (repo:owner/name) and the build workflow (workflow:<file>) on the row"
READINESS_MAP_STEP = ("the project's lead maps the scope to the project's code on GitHub that it runs (readiness map, "
                      "with the scope and each owner/name), and each build row names the workflow of each "
                      "(workflow:<owner/name>:<file>)")


def readiness_row_repos(row, meta=None):
    """([repo], None): the repositories of a record's row, in lower case, which an agent's read covers one by one: its
    environment when that is one of the project's repositories, else each one that the record maps to its scope
    (readiness_scopes; meta: the project's record, read when left out). A "repo:<owner/name>" in its evidence or access
    must be one of them. (None, why) when it names one that is not the project's own, another of the project's
    repositories beside its environment, one that its scope does not map, or a scope that the record does not declare
    (with or without a repo: word): the hub picks none, and why ends with the next step. The environment stays the
    row's own, whatever this gives."""
    if meta is None:
        meta = readiness_meta(row.get("project") or "") or {}
    own = {str(r).lower() for r in meta.get("repos") or []}
    scopes = readiness_scopes(meta)
    text = " ".join(str(row.get(c) or "") for c in (project_routing.EVIDENCE, "effective access"))
    named = {w.lower().rstrip(".") for w in READINESS_REPO_NAMED.findall(text)}
    environment = str(row.get("environment") or "")
    outside = sorted(named - own)
    if environment.lower() in own:
        named.add(environment.lower())
        if outside:
            return None, f"{outside[0]} is not one of the project's own repositories: {READINESS_NAME_REPO}"
        if len(named) > 1:
            return None, f"the row names {len(named)} repositories, {', '.join(sorted(named))}: {READINESS_NAME_REPO}"
        return [environment.lower()], None
    if environment in scopes:
        mapped = scopes[environment]
        if outside:
            return None, f"{outside[0]} is not the project's own code on GitHub: {READINESS_MAP_STEP}"
        stray = sorted(named - set(mapped))
        if stray:
            return None, (f"{stray[0]} is not mapped to the scope {environment[:80]}, which maps "
                          f"{', '.join(mapped)}: {READINESS_MAP_STEP}")
        return list(mapped), None
    if not named:
        return None, (f"the row names no code on GitHub (repo:owner/name), and its environment {environment[:80]} is "
                      f"no scope that the project's record maps: {READINESS_MAP_STEP}")
    if len(named) > 1:
        return None, (f"the row names {len(named)} owner/names, {', '.join(sorted(named))}, and its scope "
                      f"{environment[:80]} is not mapped: {READINESS_MAP_STEP}")
    if outside:
        return None, f"{outside[0]} is not the project's own code on GitHub: {READINESS_MAP_STEP}"
    return None, (f"the scope {environment[:80]} is not mapped, and repo:{named.pop()} alone maps no scope: "
                  f"{READINESS_MAP_STEP}")


def readiness_row_repo_set(row, meta=None):
    """The repositories of a record's row (readiness_row_repos) as a sorted tuple, or None when it names none: what
    its reads were of. A row whose set changes, through none or straight, keeps no earlier read (T-14308 finding 2)."""
    repos, problem = readiness_row_repos(row, meta)
    return None if problem else tuple(sorted(repos))


def readiness_repo_held(row, status, why, meta=None):
    """(status, why) of a record's row, held "blocked" with the next step when its job is a read that the hub makes
    (READINESS_HUB_READS), it would pass (ready or diagnostic), and it has no repositories of the project's own
    (readiness_row_repos), or its access does not name each of them: no read, never ready, never coverage."""
    if row.get("job") not in READINESS_HUB_READS or status not in ("ready", "diagnostic"):
        return status, why
    repos, problem = readiness_row_repos(row, meta)
    if problem:
        return "blocked", f"blocked: {problem}"
    named = {w.lower().rstrip(".") for w in READINESS_REPO_WORD.findall(row.get("effective access") or "")}
    lacking = [r for r in repos if r not in named]
    if lacking:
        return "blocked", (f"blocked: the row's access does not name {', '.join(lacking)}, which its scope maps: name "
                           "each agent's access to each of them on the row")
    return status, why


def readiness_build_words(build):
    """A build run that the hub saw, in words: "run 7001 ended failure", "run 7002 is in_progress", "no run listed"."""
    if build.get("run") is None:
        return "no run listed"
    if build.get("status") == "completed":
        return f"run {build.get('run')} ended {str(build.get('conclusion'))[:40]}"
    return f"run {build.get('run')} is {str(build.get('status'))[:40]}"


def readiness_target_problem(row, target, repo=None):
    """None when an agent's build read (its target: readiness_read_targets) is still the current build target of this
    row (a record's row): the workflow that the row names, the workflow id and head of the hub's newest reading of its
    repository (readiness_target), that workflow's newest run seen there a success at that head, and no run of it seen
    failed (completed, not success) in a reading after the one that the read was made with. Else why not, in words.
    repo: the row's repository that the read was of, one of the row's own (readiness_row_repos), never its environment
    taken as one; left out, the row's one repository."""
    repos, problem = readiness_row_repos(row)
    if problem:
        return problem
    if repo is None and len(repos) != 1:
        return f"the row's scope maps {len(repos)} owner/names: each has its own read"
    repo = repos[0] if repo is None else repo
    if repo not in repos:
        return f"{repo} is not one that the row maps now: {', '.join(repos)}"
    named = readiness_build_workflow(row, repo, alone=len(repos) == 1)
    wid, sha, read = target.get("workflow_id"), target.get("sha") or "", target.get("workflow") or ""
    if isinstance(wid, bool) or not isinstance(wid, int) or not sha or not read:
        return "the read names no build target (workflow and commit)"
    if named is None:
        return "the row names no build workflow"
    if named not in (read, str(wid)):
        return f"the row names the build workflow {named[:80]} now, and the read was of {read[:80]} ({wid})"
    seen = readiness_target(repo)
    flow = (seen.get("flows") or {}).get(read) or {}
    if flow.get("id") not in (None, wid):
        return f"the workflow {read[:80]} of {repo} is {flow.get('id')} now, and the read was of {wid}"
    head, branch = seen.get("head"), seen.get("branch") or "the default branch"
    if not head:
        return f"{repo}'s head is not known yet: an agent reads the build first"
    build = (seen.get("builds") or {}).get(str(wid)) or {}
    if head != sha:
        if build.get("sha") == head and (build.get("status"), build.get("conclusion")) != ("completed", "success"):
            how = f", and the workflow {wid}'s {readiness_build_words(build)} there"
        elif build.get("sha") == head:
            how = ""
        else:
            how = f", with no successful run of the workflow {wid} seen there"
        return f"{repo}'s {branch} is at {head} now, not at {sha}{how}"
    if build.get("sha") != sha or (build.get("status"), build.get("conclusion")) != ("completed", "success"):
        words = readiness_build_words(build) if build else "no run"
        return f"the newest run of the workflow {wid} of {repo} seen at {sha}: {words}"
    failed, reading = build.get("failed") or {}, target.get("reading")
    if failed and (isinstance(reading, bool) or not isinstance(reading, int) or reading < int(failed.get("seq") or 0)):
        if failed.get("run") is None:
            return (f"GitHub listed no run of the workflow {wid} on {branch} after the read of run "
                    f"{target.get('run')}")
        return (f"the workflow {wid}'s run {failed.get('run')} ended {str(failed.get('conclusion'))[:40]} after the "
                f"read of run {target.get('run')}")
    return None


# ---- states

def readiness_status(project, at=None):
    """[(row, status, why)] of each row of the project, with project_routing.row_status (strict, the record's clock,
    team.json's grants and the project's changes): ready (a full pass), diagnostic, stale, blocked, n/a or unread. A
    row of a read that the hub makes with no repositories of the project's own is blocked (readiness_repo_held)."""
    clock = readiness_aware(at if at is not None else readiness_clock())
    meta = readiness_meta(project) or {}
    return [(row, *readiness_repo_held(row, *project_routing.row_status(
                row, readiness_change_list(project, row["job"]), now=clock, holds=readiness_row_holds(row), strict=True,
                agents=list(agents())), meta))
            for row in readiness_rows(project)]


def readiness_row_holds(row):
    """readiness_holds for the project and environment of this row (a record's row), so that a service's proof is
    decided for each project and environment and never for another."""
    return lambda agent, access, job, action=False: readiness_holds(agent, access, job, action, row["project"],
                                                                    row["environment"])


READINESS_READERS = 2           # agents whose own current read a full pass needs before it certifies a project


def readiness_readers(project, row, clock, reads=None):
    """The agents named on this row (a record's row) whose own read of its environment and job counts now: within the
    job's read limit (project_routing.read_limit) and not in the future at `clock`, newer than every change that
    touches the agent there, its holder verified for the job (readiness_holds is True, the row's access), and, for
    build/CI health, a read of the row's current build target (readiness_target_problem). An import gives no read
    (readiness_reads), so one team's file names nobody here."""
    return readiness_readers_held(project, row, clock, reads)[0]


def readiness_readers_held(project, row, clock, reads=None):
    """(readiness_readers, {why: [agent]}): with the reads that would count but that are not of the row's current
    build target (readiness_target_problem), each with why: the hold. reads: readiness_repo_reads."""
    return readiness_readers_all(project, row, clock, reads)[:2]


def readiness_readers_all(project, row, clock, reads=None):
    """(readiness_readers, {why: [agent]} as readiness_readers_held, {repo: [agent]}): an agent is a reader of the row
    only with a current read of each of the row's repositories (readiness_read_needs: each one that its scope maps,
    each read on its own, never one read for the group); the last dict names, for a row of several repositories, each
    one that an agent named on the row has no current read of yet."""
    reads = readiness_repo_reads(project) if reads is None else reads
    need = readiness_read_needs(row, readiness_meta(project) or {})
    if not need:
        return [], {}, {}
    changes = readiness_change_list(project, row["job"])
    holds = readiness_row_holds(row)
    targets = readiness_read_targets(project) if row["job"] == READINESS_BUILD_JOB else {}
    valid, held = {}, {}
    for agent, environment, job, repo, at in reads:
        if (environment, job) != (row["environment"], row["job"]) or repo not in need or \
                repo in valid.get(agent, ()):
            continue
        if project_routing.evidence_problem(at, clock) or clock - at > project_routing.read_limit(job):
            continue
        changed = [project_routing._last_change(changes, project, where, {agent})
                   for where in dict.fromkeys([environment] + ([repo] if repo else []))]
        if any(c is not None and c >= at for c in changed):
            continue
        if holds(agent, row.get("effective access", ""), job) is not True:
            continue
        if job == READINESS_BUILD_JOB:
            problem = readiness_target_problem(row, targets.get((environment, job, agent, repo)) or {}, repo)
            if problem:
                held.setdefault(problem, []).append(agent)
                continue
        valid.setdefault(agent, set()).add(repo)
    out = [agent for agent, got in valid.items() if got >= set(need)]
    order = readiness_row_agents(readiness_stored_row(row))
    missing = {}
    if len(need) > 1:
        for repo in need:
            lacking = [a for a in order if repo not in valid.get(a, ())]
            if lacking:
                missing[repo] = lacking
    return out, {why: sorted(names, key=lambda n: order.index(n) if n in order else len(order))
                 for why, names in held.items()}, missing


def readiness_project_environments(project):
    """Every environment of the project that its required jobs are checked in, each on its own: the ones that its
    record opened (readiness_environments) and each one that a row names, in order."""
    named = list(readiness_environments(project)) if readiness_meta(project) else []
    return list(dict.fromkeys(named + [r["environment"] for r in readiness_stored(project)]))


def readiness_missing(project):
    """[(environment, job)] of each default job that an environment of the project has no row for (n/a counts): each
    environment on its own, never a row of one environment for another."""
    have = {(r["environment"], r["job"]) for r in readiness_stored(project)}
    return [(e, job) for e in readiness_project_environments(project) for job in READINESS_JOBS if (e, job) not in have]


READINESS_NO_ROW = "no row for this job in this environment (n/a with a reason counts)"


def readiness_status_words(status, why):
    """A row's status in a person's words: "ready (diagnostic): ...", "stale: ...", or the row's own step."""
    if status == "diagnostic":
        return f"ready (diagnostic): {why}"
    if status == "ready":
        return "ready"
    if status == "blocked" and why.startswith("blocked: "):
        return why[len("blocked: "):]
    if status == "n/a":
        return why
    return f"{status}: {why}"


def readiness_uncertified(project, row, clock, reads=None):
    """None when this full pass (a record's row) has READINESS_READERS agents' own current reads (readiness_readers);
    else why not, in words: "ready, not certified: ...", with the hold of a build target that changed and why."""
    readers, held, missing = readiness_readers_all(project, row, clock, reads)
    if len(readers) >= READINESS_READERS:
        return None
    who = f"only {', '.join(readers)} read it" if readers else "no agent's own current read"
    if missing:
        hold = ("held: " + "; ".join(", ".join(a) + f": {p}" for p, a in held.items()) + "; ") if held else ""
        return (f"ready, not certified: {who} of each owner/name of its scope; {hold}"
                + "; ".join(f"no current read of {repo} by {', '.join(names)}" for repo, names in missing.items())
                + "; each agent named on the row reads each owner/name of the scope itself")
    if not held:
        return f"ready, not certified: {who}; a second agent named on the row reads it itself"
    why = "; ".join(f"{', '.join(agents)}: {problem}" for problem, agents in held.items())
    return (f"ready, not certified: held: {why}; {who} of the current build target; two agents named on the row read "
            "the new target themselves")


def readiness_project_state(project, at=None):
    """("ready", []) when each environment of the project has a row of every default job, every row is a full pass or
    n/a, and each full pass, the hub's own check of the repository record included, has READINESS_READERS agents' own
    current reads (readiness_readers); else ("onboarded, blocked", [(environment, job, why)] of each row that does not pass or lacks
    a reader, and of each default job that an environment has no row for). A project with no row is no project:
    (None, [])."""
    rows = readiness_status(project, at)
    if not rows:
        return None, []
    clock = readiness_aware(at if at is not None else readiness_clock())
    reads = readiness_repo_reads(project)
    waiting = []
    for row, status, why in rows:
        if status not in ("ready", "n/a"):
            waiting.append((row["environment"], row["job"], readiness_status_words(status, why)))
        elif status == "ready":
            why = readiness_uncertified(project, row, clock, reads)
            if why:
                waiting.append((row["environment"], row["job"], why))
    waiting += [(env, job, READINESS_NO_ROW) for env, job in readiness_missing(project)]
    return ("onboarded, blocked", waiting) if waiting else ("ready", [])


def readiness_job_state(project, job, at=None):
    """One job of a project over its environments, from row_status: ("blocked", "env: why; ...") when a row of it does
    not pass (a diagnostic row included) or is a full pass below READINESS_READERS agents' own current reads ("env:
    ready, not certified: ...") or, for a default job, when an environment of the project has no row of it
    (readiness_missing, as in readiness_project_state), else ("ready", "") when one is a full pass, else ("n/a",
    "env: reason; ..."); (None, "") when the project has no such row in any environment."""
    rows = [(row, status, why) for row, status, why in readiness_status(project, at) if row["job"] == job]
    if not rows:
        return None, ""
    clock = readiness_aware(at if at is not None else readiness_clock())
    reads = readiness_repo_reads(project)
    waiting = [f"{row['environment']}: {readiness_status_words(status, why)}" for row, status, why in rows
               if status not in ("ready", "n/a")]
    waiting += [f"{row['environment']}: {why}" for row, status, _w in rows if status == "ready"
                for why in [readiness_uncertified(project, row, clock, reads)] if why]
    waiting += [f"{env}: {READINESS_NO_ROW}" for env, missed in readiness_missing(project) if missed == job]
    if waiting:
        return "blocked", "; ".join(waiting)
    if any(status == "ready" for _r, status, _w in rows):
        return "ready", ""
    return "n/a", "; ".join(f"{row['environment']}: {row['state'][len('n/a: '):]}" for row, _s, _w in rows)


def readiness_words(project, at=None):
    """One project's state in a line: "Acme: ready" or "Acme: onboarded, blocked (2 rows: job (env): why; ...)"."""
    state, waiting = readiness_project_state(project, at)
    if state is None:
        return f"{project}: no readiness record"
    if not waiting:
        return f"{project}: ready"
    named = "; ".join(f"{job}{readiness_read_name(job)}{f' ({env})' if env else ''}: {why}" for env, job, why in
                      waiting[:READINESS_WORDS_MOST])
    more = f"; and {len(waiting) - READINESS_WORDS_MOST} more" if len(waiting) > READINESS_WORDS_MOST else ""
    return f"{project}: onboarded, blocked ({len(waiting)} rows: {named}{more})"


# ---- the hub's own rows and checks

def readiness_team(names):
    """The agents of these names that team.json holds, each once, in their order."""
    known, team = agents(), []
    for name in names or ():
        if isinstance(name, str) and name in known and name not in team:
            team.append(name)
    return team


def readiness_lead(team):
    """The lead of the team that owns the project: its first lead, else the agent above its first agent, else the
    manager."""
    known = agents()
    for name in team:
        if (known.get(name) or {}).get("role") == "lead":
            return name
    for name in team:
        above = (known.get(name) or {}).get("reports_to")
        if above in known:
            return above
    return manager_name()


def readiness_holders(repo):
    """{agent: level} of each agent whose team.json entry holds this repository (by its name in any case)."""
    want = repo.lower()
    return {name: level for name, a in agents().items() if isinstance(a, dict)
            for held, level in (a.get("repos") or {}).items() if str(held).lower() == want}


def readiness_holders_before(repos):
    """{repository: readiness_holders} before a save, for readiness_granted. A repository whose read fails is left out,
    as what an unknown state gained is not known: it opens no record, and the save goes on."""
    out = {}
    for repo in repos:
        try:
            out[repo] = readiness_holders(repo)
        except Exception:
            print_fault()
    return out


def readiness_access(repo, names, holders=None):
    """The effective access of these agents to the repository, as team.json holds it: "wes: GitHub write on acme/web;
    lena: no grant to acme/web"."""
    holders = readiness_holders(repo) if holders is None else holders
    return "; ".join(f"{n}: GitHub {holders[n]} on {repo}" if n in holders else f"{n}: no grant to {repo}"
                     for n in names if n)


def readiness_default(project, environment, job, team, repo, serves=None):
    """The first row of one default job in one environment: its responsible and backup agents, their access and its
    state: blocked with its next step; "n/a: no source repository" for a repository's job where there is none; and, in
    a service's environment (serves: the jobs that it serves), "n/a: not served by this service" for each other job."""
    if job in READINESS_MANAGER_NAMES:
        responsible, backup = manager_name(), ""
        state = f"blocked: manager names {READINESS_MANAGER_NAMES[job]}"
    else:
        responsible, backup = (team + ["", ""])[:2]
        state = f"blocked: {readiness_lead(team)} fills via new-app procedure"
    if not repo and job in READINESS_REPO_JOBS:
        responsible, backup, state = "", "", READINESS_NO_REPO
    elif serves is not None and job not in serves:
        responsible, backup, state = "", "", READINESS_NOT_SERVED
    return {"project": project, "environment": environment, "job": job, "responsible": responsible, "backup": backup,
            "access": readiness_access(repo, [responsible, backup]) if repo else "", "evidence": "", "state": state,
            "owner_only": ""}


def readiness_reach(repo):
    """github_repo_known's state of the repository (a read), "failed" when the read itself raised."""
    try:
        return github_repo_known(repo.lower())[0]
    except Exception:
        print_fault()
        return "failed"


# the next step of each state of the App's reading that is no reach, and the owner's own part of it
READINESS_REACH_STEPS = {
    "unreached": ("manager asks the owner to add {repo} to the hub's GitHub App", "add {repo} to the hub's GitHub App"),
    "missing": ("manager checks that {repo} exists and is not archived", ""),
    "no_app": ("manager asks the owner to connect a GitHub App to the hub", "connect a GitHub App to the hub"),
}
READINESS_REACH_AGAIN = ("hub reads its GitHub App again (readiness recheck)", "")


def readiness_reaches(project):
    """{repo: github_repo_known's state} of each repository of the project: readings only, it waits for nothing."""
    return {repo: readiness_reach(repo) for repo in (readiness_meta(project) or {}).get("repos") or []}


def readiness_checks(project, t0, reaches=None):
    """Inside the caller's transaction: the hub's own checks of each repository of the project, on the row "repository
    record match" of its environment: the App reaches it; the responsible agent holds a grant to it; and no agent outside
    the project holds one (the refusal). All three hold: ready, with the evidence and its UTC time; else blocked with
    each next step (and the owner's part as its owner-only item), and the evidence of the last successful check stays.
    And the effective access of each row of its environment that the hub wrote, whose responsible and backup are
    agents' names (or empty), from team.json now; a grant that changed since the last check is a grant change of the project. Reads only: it
    writes the hub's own record and nothing else. Returns {repo: the check's state}; {} for a project with no
    repository."""
    in_transaction("readiness_checks")
    meta = readiness_meta(project) or {}
    team, known, out = readiness_team(meta.get("agents")), agents(), {}
    reaches = reaches or {}
    seen = dict(meta.get("holders") or {})
    for repo in meta.get("repos") or []:
        holders = readiness_holders(repo)
        before = seen.get(repo)
        if isinstance(before, dict):
            for name in sorted(set(before) | set(holders)):
                if before.get(name) != holders.get(name):
                    readiness_change_add(project, "grant", repo, name, t0)
        seen[repo] = holders
        for r in readiness_stored(project):
            if r["environment"] != repo or r["state"].startswith("n/a: ") or r["checked_by"] != READINESS_HUB:
                continue            # a team's row keeps the access that its team wrote
            if all(n == "" or n in known for n in (r["responsible"], r["backup"])):
                access = readiness_access(repo, [r["responsible"], r["backup"]], holders)
                if access != r["access"]:
                    readiness_put(dict(r, access=access), t0, r["checked_by"], r["source"])
        row = next((r for r in readiness_stored(project) if r["environment"] == repo and r["job"] == READINESS_REPO_JOB),
                   None)
        if row is None:
            continue
        reach = reaches.get(repo) or readiness_reach(repo)
        steps, owner = [], []
        if reach != "reached":
            step, mine = READINESS_REACH_STEPS.get(reach, READINESS_REACH_AGAIN)
            steps.append(step.format(repo=repo))
            if mine:
                owner.append(mine.format(repo=repo))
        outside = sorted(n for n in holders if n not in team)
        if outside:
            steps.append(f"manager takes {repo} away from {', '.join(outside)}, outside the project")
        responsible = row["responsible"]
        if not responsible:
            steps.append(f"manager names the agent responsible for {repo}")
        elif responsible not in holders:
            steps.append(f"manager gives {responsible} access to {repo}")
        if steps:
            state, evidence = "blocked: " + "; ".join(steps), row["evidence"]
        else:
            held = ", ".join(f"{n} {holders[n]}" for n in sorted(holders))
            state, evidence = "ready", (f"{readiness_stamp(t0)} hub check: the GitHub App reaches {repo}; holders "
                                        f"{held}; no grant outside the project")
        owner_only = "; ".join(owner)
        if (state, evidence, owner_only) != (row["state"], row["evidence"], row["owner_only"]):
            readiness_put(dict(row, state=state, evidence=evidence, owner_only=owner_only), t0, READINESS_HUB, "")
        out[repo] = state
    if meta and seen != (meta.get("holders") or {}):
        kv_set_rows(f"readiness:{project}", json.dumps(dict(meta, holders=seen), sort_keys=True))
    return out


def readiness_say(project, route, first, t0):
    """Inside the caller's transaction: the one message to the manager of a record that opened or gained rows."""
    state, waiting = readiness_project_state(project, t0)
    where = READINESS_ROUTES.get(route, route)
    what = "has its readiness record" if first else "has new rows in its readiness record"
    if not waiting:
        text = f"[hub] The project {project} ({where}) {what}, and every row of it is ready."
    else:
        named = "; ".join(f"{job}{readiness_read_name(job)}{f' ({env})' if env else ''}: {why}"
                          for env, job, why in waiting[:READINESS_SAY_MOST])
        more = f"; and {len(waiting) - READINESS_SAY_MOST} more" if len(waiting) > READINESS_SAY_MOST else ""
        text = (f"[hub] The project {project} ({where}) {what}. It is onboarded, blocked: {len(waiting)} of its rows "
                f"wait. {named}{more}. The owning team's lead sends its readiness.csv to the readiness tool "
                f"(write_rows), and readiness read shows the record.")
    event_rows([(manager_name(), "say", None, text, None)], t0)


def readiness_say_many(answers, route, t0):
    """The one message to the manager of a call that opened, or gave rows to, the records of these answers of
    readiness_open (each with rows added): readiness_say's own words for one, a short summary for more, none for
    none."""
    if len(answers) < 2:
        for answer in answers:
            with LOCK, transaction():
                readiness_say(answer["project"], route, answer["opened"], t0)
        return
    new = sum(1 for answer in answers if answer["opened"])
    more = len(answers) - new
    what = " and ".join([f"{new} new readiness record{'' if new == 1 else 's'}"] * bool(new) +
                        [f"new rows in {more} readiness record{'' if more == 1 else 's'}"] * bool(more))
    blocked = sum(1 for answer in answers if answer["blocked"])
    text = (f"[hub] One change ({READINESS_ROUTES.get(route, route)}) made {what}: "
            f"{named_few([answer['project'] for answer in answers], READINESS_NAMED_MOST)}. {blocked} of these "
            f"{len(answers)} projects are onboarded, blocked: rows of theirs wait for a next step. Readiness read "
            f"shows each record. The owning team's lead sends its readiness.csv to the readiness tool (write_rows).")
    with LOCK, transaction():
        event_rows([(manager_name(), "say", None, text, None)], t0)


def readiness_name_problem(what, name):
    """None for a project's or an environment's name that the record takes, else what is wrong."""
    if not isinstance(name, str) or not name.strip():
        return f"the {what}'s name is empty"
    if len(name) > READINESS_PROJECT_MOST:
        return f"the {what}'s name is longer than {READINESS_PROJECT_MOST} characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return f"the {what}'s name holds a control character"
    return None


def readiness_open(project, route, repo=None, services=(), agents=(), t0=None, say=True):
    """The readiness record of a project, opened, or more environments of it: its repository (by its name in lower
    case) and each service is one environment, with one row of each default job that it does not have yet; a project
    with neither has the environment "production". A service is its name, which serves READINESS_SERVICE_JOBS, or a pair
    (name, the jobs that it serves); its other jobs start "n/a: not served by this service". Then the hub's checks at
    once, and, when rows were added, one message to the manager that names the rows that wait (say; False: the caller
    says it, readiness_granted's one message for many). The agents are the
    project's (the refusal's "inside"; the first two are a DevOps row's responsible and backup); a second open adds its
    new ones. Takes LOCK and its own transaction. Raises ValueError for a bad name, or for a repository that another
    project holds. Returns {"project", "opened": its first time, "added": rows written, "state", "blocked"}."""
    team_names = agents
    project = project.strip() if isinstance(project, str) else project
    problem = readiness_name_problem("project", project)
    if problem:
        raise ValueError(problem)
    repo = str(repo or "").strip().lower() or None
    if repo and not GITHUB_FULL_NAME.fullmatch(repo):
        raise ValueError(f"{repo[:80]!r} is not an owner/name of GitHub")
    served = {}
    for service in services or ():
        name, jobs = (service, READINESS_SERVICE_JOBS) if isinstance(service, str) else tuple(service)
        name = name.strip() if isinstance(name, str) else name
        problem = readiness_name_problem("service", name)
        if problem:
            raise ValueError(problem)
        jobs = tuple(jobs or ())
        if not jobs or any(job not in READINESS_JOBS or job in READINESS_REPO_JOBS for job in jobs):
            raise ValueError(f"the service {name} must serve some of: " +
                             ", ".join(j for j in READINESS_JOBS if j not in READINESS_REPO_JOBS))
        if name in served and served[name] != jobs:
            raise ValueError(f"the service {name} is named twice with different jobs")
        served[name] = jobs
    t0 = t0 or now()
    reaches = {repo: readiness_reach(repo)} if repo else {}         # its readings only: it waits for nothing
    with LOCK, transaction():
        if repo:
            holder = readiness_project_of_repo(repo)
            if holder not in (None, project):
                raise ValueError(f"{repo} belongs to the project {holder}")
        meta = readiness_meta(project)
        if repo and meta and repo not in (meta.get("repos") or []) and repo in {
                str(n).lower() for n in list(meta.get("services") or []) + list(readiness_scopes(meta))}:
            raise ValueError(f"{repo} is a service or a scope of {project} already: a name is one environment")
        first = meta is None
        meta = meta or {"repos": [], "services": [], "route": route, "agents": [], "opened": t0}
        meta["agents"] = readiness_team(list(meta.get("agents") or []) + list(team_names or []))
        meta["repos"] = list(dict.fromkeys(list(meta.get("repos") or []) + ([repo] if repo else [])))
        served = readiness_open_services(project, meta, repo, served)
        meta["services"] = list(dict.fromkeys(list(meta.get("services") or []) + list(served)))
        kv_set_rows(f"readiness:{project}", json.dumps(meta, sort_keys=True))
        environments = ([(repo, repo, None)] if repo else []) + [(s, None, served[s]) for s in served]
        if not environments and first:
            environments = [(READINESS_ENVIRONMENT, None, None)]
        have = {(r["environment"], r["job"]) for r in readiness_stored(project)}
        order = readiness_team(list(team_names or []) + meta["agents"])     # this open's agents first
        added = 0
        for environment, env_repo, serves in environments:
            for job in READINESS_JOBS:
                if (environment, job) not in have:
                    readiness_put(readiness_default(project, environment, job, order, env_repo, serves), t0,
                                  READINESS_HUB, "")
                    added += 1
        readiness_checks(project, t0, reaches)
        if added and say:
            readiness_say(project, route, first, t0)
    state, waiting = readiness_project_state(project, t0)
    return {"project": project, "opened": first, "added": added, "state": state, "blocked": waiting}


def readiness_open_services(project, meta, repo, served):
    """Inside readiness_open's transaction, before it writes: {service: jobs} of this open, each named in the record's
    own spelling, resolved against the services that the record holds and the ones before it in this open, so that
    "Inbox" and "inbox" are one environment, whichever comes first (T-14394 finding 4). ValueError, before anything is
    written, for a service that two spellings of the record's match, one that is named twice in this open with different
    jobs, or one whose name in any case is a repository of the project, a declared scope, or the environment of the
    project's kept rows that is no service (such as "production"): a name is one environment."""
    known = list(meta.get("services") or [])
    taken = {str(r).lower() for r in meta.get("repos") or []} | ({repo.lower()} if repo else set())
    taken |= {str(s).lower() for s in readiness_scopes(meta)}
    taken |= {r["environment"].lower() for r in readiness_stored(project)} - {str(s).lower() for s in known}
    out = {}
    for name, jobs in served.items():
        spelled = readiness_spelling(name, known)
        if spelled is None and any(str(k).lower() == name.lower() for k in known):
            raise ValueError(f"the service {name} matches more than one spelling of the record's services")
        spelled = spelled or name
        if spelled.lower() in taken:
            raise ValueError(f"{name} is an environment of {project} that is no service")
        if spelled in out and out[spelled] != jobs:
            raise ValueError(f"the service {name} is named twice with different jobs")
        out[spelled] = jobs
        known.append(spelled)
    return out


def readiness_open_repo(repo, route, team, t0=None, say=True):
    """A route's open of a repository that the hub met: in the project that holds it already, else in a project of
    its own name in lower case. None for a name that is no repository's, or for one of the product's own."""
    import door_targets
    repo = str(repo or "").strip().lower()
    if not GITHUB_FULL_NAME.fullmatch(repo) or door_targets.vendor(repo):
        return None
    return readiness_open(readiness_project_of_repo(repo) or repo, route, repo=repo, agents=team, t0=t0,
                          say=say)


def readiness_door_made(repo, caller, t0=None):
    """Route "create": the door made this repository for its caller (door_sweep). The project's agents are the caller
    and the agent above it."""
    above = (agents().get(caller) or {}).get("reports_to")
    return readiness_open_repo(repo, "create", [caller, above], t0)


def readiness_map_scope(project, scope, repos, t0=None):
    """The record's map of one service scope (an environment that is none of the project's repositories or services,
    such as "production") to the project's own repositories that it runs: only ones that its record holds, never one
    of another project's, and never a word on a row. A second map of the same scope replaces the first. The scope gets
    one row of each default job that it does not have yet (readiness_open's), and its rows keep their environment as
    written. Then the hub's checks of the project, and, when rows were added, one message to the manager. Takes LOCK and
    its own transaction; ValueError with why for a bad name, a project with no record, or a repository that the
    record does not hold. Returns {"project", "scope", "repos", "added"}."""
    scope = scope.strip() if isinstance(scope, str) else scope
    problem = readiness_name_problem("scope", scope)
    if problem:
        raise ValueError(problem)
    if isinstance(repos, str):
        repos = re.split(r"[\s,]+", repos)
    want = list(dict.fromkeys(str(r).strip().lower() for r in (repos if isinstance(repos, (list, tuple)) else ())
                              if str(r).strip()))
    if not want:
        raise ValueError(f"name the code on GitHub that the scope {scope} runs: one owner/name or more")
    t0 = t0 or now()
    reaches = readiness_reaches(project)
    with LOCK, transaction():
        meta = readiness_meta(project)
        if meta is None:
            raise ValueError(f"{project} has no readiness record")
        own = [str(r).lower() for r in meta.get("repos") or []]
        if scope.lower() in own or scope.lower() in {str(s).lower() for s in meta.get("services") or []}:
            raise ValueError(f"{scope} is an environment of {project} of its own, and no scope")
        # the record's own spelling of the scope, so that "Production" maps the scope "production" and never a second
        # environment beside it: a declared scope first, and only when none matches, the environment of the project's
        # kept rows; two spellings that match and none exactly is no choice of the hub's (T-14394 finding 5)
        for kept in (list(readiness_scopes(meta)),
                     list(dict.fromkeys(r["environment"] for r in readiness_stored(project)
                                        if r["environment"].lower() not in own))):
            if not any(k.lower() == scope.lower() for k in kept):
                continue
            spelled = readiness_spelling(scope, kept)
            if spelled is None:
                raise ValueError(f"the scope {scope} matches more than one spelling of {project}'s record: "
                                 f"{', '.join(sorted(k for k in kept if k.lower() == scope.lower()))}")
            scope = spelled
            break
        for repo in want:
            if repo not in own:
                holder = readiness_project_of_repo(repo)
                where = f"is on the record of the project {holder}" if holder else f"is not on the record of {project}"
                raise ValueError(f"{repo} {where}: a scope maps only the project's own code on GitHub, which its "
                                 "record holds already")
        scopes = dict(readiness_scopes(meta), **{scope: want})
        new_meta = dict(meta, scopes=scopes)
        for r in readiness_stored(project):
            # a remap that moves a row to other repositories, as a row's own edit does, keeps none of its earlier
            # reads: a read of A is no read of B, and no read of A again after a step through B (T-14308 finding 2)
            if r["environment"] == scope:
                rec = readiness_record_row(r)
                if readiness_row_repo_set(rec, meta) != readiness_row_repo_set(rec, new_meta):
                    readiness_reads_drop(project, scope, r["job"], t0)
        kv_set_rows(f"readiness:{project}", json.dumps(new_meta, sort_keys=True))
        have = {(r["environment"], r["job"]) for r in readiness_stored(project)}
        team = readiness_team(meta.get("agents"))
        added = 0
        for job in READINESS_JOBS:
            if (scope, job) not in have:
                row = readiness_default(project, scope, job, team, want[0])
                if row["access"]:
                    row["access"] = "; ".join(readiness_access(r, [row["responsible"], row["backup"]]) for r in want)
                readiness_put(row, t0, READINESS_HUB, "")
                added += 1
        readiness_checks(project, t0, reaches)
        if added:
            readiness_say(project, meta.get("route") or "", False, t0)
    return {"project": project, "scope": scope, "repos": want, "added": added}


def readiness_granted(before, t0=None):
    """Route "import": the owner (the team page, save_repo; Give on a card, need_give_press; the yes to a plan that
    adds an agent, team_plan_after) or the manager (grant_access) changed who holds repositories that the fleet had
    not made. before: readiness_holders_before. Each one that an agent holds now and did not, or holds at a higher
    level, opens its project's record, in the project that holds it already, else in one of its own name; a second
    grant adds no row, and a taking back or a lower level opens nothing (readiness_grants_changed records those). The
    project's agents are, in a new record, every agent that holds the repository now, else the ones that gained it;
    the one with the most access first (an earlier holder before a new one of its level), which is the responsible of
    the rows; and the agent above that one. The manager gets at most one message for the call (readiness_say_many). A
    fault of one repository is printed and stops no other. Returns the answers of readiness_open, one for each
    repository that opened or joined a record."""
    known, levels, out, t0 = agents(), RESOURCE_LEVELS["repo"], [], t0 or now()
    for repo, was in before.items():
        try:
            holders = readiness_holders(repo)
            gained = {n for n, level in holders.items() if not level_at_least("repo", was.get(n), level)}
            if not gained:
                continue
            names = sorted(gained if readiness_project_of_repo(repo) else holders,
                           key=lambda n: (-levels.index(holders[n]) if holders[n] in levels else 1, n in gained, n))
            above = known[names[0]].get("reports_to")
            out.append(readiness_open_repo(repo, "import", names + ([above] if above else []), t0,
                                           say=len(before) == 1))
        except Exception:
            print_fault()
    out = [answer for answer in out if answer]
    if len(before) > 1:
        try:
            readiness_say_many([answer for answer in out if answer["added"]], "import", t0)
        except Exception:
            print_fault()
    return out


def readiness_grants(team):
    """{(owner/name in lower case, agent): level} of each repository grant of these agents (team.json's "agents")."""
    return {(str(repo).lower(), name): level for name, a in team.items()
            for repo, level in (a.get("repos") or {}).items()}


def readiness_grants_unseen(meta):
    """[(repository, agent)] of each grant in force that is new or higher against the holders in the project's record:
    its time in force is not recorded (yet)."""
    seen = {repo: held for repo, held in (meta.get("holders") or {}).items() if isinstance(held, dict)}
    return [(repo, name) for repo in meta.get("repos") or [] if repo in seen
            for name, level in readiness_holders(repo).items()
            if not level_at_least("repo", seen[repo].get(name), level)]


def readiness_grants_put(changed, t0):
    """Inside the caller's transaction: a grant change at t0 for each {(repository, agent): level that the agent holds
    from now on, or None}, in the project that holds the repository, whose record takes the level as seen, so that the
    checks do not record it once more. A repository that no project holds gets no record. Returns the projects."""
    in_transaction("readiness_grants_put")
    projects = []
    for project, meta in readiness_metas().items():
        mine = {k: level for k, level in changed.items() if k[0] in (meta.get("repos") or [])}
        if not mine:
            continue
        seen = dict(meta.get("holders") or {})
        for (repo, name), level in sorted(mine.items()):
            readiness_change_add(project, "grant", repo, name, t0)
            held = seen[repo] if isinstance(seen.get(repo), dict) else readiness_holders(repo)
            seen[repo] = {n: v for n, v in dict(held, **{name: level}).items() if v}
        kv_set_rows(f"readiness:{project}", json.dumps(dict(meta, holders=seen), sort_keys=True))
        projects.append(project)
    return projects


def readiness_grants_ahead(team):
    """Before a team.json (`team`, its bytes or its value) is saved or taken in: each repository grant that it gives or
    raises, against the team that runs, is a grant change in the project's record, committed before this returns. So no
    agent holds a grant whose return the record does not know, whatever fails or stops after it. A KitFault when the
    change cannot be written, or inside an open transaction, whose rollback would take it back: nothing is saved then.
    A save that gives or raises no grant reads and writes no record, so a taking back never waits for one. When the
    save fails after this, the change only makes a read stale. The record keeps the level that the agent holds until
    the save is in force: readiness_changes holds each read until then."""
    try:
        team, was = team if isinstance(team, dict) else json.loads(team), readiness_grants(agents())
        gained = {k: was.get(k) for k, level in readiness_grants(team.get("agents") or {}).items()
                  if not level_at_least("repo", was.get(k), level)}
        if not gained:
            return
        if getattr(TX, "open", 0):
            raise RuntimeError("a repository grant is saved inside an open transaction")
        with LOCK, transaction():
            readiness_grants_put(gained, now())
    except Exception:
        print_fault()
        raise KitFault(503, "Nothing was saved. This change gives an agent more access to code on GitHub, and "
                            "Founderizer could not write that in the project's readiness record first. Try again in "
                            "a few seconds.") from None


def readiness_grants_changed(before, t0=None):
    """apply_team, the one place where a changed team.json comes into force: each agent's grant to a repository that
    came, went or changed its level is a grant change of the project that holds the repository, at the time that it is
    in force. before: {agent: {owner/name: level}} of the team that ran until now. Best effort: a grant that came or
    rose is in the record already (readiness_grants_ahead), and one that went certifies nothing. The changes are kept
    first, and then the hub's checks of each project run in a transaction of their own, so that a fault of a check
    loses no change."""
    was, has = readiness_grants({n: {"repos": repos} for n, repos in before.items()}), readiness_grants(agents())
    changed = {k: has.get(k) for k in set(was) | set(has) if was.get(k) != has.get(k)}
    if not changed:
        return
    t0 = t0 or now()
    with LOCK, transaction():
        projects = readiness_grants_put(changed, t0)
    for project in projects:
        try:
            reaches = readiness_reaches(project)
            with LOCK, transaction():
                readiness_checks(project, t0, reaches)
        except Exception:
            print_fault()


def readiness_set_row(project, environment, job, state, evidence="", responsible=None, backup=None, access=None,
                      owner_only=None, checked_at=None, t0=None, checked_by=""):
    """One row, with the record's checks: a field given as None keeps the row's own; checked_at, a UTC epoch, starts the
    evidence with its time ("2026-12-21 11:24 UTC ..."). Then the hub's checks of the project. The row must exist
    (readiness_open, write_rows): a job that the environment does not have raises, and so does a bad state, an empty
    step or a ready row with no UTC time (ValueError, with what is wrong). checked_by: the agent that ran the check, for
    readiness_reads. Takes LOCK and its own transaction. Returns the row as the record holds it (keyed by
    project_routing.COLUMNS)."""
    if checked_at is not None:
        evidence = f"{readiness_stamp(checked_at)} {evidence or ''}".rstrip()
    t0 = t0 or now()
    reaches = readiness_reaches(project)
    with LOCK, transaction():
        old = next((r for r in readiness_stored(project) if (r["environment"], r["job"]) == (environment, job)), None)
        if old is None:
            raise ValueError(f"the project {project} has no row for {job} in {environment}")
        row = {"project": project, "environment": environment, "job": job, "state": state, "evidence": evidence}
        for column, value in (("responsible", responsible), ("backup", backup), ("access", access),
                              ("owner_only", owner_only)):
            row[column] = old[column] if value is None else value
        readiness_put(row, t0, checked_by, "")
        readiness_checks(project, t0, reaches)
        return next(readiness_record_row(r) for r in readiness_stored(project)
                    if (r["environment"], r["job"]) == (environment, job))


# ---- a team's file

def readiness_import(text, project, t0=None, at=None, caller="", source="", task=""):
    """write_rows: one team's readiness CSV for one project, unedited, through project_routing.load_rows and check_rows
    (strict): every row is taken or refused with its reason, none dropped quietly. Also refused: a row of an
    environment that the project does not have, when its record is open (a service that is not the project's). A
    refused row is not written; a taken row replaces the row of its key, with the caller as the agent of its check and
    the file's sha256 as its source; the file itself is kept whole (readiness_file:<project>:<sha256>, with its source,
    task and caller). Then the hub's checks of the project. A file that cannot be read (its header, a line's fields)
    raises ValueError and writes nothing. at: the clock of the verdicts (the record's clock when left out). Writes the
    hub's own record only. Returns {project, sha256, rows_in, taken, refused, renamed, verdicts: [(line, environment,
    job, verdict, why)], missing: [(environment, job)] (readiness_missing), state, blocked}."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("csv is empty: give the header line and the rows")
    if len(text) > READINESS_CSV_MOST:
        raise ValueError(f"csv is longer than {READINESS_CSV_MOST} characters")
    problem = readiness_name_problem("project", project)
    if problem:
        raise ValueError(problem)
    rows = project_routing.load_rows(text, with_lines=True)
    if not rows:
        raise ValueError("csv holds no row after its header")
    meta = readiness_meta(project)
    declared = None
    if meta:
        declared = list(readiness_environments(project))
        if any(r["environment"] == READINESS_ENVIRONMENT for r in readiness_stored(project)):
            # a project opened before its repository keeps its production rows: its own file of them reads back in
            # (T-14308 finding 4), and every other environment that the project does not have is still refused
            declared.append(READINESS_ENVIRONMENT)
        for row in rows:
            # each row in the record's own spelling of its environment, before its checks and before it is stored: a
            # file's "Production" or "Demo/App" is the record's "production" or "demo/app", one environment, which
            # every change and route compares exactly
            spelled = readiness_spelling(row.get("environment"), declared)
            if spelled:
                row["environment"] = spelled
    t0 = t0 or now()
    at = at if at is not None else readiness_clock()
    sha = hashlib.sha256(text.encode()).hexdigest()
    earlier = [readiness_record_row(r) for r in readiness_stored(project) if r["source"] and r["source"] != sha]
    verdicts, missing = project_routing.check_rows(rows, project=project, now=readiness_aware(at),
                                                   row_holds=readiness_row_holds,
                                                   changes=readiness_change_list(project, "", rows),
                                                   earlier=earlier, agents=list(agents()))
    environments = set(declared) if declared is not None else None
    answer = []
    reaches = readiness_reaches(project)
    with LOCK, transaction():
        for row, verdict, why in verdicts:
            if verdict != "refused" and environments is not None and row["environment"] not in environments:
                verdict, why = "refused", (f"the environment {row['environment']!r} is not one of the project's: "
                                           + ", ".join(sorted(environments)))
            if verdict != "refused":
                verdict, why = readiness_repo_held(row, verdict, why, meta or {})
                stored = readiness_stored_row(row)
                problem = readiness_row_problem(stored)
                if problem:
                    verdict, why = "refused", problem
                else:
                    # a file is no check of the importer's: named on the row or not, it gets no read (steer M-153170)
                    readiness_put(stored, t0, caller, sha, read=False)
            answer.append((row.get("line"), row.get("environment", ""), row.get("job", ""), verdict, why))
        kv_set_rows(f"readiness_file:{project}:{sha}", json.dumps(
            {"project": project, "sha256": sha, "source": source, "task": task, "caller": caller, "at": t0,
             "rows_in": len(rows), "text": text}, sort_keys=True))
        readiness_checks(project, t0, reaches)
    missing = readiness_missing(project)
    state, waiting = readiness_project_state(project, at)
    refused = sum(1 for a in answer if a[3] == "refused")
    return {"project": project, "sha256": sha, "rows_in": len(rows), "taken": len(answer) - refused,
            "refused": refused, "renamed": project_routing.renamed_columns(text), "verdicts": answer,
            "missing": missing, "state": state, "blocked": waiting}


def readiness_import_words(answer):
    """The import's answer as text: a summary line, each renamed column, the verdict of each row, the jobs with no
    row, and the project's state."""
    counts = {}
    for _line, _env, _job, verdict, _why in answer["verdicts"]:
        counts[verdict] = counts.get(verdict, 0) + 1
    lines = [f"{answer['project']}: {answer['rows_in']} rows in, {answer['taken']} taken, {answer['refused']} refused; "
             + ", ".join(f"{v} {n}" for v, n in sorted(counts.items())) + f"; the project is {answer['state']}"]
    lines += [f"column {written!r} read as {column!r}" for written, column in answer["renamed"]]
    for line, env, job, verdict, why in answer["verdicts"]:
        said = f"refused: {why}" if verdict == "refused" else readiness_status_words(verdict, why)
        lines.append(f"line {line}: {env} / {job}{readiness_read_name(job)}: {said}")
    lines += [f"no row for the job {job!r}{readiness_read_name(job)} in {env} (n/a with a reason counts)"
              for env, job in answer["missing"]]
    return "\n".join(lines)


def readiness_recheck(project, t0=None):
    """recheck: the hub's checks of one project again, reads only. Takes LOCK and its own transaction. Returns {repo:
    state}."""
    reaches = readiness_reaches(project)
    with LOCK, transaction():
        return readiness_checks(project, t0 or now(), reaches)


# ---- an agent's own read, made by the hub

READINESS_VULN_JOB = "vulnerabilities"
READINESS_NPM_READ = "npm packages of this lock file"       # what the hub reads for that job, and all that it reads
# jobs whose read the hub makes itself
READINESS_HUB_READS = ("repository record match", "build/CI health", READINESS_VULN_JOB)
# the build workflow that a build/CI health row names, as its team wrote it in the row's evidence or access:
# "workflow:<file>" (ci.yml, or .github/workflows/ci.yml) or "workflow:<id>". A repository's newest run of any kind is
# no build (an audit, a health recovery, a skipped deploy): the hub reads only this workflow's runs
READINESS_WORKFLOW_WORD = re.compile(r"(?<![A-Za-z0-9_-])workflow:([A-Za-z0-9._/-]{1,200})")
# the build workflow of one repository of a scope's row: "workflow:<owner/name>:<file or id>"
READINESS_REPO_WORKFLOW_WORD = re.compile(r"(?<![A-Za-z0-9_-])workflow:([A-Za-z0-9][A-Za-z0-9-]{0,38}/"
                                          r"[A-Za-z0-9._-]{1,100}):([A-Za-z0-9._/-]{1,200})")
READINESS_RECORD_ARGS = ("action", "project", "environment", "job")      # record takes nothing else: no claim


def readiness_github_get(token, path, most=4 * 1024 * 1024, end=None):
    """One GET of GitHub's API with this token: (HTTP status, the answer's JSON, its Link header), (status, None, "")
    for an HTTP error, (None, None, "") when GitHub cannot be reached or its answer is no JSON or ends before its
    Content-Length. ValueError for an answer longer than `most` bytes, and when `end` (a time.monotonic()) passes before
    its last part is here. Outside LOCK. It never sends the token elsewhere."""
    headers = {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "founderizer-hub"}
    req = urllib.request.Request((CFG.get("github_api") or GITHUB_API) + path, headers=headers)
    left = 20 if end is None else min(20, end - time.monotonic())
    raw, late, part = bytearray(), left <= 0, True
    try:
        if not late:
            with GITHUB_OPENER.open(req, timeout=left) as r:
                status, link = r.status, ", ".join(r.headers.get_all("Link") or ())
                while part and not late and len(raw) <= most:
                    part = r.read1(min(1 << 16, most + 1 - len(raw)))
                    raw += part
                    late = end is not None and time.monotonic() > end
                if not part and len(raw) < int(r.headers.get("Content-Length") or 0):
                    raise http.client.IncompleteRead(bytes(raw))        # what came of it can be JSON all the same
        body = None if late or len(raw) > most else json.loads(raw or b"{}")
    except urllib.error.HTTPError as e:
        return (READINESS_RATE_LIMITED if readiness_rate_limited(e) else e.code), None, ""
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        return None, None, ""
    if late:
        raise ValueError("GitHub's answers took longer than Founderizer waits for one read")
    if len(raw) > most:
        raise ValueError(f"an answer of GitHub is longer than the {most >> 20} MB that Founderizer reads")
    return status, body, link


READINESS_RATE_LIMITED = 429        # GitHub's limit, also when it answers 403 for it: no answer about access
READINESS_DENIED = (401, 403, 404)  # a definitive answer that the token reaches no longer what the read asked for


READINESS_LIMIT_BODY_MOST = 16 * 1024     # bytes of a 403's answer that the hub reads for GitHub's limit words


def readiness_rate_limited(error):
    """True for GitHub's answer that a limit holds the call (429, or 403 with its rate-limit or retry header, or a 403
    whose message says a rate limit: GitHub's secondary limit answers so with quota left and often no Retry-After): a
    pause, never a loss of access. The hub reads at most READINESS_LIMIT_BODY_MOST bytes of the answer, and an answer
    that it cannot read or parse is no limit (T-14394 finding 1)."""
    if error.code == 429:
        return True
    if error.code != 403:
        return False
    headers = error.headers or {}
    get = headers.get if hasattr(headers, "get") else (lambda _k: None)
    remaining = get("X-RateLimit-Remaining") or get("x-ratelimit-remaining")
    if str(remaining).strip() == "0" or get("Retry-After") or get("retry-after"):
        return True
    try:
        body = json.loads(error.read(READINESS_LIMIT_BODY_MOST) or b"{}")
    except (OSError, ValueError, AttributeError, TypeError):
        return False
    message = body.get("message") if isinstance(body, dict) else None
    return isinstance(message, str) and "rate limit" in message.lower()


def readiness_build_workflow(row, repo=None, alone=True):
    """The build workflow that a record's row names for one of its repositories (repo; any, when left out) in its
    evidence or its access: "workflow:<owner/name>:<file or id>" for that repository, or, for a row of one repository
    only (alone), "workflow:<file or id>". A file's own name (its folder dropped) or a number, as GitHub's workflow API
    takes it; None when the row names none for it, or names two different ones (the hub never picks one): a row whose
    scope maps several repositories names each one's own."""
    pairs, plain = readiness_workflow_words(row)
    own = {w for r, w in pairs if repo is None or r == repo}
    if alone:
        # both forms name the one repository's workflow: all of them must agree (T-14348 finding 3), and a qualified
        # name never hides a plain one
        own |= plain
    elif plain:
        return None             # a plain name on a row of several repositories names none of them
    return own.pop() if len(own) == 1 else None


def readiness_workflow_words(row):
    """([(owner/name in lower case, workflow)], {workflow}) that a record's row writes in its evidence and access: its
    qualified "workflow:<owner/name>:<file or id>" words and its plain "workflow:<file or id>" ones, each workflow as
    its file's own name (its folder dropped) or a number."""
    text = " ".join(str(row.get(c) or "") for c in (project_routing.EVIDENCE, "effective access"))
    pairs = [(r.lower(), w.rstrip(".,;").rsplit("/", 1)[-1]) for r, w in READINESS_REPO_WORKFLOW_WORD.findall(text)]
    plain = {w.rstrip(".,;").rsplit("/", 1)[-1]
             for w in READINESS_WORKFLOW_WORD.findall(READINESS_REPO_WORKFLOW_WORD.sub(" ", text))}
    return [(r, w) for r, w in pairs if w], plain - {""}


# ---- the read of the npm packages of one lock file (the job "vulnerabilities"), in GitHub's public advisory list
#
# It needs no permission beyond the read of the contents (Dependabot's alerts would need one that no agent's token
# holds). It says what GitHub's list holds of the packages that one lock file pins, and no more: the hub's words name it
# so beside the job (readiness_read_name), each recorded read says so (READINESS_NPM_CLAIM), and an answer with no read
# says that they were not checked (readiness_not_checked). The hub reads one small form and refuses every other by the
# name of what it met: one lock file of npm (version 3) at the repository's root and the one package.json beside it,
# with no workspace, link or folder. A lock file of version 2 pins packages in a second list too ("dependencies", for
# npm 6): one that has it is refused. Other files, tools and scripts can bring in packages that the hub does not see.
# READINESS_FILE_KINDS refuses many of those files too: that is a help, and proves nothing about the files that pass.

READINESS_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
READINESS_NPM_CLAIM = ("Only the packages that this lock file pins were checked, not what other files, tools or "
                       "scripts bring in")
# the paths of the files that may stand beside npm's: sources, styles, pages, pictures, fonts and Markdown, some files
# by their whole names, and GitHub's own YAML files. Every other kind is refused, as many of those list packages of
# another system. A file of these kinds can name packages too (a tool's config.js, a source that Deno runs): it passes
READINESS_FILE_KINDS = re.compile(
    r"(\.github/)?([^./][^/]*/)*("
    r"(?!(package|jspm|deps)\.)[^./][^/]*\.([cm]?[jt]s|[jt]sx|css|s[ac]ss|less|html?|png|jpe?g|gif|webp|avif|ico|svg|"
    r"woff2?|ttf|otf|eot|md)|"
    r"LICEN[CS]E|COPYING|NOTICE|CODEOWNERS|\.gitignore|\.gitattributes|\.gitkeep|\.editorconfig|\.nvmrc|"
    r"tsconfig(\.[a-z0-9-]+)*\.json)|"
    r"\.github/((workflows|ISSUE_TEMPLATE)/[^/]+|actions/([^/]+/)+action|dependabot|release|FUNDING)\.ya?ml", re.I)
READINESS_NPM_NAME = r"(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]{0,213}/)?[A-Za-z0-9~-][A-Za-z0-9._~-]{0,213}"
READINESS_NPM_VERSION = r"[0-9]{1,15}\.[0-9]{1,15}\.[0-9]{1,15}(?:-[0-9A-Za-z.-]+)?"
# a lock file's key of an installed package
READINESS_NPM_KEY = re.compile(rf"(?:node_modules/{READINESS_NPM_NAME}/)*node_modules/({READINESS_NPM_NAME})")
# the ranges of package.json that the hub reads: a version, ^ or ~ before one, or *, and npm's alias of another package
READINESS_NPM_RANGE = re.compile(rf"(?:npm:({READINESS_NPM_NAME})@)?(?:\*|([\^~]?)({READINESS_NPM_VERSION}))")
# what an installed package and a peer may declare: any range or tag of npm's registry, also of an alias. An address, a
# folder and a file (npm takes ".", ".." and "lib.tgz" for these) are none
READINESS_NPM_NEED = re.compile(rf"(?:npm:({READINESS_NPM_NAME})(?:@|\Z))?(?!\.|.*\.(?:tgz|tar.?gz|tar)\Z)[^:/\\]*",
                                re.I | re.S)
READINESS_ADVISORIES = ("reviewed", "malware")      # the kinds of advisories that name packages: the hub asks for both
READINESS_GHSA = re.compile(r"GHSA(-[0-9a-z]{4}){3}")
# one link of a Link header, with its relations, in quotes or not, and no other parameter
READINESS_LINK = re.compile(r'\s*<([^<>\s]*)>\s*;\s*rel\s*=\s*(?:"([^"\\]*)"|([A-Za-z0-9.-]+))\s*(?:,|\Z)', re.I)
READINESS_CURSOR = re.compile(r"[A-Za-z0-9%=_.~-]+")
READINESS_NPM_KINDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
READINESS_READ_SECONDS = 60                 # the whole read: a tool's call waits 120 seconds
READINESS_ANSWER_MOST = 8 * 1024 * 1024     # bytes of a tree, a lock file (in base64) or a page of advisories
# packages, and pages of the answer to one question: more is no read, never a part
READINESS_PACKAGES_MOST = 5000
READINESS_PAGES_MOST = 10
READINESS_BATCH = 100                       # packages of one question, and the characters of their names in its address
READINESS_BATCH_CHARS = 6000
READINESS_IDS_SAID = 50                     # advisories that the evidence names; it always gives their number


def readiness_read_name(job):
    """What the hub's words put after the name of a job: what its read is, where the job's name says more than that."""
    return f", read as {READINESS_NPM_READ}" if job == READINESS_VULN_JOB else ""


def readiness_not_checked(job):
    """What an answer that records no read of this job says before its reason."""
    return f", the {READINESS_NPM_READ} were not checked" if job == READINESS_VULN_JOB else ""


def readiness_path_word(path):
    """A path of a repository in the hub's words: its printable characters, at most 120."""
    return "".join(c for c in str(path) if c.isprintable())[:120]


def readiness_npm_files(tree):
    """(the lock file's name, its blob, the blob of package.json) of a commit's whole tree, as GitHub answers it with
    recursive=1. ValueError when it is not whole, when one file of it is of no kind of READINESS_FILE_KINDS, and when it
    has not exactly one lock file, and package.json beside it, at its root."""
    entries = tree.get("tree") if isinstance(tree, dict) else None
    if not isinstance(entries, list) or tree.get("truncated") is not False:
        raise ValueError("GitHub gave only a part of the list of its files")
    files = {}
    for entry in entries:
        path, kind = (entry.get("path"), entry.get("type")) if isinstance(entry, dict) else (None, None)
        if not isinstance(path, str) or kind not in ("blob", "tree", "commit"):
            raise ValueError("GitHub gave a list of its files that Founderizer cannot read")
        if kind == "tree":
            continue
        said = readiness_path_word(path)
        if kind == "commit" or entry.get("mode") not in ("100644", "100755"):
            raise ValueError(f"{said} is a submodule or a symbolic link, whose files Founderizer does not see")
        if "node_modules" in path.split("/"):
            raise ValueError(f"{said} is a file of an installed package, which no lock file pins")
        if path in (*READINESS_LOCKS, "package.json"):
            files[path] = str(entry.get("sha") or "")
        elif not READINESS_FILE_KINDS.fullmatch(path):
            raise ValueError(f"{said} can declare packages that Founderizer does not read: it reads npm's files in "
                             "the top folder only, and passes only a few kinds of files beside them")
    locks = [name for name in READINESS_LOCKS if name in files]
    if len(locks) != 1 or "package.json" not in files:
        raise ValueError(f"its top folder has {' and '.join(sorted(files)) or 'no file of npm'}, and Founderizer reads "
                         "one npm lock file with its package.json there, so nothing was checked")
    return locks[0], files[locks[0]], files["package.json"]


def readiness_npm_declares(where, entry):
    """What package.json, or the root's entry of its lock file, declares: {kind: {name: range}} of READINESS_NPM_KINDS.
    As npm has it, a name that is optional too is only optional. ValueError for workspaces, for another package manager
    (jspm's keys too), for a dependency at no range of versions of npm's registry that the hub reads, and for an
    override with another package, an address or a folder."""
    if any(map(entry.get, ("workspaces", "jspm", "registry"))) or \
            not str(entry.get("packageManager") or "npm@").startswith("npm@"):
        raise ValueError(f"{where} names workspaces, or another package manager than npm")
    said = {}
    for kind in READINESS_NPM_KINDS:
        said[kind] = {} if entry.get(kind) is None else entry[kind]
        if not isinstance(said[kind], dict):
            raise ValueError(f"{where} has {kind} that Founderizer cannot read")
        for name, wanted in said[kind].items():
            # a peer can be at any range, which is not compared
            if not isinstance(wanted, str) or not re.fullmatch(READINESS_NPM_NAME, name) or not (
                    READINESS_NPM_NEED if kind == "peerDependencies" else READINESS_NPM_RANGE).fullmatch(wanted):
                raise ValueError(f"{where} declares {readiness_path_word(name)} as {readiness_path_word(wanted)}: "
                                 "Founderizer reads only 1.2.3, ^1.2.3, ~1.2.3 and * of npm's registry")
    overrides = [entry.get("overrides") or {}]
    while overrides:
        wanted = overrides.pop()
        if isinstance(wanted, dict):
            overrides.extend(wanted.values())
            continue
        wanted = str(wanted)
        # "$name" is what package.json declares for that name
        meant = [said[k][wanted[1:]] for k in said if wanted[:1] == "$" and wanted[1:] in said[k]] or [wanted]
        forms = [READINESS_NPM_NEED.fullmatch(m) for m in meant]
        if not all(f and not f[1] for f in forms):
            raise ValueError(f"{where} overrides a package with {readiness_path_word(wanted)}, and Founderizer reads "
                             "only versions of the same package there")
    said["dependencies"] = {n: w for n, w in said["dependencies"].items() if n not in said["optionalDependencies"]}
    return said


def readiness_npm_same(name, wanted, found):
    """True when `wanted`, which a peer or an installed package's dependency `name` declares, is of npm's registry
    (READINESS_NPM_NEED), and the entry `found` of a lock file, where there is one, is of the package that it means."""
    form = isinstance(wanted, str) and READINESS_NPM_NEED.fullmatch(wanted)
    return bool(form) and (found is None or found.get("name", name) == (form[1] or name))


def readiness_npm_fits(name, wanted, found):
    """True when the entry `found` of a lock file is a version that npm takes for the dependency `name` at the range
    `wanted` (READINESS_NPM_RANGE). A pre-release fits only as the very version that the range names."""
    (alias, sign, least), version = READINESS_NPM_RANGE.fullmatch(wanted).groups(), str(found.get("version"))
    if found.get("name", name) != (alias or name):
        return False
    if version == least:
        return True
    if "-" in version or not re.fullmatch(READINESS_NPM_VERSION, version) or least and not sign:
        return False
    if least is None:
        return True
    low, have = ([int(n) for n in v.split("-")[0].split(".")] for v in (least, version))
    same = 2 if sign == "~" else next((i for i, n in enumerate(low, 1) if n), 3)      # ^ holds the first number not 0
    return have >= low and have[:same] == low[:same]


def readiness_npm_lock(where, lock, package):
    """{(name, version)} of each package that an npm lock file pins, with the package.json beside it (the JSON of both).
    ValueError for a form other than lockfileVersion 3 or with a second list ("dependencies"), for an entry that is no
    installed package (a workspace, a link, a folder) or no exact version of npm's registry, and when the lock is not
    whole: it declares other dependencies than package.json, pins one at a version outside its range, or has, for a
    dependency of an installed package, no entry by npm's lookup or that of another package. Only an optional or peer
    one may have none."""
    packages = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(packages, dict) or lock.get("lockfileVersion") != 3 or "dependencies" in lock or \
            "" not in packages or not all(isinstance(e, dict) for e in packages.values()):
        raise ValueError(f"{where} is no npm lock file of version 3 with one list of packages")
    if not isinstance(package, dict):
        raise ValueError("package.json is no JSON object")
    declares, pinned = readiness_npm_declares("package.json", package), set()
    if readiness_npm_declares(where, packages[""]) != declares:
        raise ValueError(f"{where} is out of step with package.json")
    for kind in READINESS_NPM_KINDS:
        for name, wanted in declares[kind].items():
            found, peer = packages.get(f"node_modules/{name}"), kind == "peerDependencies"
            if found is None and (peer or kind == "optionalDependencies"):
                continue
            if found is None or not (readiness_npm_same if peer else readiness_npm_fits)(name, wanted, found):
                raise ValueError(f"{where} does not pin {name} {wanted}, which package.json declares")
    for key, entry in packages.items():
        if not key:
            continue
        said, installed, version = readiness_path_word(key), READINESS_NPM_KEY.fullmatch(key), entry.get("version")
        if not installed or entry.get("link"):
            raise ValueError(f"{where} holds {said}, a workspace, a link or a folder, which Founderizer does not read")
        name = entry.get("name", installed[1])
        if not isinstance(name, str) or not re.fullmatch(READINESS_NPM_NAME, name) or \
                not isinstance(version, str) or not re.fullmatch(READINESS_NPM_VERSION, version):
            raise ValueError(f"{where} pins no exact version of {said}")
        # npm leaves out the address of some packages of its registry, and never that of another source
        if entry.get("resolved") not in (
                None, f"https://registry.npmjs.org/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"):
            raise ValueError(f"{where} takes {said} from another place than {name}@{version} of npm's registry")
        kinds = [entry.get(k) or {} for k in ("dependencies", "optionalDependencies", "peerDependencies")]
        if not all(isinstance(k, dict) for k in kinds) or entry.get("hasShrinkwrap"):
            raise ValueError(f"{where} holds {said} with dependencies that Founderizer cannot read")
        for need, wanted in (pair for kind in kinds for pair in kind.items()):
            inside = key
            while inside and f"{inside}/node_modules/{need}" not in packages:
                inside = inside.rpartition("node_modules/")[0].rstrip("/")
            found = packages.get(f"{inside}/node_modules/{need}".lstrip("/"))
            # its package is compared, and its range is not: overrides can pin another version here
            if not re.fullmatch(READINESS_NPM_NAME, need) or not readiness_npm_same(need, wanted, found) or \
                    found is None and need in kinds[0] and need not in kinds[1]:
                raise ValueError(f"{where} does not pin {readiness_path_word(need)} {readiness_path_word(wanted)}, "
                                 f"which {said} declares")
        pinned.add((name, version))
    return pinned


def readiness_batches(packages):
    """The packages, sorted, as the "name@version,..." of each question to the advisory list, encoded for its address."""
    batch, size = [], 0
    for name, version in sorted(packages):
        word = urllib.parse.quote(f"{name}@{version}", safe="")
        if len(word) > READINESS_BATCH_CHARS:
            raise ValueError(f"the version of {readiness_path_word(name)} is too long to ask about")
        if batch and (len(batch) >= READINESS_BATCH or size + len(word) > READINESS_BATCH_CHARS):
            yield "%2C".join(batch)
            batch, size = [], 0
        batch.append(word)
        size += len(word) + 3
    if batch:
        yield "%2C".join(batch)


def readiness_next_page(link):
    """The cursor ("after", as its address gives it) of the next page that a Link header names, None when it names none.
    ValueError for a header that is not read to its end: a page that is not seen is never taken for no page."""
    at, following = 0, []
    while at < len(link):
        one = READINESS_LINK.match(link, at)
        relations = (one.group(2) or one.group(3) or "").lower().split() if one else []
        if not relations:
            raise ValueError("GitHub's advisory list named its pages in a form that Founderizer cannot read")
        at = one.end()
        if "next" in relations:
            query = one.group(1).partition("#")[0].partition("?")[2]
            following.append([p[len("after="):] for p in query.split("&") if p.startswith("after=")])
    if not following:
        return None
    if len(following) != 1 or len(following[0]) != 1 or not READINESS_CURSOR.fullmatch(following[0][0]):
        raise ValueError("GitHub's advisory list named a next page that Founderizer cannot ask for")
    return following[0][0]


def readiness_advisories(get, packages):
    """{kind: ids, sorted} of GitHub's advisories that stand (not withdrawn) for these npm packages, of each kind of
    READINESS_ADVISORIES: each batch and each page of its answer, else ValueError. get: a path -> (status, JSON, Link
    header)."""
    found = {kind: set() for kind in READINESS_ADVISORIES}
    for kind, affects in ((k, b) for b in readiness_batches(packages) for k in READINESS_ADVISORIES):
        path, after, asked = f"/advisories?ecosystem=npm&type={kind}&per_page=100&affects={affects}", "", set()
        for _page in range(READINESS_PAGES_MOST):
            status, listed, link = get(path + (f"&after={after}" if after else ""))
            if status != 200 or not isinstance(listed, list):
                raise ValueError(f"GitHub answered {status or 'nothing'} to a question to its advisory list")
            for one in listed:
                ghsa = one.get("ghsa_id") if isinstance(one, dict) and one.get("type") == kind else None
                if not isinstance(ghsa, str) or not READINESS_GHSA.fullmatch(ghsa):
                    raise ValueError(f"GitHub's advisory list gave an entry with no id or that is not {kind}")
                if not one.get("withdrawn_at"):
                    found[kind].add(ghsa)
            after = readiness_next_page(link)
            if after is None:
                break
            if after in asked:
                raise ValueError("GitHub's advisory list named a page twice")
            asked.add(after)
        else:
            raise ValueError(f"GitHub's advisory list has more than {READINESS_PAGES_MOST} pages for one question")
    return {kind: sorted(ids) for kind, ids in found.items()}


def readiness_npm_read(get, name, sha):
    """GitHub's advisories of the npm packages that the lock file of the repository (`name`, quoted) pins at this
    commit: (the lock file's name, words). The words are "212 packages, 2 reviewed advisories (GHSA-..., GHSA-...), 0
    malware advisories" and READINESS_NPM_CLAIM. An advisory is a result, never a failed read: the work on it is what
    the row routes. ValueError with why it is no read: the form is another, or a part of the packages or the answers
    was not seen."""
    status, tree, _link = get(f"/repos/{name}/git/trees/{sha}?recursive=1")
    if status != 200:
        raise ValueError(f"GitHub answered {status or 'nothing'} to the read of its files")
    lock, *blobs = readiness_npm_files(tree)
    said = []
    for path, blob in zip((lock, "package.json"), blobs):
        status, body, _link = get(f"/repos/{name}/git/blobs/{urllib.parse.quote(blob, safe='')}")
        if status != 200 or not isinstance(body, dict) or body.get("encoding") != "base64":
            raise ValueError(f"GitHub answered {status or 'nothing'} with no text to the read of {path}")
        try:
            said.append(json.loads(base64.b64decode(body.get("content")).decode()))
        except (ValueError, TypeError, RecursionError):
            raise ValueError(f"{path} is no JSON") from None
    packages = readiness_npm_lock(lock, *said)
    if not packages:
        raise ValueError(f"{lock} pins no package, so nothing was checked")
    if len(packages) > READINESS_PACKAGES_MOST:
        raise ValueError(f"it pins {len(packages)} packages, more than the {READINESS_PACKAGES_MOST} that Founderizer "
                         "reads")
    words = [f"{len(packages)} package{'' if len(packages) == 1 else 's'}"]
    for kind, ids in readiness_advisories(get, packages).items():
        more = f" and {len(ids) - READINESS_IDS_SAID} more" if len(ids) > READINESS_IDS_SAID else ""
        words.append(f"{len(ids)} {kind} advisor{'y' if len(ids) == 1 else 'ies'}"
                     + (f" ({', '.join(ids[:READINESS_IDS_SAID])}{more})" if ids else ""))
    return lock, f"{', '.join(words)}. {READINESS_NPM_CLAIM}"


def readiness_hub_read(agent, repo, job, workflow=None, seen=None):
    """The read of `job` on `repo` that the hub makes now with a read token of the agent's own grant (ci_token: the
    door's route on a hub with a door). "repository record match" is the access read: GitHub's answer 200 for the
    repository, by its name, and never build health. "build/CI health" reads the row's own build workflow (`workflow`,
    readiness_build_workflow): the default branch's head now, then that workflow's newest run on the default branch of
    any status, which counts only when it is completed with the conclusion success at that head (a run of another
    workflow, a run at an older commit, a running, queued, skipped or cancelled one is no read). "vulnerabilities" reads
    the npm packages that the lock file of the default branch's head pins now and GitHub's advisories of them, and no
    more (readiness_npm_read). Returns the read's evidence in words, with the commit and, for a build, the workflow's id
    and the run's id; ValueError with why it is no read. `seen`, a dict, gets what the read saw, for
    readiness_target_observe, a failed read's too: "at" (the hub's clock before the first call), "transport" (True when
    a call met no answer or a 5xx), "head" (branch, sha), "flow" (workflow, id), "build" (the workflow's newest run on
    the branch; run None when GitHub answered 200 and listed none) and, for a read that counts, "target" ({"workflow",
    "workflow_id", "sha", "run"}). Its "end" (a time.monotonic()), when the caller gives one, is the time at which the
    read of "vulnerabilities" stops as no read. Outside LOCK."""
    seen = {} if seen is None else seen
    seen.update(at=readiness_clock(), transport=False)
    end = seen.setdefault("end", time.monotonic() + READINESS_READ_SECONDS) if job == READINESS_VULN_JOB else None

    def answer(path):
        status, body, link = readiness_github_get(token, path, READINESS_ANSWER_MOST, end)
        if status is None or status >= 500:
            seen["transport"] = True
        elif status in READINESS_DENIED and "denied" not in seen and \
                (job != READINESS_VULN_JOB or path == f"/repos/{name}"):
            # GitHub's definitive answer: the agent's grant reaches the repository (its first call) or the row's
            # workflow (a later one) no longer. A limit (READINESS_RATE_LIMITED), a 5xx or no answer is none, and
            # neither is an error of a file or of the public advisory list
            seen["denied"] = ("repository" if path == f"/repos/{name}" else "workflow", status)
        return status, body, link

    def get(path):
        status, body, _link = answer(path)
        return status, (body if isinstance(body, dict) else None)

    try:
        token = ci_token(agent, repo)
    except GitHubError as e:
        raise ValueError(f"no read token of {agent}'s grant to {repo}: {e}") from None
    name = urllib.parse.quote(repo)
    status, info = get(f"/repos/{name}")
    if status != 200 or info is None:
        raise ValueError(f"GitHub answered {status or 'nothing'} to the read of {repo}")
    if str(info.get("full_name") or "").lower() != repo.lower():
        raise ValueError(f"GitHub answered for {repo} with another name")
    if job == READINESS_REPO_JOB:
        return f"hub read with {agent}'s grant: GitHub answered 200 for {repo}"
    if job == READINESS_BUILD_JOB and (not isinstance(workflow, str) or not workflow):
        raise ValueError(f"name the build workflow of {repo} on the row (workflow:<file or id>): the newest run of "
                         "any workflow is no build")
    branch = info.get("default_branch")
    if not isinstance(branch, str) or not branch:
        raise ValueError(f"GitHub gave no default branch of {repo}")
    status, head = get(f"/repos/{name}/branches/{urllib.parse.quote(branch, safe='')}")
    sha = ((head or {}).get("commit") or {}).get("sha") if isinstance((head or {}).get("commit"), dict) else None
    if status != 200 or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"GitHub answered {status or 'nothing'} with no head commit to the read of {repo}'s {branch}")
    seen["head"] = (branch, sha)
    if job == READINESS_VULN_JOB:
        try:
            lock, found = readiness_npm_read(answer, name, sha)
        except ValueError as e:
            raise ValueError(f"{repo} on {branch} at {sha}: {e}") from None
        return (f"hub read with {agent}'s grant of the {READINESS_NPM_READ}: {lock} of {repo} on {branch} at {sha}: "
                f"{found}")
    flow = urllib.parse.quote(workflow, safe="")
    status, info = get(f"/repos/{name}/actions/workflows/{flow}")
    wid = (info or {}).get("id")
    if status != 200 or isinstance(wid, bool) or not isinstance(wid, int):
        raise ValueError(f"GitHub answered {status or 'nothing'} to the read of the workflow {workflow[:80]} of {repo}: "
                         "no such build workflow")
    seen["flow"] = (workflow, wid)
    status, runs = get(f"/repos/{name}/actions/workflows/{wid}/runs?branch="
                                               f"{urllib.parse.quote(branch, safe='')}&exclude_pull_requests=true"
                                               "&per_page=1")
    if status != 200 or runs is None:
        raise ValueError(f"GitHub answered {status or 'nothing'} to the read of {repo}'s workflow {wid} runs")
    listed = runs.get("workflow_runs") if isinstance(runs, dict) else None
    newest = (listed or [None])[0] if isinstance(listed, list) else None
    if isinstance(listed, list) and (not listed or isinstance(newest, dict) and (
            newest.get("head_branch") != branch or newest.get("workflow_id") != wid)):
        # GitHub answered 200 and listed no run of this workflow on the branch: a reading of its own, which ends the
        # earlier success (readiness_target_observe), and never a gap that keeps it (gap 2 of T-14283)
        seen["build"] = {"workflow_id": wid, "run": None, "status": "none", "conclusion": "none", "sha": ""}
    if not isinstance(newest, dict) or newest.get("head_branch") != branch or newest.get("workflow_id") != wid:
        raise ValueError(f"the workflow {wid} of {repo} has no run on {branch}")
    run = newest.get("id")
    if isinstance(run, bool) or not isinstance(run, int):
        raise ValueError(f"the newest run of the workflow {wid} of {repo} on {branch} has no id")
    built = newest.get("head_sha")
    seen["build"] = {"workflow_id": wid, "run": run, "status": str(newest.get("status"))[:40],
                     "conclusion": str(newest.get("conclusion"))[:40],
                     "sha": built if isinstance(built, str) and re.fullmatch(r"[0-9a-f]{40}", built) else ""}
    if newest.get("status") != "completed":
        raise ValueError(f"the newest run of the workflow {wid} of {repo} on {branch}, run {run}, is "
                         f"{str(newest.get('status'))[:40]}, not completed")
    if newest.get("conclusion") != "success":
        raise ValueError(f"the newest run of the workflow {wid} of {repo} on {branch}, run {run}, ended "
                         f"{str(newest.get('conclusion'))[:40]}, not success")
    if newest.get("head_sha") != sha:
        raise ValueError(f"the newest run of the workflow {wid} of {repo}, run {run}, built "
                         f"{str(newest.get('head_sha'))[:40]}, not {branch}'s head {sha}")
    seen["target"] = {"workflow": workflow, "workflow_id": wid, "sha": sha, "run": run}
    return f"hub read with {agent}'s grant: {repo} workflow {wid} run {run} on {branch} at {sha}: success"


def readiness_record_read(agent, project, environment, job, t0=None):
    """The tool's action "record": the agent's own read of one row, made now by the hub (readiness_hub_read) and kept
    in readiness_agent_reads with the hub's clock and the read's evidence. Refused (ValueError, with why) when the
    project has no record, the row is not there, the agent is not the row's responsible or backup agent, or is none of
    the project's agents and team.json does not give it the row's access (readiness_holds), the job has no read that
    the hub makes (READINESS_HUB_READS), the row is not a full pass, team.json gives the agent no read of the
    repositories that its access names, or the read fails. A refused or
    failed read writes no read and leaves an earlier read as it was; what GitHub answered to a build read, a failed
    one's too, is the hub's newest reading of the build target (readiness_target_observe), which can hold the earlier
    reads (readiness_target_problem). A build read keeps its target. A row whose scope maps several repositories
    (readiness_row_repos) is read on each of them, each with its own build workflow, and each read is kept on its own:
    when some fail, the others are kept and ReadinessPartRead names each one that has no read. Returns the evidence."""
    meta = readiness_meta(project)
    if meta is None:
        raise ValueError(f"{project} has no readiness record")
    row = next((r for r in readiness_rows(project) if (r["environment"], r["job"]) == (environment, job)), None)
    if row is None:
        raise ValueError(f"{project} has no row for {job} in {environment}")
    stored = readiness_stored_row(row)
    if agent not in readiness_team(meta.get("agents")) and not (
            agent in readiness_row_agents(stored) and
            readiness_holds(agent, row.get("effective access", ""), job, project=project,
                            environment=environment) is True):
        # a lead's word on the row and team.json's grant together let an agent outside the project read; neither does
        raise ValueError(f"{agent} is not one of the agents of {project}, and the row does not name it with an access "
                         "that it holds")
    if agent not in readiness_row_agents(stored):
        raise ValueError(f"{agent} is neither the responsible nor the backup agent of this row")
    if job not in READINESS_HUB_READS:
        raise ValueError(f"Founderizer makes no read of {job!r} of its own, so no agent's read of it is recorded yet")
    status, why = next((s, w) for r, s, w in readiness_status(project) if r == row)
    if status != "ready":
        raise ValueError(f"the row is not a full pass: {readiness_status_words(status, why)}")
    access = row.get("effective access", "")
    # the read is of the row's own repositories: its environment when that is one of the project's, or each one that
    # the record maps to its scope, which its access names (a row of repository B never passes on a read of repository
    # A that the same access text names), each read on its own; the environment itself stays the row's own
    repos, problem = readiness_row_repos(row, meta)
    if problem:
        raise ValueError(problem)
    named = {w.lower().rstrip(".") for w in READINESS_REPO_WORD.findall(access)}
    lacking = [r for r in repos if r not in named]
    if lacking:
        raise ValueError(f"the row's access does not name {', '.join(lacking)}, which the row checks on GitHub")
    workflows = {}
    if job == READINESS_BUILD_JOB:
        workflows = {r: readiness_build_workflow(row, r, alone=len(repos) == 1) for r in repos}
        if len(repos) == 1 and workflows[repos[0]] is None:
            raise ValueError("name the build workflow on the row (workflow:<file or id> in its evidence or access, one "
                             "only): the newest run of any workflow is no build")
        unnamed = [r for r in repos if workflows[r] is None]
        if unnamed:
            plain = " (a plain workflow:<file> names none of them)" if readiness_workflow_words(row)[1] else ""
            raise ValueError(f"name the build workflow of {', '.join(unnamed)} on the row (workflow:<owner/name>:<file "
                             f"or id>, one for each that the scope maps){plain}: the newest run of any workflow is no "
                             "build")
    if readiness_holds(agent, access, job, project=project, environment=environment) is not True:
        raise ValueError(f"the team record gives {agent} no read of {', '.join(repos)} that Founderizer can verify for "
                         f"{job}")
    done, failed, end = [], [], time.monotonic() + READINESS_READ_SECONDS
    since = readiness_denials(project)["seq"]       # a denial after it ends each pending read that it names
    for repo in repos:
        seen, reading = {"end": end}, None
        try:
            evidence = readiness_hub_read(agent, repo, job, workflows.get(repo), seen)
            # this repository's own time, when its read succeeded: a later repository's read never makes it younger
            # (T-14348 finding 2)
            done.append((repo, evidence, readiness_clock()))
        except ValueError as e:
            if len(repos) == 1:
                raise
            failed.append(f"{repo}{readiness_not_checked(job)}: {e}")
        finally:
            if job == READINESS_BUILD_JOB and seen.get("head"):
                with LOCK, transaction():       # what GitHub answered holds a moved target, a failed read's too
                    reading = readiness_target_observe(repo, seen)
            if seen.get("denied"):
                with LOCK, transaction():       # the route is lost: its earlier reads count no more
                    readiness_read_lost(project, environment, job, agent, repo, *seen["denied"], t0 or now(),
                                        workflows.get(repo), (seen.get("flow") or (None, None))[1])
        if done and done[-1][0] == repo:
            done[-1] += (dict(seen["target"], reading=reading) if seen.get("target") else None,)
    if not done:
        raise ValueError("; ".join(failed))
    with LOCK, transaction():
        now_row = next((r for r in readiness_stored(project) if (r["environment"], r["job"]) == (environment, job)),
                       None)
        if now_row is None or {c: now_row[c] for c in READINESS_COLUMNS} != stored or \
                readiness_row_repos(row, readiness_meta(project)) != (repos, None):
            # a remap of the row's scope during the read is a change of the row too: a read of A is no read of B
            raise ValueError("the row changed during the read: record it again")
        if readiness_holds(agent, access, job, project=project, environment=environment) is not True:
            raise ValueError(f"the team record took the access of {agent} away during the read")
        # GitHub's denial to another read of the agent's, while this one waited, ends what it names: an earlier
        # success is never written after a later denial (T-14394 finding 3)
        late = [d for d in done if readiness_denied_since(project, since, agent, d[0], job, d[3])]
        done = [d for d in done if d not in late]
        failed += [f"{d[0]}{readiness_not_checked(job)}: GitHub denied another read of yours of it while this one ran"
                   for d in late]
        for repo, evidence, at, target in done:
            readiness_read_put(project, environment, job, agent, at, t0 or now(), evidence, target, repo)
    if not done:
        raise ValueError("; ".join(failed))
    evidence = "; ".join(e for _r, e, _at, _t in done)
    if failed:
        raise ReadinessPartRead(f"{evidence}; and no read of {'; '.join(failed)}")
    return evidence


class ReadinessPartRead(ValueError):
    """The read of some of a scope's repositories is recorded, and of the others not: its words say each."""


def readiness_ahead(project):
    """Before a call of the tool, outside LOCK: the App's reading of the project's repositories, waiting a few seconds
    for a new one (github_repos_ahead), so that a hub that just started, or whose reading is old, answers from what its
    App holds now (readiness_actions, readiness_reach). And a grant in force whose record failed or was cut by a stop
    is recorded now (the checks), so that the read that this call makes can count."""
    meta = readiness_meta(project) or {}
    github_repos_ahead(meta.get("repos") or [])
    if readiness_grants_unseen(meta):
        try:
            readiness_recheck(project)
        except Exception:
            print_fault()


def t_readiness(agent, a):
    """readiness: read a project's record as CSV (or the list of projects), take one team's readiness CSV for a
    project, map a service scope of a project to its repositories (readiness_map_scope), or run the hub's checks of a
    project again: the manager and the leads only. record: the row's own
    responsible or backup agent has the hub read the row's job with its grant now (readiness_record_read)."""
    a = {k: v for k, v in a.items() if k != "task_id"}      # the session's own field, which call_tool sets
    action = str(a.get("action") or "").strip()
    project = str(a.get("project") or "").strip()
    if action == "record":
        claimed = sorted(k for k in a if k not in READINESS_RECORD_ARGS)
        if claimed:
            raise ToolError(f"record takes no {', '.join(claimed)}: a claim is no read. The hub makes the read itself "
                            "with your grant and stamps its own time; name only project, environment and job.")
        environment, job = (str(a.get(k) or "").strip() for k in ("environment", "job"))
        if not (project and environment and job):
            raise ToolError("Name the project, the environment and the job of the row that you check.")
        readiness_ahead(project)
        try:
            evidence = readiness_record_read(agent, project, environment, job)
        except ReadinessPartRead as e:
            raise ToolError(f"Only part of your read is recorded: {e}.\n" + readiness_words(project)) from None
        except ValueError as e:
            raise ToolError(f"No read was recorded{readiness_not_checked(job)}: {e}.") from None
        return f"Your read is recorded: {readiness_stamp(readiness_clock())} {evidence}.\n" + readiness_words(project)
    if role_of(agent) not in ("manager", "lead"):
        raise ToolError("Only the manager and the leads keep readiness records.")
    readiness_ahead(project)
    if action == "read":
        if not project:
            return "\n".join(readiness_words(n) for n in readiness_projects()) or "No project has a readiness record yet."
        if readiness_project_state(project)[0] is None:
            raise ToolError(f"{project} has no readiness record.")
        return readiness_words(project) + "\n\n" + readiness_csv(project)
    if action == "write_rows":
        if not project:
            raise ToolError("Name the project of the file: write_rows takes one project's rows.")
        try:
            answer = readiness_import(a.get("csv"), project, caller=agent, source="readiness write_rows")
        except ValueError as e:
            raise ToolError(f"No row was written: {e}.") from None
        return readiness_import_words(answer)
    if action == "map":
        if not project:
            raise ToolError("Name the project whose scope you map.")
        try:
            answer = readiness_map_scope(project, a.get("scope"), a.get("repositories"))
        except ValueError as e:
            raise ToolError(f"Nothing was mapped: {e}.") from None
        return (f"The scope {answer['scope']} of {project} maps {', '.join(answer['repos'])}; {answer['added']} rows "
                "added.\n" + readiness_words(project))
    if action == "recheck":
        if not project:
            raise ToolError("Name the project to check again.")
        if readiness_project_state(project)[0] is None:
            raise ToolError(f"{project} has no readiness record.")
        if not readiness_recheck(project):
            return f"{project} has no repository that the hub checks.\n" + readiness_words(project)
        return "Checked again.\n" + readiness_words(project)
    raise ToolError("action must be read, write_rows, map, recheck or record.")
