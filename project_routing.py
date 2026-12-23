#!/usr/bin/env python3
"""Routing of project work with a tested fallback (goal G-19, plan A-603 section 6, "How the manager should work" 1-3).
Standard library only, pure and deterministic: no hub state, no network, no clock of its own.

The readiness record is the one that the teams already write for every project and that
onboarding opens for a new one: one CSV row per project, environment and job, with the nine columns of `COLUMNS`.
`load_rows` reads it and refuses a record that lacks a column, so there is one format and not two.

Before a task is given for a project, `Router.route` checks each candidate in turn:

1. the row: its state is ready, it has evidence with a time, and no service, holder or grant change of `changes`
   came after that time (`row_status`). A stale or blocked row passes nobody: the request is held for the manager
   with the reason, until a fresh read is recorded.
2. the agent's role and scope: it is active, the request's business is one of its businesses, and the job is one of
   its jobs (an empty list of jobs authorizes none).
3. its effective access: a recorded real read of that project, environment and job by that agent (`reads`), newer
   than every change that touches it and not expired. A listed tool or a grant alone is no read, and a read for
   another job is no read for this one.
4. its availability: not busy.

The candidates are the row's responsible agent, then its backup agent, then the lead of the responsible agent (its
team). The first that passes all four gets the task; each one passed over is named with its reason. When none passes,
the request is held for the manager with every reason. A technical fault (`kind="fault"`) goes to the maintainer of
its component instead, or to the manager when none is named. Every attempt for one request is kept in one case
(`Router.cases`), so a fallback never opens a second case or job.

What stays the manager's own judgement: a held request (no eligible candidate, or a row that is not ready), the
choice between two equally eligible agents beyond this order, and whether a fault is really a fault of the code or
service and not of the request.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

COLUMNS = ("project", "environment", "job", "responsible agent", "backup agent", "effective access",
           "evidence (last successful check and its time)", "state", "owner-only item")
EVIDENCE = "evidence (last successful check and its time)"
# The only other header spellings taken, exactly (lower case, spaces made single): the ones that the teams' records use
# for the same column (one team's adds a parenthesis, another's writes the short name). Any other header is refused.
ALIASES = {"effective access (hub and door records)": "effective access",
           "evidence": EVIDENCE,
           "evidence (last successful check and its time, utc)": EVIDENCE}
CHANGE_KINDS = ("service", "holder", "grant")
EVIDENCE_MAX_AGE = timedelta(days=30)   # evidence older than this is expired: a fresh read first
CLOCK_SKEW = timedelta(minutes=5)       # evidence later than now by more than this is from the future: refused
_TIME = re.compile(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)")
_NAME = re.compile(r"[a-z][a-z0-9-]*")


def _column(header):
    text = " ".join(header.strip().lower().split())
    return text if text in COLUMNS else ALIASES.get(text)


def _meant(header):
    """The column that a header names, also one spelled with a note in brackets that ALIASES does not take."""
    text = " ".join(header.strip().lower().split())
    return _column(header) or next((c for c in COLUMNS if text.startswith(c.split(" (")[0])), None)


def renamed_columns(text):
    """[(header as written, its column)] of each header of the record that is an alias (ALIASES), not the column's own
    name."""
    try:
        header = next(csv.reader(io.StringIO(text.lstrip("\ufeff"), newline="")))
    except StopIteration:
        return []
    return [(one, _column(one)) for one in header if _column(one) and " ".join(one.strip().lower().split()) not in
            COLUMNS]


def extra_columns_words(count, extra, twice=()):
    """Why a file of the record's nine columns and more is refused whole: each extra header as written, that nothing
    was taken or dropped, and the repair, which is the file's team's (the hub never picks one state among several)."""
    also = f" (two headers for the column(s): {', '.join(twice)})" if twice else ""
    return (f"the readiness record has {count} columns, {len(extra)} more than the record's {len(COLUMNS)}: "
            + ", ".join(repr(one) for one in extra) + also + ". Nothing was taken and nothing was dropped: the hub "
            "never cuts a file to the record's columns and never reads a later column, a later state among them. To "
            f"import it, convert the file to the record's {len(COLUMNS)} columns, with one current state for each row "
            "by your own rule, and import it again")


def load_rows(text, *, with_lines=False):
    """The rows of a readiness CSV as dicts keyed by `COLUMNS` (with_lines: and the number of its line in the file,
    under "line"). Fail closed with a ValueError that names it: a missing or unknown column, two headers that mean the
    same column, or a row with more or fewer cells than the header. A file with each of the record's columns and more
    is refused whole, with each extra column named (extra_columns_words): never cut to the record's columns. No value
    is ever dropped or taken over another one silently (a line with no cell at all is no row)."""
    reader = csv.reader(io.StringIO(text.lstrip("\ufeff"), newline=""))
    try:
        header = next(reader)
    except StopIteration:
        raise ValueError("the readiness record is empty") from None
    except csv.Error as e:
        raise ValueError(f"the readiness record cannot be read: {e}") from None
    names = [_column(one) for one in header]
    meant = [_meant(one) for one in header]
    twice = sorted({n for n in meant if n and meant.count(n) > 1})
    extra = [one for one, name in zip(header, names) if not name]
    if extra and sorted(n for n in names if n) == sorted(COLUMNS):
        raise ValueError(extra_columns_words(len(header), extra, twice))
    if twice:
        raise ValueError(f"the readiness record has two headers for the column(s): {', '.join(twice)}")
    unknown = [one for one, name in zip(header, names) if not name]
    if unknown:
        raise ValueError(f"the readiness record has a column that is not one of the record's: {unknown[0]!r}")
    missing = [one for one in COLUMNS if one not in names]
    if missing:
        raise ValueError(f"the readiness record lacks the column(s): {', '.join(missing)}")
    rows = []
    try:
        for values in reader:
            if not any(v.strip() for v in values):
                continue
            if len(values) != len(header):
                raise ValueError(f"row {reader.line_num} of the readiness record has {len(values)} cells for "
                                 f"{len(header)} headers")
            row = {one: "" for one in COLUMNS}
            for name, value in zip(names, values):
                row[name] = value.strip()
            if with_lines:
                row["line"] = reader.line_num
            rows.append(row)
    except csv.Error as e:
        raise ValueError(f"the readiness record cannot be read after line {reader.line_num}: {e}") from None
    return rows


def agent_of(cell):
    """The agent named first in a cell ("theo (infra only)" -> "theo"); None for "", "none" or "none named"."""
    match = _NAME.match((cell or "").strip().lower())
    if not match or match.group(0) in ("none", "n", "na"):
        return None
    return match.group(0)


def evidence_times(cell):
    """Every time in an evidence cell, as written: a time that is no real date or clock (2030-13-45) is None."""
    found = []
    for day, clock in _TIME.findall(cell or ""):
        clock = clock if clock.count(":") == 2 else clock + ":00"
        try:
            found.append(datetime.fromisoformat(f"{day}T{clock}").replace(tzinfo=timezone.utc))
        except ValueError:
            found.append(None)
    return found


def evidence_time(cell):
    """The UTC time that an evidence cell proves, or None. With several dated checks the cell is only as fresh as its
    oldest part, never its first or last date taken alone; a part whose time is no real date or clock (2030-13-45)
    makes the whole cell no read."""
    found = evidence_times(cell)
    return None if not found or None in found else min(found)


def _now(now):
    return _when(now) if now is not None else datetime.now(timezone.utc)


def evidence_problem(seen, now):
    """"" for evidence time `seen` that is usable at `now`; else why not: missing, from the future, or expired."""
    if seen is None:
        return "the row has no evidence with a valid time"
    if seen > now + CLOCK_SKEW:
        return f"its evidence time {seen:%Y-%m-%d %H:%M} UTC is in the future"
    if now - seen > EVIDENCE_MAX_AGE:
        return f"its evidence of {seen:%Y-%m-%d %H:%M} UTC is older than {EVIDENCE_MAX_AGE.days} days"
    return ""


# ---- the strict rules of a readiness row (row_status(..., strict=True), check_rows): the hub's import and onboarding
# use them, and so does dispatch when it passes strict=True. The definitions are the ones given to the teams (Theo's
# check_readiness_csv.py applies the same).

# The jobs that each project has at least once, in any environment ("n/a: <reason>" counts).
DEFAULT_JOBS = ("repository record match", "deploy/release", "build/CI health", "monitoring/incidents",
                "vulnerabilities", "backup", "support inbox", "billing status", "outbound mail", "DNS/domain")
STATE_FORM = re.compile(r"ready|blocked: \S.*|n/a: \S.*", re.S)
# Stale: evidence whose oldest part is older than its job's limit (a part in the future is row_status's "future").
STALE_AFTER = {"monitoring/incidents": timedelta(days=1)}
STALE_DEFAULT = timedelta(days=7)


def read_limit(job):
    """How old a check of this job may be and still count: its row's evidence (_strict_status) and each agent's own
    read (Router.refusal). Exactly the limit still counts."""
    return STALE_AFTER.get(job, STALE_DEFAULT)
# Denied read: evidence that records a 401, 403, 404 or a refusal for its own check. A refusal check (these jobs,
# exactly) is the other way round: it is ready only when its evidence records the refusal that it tested for.
DENIED = re.compile(r"\b(401|403|404)\b|refus|\bdenied\b|forbidden|unauthori[sz]ed", re.I)
REFUSAL_JOBS = ("wrong-project refusal",)
# Checking a result is not starting an action (steer M-152703). A repository's check (a run, an alert, a record read)
# needs "read" on the repository that its access names, and no level alone proves more than its token
# reads (hub/github.py GITHUB_ACCESS, github_permissions): a check that reads GitHub Actions runs (RUN_CHECKS) holds
# only where the App's installation holds Actions. A token of no level reads a provider's alerts, so the read of
# "vulnerabilities" is of the npm packages that the repository's lock file pins, and no others, in GitHub's public
# advisory list (readiness_npm_read), and the grant alone still routes nothing: each agent's own recorded read does. A
# read-only backup that saw a verified build may report it; a rerun or a release is the action. Taking the job's
# work is the action, and ACTION_LEVEL says the repository level
# that it needs: a vulnerability fix is a push (write); a release or a CI repair is a push or a workflow dispatch or
# rerun, which the row does not tell apart, so deploy, which covers both, and write is held. A job not named here (DNS,
# billing, mail and every other) is no repository action: no repository grant authorizes it (None: held).
# holds(agent, access, job, action=False) compares the agent's level with job_level(job, action).
# A repository grant proves only the checks of a repository (REPO_CHECKS, steer M-153757). Every other job (support
# inbox, billing status, outbound mail, backup, monitoring/incidents, DNS/domain and every job not named here) needs
# its own service's proof: job_level(job) is None, so no repository grant reads it, and its row stays "diagnostic"
# until a service check proves the holder (the hub's seam readiness_service_holds).
LEVELS = ("read", "write", "deploy")
CHECK_LEVEL = "read"
REPO_CHECKS = ("repository record match", "deploy/release", "build/CI health", "vulnerabilities",
               "wrong-project refusal")
ACTION_LEVEL = {"vulnerabilities": "write", "deploy/release": "deploy", "build/CI health": "deploy"}
RUN_CHECKS = ("build/CI health", "deploy/release")


def job_level(job, action=False):
    """The repository level that checking `job` needs ("read" for a job of REPO_CHECKS), or taking its work with
    action=True ("write" or "deploy"); None for a job whose check or action no repository grant proves."""
    return ACTION_LEVEL.get(job) if action else (CHECK_LEVEL if job in REPO_CHECKS else None)


def level_covers(held, job, action=False):
    """True when a grant of level `held` is enough for `job` (job_level); False for an unknown level, or for a check
    or an action that no repository grant proves."""
    need = job_level(job, action)
    return need is not None and held in LEVELS and LEVELS.index(held) >= LEVELS.index(need)
# Words that name no check: evidence whose words beside its times are all of these, or fewer than two, is "a time with
# no check named".
FILLER = {"utc", "ok", "okay", "done", "yes", "ready", "checked", "passed", "pass", "green", "fine", "true", "proof",
          "evidence", "check", "time", "at", "on"}
OWNER_STEP = re.compile(r"\b(owner|miguel)\b", re.I)
_NO_AGENT = re.compile(r"(|-|none.*|.*to name|proposed:.*|owner\b.*|miguel\b.*|tbd|unknown)", re.I)


def names_a_check(cell):
    """True when the evidence says in words what was checked, beside its times."""
    rest = _TIME.sub(" ", cell or "")
    return len([w for w in re.findall(r"[A-Za-z]{3,}", rest) if w.lower() not in FILLER]) >= 2


def holders_of(cell):
    """The agents that a responsible-agent cell names ("a (note); b" -> ["a", "b"]), without "none", "owner", "TBD"
    and the like."""
    names = []
    bare = cell or ""
    while re.search(r"\([^()]*\)", bare):           # a note in brackets is no name, also one with a comma in it
        bare = re.sub(r"\([^()]*\)", " ", bare)
    for part in re.split(r"[;,]", bare):
        name = part.split("(")[0].strip()
        if name and not _NO_AGENT.fullmatch(name):
            names.append(name)
    return names


def form_problem(row):
    """None for a row of the record's form, else what is wrong: project, environment and job are not empty, and the
    state is "ready", "blocked: <next step>" or "n/a: <reason>"; a blocked row whose step names the owner names its
    owner-only item."""
    for column in ("project", "environment", "job"):
        if not (row.get(column) or "").strip():
            return f"the {column} is empty"
    state = row.get("state") or ""
    if not STATE_FORM.fullmatch(state):
        return "the state must be \"ready\", \"blocked: <next step>\" or \"n/a: <reason>\""
    if state.startswith("blocked: ") and OWNER_STEP.search(state.replace(row["project"], "")) and \
            not (row.get("owner-only item") or "").strip():
        return "the row is blocked on the owner but names no owner-only item"
    return None


def _strict_status(row, now, holds, agents=None):
    """row_status's strict rules of a row whose state is "ready", in their order; None when they all hold and the hub
    verified its holder; ("diagnostic", why) when only the holder is not verified."""
    evidence = row.get(EVIDENCE, "")
    job = row.get("job", "")
    if not names_a_check(evidence):
        return "unread", "the evidence holds a time and names no check"
    if now is not None:
        # row_status has refused a part in the future or no real date; the cell is as fresh as its oldest part
        limit = read_limit(job)
        oldest = evidence_time(evidence)
        if now - oldest > limit:
            return "stale", f"the evidence is older than its limit of {limit.days} day(s) ({oldest:%Y-%m-%d %H:%M} UTC)"
    if job in REFUSAL_JOBS:
        if not DENIED.search(evidence):
            return "blocked", "a refusal check whose evidence records no refusal"
    else:
        denied = next((part.strip() for part in evidence.split(";") if DENIED.search(part)), None)
        if denied:
            return "blocked", f"denied read: {denied[:80]}"
    names = holders_of(row.get("responsible agent", ""))
    if not names:
        return "blocked", "no authorized holder: the row names no responsible agent"
    # The holder rule, in this one place. A full pass: the access names each responsible agent ("otto via door
    # gitops") and holds() verifies its grant. A grant that holds() denies, or an access that names other agents of
    # the fleet and not this one: blocked. An access that names no agent at all (a credential only, such as a door or
    # a kubeconfig), or a grant that the hub cannot check: "diagnostic", never blocked for it and never a pass.
    access = row.get("effective access", "")
    verdicts = [holds(name, access, job) if holds else None for name in names]
    if False in verdicts:
        who = names[verdicts.index(False)]
        return "blocked", f"no authorized holder: {who} does not hold the access that the row names"
    missing = [n for n in names if not _names_agent(access, n)]
    if missing:
        others = sorted(a for a in (agents or ()) if a not in names and _names_agent(access, a))
        if others:
            return "blocked", (f"no authorized holder: {', '.join(missing)} is not on the access that the row names "
                               f"(it names {', '.join(others)})")
        return "diagnostic", (f"the access names a credential and not {', '.join(missing)}: the hub cannot verify the "
                              "holder; ready as written, not a full pass")
    if None in verdicts:
        if job_level(job) is None:
            return "diagnostic", (f"no service proof of {job}: a repository grant proves only a repository's checks; "
                                  "ready as written, not a full pass")
        return "diagnostic", "the hub cannot verify the holder's access: ready as written, not a full pass"
    return None


def _names_agent(access, name):
    return bool(re.search(r"(?<![\w-])" + re.escape(name.lower()) + r"(?![\w-])", (access or "").lower()))


def _when(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    found = evidence_time(str(value))
    if found is None:
        raise ValueError(f"not a time: {value!r}")
    return found


@dataclass(frozen=True)
class Change:
    """A change of a service, a holder or a grant. Each field that is given narrows what it touches; `agent` matches
    the row's responsible or backup agent, and the agent of a read."""
    kind: str
    at: object
    project: str = ""
    environment: str = ""
    agent: str = ""

    def __post_init__(self):
        if self.kind not in CHANGE_KINDS:
            raise ValueError(f"a change is one of {CHANGE_KINDS}, not {self.kind!r}")
        object.__setattr__(self, "at", _when(self.at))

    def touches(self, project, environment, agents):
        return ((not self.project or self.project == project)
                and (not self.environment or self.environment == environment)
                and (not self.agent or self.agent in agents))


@dataclass(frozen=True)
class Read:
    """One recorded real read of a project's environment for one job by an agent, with its time. A read is bound to
    its job: a support inbox read is no read for billing."""
    agent: str
    project: str
    environment: str
    job: str
    at: object

    def __post_init__(self):
        object.__setattr__(self, "at", _when(self.at))


def _last_change(changes, project, environment, agents):
    times = [c.at for c in changes if c.touches(project, environment, agents)]
    return max(times) if times else None


def row_status(row, changes=(), now=None, *, holds=None, strict=False, agents=None):
    """(status, reason) of a readiness row: ready, diagnostic, stale, blocked, n/a, unread, future or expired. Only
    "ready" passes, and only for a state that is exactly "ready": "ready pending access" or "ready?" is ambiguous, so
    blocked.

    strict=True adds the strict rules (form_problem's state forms, a check named beside the time, a denied read, a
    refusal check, an authorized holder) and, with `now`, the stale limits of each job on the evidence's oldest part.
    holds(agent, effective access, job) says whether team.json gives the agent that access at the level of the row's
    check (job_level: "read" for a repository's check; a service's job needs its service's proof): True, False
    (blocked: no authorized holder) or None (the hub cannot tell: "diagnostic", ready as written and never a pass). agents: the
    fleet's agent names, which tell an access that names another agent (blocked) from one that names a credential only
    (diagnostic)."""
    if strict and form_problem(row):
        return "blocked", form_problem(row)
    state = " ".join(row.get("state", "").strip().lower().split())
    if state.startswith("n/a"):
        return "n/a", row["state"]
    if state != "ready":
        return "blocked", (row.get("state") or "no state") + ("" if not state.startswith("ready") else
                                                              " (not exactly ready: ambiguous)")
    responsible, backup = agent_of(row.get("responsible agent")), agent_of(row.get("backup agent"))
    if responsible and responsible == backup:
        return "blocked", f"{responsible} is named as both responsible and backup: one agent never counts twice as cover"
    cell = row.get(EVIDENCE, "")
    later = [t for t in evidence_times(cell) if t and t > _now(now) + CLOCK_SKEW]
    if later:
        return "future", f"a part of its evidence, {later[0]:%Y-%m-%d %H:%M} UTC, is in the future: mixed proof"
    seen = evidence_time(cell)
    problem = evidence_problem(seen, _now(now))
    if problem:
        return ("unread" if seen is None else "future" if "future" in problem else "expired"), problem
    diagnostic = None
    if strict:
        found = _strict_status(row, _now(now), holds, agents)
        if found and found[0] != "diagnostic":
            return found
        diagnostic = found
    covered = {a for a in (responsible, backup) if a}
    changed = _last_change(changes, row["project"], row["environment"], covered)
    if changed is not None and changed >= seen:
        return "stale", f"a change at {changed:%Y-%m-%d %H:%M:%S} UTC came after its last read: a fresh read first"
    return diagnostic or ("ready", "")


def check_rows(rows, *, project=None, now=None, holds=None, changes=(), earlier=(), agents=None, row_holds=None):
    """The strict import of a record's rows (load_rows): [(row, verdict, reason)] in their order, where the verdict is
    "refused" (the row is not taken) or its row_status, and [(environment, job)] of each job of DEFAULT_JOBS that an
    environment of the taken rows has no row for: each environment on its own, never a job of one environment for
    another.

    Refused: a row out of the record's form (form_problem), a row of another project than `project`, and a row whose
    (project, environment, job) repeats one before it, or one of `earlier` (rows of another file of the same project)
    with another owner-only item.

    row_holds: a function of a row that gives row_status's holds for that row alone (its project and environment); when
    given, it takes the place of holds, so that a service's proof is decided for each row's project and environment."""
    out, seen, jobs = [], {}, {}
    before = {(r["project"].lower(), r["environment"].lower(), r["job"].lower()): r for r in earlier}
    for row in rows:
        key = (row.get("project", "").lower(), row.get("environment", "").lower(), row.get("job", "").lower())
        problem = form_problem(row)
        if not problem and project is not None and row["project"] != project:
            problem = f"unrelated: the row is of the project {row['project']!r}, not {project!r}"
        if not problem and key in seen:
            first = seen[key]
            problem = f"duplicate of line {first.get('line', '?')}"
            if first.get("owner-only item", "") != row.get("owner-only item", ""):
                problem += ", with another owner-only item"
        if not problem and key in before and (before[key].get("owner-only item") or "") and \
                before[key].get("owner-only item") != row.get("owner-only item", ""):
            problem = "its owner-only item conflicts with the same row of another file"
        if problem:
            out.append((row, "refused", problem))
            continue
        seen[key] = row
        jobs.setdefault(row["environment"], set()).add(row["job"])
        out.append((row, *row_status(row, changes, now=now, holds=row_holds(row) if row_holds else holds, strict=True,
                                     agents=agents)))
    missing = [(environment, job) for environment, have in jobs.items() for job in DEFAULT_JOBS if job not in have]
    return out, missing


@dataclass(frozen=True)
class Agent:
    """What the hub knows of an agent for routing: role, scope and availability."""
    name: str
    businesses: tuple = ()
    jobs: tuple = ()            # the jobs it may take; empty: none (an empty list authorizes nothing)
    lead: str = ""
    active: bool = True
    busy: bool = False
    lacks: str = ""             # what the work needs and the agent's machine does not give: "browser", "screen"


@dataclass(frozen=True)
class Request:
    request_id: str
    business: str
    project: str
    environment: str
    job: str
    kind: str = "work"          # or "fault"
    component: str = ""         # for a fault: the code or service at fault


@dataclass
class Decision:
    request_id: str
    case: str
    agent: str | None           # None: held for the manager
    via: str                    # primary, backup, lead, maintainer, manager
    passed_over: list = field(default_factory=list)   # [(agent, reason)]
    reason: str = ""


class Router:
    """Routes requests over a readiness record. All inputs are plain data, so a test uses isolated data only."""

    def __init__(self, rows, agents, reads=(), changes=(), maintainers=None, may=None, now=None, holds=None,
                 fleet=None, row_held=None):
        self.rows = list(rows)
        self.now = _now(now)
        # holds(name, access, job): the hub's grant check (row_status). With it, a row passes only on the strict rules
        # (a diagnostic, refusal-check or holder failure routes no work), and each candidate needs its own grant at
        # the job's level, checked now, beside its own read. fleet: every agent name of the fleet, for the holder rule.
        self.holds = holds
        self.fleet = list(fleet) if fleet is not None else None
        # row_held(row, status, why) -> (status, why): the hub's own block of a row that would pass, as certification
        # applies it (readiness_repo_held); left out, row_status alone decides
        self.row_held = row_held or (lambda row, status, why: (status, why))
        # may(name) -> "" or why the requester may not give `name` this task: the hub's own authority rule, so a
        # fallback never reaches an agent that the requester could not have named itself (no new authorization)
        self.may = may or (lambda name: "")
        self.agents = {a.name: a for a in agents}
        self.reads = list(reads)
        self.changes = list(changes)
        self.maintainers = dict(maintainers or {})
        self.cases = {}         # request_id -> {"case": str, "attempts": [Decision]}

    def record_read(self, read):
        self.reads.append(read)

    def record_change(self, change):
        self.changes.append(change)

    def rows_for(self, request):
        """Every row of the request's project, environment and job: more than one is a conflict, never the first."""
        return [row for row in self.rows
                if (row["project"], row["environment"], row["job"]) == (request.project, request.environment,
                                                                         request.job)]

    def row_for(self, request):
        found = self.rows_for(request)
        return found[0] if len(found) == 1 else None

    def _case(self, request):
        held = self.cases.get(request.request_id)
        if held is None:
            held = self.cases[request.request_id] = {"case": f"case:{request.request_id}", "attempts": []}
        return held

    def row_refusal(self, request):
        """Why the readiness row of `request` routes no work now, or "" when it does: exactly one row, ready by the
        strict rules and by the hub's own block of it. Every route to the original work asks it: ordinary work, and a
        fault's maintainer (eligible)."""
        found = self.rows_for(request)
        if len(found) > 1:
            return f"{len(found)} readiness rows conflict for this project, environment and job"
        if not found:
            return "no readiness row for this project, environment and job"
        row = found[0]
        if self.holds is not None:
            status, why = row_status(row, self.changes, self.now, holds=self.holds, strict=True,
                                     agents=self.fleet if self.fleet is not None else list(self.agents))
        else:
            status, why = row_status(row, self.changes, self.now)
        status, why = self.row_held(row, status, why)
        return "" if status == "ready" else f"the row is {status}: {why}"

    def eligible(self, name, request):
        """Why `name` may not get the original work of `request`, or "" when it may: its row first, then the agent."""
        return self.row_refusal(request) or self.refusal(name, request)

    def refusal(self, name, request):
        """Why `name` may not take `request`, or "" when it may. It reads the agent alone: row_refusal reads the row."""
        agent = self.agents.get(name)
        if agent is None:
            return "role: not an agent of this fleet"
        if not agent.active:
            return "role: not active"
        if agent.lacks:
            return f"role: has no {agent.lacks}"
        denied = self.may(name)
        if denied:
            return f"authority: {denied}"
        if request.business not in agent.businesses:
            return f"scope: does not work for {request.business}"
        if request.job not in agent.jobs:
            return f"role: {request.job} is not one of its jobs"
        mine = [r.at for r in self.reads
                if (r.agent, r.project, r.environment, r.job) == (name, request.project, request.environment,
                                                                   request.job)
                and not evidence_problem(r.at, self.now)]
        if not mine:
            return "access: no valid recorded read of this project's service for this job"
        # the job's own limit (row_status's strict one) on this candidate's own read, not the row's newest read:
        # a fresh read of the busy primary never carries the backup's old one (steer M-153170)
        limit = read_limit(request.job)
        if self.now - max(mine) > limit:
            return (f"access: its last read ({max(mine):%Y-%m-%d %H:%M} UTC) is older than this job's limit of "
                    f"{limit.days} day(s)")
        changed = _last_change(self.changes, request.project, request.environment, {name})
        if changed is not None and changed >= max(mine):
            return "access: its last read is older than a service, holder or grant change"
        if self.holds is not None:
            row = self.row_for(request)
            # the action's level, not the check's: a read grant verifies a run, and starts or ships nothing
            granted = self.holds(name, row.get("effective access", "") if row else "", request.job, action=True)
            if granted is not True:
                return ("access: the hub cannot verify its grant for this job" if granted is None else
                        f"access: its grant does not cover {request.job} (needs {job_level(request.job, True)})")
        if agent.busy:
            return "busy"
        return ""

    def route(self, request):
        held = self._case(request)
        decision = self._decide(request, held["case"])
        held["attempts"].append(decision)
        return decision

    def _decide(self, request, case):
        if request.kind == "fault":
            maintainer = self.maintainers.get(request.component)
            denied = self.may(maintainer) if maintainer else ""
            if maintainer and denied:
                return Decision(request.request_id, case, None, "manager", [(maintainer, f"authority: {denied}")],
                                reason=f"the maintainer of {request.component} is not yours to task: {denied}")
            lacks = self.agents[maintainer].lacks if maintainer in self.agents else ""
            if lacks:
                return Decision(request.request_id, case, None, "manager", [(maintainer, f"role: has no {lacks}")],
                                reason=f"the maintainer of {request.component}, {maintainer}, has no {lacks}")
            if maintainer:
                return Decision(request.request_id, case, maintainer, "maintainer",
                                reason=f"a technical fault of {request.component} goes to its maintainer")
            return Decision(request.request_id, case, None, "manager",
                            reason=f"no maintainer is named for {request.component}")
        why = self.row_refusal(request)
        if why:
            return Decision(request.request_id, case, None, "manager", reason=why)
        row = self.row_for(request)
        primary = agent_of(row["responsible agent"])
        backup = agent_of(row["backup agent"])
        lead = self.agents[primary].lead if primary in self.agents else ""
        passed = []
        for via, name in (("primary", primary), ("backup", backup), ("lead", lead)):
            if not name or any(name == p[0] for p in passed):
                continue
            why = self.refusal(name, request)
            if not why:
                return Decision(request.request_id, case, name, via, passed,
                                "; ".join(f"{a}: {r}" for a, r in passed))
            passed.append((name, why))
        return Decision(request.request_id, case, None, "manager", passed,
                        "no eligible agent: " + "; ".join(f"{a}: {r}" for a, r in passed))
