# hub/releases_sync.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the owner signs a
# machine in; the owner's System status; the release channel (releases, entitlement, the restart in place).

import contextlib, diagnostics, errno, hashlib, json, lifecycle, os, platform, re, refusal_words, releases, shlex, shutil
import signal, socket, sqlite3, stat, subprocess, sys, threading, time, unicodedata, urllib.error, urllib.parse
import urllib.request, zlib


# ---------------------------------------------------------------- the owner signs a machine in (machine_signin)
#
# The owner drives each machine's runtime sign-in from the app, and the provider's own flow completes on the machine
# the credential belongs to. The hub starts the provider's login in a window on that machine, passes on the link it
# prints, takes the code the owner gets back from the provider, and types it into that window. The provider's client
# writes the credential there; nobody else holds, copies or refreshes it.
#
# That is the condition on which a platform may host Claude Code at all, so the shape is the point, not a detail:
#   - no long-lived token ever passes through Fleet (`claude setup-token` and anything like it is out),
#   - the browser step happens on the owner's own machine, never on the server and never here,
#   - the link, the code the provider shows and the code the owner pastes are kept in memory only, for one reader,
#     and are forgotten when used (LIVE_LOGINS). Nothing of them reaches the records, an event or the log.
#   - a runtime whose entry carries no `sign_in` has no sign-in path here: Grok needs none, as it runs on the
#     owner's xAI key, and the entry says so in its own words (lifecycle.no_sign_in).
LOGIN_RUNTIMES = tuple(sorted(runtimes_with("sign_in")))        # the runtimes a sign-in can be driven for
# A sign-in that is still going on. `signing_out` is its first half and only for a replace: the owner wants a
# DIFFERENT account of this provider, and no provider starts a second sign-in while one is live.
LOGIN_STATES = ("signing_out", "starting", "needs_owner", "signing_in")
LOGIN_OPEN = "state IN (%s)" % ",".join("'%s'" % s for s in LOGIN_STATES)
LOGIN_OUT_RUNTIMES = tuple(sorted(runtimes_with("sign_out")))   # the runtimes a sign-out can be driven for
LOGIN_LIFE = 900                # seconds a sign-in may take before the hub gives it up
LOGIN_CODE_LIFE = 180           # seconds the owner's code waits in memory for the machine to take it
LOGIN_START_LIFE = 240          # seconds a sign-in may stand at `starting`: twice the machine's own wait for a link
LOGIN_URLS = {name: RUNTIMES[name]["sign_in"]["url"] for name in LOGIN_RUNTIMES}      # the provider's own link
# The code that a runtime shows on the provider's page (`shows_code`, Codex's device code). The code that the owner
# pastes back is the stricter sign_in_code_ok below.
USER_CODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._#-]{3,200}")
# **The code that the owner pastes back** follows the machine's own rule (fleet.sign_in_code_ok, T-13012), which types
# it with `send-keys -l`: Claude's own is `code#state`, two random parts and one hash, about ninety characters, and
# the hub refuses what the machine would refuse, before it holds it. Never logged, echoed or written.
CODE_WEB_ADDRESS = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]*:|www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::\d+)?/|[0-9][0-9.]*:\d)|//")
LOGIN_WANTS_CODE = tuple(name for name in LOGIN_RUNTIMES if (RUNTIMES[name]["sign_in"] or {}).get("wants_code"))
SIGN_IN_CODE_WORDS = "Paste the whole code that the provider's page gave you: one piece with a # in it, and no spaces."
LOGIN_SIGNOUT_LIFE = 300        # seconds a sign-out may stand silent before the hub gives it up (account unknown)
# the steps of a sign-in that a helper may time (`timings`, in ms): logged, never kept
LOGIN_TIMINGS = ("queued", "lock", "probe", "signout", "window", "link", "code_typed", "signed_in")
LOGIN_TIMING_MAX = 3600000
ACCOUNT_UNKNOWN = ("Its sign-out did not report back, so it is not known which account is signed in there now. Start "
                   "the sign-in again.")
UNIT_MISMATCH = "The sign-in ran as another user of that server than the one it was started for. Start it again."
# **A renewal** (signin_jobs.renew, start_renewal; the owner, 28 December 2026: "I just want to approve the sign-in and
# have the agents keep working without interruptions"): the same account signs in again before its sign-in ends, which
# Claude Code does while it is signed in. So nothing is signed out, stopped, started again or refused for running work,
# and the owner's approval on the provider's page is his only step. "Signed in", a job that ended and an exit code prove
# nothing here, because the old sign-in says all three: the hub takes `done` only with the same email and organization,
# a later end and a fresh request that worked (renewal_unproven).
RENEW_FEATURE = "signin_renew"          # of a helper that can renew a sign-in
# The runtimes whose sign-in can be renewed. The helper's proof of a renewal, one fresh request on the new sign-in, runs
# by the "renew" of this fact (fleet.claude_request_now), so a runtime without it cannot be renewed.
RENEW_RUNTIMES = tuple(name for name in LOGIN_RUNTIMES if (runtime_fact(name, "keychain_sign_in") or {}).get("renew"))
# How far a renewal is once its helper has the approval. Its `saving` is the point of no return: the helper sends it
# before it gives the code to Claude Code and goes on only on a 200, so before it a cancel wins, and after it no cancel,
# no second code and no way back to the owner's step.
RENEW_PHASES = ("saving", "checking", "limited")
RENEW_REASONS = ("canceled", "timed_out", "other_account", "not_later", "save_failed", "not_known", "refused")
RENEW_WORDS = {"canceled": "The renewal was canceled.",
               "timed_out": "The renewal was not approved in time. Start it again.",
               "other_account": "The approval came from another account.",
               "not_later": "The sign-in still ends on the same date.",
               "save_failed": "Claude Code could not save the new sign-in.",
               "not_known": "Its server did not confirm the new sign-in.",
               "refused": "Claude did not take the approval. Start it again."}
# **A switch keeps the old account until the new one is in** (signin_jobs.keeps): Claude Code takes a sign-in with
# another account while it is signed in, so a helper with this feature signs nobody out first, and an attempt that was
# given up, refused or not saved leaves the agents on the account that they had. Its helper pauses them for the second
# or two of the save, so no running work refuses it either.
SWITCH_FEATURE = "signin_switch"        # of a helper that can do so for the runtimes of RENEW_RUNTIMES
RENEW_CODE_SENT = "Your approval is on its way to the server. No second code is needed."
SWITCH_NO_CANCEL = "The approval went through already, so nothing is left to cancel."
RENEW_NO_CANCEL = SWITCH_NO_CANCEL + " The renewal finishes by itself."
# The rows of a server account that say which account is right on it (renewal_first), the newest of them first of all
RENEW_SETTLES = "(state='done' OR held=1 OR reason IN ('other_account','not_known'))"
RENEW_SILENT = 300                      # seconds without a report of `saving` or `checking` before the hub asks once
RENEW_CHECK_LEAST = 300                 # a renewal at a usage limit is checked at least this many seconds from now,
RENEW_CHECK_MOST = 8 * 86400            # and at most this many: no limit of a plan is longer than a week
# The approval that the provider's page sends back to a listener on localhost (`via` "return"): it goes into an HTTP
# request and no window types it, so each printable ASCII character is good, also a "-" first
RETURN_CODE = re.compile(r"[\x21\x22\x24-\x7e]{1,2048}#[\x21\x22\x24-\x7e]{1,2048}")
RETURN_CODE_WORDS = "The approval that came back is not complete. Paste the code from the sign-in page instead."
RETURN_LINK = re.compile(r"http://localhost:([1-9][0-9]{3,4})/callback")
ORG_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def sign_in_code_ok(runtime, text):
    """Whether `text` is a code that the owner may paste into that runtime's sign-in: the twin of the machine's own
    fleet.sign_in_code_ok (T-13012). Only a runtime that waits for a code back; no space, control or format character;
    no web address; one `code#state` with both parts."""
    if runtime not in LOGIN_WANTS_CODE or not isinstance(text, str):
        return False
    if any(c.isspace() or unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in text) or CODE_WEB_ADDRESS.search(text):
        return False
    code, _, state = text.partition("#")
    return bool(code) and bool(state) and "#" not in state


def return_code_ok(runtime, text):
    """Whether `text` is an approval that came back over the localhost link of a renewal (RETURN_CODE)."""
    return runtime in RENEW_RUNTIMES and isinstance(text, str) and RETURN_CODE.fullmatch(text) is not None


def link_values(link, name):
    """The values that the query of a sign-in link gives under `name`; none for a text that is no address."""
    try:
        return urllib.parse.parse_qs(urllib.parse.urlsplit(link or "").query, keep_blank_values=True).get(name, [])
    except ValueError:
        return []


def return_link_ok(runtime, link):
    """Whether `link` is the provider's own page (LOGIN_URLS) that sends the approval back to one listener on localhost,
    and nowhere else: one redirect_uri, exactly http://localhost:<port>/callback with a port that no system service
    has, and one state."""
    if not isinstance(link, str) or not LOGIN_URLS[runtime].fullmatch(link):
        return False
    back = link_values(link, "redirect_uri")
    port = RETURN_LINK.fullmatch(back[0]) if len(back) == 1 else None
    states = link_values(link, "state")
    return port is not None and 1024 <= int(port.group(1)) <= 65535 and len(states) == 1 and bool(states[0])


def code_of_link(code, link):
    """False when the state beside this code is not the one of `link`: the code of another sign-in. True where the hub
    has no link to compare, as after its restart: the helper compares it once more before it uses the code."""
    states = link_values(link, "state")
    return len(states) != 1 or code.partition("#")[2] == states[0]


# The live part of every open sign-in, by its id: {"url", "show_code", "wants_code", "code", "at"}, for a renewal also
# "return_url" and "via". In memory, on purpose (see above). A hub restart drops it. The provider's window on the
# machine stays open, and its helper (feature signin_relink) sends the link again when it next looks (`send_link`); a
# code that was in memory then is gone, and the owner sends it again.
LIVE_LOGINS = {}


def login_view(row, live=True):
    """One sign-in for the app: its state, and the live link and code while they are there. Never the code the owner
    pasted, which this hub only passes on.

    live=False leaves the link and the code out. An owner command's result is kept in ui_controls so that a repeat of
    its request_id answers the same way, so what a command returns is written down — and the link must not be. The
    app reads the live part from GET /ui/machines, which keeps nothing."""
    if row is None:
        return None
    seen = (LIVE_LOGINS.get(row["id"]) or {}) if live else {}
    # while a renewal's helper holds the work of the account (renewal_hold), each later attempt says so in every state,
    # a switch too, so each agent that waits has the line with `expected`. A renewal names the found account too
    hold = renewal_hold(row["agent"], row["runtime"])
    named = hold if hold and row["renew"] and row["account_email"] is None else row
    return {"id": row["id"], "runtime": row["runtime"], "state": row["state"], "detail": row["detail"],
            "started_at": row["created"], "updated_at": row["updated"],
            "url": seen.get("url"), "shows_code": seen.get("show_code"), "wants_code": bool(seen.get("wants_code")),
            "timed_out": bool(row["timed_out"]),
            # the agents that this sign-in signs in (one server account, T-13014), and its account: the one that the
            # unit last named when it started, and the one that the runtime itself named at its end (null: unknown)
            "agents": login_agents(row),
            "account": {"email": named["account_email"], "expected": row["expected"],
                        "verified": bool(named["account_verified"])},
            # a renewal (RENEW_PHASES): "approve" until its helper has the approval. reason and signed_in are what the
            # helper said of a failed one
            "renew": bool(row["renew"]), "return_url": seen.get("return_url"),
            "phase": (row["phase"] or "approve") if row["renew"] and row["state"] in LOGIN_STATES else None,
            "check_at": row["check_at"] if row["phase"] == "limited" else None,
            "ends_before": row["ends_before"], "ends_after": row["ends_after"], "reason": row["reason"],
            "signed_in": None if row["signed_in"] is None else bool(row["signed_in"]), "held": hold is not None}


def login_agents(row):
    """The agents of sign-in row `row`: each agent of its server account (unit_agents), with the agent whose helper runs
    it; only that agent for a row of before units, or of an agent whose uid no reading gave."""
    if row["unit"] is None or row["uid"] is None:
        return [row["agent"]]
    return sorted(set(unit_agents((row["server"], row["runtime"], row["uid"]))) | {row["agent"]})


def fail_sign_in_job(row, lid, detail, timed_out=False, t0=None, step=None):
    """End one open server job whose hub sign-in L-<lid> failed, with that sign-in's words and timed_out flag."""
    t0 = t0 or now()
    words = detail or "The sign-in did not finish. Try again."
    step = row["step"] if step is None else step
    q("UPDATE server_jobs SET state='failed', step=?, detail=?, prompt=NULL, timed_out=?, updated=? WHERE id=?",
      (step, words, 1 if timed_out else None, t0, row["id"]))
    log("hub", f"server {row['server']}: job {row['id']} ({row['kind']} {row['agent']}) failed with its sign-in "
               f"L-{lid}")
    team_plan_job(row["id"], "failed", words)       # owner API 1.214: a plan's job, as a server's own report
    if row["kind"] in ("install", "prepare"):
        status_now(row["agent"])


def sign_in_job_failed(lid, detail, timed_out=False, t0=None):
    """A sign-in of the hub that ended failed (login_report, expire_logins) ends the server job that waits for it at
    its sign-in step: an install or a preparation whose prompt names it (server.py claude_sign_in, a prompt of kind
    signin), failed with the sign-in's own words. Until 3 December 2026 that job stayed at needs_owner for a quarter of
    an hour after its sign-in had ended (a code that the provider refused, a login that stopped), while the app had no
    sign-in to show; the server's service ends its wait when its job is no longer open (server.py wait_signed_in).
    A sign-in that failed before its job named it is the job route's to end (HelperRoutes.server_job)."""
    t0 = t0 or now()
    for row in q("SELECT * FROM server_jobs WHERE state='needs_owner' AND step='sign_in' AND prompt IS NOT NULL"):
        try:
            prompt = json.loads(row["prompt"])
        except ValueError:
            continue
        if not isinstance(prompt, dict) or prompt.get("kind") != "signin" or prompt.get("login") != lid:
            continue
        fail_sign_in_job(row, lid, detail, timed_out, t0)


def expire_logins(t0=None):
    """Give up a sign-in that nobody finished, and forget its live part. Also drops a code that the machine never
    came for, and a sign-in whose link this hub no longer has. Each one that ends here ends the server job that waits
    for it too (sign_in_job_failed). A renewal that waits for the end of a usage limit has its own clock (check_at,
    renewal_checks) and none here."""
    t0 = t0 or now()
    for row in q(f"SELECT * FROM signin_jobs WHERE {LOGIN_OPEN} AND phase IS NOT 'limited' AND updated<?",
                 (t0 - LOGIN_LIFE,)):
        if row["renew"] and row["phase"]:       # approved, and its server went silent: nobody knows what it saved
            end_renewal(row, "failed", "not_known", t0=t0)
            continue
        # **One that waited for the owner and got nothing ended for no fault** (`timed_out`): the owner, 6 November
        # 2026, of "No code came back in 14 minutes." under the providers: "that orange message does not make sense
        # for the user! what is that?!". Starting again is the whole of what there is to do, and the provider is that.
        words = f"The sign-in was not finished in {LOGIN_LIFE // 60} minutes. Start it again."
        q("UPDATE signin_jobs SET state='failed', detail=?, timed_out=?, reason=?, phase=NULL, updated=? WHERE id=?",
          (words, 1 if row["state"] == "needs_owner" else None, "timed_out" if row["renew"] else None, t0, row["id"]))
        LIVE_LOGINS.pop(row["id"], None)
        sign_in_job_failed(row["id"], words, row["state"] == "needs_owner", t0)
    # **A hub that restarted kept no link.** `needs_owner` is written with the link in the same breath, so a row in
    # that state with nothing live is one whose link went with a restart of this hub. A helper with signin_relink
    # waits out the restart with the provider's window open, and sends the link again at its next look (`send_link`,
    # login_for_machine): that sign-in goes on, and the restart takes nothing from its time (6 November 2026: two
    # sign-ins of Iris ended because a release restarted the hub). An older helper's sign-in cannot: its window went
    # with the restart, and left alone the row stands for a quarter of an hour, showing a step with no link and
    # refusing the next sign-in, which is what the owner met on 21 October 2026.
    for row in q("SELECT * FROM signin_jobs WHERE state='needs_owner'"):
        if row["id"] not in LIVE_LOGINS and "signin_relink" not in helper_features(row["agent"]):
            words = "The hub restarted while this sign-in waited. Start it again."
            q("UPDATE signin_jobs SET state='failed', detail=?, reason=?, updated=? WHERE id=?",
              (words, "timed_out" if row["renew"] else None, t0, row["id"]))
            sign_in_job_failed(row["id"], words, t0=t0)
    # **And a machine that restarted left no sign-in running.** A helper leaves `starting` within its own wait for
    # the provider's link, so a row that has stood there for twice as long is one whose helper went with it — an
    # update of that machine, most often. It is over too, instead of refusing the next sign-in for a quarter of an
    # hour while a window nobody reads waits on that machine.
    for row in q("SELECT * FROM signin_jobs WHERE state='starting' AND updated<?", (t0 - LOGIN_START_LIFE,)):
        words = "Its server did not get as far as the provider's page. Start the sign-in again."
        q("UPDATE signin_jobs SET state='failed', detail=?, reason=?, updated=? WHERE id=?",
          (words, "timed_out" if row["renew"] else None, t0, row["id"]))
        LIVE_LOGINS.pop(row["id"], None)
        sign_in_job_failed(row["id"], words, t0=t0)
    # **A sign-out that went silent leaves the account unknown** (T-13014): the runtime may be signed out, or still in
    # the account that the owner was leaving, and no reading of the hub's says which. It ends, and its words say so.
    for row in q("SELECT * FROM signin_jobs WHERE state='signing_out' AND updated<?", (t0 - LOGIN_SIGNOUT_LIFE,)):
        q("UPDATE signin_jobs SET state='failed', detail=?, updated=? WHERE id=?", (ACCOUNT_UNKNOWN, t0, row["id"]))
        LIVE_LOGINS.pop(row["id"], None)
        log("hub", f"{row['agent']}: sign-in L-{row['id']} ({row['runtime']}) failed: its sign-out did not report back")
        sign_in_job_failed(row["id"], ACCOUNT_UNKNOWN, t0=t0)
    for one, live in list(LIVE_LOGINS.items()):
        if live.get("code") and t0 - live.get("code_at", t0) > LOGIN_CODE_LIFE:
            live.pop("code", None)              # the machine never came for it: forget it rather than keep it
            live.pop("code_at", None)
        if not q1(f"SELECT id FROM signin_jobs WHERE id=? AND {LOGIN_OPEN}", (one,)):
            LIVE_LOGINS.pop(one, None)


def login_match(agent, *runtimes):
    """(SQL, its values): the signin_jobs rows that are a sign-in of this agent's server account for one of `runtimes`
    (every one with a sign-in when none is given): the rows of its unit (sign_in_unit), and its own rows that name no
    uid: one of before units, or one that started before its helper had reported its OS user. A row of its own that
    names another uid is another account's, from before its OS user changed, and never counts."""
    units = [unit_key(sign_in_unit(agent, runtime)) for runtime in runtimes or LOGIN_RUNTIMES]
    return (f"(unit IN ({','.join('?' * len(units))}) OR agent=? AND uid IS NULL AND (server IS NULL OR server=?))",
            (*units, agent, (agents().get(agent) or {}).get("machine") or ""))


def open_login(agent, limited=False):
    """The open sign-in of this agent: its own, or the one of a server account that it keeps (T-13014), so that a
    second start, a code and a cancel from any agent of that account reach the one job. limited: also a renewal that
    waits for the end of a usage limit. That can take days, so it holds no rename, move, removal or other sign-in."""
    expire_logins()
    match, values = login_match(agent)
    return q1(f"SELECT * FROM signin_jobs WHERE {match} AND {LOGIN_OPEN}" + ("" if limited else
              " AND phase IS NOT 'limited'") + " ORDER BY id DESC LIMIT 1", values)


def last_login(agent):
    expire_logins()
    match, values = login_match(agent)
    return q1(f"SELECT * FROM signin_jobs WHERE {match} ORDER BY id DESC LIMIT 1", values)


def signed_in_now(agent, runtime, reads=None):
    """Whether that runtime is signed in on the agent's machine: True, False or None when nothing recent says.

    **The newest source decides, dated by when it was taken** (live_changes): the machine's reading, at the time it was
    read (`machine_said`), or a sign-in of that runtime that ended done — the machine's own sign-in, or an install or
    a preparation that signed it in (`finished_sign_in`) — which says signed in. Without the second, a sign-in that
    worked read "not signed in" until the machine's next report, up to five minutes later, and the owner's setup went
    back to its first page (25 October 2026). Nothing older than MACHINE_STALE counts, for the reason below.

    A reading older than MACHINE_STALE has not said: it is what that machine was, not what it is, and every other
    reader of machine_status already holds to that (`broker_report`, `switch_view`, `/ui/machines` `stale`). This
    one did not, and `start_machine_login` reads it before it looks at whether the helper is reporting at all — so
    a machine that said "signed in" an hour ago and then lost the credential answered the owner's Sign in with
    "Claude Code is signed in on this machine. Its own sign-out comes first.", which is a dead end with the wrong
    reason on it. Unknown is the honest answer, and then the route refuses for the reason that is true or starts
    the sign-in."""
    said, read_at = machine_said(agent, runtime, reads)
    done, out = finished_sign_in(agent, runtime, reads=reads) or 0, renewal_left_out(agent, runtime, reads) or 0
    if max(done, out) > (read_at or 0) and now() - max(done, out) <= MACHINE_STALE:
        return done >= out
    return said


def renewal_left_out(agent, runtime, reads=None):
    """When the newest renewal that left this agent's server account with nobody signed in ended, by its helper's own
    report (`signed_in` false), or None. That report is newer than the machine's reading, which comes every few minutes:
    so the agents wait, and the ordinary card opens, at once (renewal_signed_out)."""
    if runtime not in RENEW_RUNTIMES:
        return None
    key = unit_key(sign_in_unit(agent, runtime, reads))
    if reads is not None:
        return reads.left_out.get(key)
    return q1("SELECT MAX(updated) t FROM signin_jobs WHERE unit=? AND signed_in=0", (key,))["t"]


# The code of a turn's error record when the provider refused it for want of a sign-in: Claude Code's own `error` of
# its message, which threads.py keeps. Read on the first fleet's hub on 16 November 2026, in the records of a task of
# an agent that a move had left signed out: {"type": "error", "code": "authentication_failed", "message": "Not logged
# in · Please run /login", "retryable": false}.
AUTH_FAILED = "authentication_failed"
SIGNED_IN = "signed in again"       # the reason of the new attempt of a task whose turns ended at its sign-in


def needs_sign_in(agent):
    """True when no session of this agent can work for want of its own runtime's sign-in: its machine says that the
    runtime is signed out (signed_in_now False), or it has said nothing yet while its install, which ends with that
    sign-in, has not ended (a move deletes the old machine's reading, and the new machine's helper can poll before its
    first report). Unknown is no sign-out: an old reading or a silent machine is offline_sweep's. An agent on a local
    model or on the owner's own model server signs in nowhere: its runtime's own status says "not signed in" and its
    sessions work.

    Why (16 November 2026): an agent that a move left signed out on its new server was active for seven hours. The hub
    started a session for each of its tasks and typed each message into it, every turn ended at once with "Not logged
    in", its tasks read "live session", and nobody was told: the manager heard it from the owner.

    Also while a renewal that ended with another account holds its sign-in (renewal_hold): its machine reads "signed
    in" then, with an account that no work may run on."""
    a = agents().get(agent) or {}
    if not a or local_model(a, team_read().get("accounts")):
        return False
    if renewal_hold(agent, a.get("runtime")):
        return True
    said = signed_in_now(agent, a.get("runtime"))
    # its provider refuses the account that the machine holds (account_refused, 23 November 2026)
    return said is False or said is None and install_open(agent) or account_refused(agent) is not None


def own_runtime_task(conf, needs):
    """True when a task with these needs runs on the agent's own runtime (team.json `runtime`), whose sign-in
    needs_sign_in reads: every task but a screen task of an agent whose runtime is not the screen runtime, which runs
    in screen_runner.py on that one (app_server_task), whose failure pauses it (screen_failed)."""
    return needs != "screen" or conf.get("runtime") == APP_SERVER_RUNTIME


def waits_for_sign_in(t):
    """True when the session of task row `t` cannot work until its owner's own runtime is signed in: deliberate quiet,
    as a usage limit is, so nothing calls it stuck or starts it fresh meanwhile."""
    return needs_sign_in(t["owner"]) and own_runtime_task(agents().get(t["owner"]) or {}, t["needs"])


def conversation_runtime(agent, conversation):
    """The runtime that a conversation of this agent runs on (conversation_refusal): a closed one on the runtime of
    its closed sessions (closed_runtime_of), every other one (with tools, narrowed, or from before contacts.v2) on the
    agent's own."""
    row = q1("SELECT person FROM conversations WHERE id=?", (conversation,)) if conversation else None
    person = q1("SELECT * FROM people WHERE id=?", (row["person"],)) if row else None
    if person is not None and conversation_mode(person, agent) == "closed":
        return closed_runtime_of(agent)
    return (agents().get(agent) or {}).get("runtime")


def runtime_signed_out(agent):
    """needs_sign_in for a worker or a lead: the hub starts no session of it and types nothing into one (the helper's
    delivery), and its manager and the requesters of its tasks hear it (signed_out_sweep). The manager is never held
    for a sign-out: its own warning goes to the owner (manager_flag_update), and it is the owner's chat. It is held as
    every agent while a renewal holds its sign-in (renewal_hold), because its session would work on another account."""
    if role_of(agent) in ("worker", "lead"):
        return needs_sign_in(agent)
    return renewal_hold(agent, (agents().get(agent) or {}).get("runtime")) is not None


def renewal_waits(agent):
    """True while the helper's delivery starts no session of this agent and types nothing into one for a renewal of its
    own sign-in, or a switch that keeps the old account: its helper holds the work of that account (renewal_hold), or it
    has the approval and did not read the account yet, and keeps the sessions still for that moment, of which nobody
    hears. Not for a check of a sign-in that
    was saved before (`check_only`, or the check at the end of a usage limit, which keeps its check_at): it only
    reads."""
    runtime = (agents().get(agent) or {}).get("runtime")
    if renewal_hold(agent, runtime):
        return True
    if runtime not in RENEW_RUNTIMES or not read_row("SELECT 1 FROM signin_jobs WHERE (renew=1 OR keeps=1) AND "
                                                     "state='signing_in' AND phase IN ('saving','checking') LIMIT 1"):
        return False
    return read_row("SELECT 1 FROM signin_jobs WHERE unit=? AND (renew=1 OR keeps=1) AND state='signing_in' AND phase "
                    "IN ('saving','checking') AND check_only IS NULL AND check_at IS NULL LIMIT 1",
                    (unit_key(sign_in_unit(agent, runtime)),)) is not None


START_WAITS_EVERY = 600     # seconds between two lines of the log for one window that waits (start_waits_told)
START_WAITS = {}            # (agent, window): when the log said it last, in memory only


def start_waits_told(agent, window):
    """The word of this agent's helper that it did not take a start because a renewal of the sign-in holds its work
    (helper_dialog, `waits`): a line of the log, and nothing else. It comes at each poll that hands the start out."""
    t0 = now()
    for key in [key for key, at in list(START_WAITS.items()) if not 0 <= t0 - at < START_WAITS_EVERY]:
        START_WAITS.pop(key, None)
    window = window if re.fullmatch(r"manager|owner-chat|[TC]-[1-9][0-9]{0,17}", window) else "a session"
    if (agent, window) not in START_WAITS:
        START_WAITS[(agent, window)] = t0
        log("hub", f"the start of {window} on {agent} waits for the renewal of its sign-in")


SIGN_IN_REFUSED = "sign_in_refused:"     # kv, with a task's id after it: sign_in_refusal's mark
# A refusal of the agent's ACCOUNT by its provider, which its machine's reading does not see: the runtime holds a
# sign-in and says so, and the provider refuses each turn. On 23 November 2026 from 11:09 UTC Claude answered the
# owner's own seat of a Claude Team organization with 403 oauth_org_not_allowed ("Your organization has disabled Claude
# subscription access for Claude Code"), and the tasks of an agent on that seat failed at each turn while
# needs_sign_in said nothing. The step is a sign-in: with another account, or with the same one once its organization
# turned the access on again.
ACCOUNT_REFUSED = "account_refused:"     # kv, with an agent's name after it: account_refusal_note's mark


def account_refused(agent, runtime=None, reads=None):
    """The provider's refusal of the agent's account on its own runtime, {"at", "runtime", "code"}, while it stands: no
    turn of that runtime worked after it (account_refusal_note) and no sign-in of it, of any account, ended done after
    it, from this agent's row or from that of an agent that keeps the same sign-in. None otherwise, also for a runtime
    that the agent no longer runs or that is not `runtime`. reads: agent_reads(), in a read of the state, which reads
    each table once."""
    raw = kv_get(ACCOUNT_REFUSED + agent) if reads is None else reads.refused.get(agent)
    try:
        mark = json.loads(raw) if raw else None
    except ValueError:
        return None
    own = (agents().get(agent) or {}).get("runtime")
    if not isinstance(mark, dict) or mark.get("runtime") != own or runtime not in (None, own):
        return None
    return None if newest_sign_in(agent, own, reads) > float(mark.get("at") or 0) else mark


def refuses_account(kind, data, runtime):
    """True for a session record that is the refusal of the session's account by the provider of `runtime` (its entry's
    account_refusals, lifecycle.RUNTIMES). Not a subagent's record, which ends no turn of the session, and not the
    refusal of another provider: a session from before a change of the agent's runtime says nothing of the new one."""
    return bool(kind == "error" and runtime and not data.get("parent") and
                data.get("code") in runtime_fact(runtime, "account_refusals", ()))


def account_refusal_note(agent, records, t0):
    """helper_events and conversation_records, for the records of a session of the agent's own runtime that they
    stored: the mark of account_refused when the newest of its account refusals and its turns that worked is a refusal,
    and none when it is a turn that worked (a cancelled one proves nothing). A batch with neither leaves the mark as it
    is, and so does one that is older than the mark.

    It is dated by its own record, and never after the hub's clock: a batch that comes late, from before a sign-in,
    holds nobody after it. A session from before the sign-in counts as any other, because Claude Code takes a new
    sign-in in a process that already runs (measured once on 23 November 2026, on Linux with 2.1.311: a session that
    began at 08:52 was refused until 13:27 and worked at 13:37:08, 16 seconds after the new sign-in was written; a Mac,
    whose sign-in is in the Keychain, is not measured). What a session says of an account that the agent left is not
    in `records` (left_records)."""
    own = (agents().get(agent) or {}).get("runtime")
    newest, at = None, None
    for _, ts, kind, data in records:
        if refuses_account(kind, data, own):
            newest, at = data["code"], min(ts or t0, t0)
        elif kind == "result" and not data.get("parent") and data.get("stop_reason") not in ("error", "cancelled"):
            newest, at = "worked", min(ts or t0, t0)
    key = ACCOUNT_REFUSED + agent
    try:
        mark = json.loads(kv_get(key) or "null")
    except ValueError:
        mark = None
    if newest is None or isinstance(mark, dict) and float(mark.get("at") or 0) > at:
        return
    if newest == "worked":
        if mark is not None:
            kv_set(key, None)
        return
    was = account_refused(agent)
    kv_set(key, json.dumps({"at": at, "code": newest, "runtime": own}))
    if was is None and account_refused(agent):
        log("hub", f"{agent}: its provider refused its account ({newest}); it waits for a sign-in")


def account_refused_words(agent, runtime):
    """What the line reads of an agent that waits for its sign-in: why, in a few words. One that its machine says is
    signed out (a sign-in that failed after its sign-out) is signed out, whatever its account was."""
    hold = renewal_hold(agent, runtime)
    if hold:
        return (f"the Claude sign-in of {agent} was renewed with another account" if hold["account_email"] else
                f"nobody can read yet which account the renewed Claude sign-in of {agent} is of")
    if account_refused(agent) and signed_in_now(agent, runtime) is not False:
        return f"{runtime_label(runtime)} refuses the account that {agent} is signed in with"
    return f"{agent} is not signed in to {runtime_label(runtime)}"


def sign_in_refusal(t):
    """The refusal of the newest turn of task row `t`'s current attempt by its provider for want of a sign-in
    (AUTH_FAILED), with no turn that worked after it: {"attempt", "at": when the hub stored it, "worked": whether a turn
    of that attempt had worked before it}, or None. helper_events writes the mark when such a record arrives and takes
    it away when a turn of that attempt works, so that no reader scans an attempt's records, which have no limit.
    read_row only."""
    row = read_row("SELECT v FROM kv WHERE k=?", (SIGN_IN_REFUSED + str(t["id"]),))
    try:
        mark = json.loads(row["v"]) if row else None
    except ValueError:
        mark = None
    return mark if isinstance(mark, dict) and mark.get("attempt") == t["attempt"] else None


def sign_in_refusal_note(tid, attempt, records, t0, runtime=None, left=False):
    """helper_events, for the batch of records of task `tid`'s current attempt that it stored: the mark of
    sign_in_refusal when the newest of its refusals and its turns that worked is a refusal, and none when it is a turn
    that worked. A batch with neither leaves the mark as it is.

    left: a usage limit in the batch is of an account that the agent left (start_limit), which that session keeps. It
    counts as a refusal too, and the mark says so ("left"): the agent is signed in, with another account, so the task's
    new start is due at once (sign_in_restart_due)."""
    newest, code = None, None
    for _, _, kind, data in records:
        if kind == "error" and data.get("code") == AUTH_FAILED or refuses_account(kind, data, runtime) or \
                left and kind == "error" and data.get("code") == "usage_limit":
            newest, code = "refused", data.get("code")
        elif kind == "result" and data.get("stop_reason") != "error":
            newest = "worked"
    key = SIGN_IN_REFUSED + str(tid)
    if newest == "refused":
        worked = bool(read_row("SELECT 1 FROM thread_events WHERE task=? AND attempt=? AND type='result' AND "
                               "json_extract(data, '$.stop_reason')<>'error' LIMIT 1", (tid, attempt)))
        kv_set(key, json.dumps({"attempt": attempt, "at": t0, "worked": worked, "code": code,
                                **({"left": True} if code == "usage_limit" else {})}))
    elif newest == "worked" and kv_get(key) is not None:
        kv_set(key, None)


def signed_in_after(agent, at):
    """True when the agent's own runtime was found signed in after `at`: a reading of its machine taken after it says
    so (machine_said dates a reading by when it was taken), or a sign-in of it finished after it."""
    runtime = (agents().get(agent) or {}).get("runtime")
    said, read_at = machine_said(agent, runtime)
    done = finished_sign_in(agent, runtime)
    return bool(said is True and read_at is not None and read_at > at or done and done > at)


def sign_in_restart_due(t):
    """True when the session of task row `t` was refused for want of a sign-in and its agent is signed in since: it
    starts again in a new session (liveness), because a session that ran signed out is not trusted to take the new
    credential, and the messages that wait for it go there. A sign-in that finished after the refusal always counts.
    The machine's word alone does not count for a session that the hub started that way and that never had a turn that
    worked: that is a sign-in that the provider ended while the machine says that it is signed in, which a new session
    does not put right, and its empty turns reach its requester as any others do (turn_end_check).

    A session at the usage limit of an account that its agent left (sign_in_refusal_note `left`) is always due: the
    sign-in that it needs was there before its refusal."""
    refused = sign_in_refusal(t)
    a = agents().get(t["owner"]) or {}
    if refused is None or not own_runtime_task(a, t["needs"]):
        return False
    if refused.get("left"):
        return True
    done = newest_sign_in(t["owner"], a.get("runtime"))
    if done and done > refused["at"]:
        return True
    if not refused.get("worked"):
        started = read_row("SELECT reason FROM attempts WHERE task=? AND attempt=?", (t["id"], t["attempt"]))
        if started is not None and started["reason"] == SIGNED_IN:
            return False
    return signed_in_after(t["owner"], refused["at"])


def refusal_waits(t):
    """True while task row `t`'s session waits after its provider refused its newest turn for want of a sign-in: for
    the machine's next word, while its newest report is from before the refusal and still fresh (status_now asked for
    it; a machine that stops reporting ends the wait); or for its fresh start, while that is due and can come now
    (liveness: not while the task is parked, or while fresh_refusal keeps its session for a running turn, a prompt,
    a job or a background command, whose lines then go to it as before). Every other case ends the wait, and the
    task's turn is decided as any other's."""
    refused = sign_in_refusal(t)
    if refused is None:
        return False
    _, read_at = machine_said(t["owner"], (agents().get(t["owner"]) or {}).get("runtime"))
    if read_at is not None and read_at <= refused["at"]:
        return True
    return sign_in_restart_due(t) and not parked(t["id"]) and fresh_refusal(t, t["attempt"]) is None


def sign_in_waits(t):
    """True while task row `t`'s session waits for its agent's sign-in: its runtime is signed out (waits_for_sign_in),
    or its newest turn was refused for want of it (refusal_waits). Deliberate quiet: no "nothing is waiting" goes into
    it (live_reason), and no line of the delivery either."""
    return waits_for_sign_in(t) or refusal_waits(t)


def finished_sign_in(agent, runtime, installed=False, reads=None, renewals=True):
    """When the newest sign-in of that runtime on the agent's machine ended done, or None: a sign-in job, or an
    install or a preparation that ended done at its sign-in step, which the server service reaches only once the
    runtime is installed and signed in (server.py sign_in_step). An install whose sign-in was skipped (`none` on a
    model account or a runtime with no sign-in; `at_the_mac` during a new Mac's sitting) never counts. installed: only
    those server jobs, which also installed it. renewals=False leaves out a renewal, which changes no account."""
    if runtime not in LOGIN_RUNTIMES:
        return None
    # a sign-in job is the sign-in of its whole server account (T-13014, login_match)
    if reads is not None and not installed:            # agent_reads(): every agent's, read once
        job, login = reads.jobs.get((agent, runtime)), reads.logins.get((agent, runtime))
        unit = reads.unit_logins.get(unit_key(sign_in_unit(agent, runtime, reads)))
        return max([t for t in (job, login, unit) if t], default=None)
    skip_install = bool(lifecycle.model_account(team_read(), agents().get(agent)))
    job = q1("SELECT MAX(updated) t FROM server_jobs WHERE agent=? AND runtime=? AND state='done' AND step='sign_in' "
             "AND kind IN ('install','prepare') AND NOT (kind='install' AND (? OR EXISTS ("
             "SELECT 1 FROM mac_setups m WHERE m.server=server_jobs.server AND m.agent=server_jobs.agent "
             "AND (m.state IN ('add','waiting') OR server_jobs.created<=m.updated))))",
             (agent, runtime, 1 if skip_install else 0))["t"]
    if installed:
        return job
    match, values = login_match(agent, runtime)
    login = q1(f"SELECT MAX(updated) t FROM signin_jobs WHERE {match} AND runtime=? AND state='done'"
               + ("" if renewals else " AND renew IS NULL"), (*values, runtime))["t"]
    return max([t for t in (job, login) if t], default=None)


def status_now(agent):
    """Ask the agent's helper for its status now (event and helper feature status_now): a server job on its machine,
    an install or a preparation, changed what its runtimes are, and its next report would come on its own clock, up to
    five minutes later (live_changes). Only to a helper that knows the kind, and one at a time."""
    st = q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
    if agent not in agents() or not st or "status_now" not in (json.loads(st["data"]).get("features") or []):
        return
    if not q1("SELECT id FROM events WHERE agent=? AND kind='status_now' AND helper_ack IS NULL", (agent,)):
        emit(agent, "status_now", "Send this machine's status now.")


def untimed(value):
    """A reading without its times (`…_at` keys) and its age: what a report says, not when (live_changes). A report
    that differs from the last one only there changes nothing the owner reads at once."""
    if isinstance(value, dict):
        return {k: untimed(v) for k, v in value.items() if not k.endswith("_at") and k != "reading_age"}
    if isinstance(value, list):
        return [untimed(v) for v in value]
    return value


def said(reading):
    """What a machine's or a server's reading says (untimed), without what it measures: its load, its agent's use and
    the room for its browsers change at every reading, and the apps read them on their own clock."""
    return untimed({k: v for k, v in reading.items() if k not in ("load", "use", "room")})


def machine_said(agent, runtime, reads=None):
    """The machine's own reading with the time it was taken: (True/False/None, read_at or None). read_at is the
    report's arrival less the age its helper gave the reading (`reading_age`), so a reading that was taken before a
    sign-in but arrived after it is older than that sign-in, as it is (live_changes).

    **The time is what keeps a replace alive.** A sign-in that begins while the runtime is signed in — the owner
    wants another account of the same provider — must not be closed by a reading taken before its sign-out, which
    still says "signed in" about the account he is leaving. So `end_signed_in_waits` asks when the machine said it,
    and a reading older than the job's own last step decides nothing."""
    entry, read_at = machine_entry(agent, runtime, reads)
    return (entry or {}).get("signed_in"), read_at


def machine_entry(agent, runtime, reads=None):
    """(that runtime's entry of the machine's own reading, or None; read_at or None), as machine_said dates it: the
    reader of `signed_in` (machine_said) and of the sign-in's date (signin_ends_said)."""
    row = q1("SELECT data, reported FROM machine_status WHERE agent=?", (agent,)) if reads is None \
        else reads.status.get(agent)                    # agent_reads(): every agent's, read once
    if not row or now() - row["reported"] > MACHINE_STALE:
        return None, None
    data = json.loads(row["data"]) if reads is None else reads.data(agent)
    read_at = row["reported"] - reading_age_of(data.get("reading_age"))
    for where in (data.get("runtimes") or {}, {(data.get("runtime") or {}).get("name"): data.get("runtime") or {}}):
        if runtime in where and isinstance(where[runtime], dict):
            return where[runtime], read_at
    return None, read_at


def signin_ends_said(agent, runtime):
    """(the date of that runtime's sign-in in the machine's own reading, or None; read_at or None): what a renewal of the
    design's piece 2 must move later, and what the manager will hear of (piece 3)."""
    entry, read_at = machine_entry(agent, runtime)
    ends = (entry or {}).get("signin_ends")
    return (ends if isinstance(ends, int) and not isinstance(ends, bool) else None), read_at


def end_signed_in_waits(agent, t0=None):
    """A sign-in the machine has already made is over, whoever was waiting for it.

    The owner signs in on the provider's own page, and that takes as long as it takes: he opens a browser, finds his
    password, passes a second factor, types a device code. No wait on a machine can be the measure of that, and every
    one of them was: the helper gave the runtime three minutes to report itself signed in, and a server service
    fifteen. So **the machine's own report is what says the sign-in worked**, and this is where that report arrives.
    An open sign-in of that runtime ends here, and so does the job that waits at its sign-in step.

    The owner, 19 October 2026, on an agent he had just added: "I entered the code, signed in but the app still said
    waiting for sign in?" Codex had taken his code, the credential was on the machine, its helper was reporting that
    the runtime was signed in — and the install job still sat at needs_owner with the code on the screen, because
    nothing read the one thing that knew. The screen follows the machine now, and never a clock.
    """
    t0 = t0 or now()
    held_said(agent)
    renewal_cards(t0, opens=False)
    # a renewal, and a switch that keeps the old account, begins and ends while the machine says "signed in", so that
    # word ends none: their helper's own report does (renewal_report, login_report)
    for row in q(f"SELECT * FROM signin_jobs WHERE agent=? AND renew IS NULL AND keeps IS NULL AND {LOGIN_OPEN}",
                 (agent,)):
        # **A replace is not over because the machine still says what it said.** Its first half signs the runtime
        # out of the account the owner is leaving, so while that runs the machine goes on reporting "signed in"
        # about that very account — and the news this function waits for is about the next one. So a job that has
        # not signed out yet ends here on nothing, and after it has, only a reading taken since its last step
        # counts. Without the two of them the owner's Use another account would be marked done before its link
        # ever reached him.
        if row["state"] == "signing_out":
            continue
        entry, when = machine_entry(agent, row["runtime"])
        if not entry or entry.get("signed_in") is not True or (when or 0) <= row["updated"]:
            continue
        # **Nor while its helper still holds the work of that account** (`signin_held`, renewal_hold): the reading is of
        # the wrong account, which the helper signs out first, or the helper stopped before it ended its hold. A done
        # here would make the hub alone forget the hold, and the agents would wait with no line and no card. The
        # helper's own done or a reading without that word ends the job; with neither it runs out, and the hold stays.
        if entry.get("signin_held") is True:
            continue
        q("UPDATE signin_jobs SET state='done', detail=NULL, updated=? WHERE id=?", (t0, row["id"]))
        LIVE_LOGINS.pop(row["id"], None)        # the link and any code go, as on any other end of a sign-in
        log("hub", f"{agent}: sign-in L-{row['id']} ({row['runtime']}) done, as that machine reports it")
        signed_in_beside(agent)
        sign_in_resumes(agent, row["runtime"])
    # The sign-in is the last step of both an install and a preparation, so a job that waits there is finished when
    # the machine is signed in. Its words go with its prompt: the app says what a finished job of that kind did.
    for row in q("SELECT * FROM server_jobs WHERE agent=? AND state='needs_owner' AND step='sign_in'", (agent,)):
        entry, when = machine_entry(agent, row["runtime"])
        if not entry or entry.get("signed_in") is not True or (when or 0) <= row["updated"] or \
                entry.get("signin_held") is True:       # its agents still wait, as above
            continue
        q("UPDATE server_jobs SET state='done', step='sign_in', detail=NULL, prompt=NULL, updated=? WHERE id=?",
          (t0, row["id"]))
        log("hub", f"server {row['server']}: job {row['id']} ({row['kind']} {agent}) done, as that machine reports "
                   f"{runtime_label(row['runtime'])} signed in")
        signed_in_beside(agent)             # that sign-in is also the one of each agent beside it
        sign_in_resumes(agent, row["runtime"])


def sign_out_busy(name):
    """What a sign-out would stop of this agent, or None: switch_busy's facts, but for an agent that a usage limit
    holds, its owner messages that wait for a reply do not count. They wait for the end of that hold, and changing the
    account is how the owner ends it (limit_account): with them, the one agent that needed another account could
    not get one.

    Nor does the desktop that a browser or screen task holds (desktop_busy). That holds off a new task of that kind and
    a change of runtime (switch_busy), and it lasts until the task's session is closed. A sign-out stops turns, and
    running_turns counts a turn of such a task as any other. On 23 November 2026 the account of the agent on a Mac was
    refused at each turn, and it could get no other one: its browser task, which ran no turn, stood as work that a
    sign-out stops, and the owner's Stop did not help, because a held task is open and still holds the desktop. It
    counts while the agent's helper is silent: running_turns passes over a silent helper, so nobody knows its turn."""
    busy = switch_busy(name)
    if busy is None:
        return None
    if helper_online(name, now()):
        busy = dict(busy, desktop=None)
    # and for one whose provider refuses its account (account_refused; the agents of one sign-in share it, and a chat's
    # own refusal sets no mark), whose chats wait for the sign-in that ends it
    own = (agents().get(name) or {}).get("runtime")
    if busy["chats_waiting"] and (active_limit(name) or
                                  any(account_refused(n, own) for n in same_sign_in(name))):
        busy = dict(busy, chats_waiting=0)
    return busy if any(busy.values()) else None


def busy_words(busy):
    """What keeps an agent occupied, in the owner's own words. The same facts `switch_busy` gives a switch, because
    a sign-out stops the agent exactly as a switch does."""
    parts = []
    if busy.get("open_tasks"):      # the owner reads words, never a task's code (a turn runs in each one)
        parts.append("%d task%s running" % (len(busy["open_tasks"]), "" if len(busy["open_tasks"]) == 1 else "s"))
    if busy.get("chats_waiting"):
        parts.append("%d chat%s waiting" % (busy["chats_waiting"], "" if busy["chats_waiting"] == 1 else "s"))
    if busy.get("desktop"):
        parts.append("a browser or screen task open")
    if busy.get("checks"):
        parts.append("%d check%s running" % (len(busy["checks"]), "" if len(busy["checks"]) == 1 else "s"))
    if busy.get("jobs"):
        parts.append("%d credential job%s open" % (len(busy["jobs"]), "" if len(busy["jobs"]) == 1 else "s"))
    return ", ".join(parts) or "work open"


def open_sign_in_words(row):
    """Why another sign-in does not start beside open sign-in `row`: each kind waits for the other one's end."""
    who = shown_role(row["agent"])
    if not row["renew"]:
        return (f"{who} has an open {runtime_label(row['runtime'])} sign-in. Finish that one or let it run out, then "
                "try again.")
    return f"The Claude sign-in of {who} is being renewed. " + (
        "Wait until that has finished, then try again." if row["phase"] else "Finish or cancel that first.")


def start_machine_login(agent, runtime, replace=False, renew=False):
    """POST /ui/machines/<agent>/signin: ask this machine to start its runtime's own sign-in. One at a time. `renew` is
    another action, with rules of its own: start_renewal.

    **`replace` is how an owner uses a DIFFERENT account of the same provider**, and it is the whole reason this
    route has a second half. No provider starts a second sign-in while one is live, so without it the answer was
    "its own sign-out comes first" — a step Founderizer had nowhere, which made the app's own button inert. The
    owner, 20 October 2026, had a manager at 92% of its weekly allowance and an idle account beside it.

    With Claude, on a helper with SWITCH_FEATURE, the old account stays until the new one is in (`keeps`): it begins at
    `starting`, no running work refuses it, and an end without the new account changes nothing.

    Every other replace signs the runtime out first and then signs it in, as one job (state `signing_out`, then the
    ordinary sign-in). It **stops that agent** until the sign-in is finished, so it is refused while the agent has
    work open, in the same words a switch is: nothing is signed out from under a running task."""
    a = agents().get(agent)
    if a is None:
        raise Refusal(404, code="no_such_agent")
    why = no_sign_in(runtime, "that")       # a runtime the fleet knows and drives no sign-in for says why itself
    if why:
        raise Refusal(409, why)
    if runtime not in LOGIN_RUNTIMES:
        raise Refusal(400, "Choose Claude or ChatGPT.")
    if renew:
        return start_renewal(agent, runtime)
    open_one = open_login(agent)
    # never another provider's link for the one asked for, and never a renewal's for a sign-in or a switch
    if open_one and (open_one["renew"] or open_one["runtime"] != runtime):
        raise Refusal(409, open_sign_in_words(open_one))
    if open_one:
        return {"agent": agent, "login": login_view(open_one, live=False), "changed": False}
    said = signed_in_now(agent, runtime)
    signed_in = said is True
    # its provider refuses the account that the machine holds (account_refused): its sign-in replaces that one
    replace = replace or account_refused(agent, runtime) is not None
    can_keep = runtime in RENEW_RUNTIMES and SWITCH_FEATURE in helper_features(agent)
    keeps = bool(replace) and can_keep          # also where no reading says "signed in": the helper looks for itself
    if signed_in and not replace:
        raise Refusal(409, f"{runtime_label(runtime)} is signed in on this server." + (
            "" if can_keep else " Switching accounts will sign out the current account first."))
    if signed_in and not keeps and runtime not in LOGIN_OUT_RUNTIMES:
        raise Refusal(409, (f"Founderizer can't sign you out of {runtime_label(runtime)} on this server. To switch "
                            "accounts, sign out on the server, then sign in with the other account."))
    if not q1("SELECT last_seen FROM agents WHERE name=? AND last_seen>?", (agent, now() - MACHINE_STALE)):
        raise Refusal(409, f"{shown_role(agent)} isn't responding. Check that its server is on.")
    # **A sign-out stops every agent that keeps this sign-in**, not only the one whose row the owner pressed: the agents
    # of one OS user keep one sign-in of each provider (sign_in_agents), so a switch from one agent's row signed the
    # others out in the middle of a running turn. And a replace while no recent reading says (None) can meet a
    # sign-in that is there, which the provider's own new sign-in can remove at its start (fleet.Helper, `another`).
    signs_out = not keeps and (signed_in or replace and said is None)
    for name in ([agent] + sign_in_shared(agent).get(runtime, []) if signs_out else []):
        busy = sign_out_busy(name)
        if busy and name == agent:
            raise Refusal(409, (f"{shown_role(agent)} has {busy_words(busy)}. Signing out will stop it. "
                                "Finish or stop it first."))
        if busy:
            raise Refusal(409, (f"{shown_role(name)} uses the same {runtime_label(runtime)} account on this server and "
                                f"has {busy_words(busy)}. Signing out will stop that work too. Finish or "
                                "stop it first."))
    t0, state = now(), "signing_out" if signed_in and not keeps else "starting"
    # one job for one server account (T-13014): its unit, and the account that the unit named last
    server, _, who = sign_in_unit(agent, runtime)
    uid = who if isinstance(who, int) else None
    expected = expected_account(agent, runtime)
    # a renewal at a usage limit gives way: the owner's switch to another account is his way out of that limit
    for row in q(f"SELECT * FROM signin_jobs WHERE unit=? AND renew=1 AND {LOGIN_OPEN}",
                 (unit_key((server, runtime, who)),)):
        end_renewal(row, "canceled", "canceled", t0=t0)
    lid = ins("INSERT INTO signin_jobs(agent,runtime,state,created,updated,server,uid,unit,expected,keeps) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)",
              (agent, runtime, state, t0, t0, server or None, uid, unit_key((server, runtime, who)), expected,
               1 if keeps else None))
    # replace: the helper signs the runtime out first. switch: it keeps the old account until the new one is in. another:
    # the owner asked for another account, also where this hub's reading says that the runtime is signed out: then the
    # helper asks no account read whether the sign-in that the machine keeps works (fleet.Helper.sign_in_works), and
    # starts the provider's sign-in. unit: the server account that the job is for, which the helper checks against its
    # own (a report of another fails the job); sent_at: when the hub sent it, in ms; expect: the account that the unit
    # named last, or null.
    emit(agent, "login", f"Sign in to {runtime_label(runtime)}",
         extra={"login": lid, "runtime": runtime, "replace": signed_in and not keeps, "another": bool(replace),
                **({"switch": True} if keeps else {}),
                "unit": {"server": server or None, "provider": runtime, "uid": uid,
                         "os_user": os_user_name_own(agent) if uid is not None else None},
                "sent_at": int(time.time() * 1000), "expect": {"email": expected}})
    log("owner", f"asked {agent} to sign in to {runtime_label(runtime)}"      # never a code and never a link
                 + (" with another account" if signed_in else "") + f" (L-{lid})")
    return {"agent": agent, "changed": True,
            "login": login_view(q1("SELECT * FROM signin_jobs WHERE id=?", (lid,)), live=False)}


def start_renewal(agent, runtime):
    """start_machine_login with `renew`: sign the same account in again while its agents work (RENEW_FEATURE). Nothing
    is signed out, so no running work refuses it. One attempt for one server account (sign_in_unit): a second press, a
    second device and another agent of that account get the open one, `changed` false. A sign-in or a switch is another
    action and is never joined, either way.

    The helper gets the account that must come back (`expect`), so the hub starts only when it knows its email and its
    organization. After an approval that may have brought another account those are the ones of that attempt
    (renewal_first), and so is the old end, as long as the machine reads another organization or its helper holds the
    work (renewal_hold): a reading of now is the wrong account's. A helper that holds the work of an attempt which this
    hub has no record of leaves nothing to go by, so the hub refuses in words (renewal_unknown)."""
    if runtime not in RENEW_RUNTIMES:
        raise Refusal(400, "Only a Claude sign-in can be renewed.")
    open_one = open_login(agent)
    server, _, uid = unit = sign_in_unit(agent, runtime)
    mine = q1(f"SELECT * FROM signin_jobs WHERE unit=? AND renew=1 AND {LOGIN_OPEN}", (unit_key(unit),))
    if mine:
        return {"agent": agent, "login": login_view(mine, live=False), "changed": False}
    if open_one:
        raise Refusal(409, open_sign_in_words(open_one))
    name = shown_role(agent)
    if not q1("SELECT last_seen FROM agents WHERE name=? AND last_seen>?", (agent, now() - MACHINE_STALE)):
        raise Refusal(409, f"{name} isn't responding. Check that its server is on.")
    if RENEW_FEATURE not in helper_features(agent):
        raise Refusal(409, f"Update Founderizer on {server} first. Then renew the sign-in.")
    if signed_in_now(agent, runtime) is False or account_refused(agent, runtime):
        raise Refusal(409, "Claude isn't signed in on this server. Sign in instead.")
    expected, (org, ends) = expected_account(agent, runtime), renewal_facts(agent, runtime)
    first = renewal_first(agent, runtime)
    if first:
        ends = first["ends_before"] if org != first["expected_org"] or renewal_hold(agent, runtime) else ends
        org = first["expected_org"]
    elif renewal_lost(agent, runtime):
        raise renewal_unknown(agent, lost=True)
    if not isinstance(uid, int) or not expected or not org:
        status_now(agent)
        raise renewal_unknown(agent)
    t0 = now()
    lid = ins("INSERT INTO signin_jobs(agent,runtime,state,created,updated,server,uid,unit,expected,expected_org,"
              "ends_before,renew) VALUES(?,?,'starting',?,?,?,?,?,?,?,?,1)",
              (agent, runtime, t0, t0, server or None, uid, unit_key(unit), expected, org, ends))
    row = q1("SELECT * FROM signin_jobs WHERE id=?", (lid,))
    emit(agent, "login", "Renew the Claude sign-in", extra=renewal_event(row))
    log("owner", f"asked {agent} to renew its Claude sign-in (L-{lid})")      # never a code and never a link
    return {"agent": agent, "changed": True, "login": login_view(row, live=False)}


def renewal_event(row):
    """What the `login` event of renewal `row` tells its helper: the server account and the account that must come back.
    No replace and no another: nothing is signed out."""
    return {"login": row["id"], "runtime": row["runtime"], "renew": True,
            "unit": {"server": row["server"], "provider": row["runtime"], "uid": row["uid"],
                     "os_user": os_user_name_own(row["agent"])},
            "sent_at": int(time.time() * 1000), "expect": {"email": row["expected"], "org": row["expected_org"]}}


def unit_said(agent, runtime, key):
    """(value, read_at) of the newest reading of this agent's server account that says `key` of that runtime, from any
    of its agents' helpers, which all read the one sign-in; (None, None) when none does."""
    found = (None, None)
    for name in unit_agents(sign_in_unit(agent, runtime)):
        entry, read_at = machine_entry(name, runtime)
        value = (entry or {}).get(key)
        if value is not None and (found[1] is None or read_at > found[1]):
            found = (value, read_at)
    return found


def renewal_facts(agent, runtime):
    """(organization, end in seconds) of the sign-in that this server account has now, each None when unknown. A sign-in
    that ended done after a reading was taken is newer than it: a renewal names both itself, and any other sign-in can
    be another account's, so nothing is known until the next reading."""
    match, values = login_match(agent, runtime)
    done = q1(f"SELECT account_org, ends_after, updated FROM signin_jobs WHERE {match} AND runtime=? AND state='done' "
              "ORDER BY updated DESC, id DESC LIMIT 1", (*values, runtime))
    said = {key: unit_said(agent, runtime, key) for key in ("org", "signin_ends")}
    return tuple(done[own] if done and done["updated"] >= (said[key][1] or 0) else said[key][0]
                 for key, own in (("org", "account_org"), ("signin_ends", "ends_after")))


def renewal_first(agent, runtime):
    """The newest renewal of this agent's server account that may have left another account there, or None: it ended
    with another account, nobody could read which one (RENEW_REASONS), or its helper holds the work (renewal_hold). Its
    `expected` and `expected_org` stay the right account until a sign-in of any kind ended done, also when the hold is
    over: whatever the machine and the runtime name until then can be the account that nobody wanted."""
    row = read_row(f"SELECT * FROM signin_jobs WHERE unit=? AND {RENEW_SETTLES} ORDER BY id DESC LIMIT 1",
                   (unit_key(sign_in_unit(agent, runtime)),))
    return row if row and row["state"] != "done" else None


def renewal_lost(agent, runtime):
    """True when a helper of this server account says that it holds the work (`signin_held`), after the newest sign-in
    that ended done, and this hub has no attempt that began the hold (renewal_first): the agent that ran it was removed
    and made again, or the hub's records are older than the hold."""
    held, read_at = unit_said(agent, runtime, "signin_held")
    done = q1("SELECT MAX(updated) t FROM signin_jobs WHERE unit=? AND state='done'",
              (unit_key(sign_in_unit(agent, runtime)),))
    return held is True and read_at > (done["t"] or 0)


def renewal_handed_on(agent):
    """Inside a transaction, before the sign-ins of an agent that leaves the fleet or its server are deleted: the newest
    row that says which account of a server account is right (renewal_first, or a sign-in that ended done after it) goes
    to another agent of that account. Without it a renewal by one of those would expect the account of a wrong
    approval. A renewal that runs, with the owner's approval on its way to Claude, ends here as not known: its helper
    reports no more, and the reading of the other agent's helper says what came of it (held_said, renewal_checks). Only
    where a renewal ran: every other sign-in goes with its agent, as before."""
    in_transaction("renewal_handed_on")
    for unit, runtime in DB.execute("SELECT DISTINCT unit, runtime FROM signin_jobs WHERE renew=1 AND unit IN "
                                    "(SELECT unit FROM signin_jobs WHERE agent=?)", (agent,)).fetchall():
        heir = next((name for name in agents() if name != agent and
                     unit_key(sign_in_unit(name, runtime)) == unit), None)
        if heir:
            DB.execute("UPDATE signin_jobs SET state='failed', reason='not_known', detail=?, phase=NULL, "
                       "check_at=NULL, updated=? WHERE agent=? AND unit=? AND renew=1 AND state='signing_in'",
                       (RENEW_WORDS["not_known"], now(), agent, unit))
            DB.execute("UPDATE signin_jobs SET agent=? WHERE agent=? AND id=(SELECT MAX(id) FROM signin_jobs "
                       f"WHERE unit=? AND {RENEW_SETTLES})", (heir, agent, unit))


def renewal_hold(agent, runtime):
    """The newest renewal of this agent's server account after which its helper holds the account's work (`held`),
    because Claude Code saved another account than the expected one or nobody could read which one, or None. No session
    of any of its agents starts or gets a line then (needs_sign_in). Each renewal that starts during a hold takes the
    account and the old end from it, so they stay those of the attempt that began it. The hold ends with a sign-in of
    any kind that ended done, with a later word of that helper that it holds nothing (renewal_report, held_said), and
    with the agent that ran it, when it leaves the fleet or that server account: then another agent of the account has
    the row (renewal_handed_on), and the reading of its own helper says whether that one holds the work."""
    if runtime not in RENEW_RUNTIMES or not read_row("SELECT 1 FROM signin_jobs WHERE held=1 LIMIT 1"):
        return None
    key = unit_key(sign_in_unit(agent, runtime))
    row = read_row("SELECT * FROM signin_jobs WHERE unit=? AND (held IS NOT NULL OR state='done') "
                   "ORDER BY id DESC LIMIT 1", (key,))
    if not row or not row["held"] or row["agent"] != agent and (
            row["agent"] not in agents() or unit_key(sign_in_unit(row["agent"], runtime)) != key):
        return None
    return row


def held_said(agent):
    """The machine's reading says whether this helper holds the work of its sign-in (`signin_held`), which can change
    with no report of a renewal: it read the right account again, or somebody signed in on the server itself. Only a
    reading that was taken after the renewal's own last word, and nothing while one runs, whose reports say it. Kept in
    the row, so that a helper that goes silent later changes nothing."""
    for runtime in RENEW_RUNTIMES:
        entry, read_at = machine_entry(agent, runtime)
        if entry is None:
            continue
        held = entry.get("signin_held") is True
        row = renewal_hold(agent, runtime) or q1("SELECT * FROM signin_jobs WHERE unit=? ORDER BY id DESC LIMIT 1",
                                                 (unit_key(sign_in_unit(agent, runtime)),))
        if row and row["renew"] and row["agent"] == agent and row["state"] in ("failed", "canceled") and \
                read_at > row["updated"] and held != bool(row["held"]):
            q("UPDATE signin_jobs SET held=? WHERE id=?", (1 if held else 0, row["id"]))
            log("hub", f"{agent}: its helper {'holds' if held else 'no longer holds'} the work of the sign-in of "
                       f"renewal L-{row['id']}, as its reading says")


def end_renewal(row, state, reason, detail=None, t0=None, update=None):
    """Renewal `row` ended without a sign-in that the hub takes as new: failed or canceled, with its reason
    (RENEW_REASONS). update: its helper's report, whose signed_in, held and account say what the machine is left with;
    without a word of held, the last one of this renewal stays. A machine that is left with no sign-in gets the ordinary
    sign-in card at once (renewal_signed_out)."""
    update, t0 = update or {}, t0 or now()
    account = update.get("account") or {}
    if update.get("held") and not account.get("email") and reason in ("canceled", "timed_out", "refused"):
        before = renewal_hold(row["agent"], row["runtime"])     # no approval came, so the account is the one of before
        account = {"email": before["account_email"], "org": before["account_org"],
                   "verified": before["account_verified"]} if before else account
    words = detail or RENEW_WORDS[reason]
    held = row["held"] if update.get("held") is None else update["held"]
    q("UPDATE signin_jobs SET state=?, reason=?, detail=?, phase=NULL, check_at=NULL, timed_out=?, signed_in=?, "
      "held=?, account_email=?, account_org=?, account_verified=?, updated=? WHERE id=?",
      (state, reason, words, 1 if update.get("timed_out") else None, update.get("signed_in"), held,
       account.get("email"), account.get("org"), 1 if account.get("email") and account.get("verified") else 0, t0,
       row["id"]))
    LIVE_LOGINS.pop(row["id"], None)
    log("hub", f"{row['agent']}: renewal L-{row['id']} ({row['runtime']}) {state}: {reason}"
               + ("" if update.get("signed_in") is None else f", signed in: {update['signed_in']}")
               + (", its helper holds the work of that account" if held else ""))
    if update.get("signed_in") is False:
        renewal_signed_out(row["agent"], row["runtime"])
    else:
        renewal_cards(t0, opens=bool(held))     # a hold asks the owner at once, also when no reminder was due


def renewal_unproven(row, update):
    """Why a `done` of renewal `row` proves no new sign-in, in a few words with no address, or None: the account that
    came back, verified, is the expected one, its end is later than the old one, and a fresh request worked on it. A
    report that leaves one of them out proves nothing (L-103, 28 December 2026: done, and no email)."""
    account, renewed = update["account"] or {}, update["renewed"] or {}
    before = [end for end in (row["ends_before"], renewed.get("ends_before")) if end is not None]
    after = renewed.get("ends_after")
    if account.get("verified") is not True or not account.get("email") or not account.get("org"):
        return "no verified account"
    if account["email"].casefold() != (row["expected"] or "").casefold():
        return "another email"
    if account["org"] != row["expected_org"]:
        return "another organization"
    if not before or after is None or after <= max(before):
        return "no later end"
    return None if renewed.get("request_ok") is True else "no fresh request that worked"


def renewal_report(row, update):
    """login_report for renewal `row`. The same report twice gets the same answer twice, because the first answer can be
    lost: the helper goes on with the approval only on a 200 to its `saving` (RENEW_PHASES)."""
    agent, lid, state, phase, t0 = row["agent"], row["id"], update["state"], update["phase"], now()
    unit = update["unit"]
    if row["state"] not in LOGIN_STATES:
        if state == row["state"] == "failed" and update["reason"]:
            # the hub gave it up first (expire_logins), and only this report says what the machine is left with
            end_renewal(row, "failed", update["reason"], update["detail"], row["updated"], update)
        elif state != row["state"] and (state, row["state"]) != ("done", "failed"):
            raise Refusal(409, f"this sign-in is {row['state']}")
        return {"ok": True, "state": row["state"]}
    if unit is not None and (unit.get("provider", row["runtime"]) != row["runtime"] or
                             unit.get("uid", row["uid"]) != row["uid"]):
        end_renewal(row, "failed", "not_known", UNIT_MISMATCH, t0)
        if phase == "saving":       # any 200 to it is the word to go on
            raise Refusal(409, "this sign-in is failed")
        return {"ok": True, "state": "failed"}
    if state in ("signing_out", "starting") or state == "needs_owner" and row["phase"]:
        raise Refusal(409, f"this sign-in is {row['phase'] or row['state']}")
    if state == "needs_owner":
        url, back = update["url"], update["return_url"]
        if not LOGIN_URLS[row["runtime"]].fullmatch(url) or \
                back is not None and not return_link_ok(row["runtime"], back):
            raise Refusal(400, f"the sign-in link must be {runtime_label(row['runtime'])}'s own address, and "
                               "return_url must come back to http://localhost:<port>/callback")
        live = LIVE_LOGINS.setdefault(lid, {})
        live.update(url=url, return_url=back, show_code=None, wants_code=bool(update["wants_code"]), at=t0)
        if live.get("code") and not code_of_link(live["code"], back if live["via"] == "return" else url):
            del live["code"], live["code_at"]   # the machine began a new link: the code of the old one is worth nothing
        state = "signing_in" if live.get("code") else state
        q("UPDATE signin_jobs SET state=?, detail=?, updated=? WHERE id=?", (state, update["detail"], t0, lid))
        return {"ok": True, "state": state}
    if state == "signing_in":
        if phase is None:
            raise Refusal(400, "signing_in of a renewal carries its phase")
        if phase == "saving" and row["phase"]:      # said before, and it may be further by now
            return {"ok": True, "state": state}
        LIVE_LOGINS.pop(lid, None)                  # the machine has the approval: the links and the code are over
        # `limited` comes after the right account was read, so nothing is held then; a `checking` with no word of held
        # ends what this renewal said before, and leaves an older hold (renewal_hold) as it is
        held = 1 if update["held"] else 0 if phase == "limited" or row["held"] is not None or update["held"] is False \
            else None
        check_at = max(update["check_at"], int(t0) + RENEW_CHECK_LEAST) if phase == "limited" else row["check_at"]
        q("UPDATE signin_jobs SET state=?, phase=?, check_at=?, detail=?, held=?, updated=? WHERE id=?",
          (state, phase, check_at, update["detail"], held, t0, lid))
        return {"ok": True, "state": state}
    if state == "failed":
        end_renewal(row, state, update["reason"] or ("timed_out" if update["timed_out"] else "not_known"),
                    update["detail"], t0, update)
        return {"ok": True, "state": state}
    why = renewal_unproven(row, update)
    if why:
        log("hub", f"{agent}: renewal L-{lid} said done with {why}")
        end_renewal(row, "failed", "not_known", None, t0, update)
        return {"ok": True, "state": "failed"}
    account, renewed = update["account"], update["renewed"]
    q("UPDATE signin_jobs SET state='done', phase=NULL, check_at=NULL, held=NULL, detail=?, account_email=?, "
      "account_org=?, account_verified=1, ends_before=?, ends_after=?, updated=? WHERE id=?",
      (update["detail"], account["email"], account["org"],
       max(end for end in (row["ends_before"], renewed.get("ends_before")) if end is not None), renewed["ends_after"],
       t0, lid))
    LIVE_LOGINS.pop(lid, None)
    log("hub", f"{agent}: renewal L-{lid} ({row['runtime']}) done")
    signed_in_beside(agent)         # and no sign_in_resumes: nothing stopped for it
    renewal_cards(t0, opens=False)
    return {"ok": True, "state": state}


def renewal_checks(t0):
    """Timer (signin_ends_sweep): ask a helper to check a renewal whose end it has not said, with the `check` event,
    which only reads and makes one fresh request: (a) one at a usage limit, when that limit ends (check_at); (b) once,
    one whose helper went silent after the approval (RENEW_SILENT), as after a restart of it, and expire_logins gives it
    up when that brings nothing; (c) once, when the newest sign-in of a server account is a renewal that ended without
    success, and the machine's own reading has a later end of that same organization all the same: a new attempt that
    begins at that check. Not while the helper holds the account's work: that later end is the wrong account's.
    Never to a helper without RENEW_FEATURE (its server went back to an older version): it takes every `login` event as
    an ordinary sign-in. The check waits for its update."""
    expire_logins(t0)
    for row in q(f"SELECT * FROM signin_jobs WHERE renew=1 AND phase IS NOT NULL AND {LOGIN_OPEN} ORDER BY id"):
        due = row["check_at"] <= t0 if row["phase"] == "limited" else \
            row["updated"] < t0 - RENEW_SILENT and (row["checked"] or 0) < row["updated"]
        if due and row["agent"] in agents() and helper_online(row["agent"], t0) and \
                RENEW_FEATURE in helper_features(row["agent"]):
            if row["phase"] == "limited":
                q("UPDATE signin_jobs SET phase='checking', updated=? WHERE id=?", (t0, row["id"]))
            renewal_check(row, t0)
    for row in q("SELECT * FROM signin_jobs WHERE renew=1 AND state IN ('failed','canceled') AND check_only IS NULL "
                 "AND ends_before IS NOT NULL "
                 "AND id=(SELECT MAX(s.id) FROM signin_jobs s WHERE s.unit=signin_jobs.unit)"):
        agent, runtime = row["agent"], row["runtime"]
        if agent not in agents() or not helper_online(agent, t0) or RENEW_FEATURE not in helper_features(agent) or \
                unit_key(sign_in_unit(agent, runtime)) != row["unit"] or renewal_hold(agent, runtime) or \
                open_login(agent):
            continue
        org, ends = renewal_facts(agent, runtime)
        if org == row["expected_org"] and (ends or 0) > row["ends_before"]:
            lid = ins("INSERT INTO signin_jobs(agent,runtime,state,phase,created,updated,server,uid,unit,expected,"
                      "expected_org,ends_before,renew,check_only) "
                      "VALUES(?,?,'signing_in','checking',?,?,?,?,?,?,?,?,1,1)",
                      (agent, runtime, t0, t0, row["server"], row["uid"], row["unit"], row["expected"],
                       row["expected_org"], row["ends_before"]))
            renewal_check(q1("SELECT * FROM signin_jobs WHERE id=?", (lid,)), t0)


def renewal_check(row, t0):
    """Ask the helper of renewal `row` for its check now (renewal_checks)."""
    q("UPDATE signin_jobs SET checked=? WHERE id=?", (t0, row["id"]))
    emit(row["agent"], "login", "Check the renewed Claude sign-in",
         extra=dict(renewal_event(row), check=True, ends_before=row["ends_before"]))
    log("hub", f"{row['agent']}: asked for the check of renewal L-{row['id']}")


def give_login_code(agent, code, via=None):
    """POST /ui/machines/<agent>/signin/code: the code the owner got from the provider, on its way to the machine.
    It is held in memory for one reader and is never written down. via: "return" for the approval of a renewal that came
    back to the owner's app over the localhost link, whose exchange is another one than the pasted code's."""
    row = open_login(agent, limited=True)
    if row is None:
        raise Refusal(409, "There's no sign-in in progress on this server. Start one in the app.")
    live = LIVE_LOGINS.get(row["id"]) or {}
    if row["renew"] and row["state"] == "signing_in":       # one code for one attempt
        raise Refusal(409, RENEW_CODE_SENT)
    if via == "return" and (not row["renew"] or live.get("url") and not live.get("return_url")):
        raise Refusal(409, RETURN_CODE_WORDS)
    # A hub that restarted has no live part until the machine sends its link again (send_link): a code the owner
    # sends in those seconds is taken all the same when the runtime is one that waits for a code back.
    wants = live.get("wants_code") if live.get("url") else \
        ((RUNTIMES.get(row["runtime"]) or {}).get("sign_in") or {}).get("wants_code")
    if row["state"] != "needs_owner" or not wants:
        raise Refusal(409, f"Sign-in status: {row['state']}. No code is needed right now.")
    if via == "return" and not return_code_ok(row["runtime"], code):
        raise Refusal(400, RETURN_CODE_WORDS)
    if via != "return" and not sign_in_code_ok(row["runtime"], code):
        raise Refusal(400, SIGN_IN_CODE_WORDS)
    if row["renew"] and not code_of_link(code, live.get("return_url" if via == "return" else "url")):
        raise Refusal(400, "This code belongs to another sign-in. Use the page that this renewal opened.")
    live["code"], live["code_at"] = code, now()
    if row["renew"]:
        live["via"] = via or "paste"
    LIVE_LOGINS[row["id"]] = live
    q("UPDATE signin_jobs SET state='signing_in', detail=?, updated=? WHERE id=?",
      ("The code went to the server.", now(), row["id"]))
    log("owner", f"gave {agent} the sign-in code for L-{row['id']}")        # the code itself is never written
    return {"agent": agent, "login": login_view(q1("SELECT * FROM signin_jobs WHERE id=?", (row["id"],)),
                                               live=False)}


def login_report(agent, lid, update):
    """POST /helper/login/<agent>/<id>: what the machine made of the sign-in. The link it reports must be the
    provider's own, so that a machine cannot send the owner anywhere else."""
    row = q1("SELECT * FROM signin_jobs WHERE id=? AND agent=?", (lid, agent))
    if not row:
        raise Refusal(404, "no such sign-in")
    if row["renew"]:
        return renewal_report(row, update)
    said, account = update["unit"], update["account"]
    saves = bool(row["keeps"]) and update["phase"] == "saving"      # a switch: its helper has the approval
    if any(update[key] is not None for key in ("return_url", "check_at", "renewed", "reason", "held")) or \
            update["phase"] is not None and not saves or \
            account is not None and (update["state"] != "done" or "org" in account):
        raise Refusal(400, "return_url, phase, check_at, renewed, reason, held and an organization are of a renewal")
    other = said is not None and (said.get("provider", row["runtime"]) != row["runtime"] or
                                  row["uid"] is not None and said.get("uid", row["uid"]) != row["uid"])
    if row["state"] not in LOGIN_STATES:
        # The machine's own report may have ended it here first (end_signed_in_waits), and then the machine saying
        # the same thing is not a conflict: it is the same news, a few seconds later. Only this report names the
        # account, so that is kept, and the time of the sign-in's end stays.
        if update["state"] == row["state"]:
            if account is not None and account["email"] and not other:
                q("UPDATE signin_jobs SET account_email=?, account_verified=? WHERE id=? AND account_email IS NULL",
                  (account["email"], 1 if account["verified"] else 0, lid))
            return {"ok": True, "state": row["state"]}
        raise Refusal(409, f"this sign-in is {row['state']}")
    state, detail = update["state"], update["detail"]
    if row["phase"] and state not in ("signing_in", "done", "failed"):      # no way back from the approval
        raise Refusal(409, f"this sign-in is {row['state']}")
    if update["timings"]:               # numbers only, for the log: how long each step of the sign-in took
        log("hub", f"{agent}: sign-in L-{lid} took " + ", ".join(f"{k} {v} ms" for k, v in update["timings"].items()))
    # **A report from another server account ends the job** (T-13014): the helper ran it as another OS user than the
    # one that the hub started it for, so its sign-in is not the one that the owner asked for
    if other:
        q("UPDATE signin_jobs SET state='failed', detail=?, updated=? WHERE id=?", (UNIT_MISMATCH, now(), lid))
        LIVE_LOGINS.pop(lid, None)
        log("hub", f"{agent}: sign-in L-{lid} ({row['runtime']}) failed: unit mismatch (uid {row['uid']} started, "
                   f"{said.get('uid')} reported)")
        sign_in_job_failed(lid, UNIT_MISMATCH)
        return {"ok": True, "state": "failed"}
    # `signing_out`: the helper's word that its sign-out began, only while the job signs out
    if state == "signing_out":
        if row["state"] != "signing_out":
            raise Refusal(409, f"this sign-in is {row['state']}")
        q("UPDATE signin_jobs SET updated=? WHERE id=?", (now(), lid))
        return {"ok": True, "state": state}
    # `starting` is the end of a replace's first half and nothing else: a machine must not be able to send a
    # sign-in that is waiting for the owner back to the beginning and drop its link.
    if state == "starting" and row["state"] != "signing_out":
        raise Refusal(409, f"this sign-in is {row['state']}")
    if state == "needs_owner":
        url, shown = update["url"], update["shows_code"]
        if not LOGIN_URLS[row["runtime"]].fullmatch(url or ""):
            raise Refusal(400, f"the sign-in link must be {runtime_label(row['runtime'])}'s own address")
        if shown is not None and not USER_CODE.fullmatch(shown):
            raise Refusal(400, "shows_code must be the code that the runtime printed")
        live = LIVE_LOGINS.setdefault(lid, {})
        live.update(url=url, show_code=shown, wants_code=bool(update["wants_code"]), at=now())
    else:
        LIVE_LOGINS.pop(lid, None)      # done or failed: the link and every code are forgotten here
    # phase: a switch's `saving`, the point of no return of a renewal (RENEW_PHASES); its end takes it away
    q("UPDATE signin_jobs SET state=?, detail=?, timed_out=?, phase=?, updated=? WHERE id=?",
      (state, detail, 1 if update["timed_out"] else None,
       "saving" if state == "signing_in" and (saves or row["phase"]) else None, now(), lid))
    if account is not None:             # the account that the runtime itself named at the end; email null: unknown
        q("UPDATE signin_jobs SET account_email=?, account_verified=? WHERE id=?",
          (account["email"], 1 if account["email"] and account["verified"] else 0, lid))
    if state in ("done", "failed"):
        log("hub", f"{agent}: sign-in L-{lid} ({row['runtime']}) {state}"
                   + ("" if update["signed_in"] is None else f", signed in: {update['signed_in']}")
                   + ("" if account is None or account["email"] else ", account unknown"))
    if state == "failed":
        sign_in_job_failed(lid, detail, update["timed_out"])
    if state == "done":
        signed_in_beside(agent)
        sign_in_resumes(agent, row["runtime"])
    return {"ok": True, "state": state}


def same_sign_in(agent, reads=None):
    """sign_in_agents(agent): [agent] and each other agent of its machine whose helper runs as the same OS user, by each
    helper's own uid. The team and the rows come through the state's moment (agents, read_row, reads: agent_reads()),
    because a read of the state asks it too (account_refused)."""
    team, uid = agents(), os_user_uid_own(agent, reads)
    machine = (team.get(agent) or {}).get("machine")
    if not machine or uid is None:
        return [agent]
    return [agent] + [other for other, a in team.items() if other != agent and a.get("machine") == machine and
                      a.get("placed") is not False and os_user_uid_own(other, reads) == uid]


def sign_in_unit(agent, runtime, reads=None):
    """**The server account that a sign-in of `runtime` for this agent is of** (T-13014): (server, runtime, uid). The
    agents of one OS user on one server keep one sign-in of each provider (a Mac's agents share its desktop account),
    and each agent of a Linux server has an OS user of its own. The uid is the agent's helper's own (os_user_uid_own):
    with none, the third part is "agent:<name>", a unit of that agent alone, so nothing is shared on a guess. The one
    key of the sign-in lock, of a second start that joins, of finished_sign_in, of the cancel and of the cards; the
    helper for every other reader too (server.py's jobs read it through unit_agents)."""
    uid = os_user_uid_own(agent, reads)
    return ((agents().get(agent) or {}).get("machine") or "", runtime, f"agent:{agent}" if uid is None else uid)


def unit_key(unit):
    """The text of a unit (sign_in_unit) that signin_jobs.unit keeps: "<server>|<runtime>|<uid or agent:<name>>"."""
    return "|".join(str(part) for part in unit)


def unit_agents(unit, reads=None):
    """The agents of one server account (sign_in_unit), sorted: each placed agent of that server whose helper runs as
    that uid; the one agent of an "agent:<name>" unit."""
    server, _runtime, who = unit
    if not isinstance(who, int):
        return [str(who).split(":", 1)[-1]]
    return sorted(name for name, a in agents().items() if a.get("machine") == server and
                  a.get("placed") is not False and os_user_uid_own(name, reads) == who)


def os_user_name_own(agent):
    """The OS user name of this agent's own newest reading (its helper's `access.user`), or None."""
    user = (row_data("machine_status", "agent", agent).get("access") or {}).get("user")
    return user if isinstance(user, str) and 0 < len(user) <= 64 else None


def expected_account(agent, runtime):
    """The email of the account that this agent's server account last named for that runtime, or None: the newest of
    its agents' usage readings (the runtime names its account there, at `collected_at`) and of the unit's sign-ins that
    named one at their end. What the helper is told to expect (`expect`) and the app shows beside the account it got.
    The account of a renewal that did not end done is the wrong one, and never the expected; after it the expected one
    is still the first (renewal_first)."""
    first = renewal_first(agent, runtime)
    if first:
        return first["expected"]
    match, values = login_match(agent, runtime)
    row = q1(f"SELECT account_email, updated FROM signin_jobs WHERE {match} AND runtime=? AND account_email IS NOT NULL "
             "AND (renew IS NULL OR state='done') ORDER BY updated DESC, id DESC LIMIT 1", (*values, runtime))
    newest, found = (row["updated"], row["account_email"]) if row else (-1, None)
    for name in [agent] + [n for n in unit_agents(sign_in_unit(agent, runtime)) if n != agent]:
        for _route, route_runtime, limits in usage_routes(name):
            email = (limits or {}).get("account_email") if route_runtime == runtime else None
            if isinstance(email, str) and email and (limits.get("collected_at") or 0) > newest:
                newest, found = limits.get("collected_at") or 0, email
    return found


def cancel_machine_login(agent):
    """POST /ui/machines/<agent>/signin/cancel: the owner ends the sign-in that runs for this agent's server account.
    Only an open one moves to `canceled`; the helper stops at its next look (login_for_machine answers stop), and a
    server job that waits for it ends with it. A second cancel, or one of a sign-in that finished, changes nothing and
    says so, and so does one of a renewal or a switch whose helper has the approval (RENEW_PHASES)."""
    if agent not in agents():
        raise Refusal(404, code="no_such_agent")
    row = open_login(agent, limited=True)
    if row is None:
        return {"agent": agent, "changed": False, "login": login_view(last_login(agent), live=False),
                "detail": "There is no sign-in running for it on this server, so nothing changed."}
    if row["phase"]:
        return {"agent": agent, "changed": False, "login": login_view(row, live=False),
                "detail": RENEW_NO_CANCEL if row["renew"] else SWITCH_NO_CANCEL}
    t0, words = now(), RENEW_WORDS["canceled"] if row["renew"] else "The sign-in was canceled."
    q("UPDATE signin_jobs SET state='canceled', detail=?, reason=?, updated=? WHERE id=?",
      (words, "canceled" if row["renew"] else None, t0, row["id"]))
    LIVE_LOGINS.pop(row["id"], None)            # the link and any code go, as on any other end of a sign-in
    log("owner", f"canceled the sign-in L-{row['id']} ({runtime_label(row['runtime'])}) of {row['agent']}")
    sign_in_job_failed(row["id"], words, t0=t0)
    return {"agent": agent, "changed": True, "detail": words,
            "login": login_view(q1("SELECT * FROM signin_jobs WHERE id=?", (row["id"],)), live=False)}


def newest_sign_in(agent, runtime, reads=None):
    """When the newest sign-in of that runtime ended done on this agent's machine, from its own row or from the row of
    an agent that keeps the same sign-in (same_sign_in), or 0."""
    return max(finished_sign_in(name, runtime, reads=reads) or 0 for name in same_sign_in(agent, reads))


def sign_in_agents(agent, strict=True):
    """[agent] and each other agent of its machine that keeps the same sign-in of each provider: the agents of one OS
    user (a Mac's agents all run as its desktop account), by each helper's own uid (os_user_uid_own). strict=False also
    counts an agent whose uid no reading gives yet, or every agent of the machine while this one's own is not known:
    for a step that signs a runtime OUT, where a wrong guess must cost a refusal, never a sign-out under running work.
    Not on a Linux server, where each agent has an OS user of its own and one with no reading yet is one in setup."""
    if strict:
        return same_sign_in(agent)
    machine, uid = (agents().get(agent) or {}).get("machine"), os_user_uid_own(agent)
    if not machine:
        return [agent]

    def shares(other):
        theirs = os_user_uid_own(other)
        if theirs is not None and theirs == uid:
            return True
        return (uid is None or theirs is None) and not linux_agent(other)
    return [agent] + [other for other in server_agents(machine) if other != agent and shares(other)]


def sign_in_shared(agent):
    """{runtime: [the other agents that a sign-out of that runtime on this agent's machine stops]}: each other agent of
    the same sign-in (sign_in_agents, strict=False) that runs a session on that runtime, its own or its screen tasks'.
    The refusal of a sign-out under running work reads it (start_machine_login), and so does the app's line of what a
    change of account stops (`/ui/machines` `sign_in_shared`). Empty where this agent's sign-in is its own."""
    out = {}
    for other in sign_in_agents(agent, strict=False)[1:]:
        for runtime in sorted({r[1] for r in usage_routes(other)} & set(LOGIN_RUNTIMES)):
            out.setdefault(runtime, []).append(other)
    return out


def signed_in_beside(agent):
    """A sign-in on this agent's machine ended done (a sign-in job, or an install or a preparation at its sign-in
    step), so each other agent there that runs as the same OS user is asked for its status now (status_now). The
    agents of one OS user keep one sign-in of each provider (a Mac's agents all run as its desktop account), and each
    helper keeps its own word of the account read: after a sign-in from one agent's row, a second agent of that user
    read "signed out" until its own clock came round, up to five minutes later, and a press of Sign in on its row
    started a second sign-in. A reading that finds that word asks its account read again at once
    (usage.Collector.sign_in_ended), and the read's new word sends the reading that says signed in. The uid is each
    helper's own (os_user_uid_own): an agent whose reading names none, or another one, keeps its own sign-in and is
    not asked."""
    for other in sign_in_agents(agent)[1:]:
        status_now(other)


def session_runtime(conf, needs):
    """The runtime that the session of a task with these needs runs on, for an agent with this entry: a screen task on
    the screen runtime (own_runtime_task), every other task on the agent's own."""
    return APP_SERVER_RUNTIME if needs == "screen" else conf.get("runtime")


def turn_worked_since(names, runtime, since):
    """True when the hub stored, after `since`, the end of a turn that a session on `runtime` of one of these agents
    ended by itself: not with an error, and not because it was stopped (`cancelled` proves nothing of the runtime).
    Then that runtime worked there after that moment. Only the tasks that moved since are read (last_activity, which
    the records of an open task's current attempt move), and of each one only its results since: no chat, and no
    conversation."""
    for name in names:
        conf = agents().get(name) or {}
        for t in q("SELECT id, needs FROM tasks WHERE owner=? AND last_activity>?", (name, since)):
            if session_runtime(conf, t["needs"]) == runtime and read_row(
                    "SELECT 1 FROM thread_events WHERE task=? AND type='result' AND created>? AND "
                    "json_extract(data, '$.stop_reason') NOT IN ('error','cancelled') LIMIT 1", (t["id"], since)):
                return True
    return False


def other_hold_around(t):
    """Why task row `t` does not go on by a resume of its own hold alone, or None. The owner holds a task above it:
    the owner's Pause of a parent that comes after the hub's pause of this task leaves this hold as it is, with no row
    of parent_holds (request_hold, hold_subtasks), so resume_plan does not see it. Only the owner's hold, and the
    fleet manager's hold of its own `admin` (holds.hand), hold what is under it (hold_subtasks has no other caller): under a task that its requester or the hub paused, a subtask ran
    before this rule and goes on now (a wake-up, a case or a review of a lead's worker is a subtask of the lead's one
    task). Or tasks under it are held with it (parent_holds), which only a Resume of this task by the owner releases
    (release_subtasks).

    The owner's own Pause or Stop of this task makes its hold his (request_hold's press), and sign_in_resumes skips
    it. Known: his Pause of a task above it that is paused already changes nothing there (request_hold answers
    `changed` false), so it is seen here only while it holds that task."""
    above, seen = t["parent"], set()
    while above and above not in seen:
        seen.add(above)
        h = active_hold(above)
        # and the fleet manager's own `admin` hold (holds.hand), which holds what is under it as the owner's does
        if h and (h["by"] == "owner" or h["hand"] == MANAGER_HAND):
            return f"{holder(h['by'])} holds {tref(above)} above it"
        row = q1("SELECT parent FROM tasks WHERE id=?", (above,))
        above = row["parent"] if row else None
    if q1("SELECT 1 FROM parent_holds ph JOIN holds h ON h.id=ph.hold WHERE ph.parent=? AND h.state<>'released' LIMIT 1",
          (t["id"],)):
        return "its subtasks are held with it, and the owner's Resume releases them together"
    return None


def sign_in_resumes(agent, runtime):
    """A sign-in of `runtime` on this agent's machine ended done, so each task there that the hub paused itself
    because its session on that runtime ended with an error (screen_failed) is resumed, with nobody's press on Resume.
    The tasks of this agent, and of each agent beside it that runs as the same OS user, whose sign-in it is too
    (signed_in_beside). The ends of a sign-in: a sign-in job that its helper reports done (login_report) or that the
    machine's reading ends (end_signed_in_waits), and an install or a preparation that ends at its sign-in step, by
    that reading or by the report of its server's own service (Handler.server_job). Only for a runtime that has a
    sign-in (LOGIN_RUNTIMES): an install reports that step done also when it had none to make, as for an agent on a
    key. Known, as finished_sign_in has it: that report does not say whether a sign-in of Claude Code or Codex was
    made (a step that finds the runtime signed in makes none), so the install of an agent that moved to another server
    resumes its paused task there.

    Why (the owner, 19 November 2026, in the live check of the app's row "Codex is signed out on <server>", after
    a sign-in from that row's "Sign in again"): "I signed in but that task still shows an orange error label,
    probably not updated". The task stayed paused, and nothing said that Resume was the next step. What can run by
    itself runs with no control for it. A sign-in job starts only while the hub's reading does not say that the
    runtime is signed in, or for another account (start_machine_login), so its end is news of that runtime there.

    What that sign-in may have put right, and no more. The hub reads no cause from the error: it resumes its own
    pause (the hold's note is session_failed_note's, and its kind is still pause: the owner's Stop on it stays a
    stop) of a task whose session runs on that runtime, when no turn of that runtime ended there by itself since the
    pause (turn_worked_since). A task that failed while that runtime still worked for another task failed for another
    reason, and it waits for its requester or the owner as before. A task that fails again is paused again, and each
    later end of a sign-in resumes it once more: two ends can come close together (a sign-in job that found a sign-in
    that works ends done with nothing started, fleet.Helper.sign_in_works), and no end comes without the owner.

    Every check of a resume stands (resume_plan): a task whose stop is not confirmed stays paused, and so does one
    with an unknown outcome, because nobody checked what its stopped attempt did (rule 9), and a task of a paused
    goal. So does a task with another hold around it (other_hold_around). The log says why, and the requester hears
    of each resume with its reason. Answers the tasks that went on, in the order of their ids."""
    if runtime not in LOGIN_RUNTIMES:
        return []
    names = sign_in_agents(agent)
    label, went = runtime_label(runtime), []
    marks = ",".join("?" * len(names))
    for t in q(f"SELECT * FROM tasks WHERE owner IN ({marks}) AND {OPEN_TASK} ORDER BY id", tuple(names)):
        h = active_hold(t["id"])
        if not h or h["kind"] != "pause" or h["note"] != session_failed_note(t["needs"]) or \
                session_runtime(agents().get(t["owner"]) or {}, t["needs"]) != runtime:
            continue
        if h["by"] == "owner":      # his own Pause took the hub's pause: only he resumes it (request_hold's press)
            continue
        if turn_worked_since(names, runtime, h["created"]):
            continue
        why_not = other_hold_around(t)
        if not why_not:
            try:
                release_hold(t["id"], "check", "hub",
                             note=f"The hub resumed it because a sign-in of {label} ended on your server after your "
                                  f"session ended with an error.",
                             why=(f"{label} was signed out on its server. Since the last error, {label} hasn't "
                                  "finished a task on its own there."))
            except ToolError as e:
                why_not = str(e)
        if why_not:
            log("hub", f"{tref(t['id'])} stays paused after the sign-in of {label}: {why_not}")
        else:
            went.append(t["id"])
    return went


def login_input(data):
    """The body of POST /helper/login/<agent>/<id>."""
    state = data.get("state")
    if state not in ("signing_out", "starting", "needs_owner", "signing_in", "done", "failed"):
        raise ValueError("state must be signing_out, starting, needs_owner, signing_in, done or failed")
    started = data.get("signout_started")       # signing_out: when the helper's sign-out began, epoch ms
    if (state == "signing_out") != (started is not None) or \
            started is not None and not (isinstance(started, int) and not isinstance(started, bool) and started > 0):
        raise ValueError("signing_out carries signout_started, in epoch milliseconds, and no other state does")
    unit = data.get("unit")                     # the OS user that ran it, which must be the one it was started for
    if unit is not None and not (
            isinstance(unit, dict) and set(unit) <= {"provider", "os_user", "uid"} and
            isinstance(unit.get("provider", ""), str) and
            (unit.get("os_user") is None or isinstance(unit["os_user"], str) and len(unit["os_user"]) <= 64) and
            (unit.get("uid") is None or isinstance(unit["uid"], int) and not isinstance(unit["uid"], bool))):
        raise ValueError("unit is provider, os_user and uid")
    timings = data.get("timings")
    if timings is not None and not (
            isinstance(timings, dict) and len(timings) <= 12 and set(timings) <= set(LOGIN_TIMINGS) and
            all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= LOGIN_TIMING_MAX for v in timings.values())):
        raise ValueError(f"timings: at most 12 of {', '.join(LOGIN_TIMINGS)}, each 0 to {LOGIN_TIMING_MAX} ms")
    signed = data.get("signed_in")              # failed: whether the runtime is signed in after it, where known
    if signed is not None and not (isinstance(signed, bool) and state == "failed"):
        raise ValueError("signed_in is true or false, and only with failed")
    # done: the account that the runtime itself named; email null: unknown. A renewal also names its organization, and
    # with failed the wrong account that it found
    account = data.get("account")
    if account is not None and not (
            state in ("done", "failed") and isinstance(account, dict) and
            set(account) - {"org"} == {"email", "verified"} and isinstance(account["verified"], bool) and
            (account["email"] is None or isinstance(account["email"], str) and 0 < len(account["email"]) <= 320) and
            (account.get("org") is None or isinstance(account["org"], str))):
        raise ValueError("account is email (or null) and verified, with org for a renewal, only with done or failed")
    if account is not None and "org" in account:            # another form than a UUID is an unknown organization
        account = dict(account, org=org_id(account["org"]))
    detail = data.get("detail")
    if detail is not None and not (isinstance(detail, str) and len(detail) <= 500):
        raise ValueError("detail is at most 500 characters")
    url, shown = data.get("url"), data.get("shows_code")
    if (url is not None and not isinstance(url, str)) or (shown is not None and not isinstance(shown, str)):
        raise ValueError("url and shows_code are text")
    if state == "needs_owner" and not url:
        raise ValueError("needs_owner carries the sign-in link")
    if state != "needs_owner" and (url or shown):
        raise ValueError("only needs_owner carries a link or a code")
    if not isinstance(data.get("wants_code", False), bool):
        raise ValueError("wants_code is true or false")
    timed_out = data.get("timed_out", False)
    if not isinstance(timed_out, bool) or (timed_out and state != "failed"):
        raise ValueError("timed_out is true or false, and true only with failed")
    return {"state": state, "detail": detail, "url": url, "shows_code": shown,
            "wants_code": data.get("wants_code", False), "timed_out": timed_out, "unit": unit, "timings": timings,
            "signed_in": signed, "account": account, **renewal_input(data, state)}


def org_id(value):
    """An organization of the provider as the hub keeps it: a UUID in small letters, or None for every other value."""
    value = value.lower() if isinstance(value, str) else ""
    return value if ORG_ID.fullmatch(value) else None


def renewal_input(data, state):
    """The fields of login_input that only a renewal has (login_report refuses them for another sign-in)."""
    def seconds(value):
        return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2 ** 40
    back, phase, check_at = data.get("return_url"), data.get("phase"), data.get("check_at")
    if back is not None and not (state == "needs_owner" and isinstance(back, str)):
        raise ValueError("return_url is text, and only with needs_owner")
    if phase is not None and not (state == "signing_in" and phase in RENEW_PHASES):
        raise ValueError(f"phase is {', '.join(RENEW_PHASES)}, and only with signing_in")
    if (phase == "limited") != (check_at is not None) or \
            check_at is not None and not (seconds(check_at) and check_at <= now() + RENEW_CHECK_MOST):
        raise ValueError("limited carries check_at, in seconds and at most 8 days away, and no other phase does")
    renewed, reason, held = data.get("renewed"), data.get("reason"), data.get("held")
    if renewed is not None and not (
            state == "done" and isinstance(renewed, dict) and
            set(renewed) <= {"ends_before", "ends_after", "request_ok"} and
            all(renewed.get(k) is None or seconds(renewed[k]) for k in ("ends_before", "ends_after")) and
            isinstance(renewed.get("request_ok", False), bool)):
        raise ValueError("renewed is ends_before and ends_after in seconds and request_ok, and only with done")
    if reason is not None and not (state == "failed" and reason in RENEW_REASONS):
        raise ValueError(f"reason is one of {', '.join(RENEW_REASONS)}, and only with failed")
    if held is not None and not (isinstance(held, bool) and (state == "failed" or phase == "checking")):
        raise ValueError("held is true or false, and only with failed or checking")
    if reason == "other_account" and held is not True:      # no work runs on an account that nobody expected
        raise ValueError("other_account carries held, true")
    return {"return_url": back, "phase": phase, "check_at": check_at, "renewed": renewed, "reason": reason,
            "held": held}


def login_for_machine(agent, lid):
    """GET /helper/login/<agent>/<id>: what the machine must do next. The owner's code is given once and then
    forgotten, so a second look gives none."""
    expire_logins()
    row = q1("SELECT * FROM signin_jobs WHERE id=? AND agent=?", (lid, agent))
    if not row:
        return {"stop": True, "why": "no such sign-in"}
    if row["state"] not in LOGIN_STATES:
        return {"stop": True, "why": row["state"]}
    live = LIVE_LOGINS.get(lid) or {}
    code = live.pop("code", None)
    live.pop("code_at", None)
    state = row["state"]
    if state == "signing_in" and code is None and not row["phase"]:
        # **The machine asks for a code that it never got.** It asks only while it waits for one, so the owner's code
        # went with a restart of this hub, or with an answer that never reached the machine. The sign-in waits for
        # him again, and he sends the code again.
        state = "needs_owner"
        q("UPDATE signin_jobs SET state=?, detail=NULL, updated=? WHERE id=?", (state, now(), lid))
        log("hub", f"{agent}: sign-in L-{lid} waits for the owner's code again: the code did not reach the machine")
    # send_link: a restart of this hub took the link of a sign-in that waits for the owner, and the machine that
    # still has its window open sends it again (helper feature signin_relink).
    return {"stop": False, "state": state, "runtime": row["runtime"], "code": code,
            "send_link": state == "needs_owner" and not live.get("url"),
            **({"renew": True, "via": live["via"] if code else None, "phase": row["phase"]} if row["renew"] else {})}


def signed_in_view(agent, data):
    """The reading's `runtime` and `runtimes` with `signed_in` as signed_in_now answers it, in the answer only: a
    sign-in that ended after the reading says signed in, and the stored reading stays the machine's own."""
    runtime, runtimes = data.get("runtime"), data.get("runtimes")
    if runtime and runtime.get("name") and runtime.get("signed_in") is not True and \
            signed_in_now(agent, runtime["name"]) is True:
        runtime = dict(runtime, signed_in=True)
    if isinstance(runtimes, dict):
        runtimes = {n: dict(r, signed_in=True) if isinstance(r, dict) and r.get("signed_in") is not True and
                    signed_in_now(agent, n) is True else r for n, r in runtimes.items()}
    # its provider refuses the account that the machine holds (account_refused): the apps' sign-in step reads this
    # answer (AgentSetupFlow.page), and the agent view's signed_in says the same
    refused = account_refused(agent)
    if refused and runtime and runtime.get("name") == refused["runtime"]:
        runtime = dict(runtime, signed_in=False)
    if refused and isinstance(runtimes, dict) and isinstance(runtimes.get(refused["runtime"]), dict):
        runtimes = dict(runtimes, **{refused["runtime"]: dict(runtimes[refused["runtime"]], signed_in=False)})
    return runtime, runtimes


def machine_rows():
    desired, t0, applied = kit_revision(), now(), applied_release()[0]
    empty_security = {k: None for k in ("unattended_upgrades", "pending_security", "reboot_required", "firewall", "tailscale",
                                        "vault")}
    rows = []
    for name, a in agents().items():
        if unplaced(name):          # owner feature manager_server: no server yet, so no machine to read
            continue
        st = q1("SELECT data, reported FROM machine_status WHERE agent=?", (name,))
        data = json.loads(st["data"]) if st else {}
        up = q1("SELECT * FROM machine_updates WHERE agent=?", (name,))
        rev = data.get("revision")
        if up and up["state"] in UPDATE_STATES:
            update = {"state": up["state"], "detail": up["detail"], "requested_at": up["requested"],
                      "finished_at": up["finished"]}
        else:
            state = None if not (rev and desired) else ("current" if same_code(rev, desired) else "behind")
            update = {"state": state, "detail": None, "requested_at": up["requested"] if up else None,
                      "finished_at": up["finished"] if up else None}
        ways = TEAM.get("access", {}).get(a.get("machine")) or {}
        seen = data.get("access") or {}
        access = {"ssh": {"user": ways["ssh_user"], "port": ways.get("ssh_port", 22), "available": seen.get("ssh")}
                  if ways.get("ssh_user") else None,
                  "screen_sharing": {"available": seen.get("screen_sharing")} if screen_on_page(a, seen) else None}
        runtime_now, runtimes_now = signed_in_view(name, data)
        stale = (st is None) or t0 - st["reported"] > MACHINE_STALE
        rows.append({"agent": name, "machine": a.get("machine"), "role": a.get("role"), "access": access,
                     "check": check_view(q1("SELECT * FROM machine_checks WHERE agent=? ORDER BY id DESC LIMIT 1", (name,))),
                     "address": TEAM.get("addresses", {}).get(a.get("machine")), "revision": rev, "update": update,
                     "security": dict(data.get("security") or empty_security, desktop=mac_desktop(a.get("machine"))),
                     "needs": {k: v for k, v in server_needs(a.get("machine")).items() if k in ("browser", "chatgpt")},
                     "runtime": runtime_now or {"name": a.get("runtime"), "version": None, "signed_in": None},
                     "os": data.get("os") or {"name": None, "kernel": None},
                     "features": data.get("features") or [],
                     "settings": dict(data["settings"], screen=data.get("screen_settings"),
                                      runtime=(data.get("runtime") or {}).get("name"))
                     if data.get("settings") is not None else None, "settings_pending": settings_pending(name),
                     "models": data.get("models"), "screen_models": data.get("screen_models"),
                     # holds for an agent in setup only: no other is activated, and each answer can cost a git diff
                     "verify": verify_view(name, None if agent_active(name) else desired),
                     "runtimes": runtimes_now, "other_runtime_windows": data.get("other_runtime_windows"),
                     "owner_chat_bound": data.get("owner_chat_bound"), "manager_bound": data.get("manager_bound"),
                     "use": data.get("use"),          # what its own processes use (lifecycle.agent_use)
                     # its helper's last start check of a release (lifecycle.keep_start_check), or null, and the
                     # hub's one decision from it: the release that the hub runs did not start there (start_refused)
                     "start_check": data.get("start_check"),
                     "release_refused": start_refused(data.get("start_check"), rev, stale, desired, applied),
                     "login": login_view(last_login(name)),       # owner feature machine_signin
                     "sign_in_shared": sign_in_shared(name),      # whom a change of its account stops too
                     "reported_at": st["reported"] if st else None, "stale": stale})
    return desired, rows


def screen_on_page(a, seen):
    """Whether the owner's app offers Screen Sharing on the line of the agent `a` (its entry of team.json), whose last
    report says `seen` of its machine's access. The owner's record decides where it says something. A join writes no
    record of a Mac (join_server), so there any word of the Mac's own report gives the button, a no too: the app gets
    that word beside it (`available`). The report alone is not enough: it is the agent's word, and after a reload_team
    that changed the agent's machine it can still be that of the Mac before. On a Linux server any program can hold
    port 5900, so the join's own kind must say that this machine is a Mac. On a Mac whose Screen Sharing is off, a
    program of its desktop account can hold that port too. Its agent is of that account already, so the button gives it
    no new way to the screen or the files of that account. It is no guard for a password: one that the owner types there
    can go to that program, as on a Mac whose record says true."""
    said = ((TEAM.get("access") or {}).get(a.get("machine")) or {}).get("screen_sharing")
    if said is None and seen.get("screen_sharing") is not None:
        said = ((TEAM.get("servers") or {}).get(a.get("machine")) or {}).get("kind") == "mac"
    return bool(said)


# ---------------------------------------------------------------- the owner's System status (GET /ui/health)

def applied_release():
    """(revision, version) of the release that this hub runs: its newest applied one, the newest done row of its
    releases records; (None, None) before the first."""
    row = q1("SELECT revision, version FROM releases WHERE state=? ORDER BY finished DESC, id DESC LIMIT 1",
             (releases.DONE,))
    return (row["revision"], row["version"]) if row else (None, None)


def start_refused(record, revision, stale, desired, applied):
    """Whether a machine's last start check (start_check_status) says that the release that this hub runs did not start
    there: its `record` says `refused` for `applied`, that release's revision (applied_release), and the machine does
    not run the hub's code (its reported `revision` against `desired`: same_code; a machine that names no revision is
    not refused, as the owner's words could name no release that it keeps). The one decision of a release that
    did not start, by release, for the machines page, the servers page and the health page: no update state and no
    clock. So a refusal shows whatever the update's state (a request after a change of the owner's files puts it at
    requested or waiting_idle while a turn runs), a record of an older release shows nothing, and so does a machine
    that is stale, whose last word is no fact of now."""
    return not stale and isinstance(applied, str) and isinstance(revision, str) and bool(REVISION.match(revision)) and \
        isinstance(record, dict) and record.get("result") == "refused" and record.get("revision") == applied and \
        not same_code(revision, desired)


def release_named(commit):
    """The version of the release that `commit` carries in the hub's repository (its release.json), as the owner reads
    it, else the first 12 characters of the commit."""
    if isinstance(commit, str) and COMMIT_ID.fullmatch(commit):
        code, out, _ = git_kit("cat-file", "blob", f"{commit}:{lifecycle.RELEASE_FILE}")
        version = lifecycle.released(out)[1] if code == 0 else None
        if isinstance(version, str) and releases.VERSION.fullmatch(version):
            return version
    return str(commit or "")[:12]


def refused_starts(machines):
    """{server: the owner's words} of each server where the release that this hub runs did not start (start_refused:
    a helper's row of machine_rows, `release_refused`, or the reading of its server service), for the health page, in
    the owner's words of 20 November 2026. Both releases are named from the hub's own records and never from what a
    machine wrote: the one that did not start by its revision in the releases records, the one that the server keeps
    by the release that a refusing machine's reported revision carries in the hub's repository (release_named), of the
    first such machine of that server: its helpers in team.json order, then its service."""
    revision, version = applied_release()
    if not revision:
        return {}
    kept = {}
    for m in machines:
        if m["release_refused"] and m["machine"] and m["machine"] not in kept:
            kept[m["machine"]] = m["revision"]
    desired = kit_revision()
    for name in server_names():
        reading = server_reading(name, [])          # its service's own reading: no agent stands in for it
        if name not in kept and reading and \
                start_refused(reading["start_check"], reading["revision"], reading["stale"], desired, revision):
            kept[name] = reading["revision"]
    named = version if isinstance(version, str) and releases.VERSION.fullmatch(version) else revision[:12]
    return {server: f"{server} keeps release {release_named(commit)}, because release {named} did not start there. "
                    f"It takes the next release that starts there by itself." for server, commit in kept.items()}


# While automatic releases are on, two states of an update that pass by themselves are not said (health_view).
# Seconds after a release in which a machine that still runs what the release replaced is not said to be behind, as
# VAULT_SETTLES for a vault: the hub's checkout moves before the release asks the machines (finish_release).
UPDATE_SETTLES = 900
# Seconds of silence, after offline_after, in which a helper whose machine updates is not said to be silent: its own
# restart ends the silence, which it gives up on after lifecycle.RESTART_GRACE (120).
UPDATE_QUIET = 300


def health_view(kinds_seen=None):
    """Everything the owner needs to see that the hub, its database, its backup and every machine are in order.

    `kinds_seen`, when it is a list, gets one (kind, server) for each warning, for the error report
    (error_warnings_now): the server that the warning is about, by the agent that it names when it names no server,
    else None. Never its words: they hold names, a program's lines and the owner's times.

    **Every warning carries the way out.** A screen that says something is wrong and offers nothing leaves the
    owner where he was (his words, 19 October 2026), so each warning has `agent`, the agent it is about when it is
    about one, and the app draws the one button that settles it from `kind` and `agent`. `fix` is the one line that
    button does not say itself, the same rule `verify` follows for a machine, and `None` where the button says it
    all ("Save a copy", "Open Mini").

    **In his voice and in few words** (T-37, 28 October 2026): the app's title names who and what, so `detail` says
    the one fact behind it ("Silent since 14:53."), with times in the fleet's own zone, and never "UTC" or "the
    owner"."""
    t0 = now()
    desired, machines = machine_rows()
    warnings = []
    manager = shown_role(manager_name())       # the manager as he reads it, in the lines below
    # The agent on the hub's own machine: the disk that runs low is that machine's disk, so its page is where that
    # warning leads. None on a hub whose machine carries no agent, and then the warning carries no agent either.
    hub_machine = (TEAM.get("hub") or {}).get("machine")
    on_the_hub = next((m["agent"] for m in machines if m["machine"] and m["machine"] == hub_machine), None)

    def warn(kind, detail, fix, agent=None, server=None):
        warnings.append(dict({"agent": agent} if agent else {}, kind=kind, detail=detail, fix=fix))
        if kinds_seen is not None:      # a name of its own: `seen` is a helper's last time below
            if server is None and agent:
                server = (agents().get(agent) or {}).get("machine")
            kinds_seen.append((kind, server))

    # `backup` is the newest copy that carries the fleet's access key (copy_confirmed), and only it answers the two
    # warnings (G7 H4, the audit's finding 1): a copy of the records alone cannot give a new Mac its servers back.
    # `copies` is the newest confirmed copy of each maker, with or without the key.
    # A stored time that is no finite number is no time (stored_time): a maker's copy keeps its line with `at` and
    # `age` None, and a `backup` that the apps would refuse is none (stored_backup).
    backup = stored_backup(t0)
    copies = {}
    for maker, one in copy_makers().items():
        at = stored_time(one.get("at"))
        copies[maker] = dict(one, at=at, age=None if at is None else t0 - at)
    if backups_enabled() and not backup:
        # the title: No copy of your fleet; the button: Save a copy
        warn("backup_missing", "Your copies hold your records, but none holds the key to your servers." if copies
             else "None saved yet.", None)
    elif backups_enabled() and backup["age"] > BACKUP_WARN:
        warn("backup_old", f"The last copy with the key to your servers is {span(backup['age'])} old.",
             "Save a new copy on your own Mac.")
    integrity = {"result": kv_get("integrity"), "at": stored_time(kv_get("integrity_at"))}
    if integrity["result"] not in (None, "ok"):
        warn("integrity", "The database check found: " + integrity["result"],
             "Tell us. Nothing on your side repairs these records, and a copy of records that fail this check is "
             "refused by a restore.")
    schema = json.loads(kv_get("schema_problems") or "[]")      # what this database refused at the last start
    if schema:
        warn("schema", f"This database refused {len(schema)} schema step(s) at the last start, and the hub runs "
                       f"without them: " + " | ".join(schema[:3]),
             "Tell us, with the step above. This hub answers without it until a release your records accept.")
    # The sweeper's own sweeper (tick_heartbeat). The hub answers every request while its timers are stopped, so
    # without this line the fleet looks well on every screen and nothing is nudged, restarted or reported. The key
    # is written at the hub's start and then at the end of each complete pass, so this reads as a question only
    # when a pass is genuinely overdue, and a hub with no timers thread at all (every test) is asked nothing.
    beat = stored_time(kv_get("tick_ok"))      # a beat that is no finite number above 0 is none: owner_clock raises
    if beat is not None and beat > 0 and t0 - beat > TICK_WARN:
        # In his words (T-37): since when, and what it costs him. A restart of the hub's server frees a pass that is
        # stuck (its page, which the button opens, has Restart); a pass that fails on a record fails again after it,
        # and the hub's own log (journalctl --user -u fleet-hub) holds the error for whoever he tells.
        warn("timers_stalled", f"Since {owner_clock(beat, t0)}, no stuck task or session is restarted.",
             "Restart the hub's server, and tell us if this comes back.", agent=on_the_hub)
    # The lane "Bug reports" (the owner's yes of 14 November 2026 to the picture E1): the hub's own faults of the
    # code that runs now, while one is recent. The app's title is "The hub hit an error", and its button is Report
    # a problem, which carries them (GET /ui/diagnostics). Only while no error report can go (error_reports_go:
    # reports off, or a release channel that is not our site): with them on, the faults go to us by themselves
    # (fault_flush asks for an early report for one that our side has not received), and no app shows them, also
    # not a fault from before his yes, which never goes. The owner, 25 November 2026, of this card: "if telemetry is
    # ON, we need to share it automatically and the user sholdn't even see anything!"
    try:        # a database that refused the table at the start (build_schema) keeps the rest of this page
        recent = None if error_reports_go() else q1(
            "SELECT SUM(count) AS n, MIN(first) AS since FROM faults WHERE kind='fault' AND code=? AND last>=?",
            (diagnostics.code_id(), t0 - FAULT_WARN_HOURS * 3600))
    except sqlite3.Error:
        recent = None
    if recent and recent["n"]:
        since = owner_clock(recent["since"], t0)
        warn("hub_fault", f"{recent['n']} times since {since}." if recent["n"] > 1 else f"Once at {since}.", None)
    helpers, heals = [], releases_automatic()
    updating = {m["agent"] for m in machines if heals and m["update"]["state"] == "updating"}
    for name in agents():
        if unplaced(name):          # no server yet, so no helper that could be silent (manager_server)
            continue
        row = q1("SELECT last_seen FROM agents WHERE name=?", (name,))
        seen = row["last_seen"] if row else None
        offline = not seen or quiet_for(seen, t0) > CFG.get("offline_after", 90)
        helpers.append({"agent": name, "last_seen": seen, "offline": offline})
        restarts = name in updating and seen and quiet_for(seen, t0) <= CFG.get("offline_after", 90) + UPDATE_QUIET
        if offline and not restarts:        # the app's title names the agent, and its button opens it
            warn("helper_offline", f"Silent since {owner_clock(seen, t0) if seen else 'the hub started'}.", None,
                 agent=name)
    # A release that did not start on a server (lifecycle.start_problem) is one fact for its agents and its service: one
    # warning for each server, in the owner's words of 20 November 2026, and no "update failed" for those agents, whose
    # helpers refuse the same release again at once, so Update cannot help: neither machine_failed nor machine_behind.
    # Decided by release from each machine's record (start_refused), never from the words of an update's detail.
    refused = refused_starts(machines)
    # what each release of UPDATE_SETTLES replaced, and one whose run still has to ask the machines: a machine that runs
    # anything else was behind before it, and is said at once
    left = [row["pinned"] for row in q(
        "SELECT pinned FROM releases WHERE reached IS NOT NULL AND pinned IS NOT NULL AND (finished IS NULL AND "
        "state='updating' OR ? - finished BETWEEN 0 AND ?)", (t0, UPDATE_SETTLES))] if heals else []
    for m in machines:
        if m["stale"]:
            warn("machine_stale", "No status for ten minutes.", None, agent=m["agent"], server=m["machine"])
        elif m["release_refused"]:
            continue                                            # said once for its server below (machine_refused)
        elif m["update"]["state"] == "behind" and any(same_code(m["revision"], rev) for rev in left):
            continue                                            # it takes the release by itself (UPDATE_SETTLES)
        elif m["update"]["state"] in ("behind", "failed"):      # the app's button: Update <Agent>
            warn("machine_" + m["update"]["state"],
                 "It still runs the version it had." if m["update"]["state"] == "failed" else
                 "It runs an older version than the hub.", None, agent=m["agent"], server=m["machine"])
    for server, words in refused.items():       # the app's title: A release did not start; its button: Report a problem
        warn("machine_refused", words, None, agent=next((m["agent"] for m in machines if m["machine"] == server), None),
             server=server)
    # The vault broker is the one piece of the fleet that a release does not reach by itself: it runs a root-owned
    # copy of vault.py outside every checkout a helper updates, and `lifecycle.OWNER_ONLY` lets a commit that
    # changes only that file count as taken, so a machine reports "current" whatever its broker runs. The broker
    # says what its own program hashes to and the hub compares it with its own vault.py, because nothing else can.
    #
    # Each machine catches its own broker up: its server service reads the installed program, which is
    # world-readable, and where it differs from the vault.py of its checkout it asks the one root command the
    # installers put in place for it (`hubsetup.vault_program_script`), which fetches the program from the
    # configuration ref itself and restarts the broker, and it tries again every ten minutes (server.VAULT_EVERY).
    # So a warning that stays says that the catch-up could not happen: a machine with a broker and no server
    # service, a machine whose installers are older than that root command, no route to the ref, or a new program
    # the broker did not come up on, which keeps the one that was serving.
    #
    # **In his words** (T-37): the server and what did not happen, and the one way on, with no revision, path or
    # command. The steps by hand -- that root command, and `hubsetup.py agent-helper` where it is not there -- are
    # WORKER-INSTALL.md's "When a release changes vault.py", for whoever he tells; `journalctl -u fleet-vault` on
    # that server says which cause it is. Never the join line: `new_join_code` refuses a name the fleet has.
    #
    # A machine that is stale or behind is left out: it has not taken the release at all, its own warning already
    # carries that, and two lines for one cause say less than one.
    #
    # **A broker in the middle of its own catch-up is not said** (VAULT_SETTLES): one that runs the vault.py that a
    # release of that time replaced, read at the revision the release left (`pinned`). A release that changed vault.py
    # raised this warning on every Linux server at once, for the six minutes that their own catch-up took, in orange
    # and with the dot on Settings, over a release that had gone well: the owner pressed Update on 14 November 2026
    # and wrote "seems stuck, not a great ux". A broker that runs anything else was behind before that release, and is
    # said at once, however often releases come.
    want = vault_source(desired)
    held = {m["machine"] for m in machines if m["stale"] or m["update"]["state"] != "current"}
    replaced = {vault_source(row["pinned"]) for row in q(
        "SELECT pinned FROM releases WHERE reached IS NOT NULL AND pinned IS NOT NULL AND finished IS NOT NULL AND "
        "? - finished BETWEEN 0 AND ?", (t0, VAULT_SETTLES))} - {None}
    for machine, broker in (broker_programs(t0).items() if want else ()):
        if machine in held or broker["source"] == want or broker["source"] in replaced:
            continue
        warn("vault_behind", f"The vault on {machine} has not taken the last update.",
             "It updates itself within ten minutes; tell us if it does not.", agent=broker["agent"], server=machine)
    # Package 4 of the vault's gates (C5): the owner's trust in a server's vault, the kept pin that each handover to it
    # needs, ends 90 days after the owner's app signed it, and the app signs it again after 7 days while it runs. So a
    # warning 30 days before the end, for each machine whose vault takes copies (pin_ends): the app's title names the
    # agent's server, and its button opens it.
    for entry in pin_ends(t0):
        kind, detail, fix = pin_end_words(entry, t0)
        warn(kind, detail, fix, agent=entry["carrier"], server=entry["machine"])
    if manager_hub_user():
        # One OS user for each agent: a manager that runs as the hub's own user account can ask the hub's vault for
        # every login. It is never held, so the owner hears it here; its way out is its own move_agent, to the
        # server that the owner picks in its Needs-you item. The app titles every manager_ kind and opens the manager.
        warn("manager_hub_user", "The manager runs as the hub's own user account, which can read every login.",
             "Pick a server of its own in its Needs-you item.", agent=manager_name())
    flag = manager_warning()
    if flag:
        # A session that is not running: its helper starts it again by itself, so no fix of the owner's puts it right,
        # and the owner's apps give its warning Report a problem (the owner's choice of 16 November 2026). Its detail
        # is why its helper's own start failed, in the helper's own words, when the helper said so: that day tmux
        # refused every start with "command too long", and the warning said only that the session was not running.
        # The others — a usage limit, a question on its own screen, a silence, a switch that has not finished — are
        # put right where its session is.
        # The reason lives until a window list shows the session again, so after a rename, a move or a runtime switch
        # of a session that never came back it can be the earlier helper's, until the new helper says its own.
        why = (kv_get("mgr_start_failed_why") or "").rstrip(". ") \
            if kv_get("mgr_flag") == MANAGER_NOT_RUNNING and kv_get("mgr_start_failed") else ""
        warn("manager_" + flag["kind"],
             f"Its server's helper could not start it, twice in a row: {why}." if why else kv_get("mgr_flag"),
             None if flag["kind"] == "down" else
             f"Open {manager} and sign it in." if flag["kind"] == "signed_out" else
             "Open its session and answer the question." if flag["kind"] == "screen" else
             # runtime gaps C1: a helper with stuck_screens starts a session that shows the limit menu again itself
             ("If its session shows a limit menu, answer it there."
              if STUCK_SCREENS not in helper_features(manager_name()) else None) if flag["kind"] == "limited" else
             f"Open {manager}, where its session and its server are.", agent=manager_name())
    # An allowance that is gone, or will be gone before it resets. One line per provider account and not per agent,
    # because the allowance belongs to the account and several agents can share one.
    #
    # The gate is the hold and not the state. account_state calls an account "limited" the moment its reading says
    # 100%, but the owner's banner is built from active_limit, and that hold is written only when a session is
    # actually refused and its helper reports it. The two do not arrive together, and this said nothing at 100%
    # because it assumed they did: between the reading and the first refusal nothing held and nothing warned, so a
    # fleet whose week was gone answered ok with no warnings at all (his own words, 21 October 2026: "manager is
    # NOT at 97% - not updated! it is concerning"). That span is what allowance_spent is for. Once a hold exists
    # this falls silent again: the manager banner above and the agent's own start text carry it, and a third voice
    # saying the same thing is noise.
    #
    # **Only the manager's own account** (the account of its own runtime, not of its screen route): there the step is
    # his, because his own sessions spend it and a manager whose allowance is gone can neither act nor ask. A worker's
    # account is the manager's to manage (allowance_sweep tells it, once for each window): it moves the work or lets
    # it wait, and asks him only for money or a new account. Until 24 November 2026 a worker's account was a row here
    # whose way on was "Tell Manager what must not wait.", and the owner: "it needs to MANAGE the team, not ask me to
    # send a message".
    for g in sorted(account_groups(t0).values(), key=lambda x: x["key"]):
        if g["holds"] or g["state"]["state"] == "unknown":
            continue        # a reading the hub cannot trust says nothing of its own; the fleet invents no reading
        found = allowance_worth_saying(g["reading"], t0)
        if not found:
            continue
        spenders = account_spenders(g)
        if (manager_name(), True) not in spenders:
            continue        # a worker's account, or one that the manager's own runtime no longer names
        w, _pace, why = found
        spent = why == "spent"
        # In his voice and in few words (T-37): the app's title names the agent ("Nova nears its usage limit"), so
        # the line says how much of which limit is used and when that matters, and never a provider's own name of
        # its window. An account that several agents share names them first, each by the route that spends it
        # ("Manager, and Nova's desktop tasks"; spender_words). Spent carries no projection -- there is nothing left
        # to project -- and its reset says how far off it is, because there the reset is the decision: waiting out
        # seven hours and waiting out thirty-one are not the same answer.
        minutes = w.get("window_minutes") or 0
        length = (f"{minutes // 1440}-day " if minutes % 1440 == 0 else f"{minutes // 60}-hour "
                  if minutes % 60 == 0 else "usage ") if minutes else "usage "
        limit = ("its " if len(spenders) == 1 else "their ") + length + "limit"
        left = max(0, (w["resets_at"] or 0) - t0)
        hours, mins = int(left // 3600), max(1, int(left // 60))       # "1 hour", never "1 hours" (review A11)
        resets = (f"; it resets in {hours} hour{'' if hours == 1 else 's'}." if left >= 5400 else
                  f"; it resets in {mins} minute{'' if mins == 1 else 's'}.") if w["resets_at"] else "."
        said = (f"All of {limit} is used" + resets if spent else
                f"{w['used_percent']:g}% of {limit} is used; it runs out before "
                f"{owner_clock(w['resets_at'], t0)}." if why == "pace" else
                f"{w['used_percent']:g}% of {limit} is used" + resets)
        if len(spenders) > 1:
            said = f"{spender_words(spenders, shown_role)}: {said}"
        # The manager's way out: keeping his own sessions off the account saves what is left of a window, and a spent
        # one has nothing left to save.
        fix = (f"Sign {manager} in to another account." if spent else
               "Keep your own sessions off this account until it resets.")
        warn("allowance_spent" if spent else "allowance_pace", said, fix, agent=manager_name())
    # No row for the findings of the fleet's own sweeps (owner API 1.331). The hub tells the manager, once, of work
    # that runs in circles (circle_sweep), of a stuck task that it gave (stuck_told) and of a report that waits for its
    # decision (requester_chase); a lead hears of its own, and what it leaves unread goes to the manager
    # (lead_unread_sweep). The owner, 24 November 2026: "The manager should proactively know and ASK me ONLY when it
    # has a question that's important, but it needs to MANAGE the team, not ask me to send a message." Before, a row
    # asked him to tell the manager what to do with them.
    free = total = None
    try:
        st = os.statvfs(os.path.dirname(CFG.get("db_path") or ".") or ".")
        free, total = st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize
    except OSError:
        pass
    if free is not None and free < DISK_LOW:
        warn("disk_low", f"The hub disk has {free // 1024 ** 2} MiB free.",
             (f"Open {shown_role(on_the_hub)} and free space on the hub's own server." if on_the_hub
              else "Free space on the hub's own server."), agent=on_the_hub)
    pages = q1("PRAGMA page_count")[0] * q1("PRAGMA page_size")[0]
    return {"ok": not warnings, "time": t0, "revision": desired, "backups_enabled": backups_enabled(),
            # The owner, 4 November 2026: "it is also not clear what Free Space means, and how much we're using, and
            # where it is": the disk's size beside what is free, and the server it is on.
            # C-M10: the owner's and the devices' cloud certificates that end soon (no row of `warnings`: a new
            # line on the owner's screen waits for his yes, and the apps renew by themselves before this)
            "cloud_certs_ending": cloud_cert_expiry_warnings(t0) if CFG.get("cloud_ca_dir") else [],
            "hub": {"started_at": STARTED, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                    "db_bytes": pages, "disk_free_bytes": free, "disk_total_bytes": total, "machine": hub_machine,
                    "integrity": integrity, "schema": schema},
            "backup": backup, "copies": copies, "helpers": helpers, "warnings": warnings}


# ---------------------------------------------------------------- the release channel (releases, entitlement)
#
# PRODUCT.md 4.2 and 4.3, package P6. `releases.py` holds the client, the signature check and the update with its
# own roll-back; this region is what the hub keeps and what the app asks for. The app's screen belongs to P3, so
# nothing here draws anything: the owner's Update is one POST, and GET /ui/releases is the whole state.
#
# The fleet already moves between revisions (COORDINATION.md "The configuration ref"): the owner's configuration
# lives on `config`, and code arrives by a merge. So this adds no update mechanism. It adds where the code comes
# from (the remote `upstream`), which revision is released (a signed manifest), and the safety:
#
#   - the merge and all three checks happen in a temporary clone, so the fleet keeps the pinned revision until
#     the released code's schema against a copy of this fleet's database, `selftest.py` and `fleet.py verify`
#     have all passed on the released code;
#   - a release never moves the owner's own team.json, profiles or knowledge (lifecycle.data_path);
#   - a manifest that does not verify against the key shipped in this checkout is not acted on at all;
#   - a `hold` in the signed manifest stops every fleet, whatever a fleet's own settings say.
#
# The entitlement is carried, never enforced: when the fleet holds one, it goes to the channel as a bearer and
# whatever comes back is kept. Nothing in this file refuses work when it expires. A fleet with none asks with no
# Authorization header, because the channel answers every fleet (the website's docs/CONTRACTS.md, "A call with no
# token"). Founderizer for Teams reads the kept token (teams_on, below), and still no date turns anything off.
#
# A fleet takes each release by itself (the owner, 22 October 2026: "do they get the latest updates, improvements
# and bug fixes automatically? it must be like that!"), with an entitlement and without one (release_sweep). An owner
# who turned that off reaches the channel only when they press Check or Update.

RELEASE_POLL = 900              # seconds between automatic polls of the channel
RELEASE_ROWS = 10               # releases the app reads at once, newest first
RELEASE_WALK = 50               # releases one poll goes back from the newest to the one this fleet can take
RELEASE_REST_MOST = 96          # polls between two automatic runs of one release that keeps failing here: a day
RESTART_DELAY = 2               # seconds before the hub restarts itself, so this run's row is written first
HUB_RESTART = ["systemctl", "--user", "restart", "fleet-hub"]       # CFG["hub_restart"] = [] turns it off
BRIDGE_RESTART = ["systemctl", "--user", "try-restart", "fleet-channels"]     # an old bridge, with the hub
# "verified" and "held" are a release this fleet knows about; "updating" is a run going on; the four of
# releases.STATES are what a finished run came to; "passed" is a release that no run took, whose code this fleet
# runs all the same, because a later release holds it (pass_held_releases).
PASSED = "passed"
RELEASE_STATES = ("verified", "held", "updating", PASSED) + releases.STATES
# the one check or update that may run at a time; and of the looks for a sent release (release_look_sweep): that one is
# due now, when the last one began, and since when a release that a look found waits for the turns that run
_release = {"thread": None, "applying": False, "switch": False, "look": False, "looked": 0.0, "found": None}
RELEASE_SENT_MOST = 8           # the pushes of one release that are kept (release_attempts): the newest
_release_lock = threading.Lock()


def release_channel():
    """Where GET /releases/latest is asked for. The fleet's own value first, so a fleet can be pointed at another
    channel without a new release."""
    return kv_get("release_channel") or CFG.get("release_channel") or releases.DEFAULT_CHANNEL


def release_upstream():
    """The address of the published repository, which every hub carries as the git remote `upstream` (4.3)."""
    return kv_get("release_upstream") or CFG.get("release_upstream") or releases.DEFAULT_UPSTREAM


def release_keys():
    """The release public keys shipped in this checkout, a tuple, and empty when it carries none. Every key in the
    file is trusted, which is what lets one be replaced without stranding a fleet that skipped a release
    (PRODUCT.md 4.3, "How a signing key is replaced"). With none, every manifest is refused, which is the right
    answer: a fleet that cannot check a release takes none.

    A fleet whose setting `releases.early` is on trusts the early keys too, and only such a fleet: the channel's
    early track is signed with no person there, and every other fleet takes only a release that the owner approved
    with the keys of release-key.pub (PRODUCT.md 4.3, "Two tracks")."""
    return releases.every_key(kit_dir()) if setting("releases.early") else releases.read_keys(kit_dir())


def entitlement_keys():
    """The entitlement public keys shipped in this checkout, a tuple, and empty when it carries none.

    Another key than the release key, in another file: the website signs a release with one and an entitlement with
    the other, and publishes both (PRODUCT.md 4.2). A hub that checked an entitlement with its release key would
    mark every real entitlement unverified. It is a set, and it is replaced exactly as the release keys are."""
    return releases.read_keys(kit_dir(), releases.ENTITLEMENT_KEY_FILE)


def fleet_id():
    """Sixteen random hex characters, made once and kept in the hub's key store. It identifies this fleet to us and
    tells us nothing about its owner (4.2). A Founderizer Cloud hub never makes one (C2b-S2): its id is hub.json's,
    for which the owner signs (cloud_fleet_checked), and records that name another fleet raise ValueError, as they
    keep the cloud socket shut; so does a cloud hub whose hub.json gave no id."""
    found = kv_get("fleet_id")
    if cloud_mode():
        fleet = CFG.get("cloud_fleet_id")
        if found and fleet and found != fleet:
            raise ValueError(cloud_fleet_mismatch(found, fleet))
        if not found:
            if not fleet:
                raise ValueError("Founderizer Cloud couldn't find your team ID in the workspace settings.")
            kv_set("fleet_id", fleet)
            found = fleet
        return found
    if not found:
        found = releases.new_fleet_id()
        kv_set("fleet_id", found)
    return found


def releases_automatic():
    """On unless the owner turned it off. Until 22 October 2026 it was off unless he turned it on, and "off" was
    then stored as nothing, so a fleet that had turned it off is on again with this line and says so in the app."""
    return kv_get("releases_auto") != "0"


def set_releases_automatic(on):
    kv_set("releases_auto", "1" if on else "0")
    log("owner", f"automatic releases are {'on' if on else 'off'}")
    return {"automatic": bool(on)}


# ---- the release control state for the separate-user control signer (main-on-github-order.md, row 7 and M4)
#
# Only a hub whose environment names the signer's socket (CONTROL_SIGN_SOCKET_VAR) sends anything: that is the hub of
# Founderizer's own release fleet. Every other hub does nothing here, as before.
#
# The hub sends its whole control state (release_control_state) after each change of it: the owner's hold
# (POST /ui/releases/control-hold, set_release_control_hold), a taken release (finish_release) and a newer build of the
# owner's Mac app (record_mac_build_taken). Each change starts a new count of tries (notify_control_signer). A try runs
# in a thread of its own (control_sign_run), and it holds no LOCK while it waits on the socket, which can take
# CONTROL_SIGN_WAIT seconds: it takes LOCK only to read the state and to write a log line. The timers' pass makes the
# next try of a state that the signer did not take (control_sign_sweep, a step of tick), after a wait that starts at
# CONTROL_SIGN_GAP and doubles at each try, up to CONTROL_SIGN_GAP_MOST. The first try that the signer takes ends the
# count. A count of CONTROL_SIGN_TRIES tries that the signer did not take ends too: the hub writes one line in its log,
# and sends nothing more until the next change. So a COUNT of tries ends the sends, never a clock.
#
# What a restart does: the count is in this process only (_control_sign). A restart of the hub (a release's restart in
# place, a stop of its service, a crash) loses it, and it can stop a try in the middle of its send. So each start of
# the hub sends its state once, with a new count: the first pass of the timers makes that try (`due` is 0.0 below). The
# signer signs each state that it takes as a new line with its next counter, so a state that it took before and gets
# again changes no hold, and adds one line to its state.log.
CONTROL_SIGN_SOCKET_VAR = "FOUNDERIZER_CONTROL_SIGN_SOCKET"
# **The signer's socket reaches the hub alone** (6 December 2026). The signer signs each state that a process of the
# hub's OS user sends, and it does not know which process sends it. So the hub's start takes the socket's name out of
# its environment (control_sign_take, the first step of main) and keeps it here, and no program that the hub starts
# gets it: before this, the self-test of release 2026.11.986, which the hub runs in its clone, started hubs that had
# it, and two of them had the signer sign and push "free - -" (its counters 8 and 9) from their own new records. While
# the hold is on, such a call frees it. The restart in place (exec_again) gives the name to the new code again.
CONTROL_SIGN_GIVEN = None
CONTROL_HOLD_KEY = "release_control_hold"
CONTROL_MAC_BUILD_KEY = "release_control_mac_build"
CONTROL_SIGN_WAIT = 15          # seconds that one try waits on the socket at most
CONTROL_SIGN_TRIES = 12         # tries of one state at most, the first one included; then one log line, and no more
CONTROL_SIGN_GAP = 60           # seconds from the first try that failed to the next try; the wait doubles at each try
CONTROL_SIGN_GAP_MOST = 3600    # and is never longer than this: the 12 tries take about 6 hours from the first one
# The sends of the state: the number of changes that started a count (`change`), the tries of the count that runs now
# (`tries`), when its next try is due (`due`: a time, or None when no try waits), what the signer said at the last try
# that it did not take (`said`), and the one thread that makes the tries (`thread`). Its own lock guards it, never LOCK:
# a caller that holds LOCK (finish_release, an owner command) takes it too, and the thread never holds it while it
# takes LOCK or waits on the socket.
_control_sign = {"change": 0, "tries": 0, "due": 0.0, "said": None, "thread": None}
_control_sign_lock = threading.Lock()


def control_sign_take(environ=None):
    """The first step of main(): the control signer's socket leaves the environment (CONTROL_SIGN_GIVEN says why) and
    stays in this process, before the hub starts any program. Returns its path, or None."""
    global CONTROL_SIGN_GIVEN
    environ = os.environ if environ is None else environ
    CONTROL_SIGN_GIVEN = (environ.pop(CONTROL_SIGN_SOCKET_VAR, None) or "").strip() or None
    return CONTROL_SIGN_GIVEN


def control_sign_socket():
    """Unix socket path of the separate-user control signer, or None when not configured.

    It is the value that the hub's start took out of its environment (control_sign_take), else the environment's own
    (a test that calls no main()): `CFG` is filled only by main() from the hub's options and fixed values, so no start
    gives it a `control_sign_socket` (only a test can). A restart in place (exec_again) gives the new code the value
    of the first start of the process, so a new value reaches the hub only with a new start of its service."""
    raw = CONTROL_SIGN_GIVEN or os.environ.get(CONTROL_SIGN_SOCKET_VAR) or CFG.get("control_sign_socket") or ""
    path = raw.strip()
    return path or None


def release_control_state():
    """Current `(hold_word, last_taken_revision, last_taken_mac_build)` tuple for the control signer."""
    hold_word = "held" if kv_get(CONTROL_HOLD_KEY) == "1" else "free"
    row = db_read_one("SELECT revision FROM releases WHERE state=? ORDER BY finished DESC, id DESC LIMIT 1",
                      (releases.DONE,))
    rev = row["revision"] if row and isinstance(row["revision"], str) and releases.REVISION.fullmatch(row["revision"]) else "-"
    raw_build = kv_get(CONTROL_MAC_BUILD_KEY) or ""
    mac_build = raw_build if re.fullmatch(r"[1-9][0-9]{0,9}", raw_build) else "-"
    return hold_word, rev, mac_build


def control_sign_send(path, request, timeout=CONTROL_SIGN_WAIT):
    """One send of `request` (the state line) to the control signer at `path`: (True, the signer's signed line) when the
    signer took it, else (False, why). It takes no lock, and its caller holds none: it can wait on the socket for
    `timeout` seconds."""
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(path)
        sock.sendall(request)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        total = 0
        while total < 4096:
            chunk = sock.recv(4096 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        answer = b"".join(chunks)
    except OSError as e:
        return False, f"unreachable ({e})"
    finally:
        if sock is not None:
            sock.close()
    if answer.startswith(b"ok\n"):
        return True, answer[3:].decode("utf-8", "replace").strip()
    return False, "refused state: " + (answer.decode("utf-8", "replace").strip()[:200] or "no answer")


def notify_control_signer():
    """After a change of the release control state: a new count of tries starts, and its first try starts now, in the
    thread of the tries (control_sign_start). It waits for no send, so a caller may hold LOCK. True, or None on a hub
    with no signer, which does nothing."""
    path = control_sign_socket()
    if not path:
        return None
    with _control_sign_lock:
        _control_sign.update(change=_control_sign["change"] + 1, tries=0, due=0.0, said=None)
        control_sign_start(path)
    return True


def control_sign_sweep(t0):
    """A step of tick() with no LOCK (free): the try of the state that is due now, in the thread of the tries. A hub with
    no signer does nothing."""
    path = control_sign_socket()
    if not path:
        return
    with _control_sign_lock:
        if _control_sign["due"] is not None and _control_sign["due"] <= t0:
            control_sign_start(path)


def control_sign_start(path):
    """Inside _control_sign_lock: the thread of the tries, for the try that is due now. When a thread runs already, it
    makes that try itself before it ends (control_sign_run). A thread that cannot start leaves the try due, for the
    next pass of the timers."""
    if _control_sign["thread"] is not None:
        return
    thread = threading.Thread(target=control_sign_run, args=(path,), name="control-sign", daemon=True)
    _control_sign["thread"] = thread
    try:
        thread.start()
    except RuntimeError:
        _control_sign["thread"] = None
        print_fault()


def control_sign_run(path):
    """The thread of the tries: the try that its start found due, and then each try that is due now (a change that came
    during a send). It ends when no try is due now; the timers' pass starts it again when the next one is due."""
    try:
        first = True
        while True:
            with _control_sign_lock:
                due = _control_sign["due"]
                if due is None or (not first and due > time.time()):
                    _control_sign["thread"] = None
                    return
                first = False
                change = _control_sign["change"]
                _control_sign["tries"] += 1
                tries = _control_sign["tries"]
            try:
                with LOCK:      # a moment of LOCK: the state as the change that LOCK held committed it
                    hold_word, rev, mac_build = release_control_state()
                took, said = control_sign_send(path, f"state {hold_word} {rev} {mac_build}\n".encode("ascii"))
            except Exception as e:      # a fault of the read is a try that failed, and the count goes on
                print_fault()
                took, said = False, f"the state could not be read ({type(e).__name__})"
            line = None
            with _control_sign_lock:
                if _control_sign["change"] != change:
                    continue        # a newer change came during the send: its own count makes its try now
                if took:
                    _control_sign.update(due=None, said=None)
                    if tries > 1:
                        line = f"release control signer took the state at try {tries}"
                elif tries >= CONTROL_SIGN_TRIES:
                    _control_sign.update(due=None, said=said)
                    line = (f"release control signer did not take the state after {tries} tries (the last one: "
                            f"{said}). So the release server can have an old hold, taken release or Mac build of this "
                            f"hub. The hub sends the state again at its next change (the owner's hold, a taken "
                            f"release, a newer build of the Mac app) and at its next start.")
                else:
                    _control_sign.update(due=time.time() + min(CONTROL_SIGN_GAP * 2 ** (tries - 1),
                                                               CONTROL_SIGN_GAP_MOST), said=said)
                    if tries == 1:
                        line = (f"release control signer did not take the state ({said}). The hub sends it again, "
                                f"{CONTROL_SIGN_TRIES} tries at most.")
            if line:
                with LOCK:
                    log("hub", line)
    finally:
        with _control_sign_lock:        # an end by an error: the next pass of the timers starts a new thread
            if _control_sign["thread"] is threading.current_thread():
                _control_sign["thread"] = None


def set_release_control_hold(held):
    """The owner's release control hold (POST /ui/releases/control-hold, owner API 1.437): on or off in the hub's
    records, and a new count of sends of the state to the control signer where one runs (notify_control_signer). The
    same value again starts a new count too, so the owner can send the hold again after a count that ended with no
    take. `signer` says "sending" where the hub sends it, and "none" on a hub with no signer, where the hold is only in
    the hub's records."""
    on = bool(held)
    word = "on" if on else "off"
    with LOCK:
        kv_set(CONTROL_HOLD_KEY, "1" if on else "0")
        log("owner", f"release control hold is {word}")
    return {"held": on, "signer": "sending" if notify_control_signer() else "none"}


def record_mac_build_taken(build):
    """Record a newer Mac app build seen from the owner's Mac and notify the control signer when configured."""
    if isinstance(build, bool) or not isinstance(build, int) or not 1 <= build <= 999999999:
        return False
    held = kv_get(CONTROL_MAC_BUILD_KEY)
    if held and held.isdigit() and build <= int(held):
        return False
    with LOCK:
        held = kv_get(CONTROL_MAC_BUILD_KEY)
        if held and held.isdigit() and build <= int(held):
            return False
        kv_set(CONTROL_MAC_BUILD_KEY, str(build))
    notify_control_signer()
    return True


# ---- the entitlement (PRODUCT.md 4.2): carried, never enforced

def entitlement_token():
    row = q1("SELECT token FROM entitlement WHERE id=1")
    return row["token"] if row and row["token"] else None


def entitlement_view():
    """What the app shows about the subscription. The token itself never leaves the hub in a read: it is a bearer
    credential, and the app needs the claims, not the credential. `expired` is shown and acted on by nobody."""
    row = q1("SELECT * FROM entitlement WHERE id=1")
    if not row:
        return {"fleet": kv_get("fleet_id"), "have_token": False, "plan": None, "until": None, "machines": None,
                "agents": None, "verified": False, "stored_at": None, "expired": None, "channel_said": None,
                "channel_at": None}
    return {"fleet": row["fleet"], "have_token": bool(row["token"]), "plan": row["plan"], "until": row["until"],
            "machines": row["machines"], "agents": row["agents"], "verified": bool(row["verified"]),
            "stored_at": row["stored"], "expired": bool(row["until"] and row["until"] < now()),
            "channel_said": row["channel_said"], "channel_at": row["channel_at"]}


def store_entitlement(token, renews=None):
    """Keep the entitlement as the website issued it: the token byte for byte, and its claims so that the app can
    show the plan and the date. Nothing here acts on them.

    A fleet that has no id yet takes the one the token names, because the installer makes the id, sends it with the
    claim key and gets this token back (4.5). A token for another fleet is a paste in the wrong app, not an
    enforcement question, so it is refused with that one line.

    While the row holds a token that our key signed, a token that our key did not sign is refused and changes
    nothing: nobody can check it, so it never takes the place of one that was checked, and never turns Founderizer
    for Teams off by the way (teams_on; only the signed word does that). A token that is kept clears that word, which
    names one token (take_ended_word), and wakes the threads of the Teams parts (teams_moved). `renews`: what the
    platform said with this token, that the subscription renews at `until`; None when it is not known."""
    claims = releases.read_entitlement(token, entitlement_keys())
    held = kv_get("fleet_id")
    if held and claims["fleet"] != held:
        raise Refusal(409, f"This license is for team {claims['fleet']}. Your team ID is {held}.")
    with LOCK:
        kept = q1("SELECT verified FROM entitlement WHERE id=1")
        if not claims["verified"] and kept and kept["verified"]:
            raise Refusal(409, "Founderizer couldn't verify the new license. Your team will keep its current license.")
        if not held:
            kv_set("fleet_id", claims["fleet"])
        with transaction():     # the licence and, when it lifts the pause, the next stop's empty told list, together
            q("INSERT INTO entitlement(id,fleet,token,plan,until,machines,agents,verified,stored,ended,ended_word,"
              "renews) VALUES(1,?,?,?,?,?,?,?,?,NULL,NULL,?) ON CONFLICT(id) DO UPDATE SET fleet=excluded.fleet, "
              "token=excluded.token, plan=excluded.plan, until=excluded.until, machines=excluded.machines, "
              "agents=excluded.agents, verified=excluded.verified, stored=excluded.stored, ended=NULL, "
              "ended_word=NULL, renews=excluded.renews",
              (claims["fleet"], token, claims["plan"], claims["until"], claims["machines"], claims["agents"],
               1 if claims["verified"] else 0, now(), None if renews is None else int(bool(renews))))
            # a kept licence that lifts the pause ends this stop: each person whom person_licence_paused stops after
            # it is told LICENCE_PAUSED again, also one who wrote nothing while the licence came and went
            # (licence_paused_told). One that keeps the pause (another token of no users) keeps the stop and its marks.
            if not licence_pause_holds():
                q("DELETE FROM kv WHERE k=?", (LICENCE_PAUSED_TOLD,))
    teams_moved()
    log("owner", f"entitlement kept for fleet {claims['fleet']}: plan {claims['plan']}, until "
                 f"{clock(claims['until'])}"
                 + ("" if claims["verified"] else ", not signed by our entitlement key"))
    return entitlement_view()


# ---- what the fleet knows about releases

UPDATE_BETWEEN_TURNS = "update_between_turns"     # the helper feature: its update waits for running turns (plan P0)


def running_turns(owner=None, t0=None):
    """The open tasks whose session runs a turn now, by id (plan P0): what an update and a runtime switch wait for.

    A session between turns survives the hub's restart (test_release_turns.py), so an open task alone does not count:
    one parked with a reminder, one that waits for an answer, one whose turn ended. A task counts when its helper is
    online and its session is open or starting now, and the turn state of its current attempt (plan C1) says that a
    turn runs, or says nothing yet: a session's first turn, or a runtime that reports no turns. Where the hub has no
    window list of the helper, an open task counts unless its turn state says it is between turns. An offline helper's
    sessions do not reach the hub, so a restart cuts nothing of theirs, and they never keep a release waiting, and
    neither does a session that stands at a question on its own screen with nothing moving (screen_stuck). An attempt
    whose start waits in the hub (attempt_began) runs nothing: the window T-<id> that its helper may still list is an
    earlier attempt's, which counts only while that attempt's own turn state says that a turn runs (turn_before).
    Nor does a session that starts idle and that no line reached yet (first_line_waits): from its start until a poll
    answer brings that line, which a hold of the poll can keep, for days at a weekly limit."""
    t0 = t0 or now()
    rows = q(f"SELECT id, owner, attempt, state, needs, source_conversation, source_message, scope_person FROM tasks "
             f"WHERE {OPEN_TASK}" +
             (" AND owner=?" if owner else "") + " ORDER BY id", (owner,) if owner else ())
    helpers, busy = {}, []
    for t in rows:
        if t["owner"] not in helpers:
            row = q1("SELECT last_seen, alive, alive_ts FROM agents WHERE name=?", (t["owner"],))
            quiet = quiet_for(row["last_seen"], t0) if row else None
            helpers[t["owner"]] = (quiet is not None and quiet < CFG.get("offline_after", 90), row,
                                   presence_of(t["owner"], t0))
        online, row, step = helpers[t["owner"]]
        if not online:
            continue
        if screen_stuck(t):
            continue                        # runtime gaps C1: it stands at a question on its screen, and runs nothing
        state = turn_state(t["id"], t["attempt"])
        if state is None and is_conversation_task(t) and not conversation_signalled(t):
            continue                        # its signal waits in the hub: nothing runs it, however long that is
        if state is None and is_conversation_task(t) and task_scope(t) is not None:
            continue                        # person access plan, section 4: a locked narrowed window sends no turn
            #                                 records, so nothing would ever say that its turn ended
        if state is None and not is_conversation_task(t) and not attempt_began(t):
            # The start of its current attempt waits in the hub, so no session of that attempt runs. A turn of the
            # session before it, which the helper closes only at that start, counts while its own record says it runs.
            before = turn_before(t)
            if before and before.get("running") and \
                    (not listed(row) or conversation_window(t) in (row["alive"] or "").split(",")):
                busy.append(t["id"])
            continue
        if state is None and not is_conversation_task(t) and first_line_waits(t):
            continue                        # it stands at its empty prompt: the hub holds the line that begins its
            #                                 first turn, for days at a weekly limit
        if listed(row):
            # Starting: the helper's step names it, or it took the session's credential after its last window list,
            # which therefore cannot show the window yet. A list taken after that credential is the fact. A
            # conversation task (AUTONOMY.md P2) runs in its conversation's window C-<id>, whose credential is that
            # conversation's.
            credential = q1("SELECT MAX(created) at FROM session_credentials WHERE agent=? AND kind='conversation' AND "
                            "task=?", (t["owner"], t["source_conversation"])) if is_conversation_task(t) else \
                q1("SELECT MAX(created) at FROM session_credentials WHERE agent=? AND kind='task' AND task=? AND "
                   "attempt=?", (t["owner"], t["id"], t["attempt"]))
            starting = bool(step) and step.get("task") == tref(t["id"]) or (credential["at"] or 0) > row["alive_ts"]
            if conversation_window(t) not in set(filter(None, (row["alive"] or "").split(","))) and not starting:
                continue                    # no session: nothing of it runs
        elif state is None:
            busy.append(t["id"])            # no window list: the task counts, as every open task did before plan P0
            continue
        if state is None or state.get("running"):
            busy.append(t["id"])
    return busy


def attempt_began(t):
    """False while the start of the current attempt of task row `t` waits in the hub (plan P0): its agent holds a key,
    no poll answer handed the attempt's start event to its helper (Handler.events marks it), its helper and its session
    took none, and no session of the attempt took its credential. A helper starts an attempt's session only from that
    event (Helper.handle: it closes the window of the attempt before, then takes the credential, then starts the
    window), and every task call of an earlier attempt's session gets STOP (fence). True in every other case, also
    where the hub cannot tell: an attempt with no start event, and an agent with no key, whose sessions start with no
    credential (fleet.session_credential) and whose helper can be older than owner API 1.12 and take its starts by the
    older route of the poll, which marks nothing.

    Until 19 November 2026 running_turns took the window of the attempt before, which the helper still listed, for the
    first turn of an attempt whose start a waiting release held (release_holds_starts), so that release waited for
    starts that it held itself. On the owner's fleet, fresh attempts of plan P9.10 (from 07:35 UTC) and a reminder's
    attempt kept the releases waiting so until 08:33, and none landed from 07:25 to 08:49."""
    if agent_key(t["owner"]) is None:
        return True
    start = q1("SELECT COUNT(*) AS n, MAX(handed IS NOT NULL OR helper_ack IS NOT NULL OR read_at IS NOT NULL) AS took "
               "FROM events WHERE task=? AND kind='task' AND agent=? AND "
               "COALESCE(json_extract(extra, '$.attempt'), 1)=?", (t["id"], t["owner"], t["attempt"]))
    if not start["n"] or start["took"]:
        return True                     # no start event to tell by, or its helper has it
    return q1("SELECT 1 AS began FROM session_credentials WHERE agent=? AND kind='task' AND task=? AND attempt=? "
              "LIMIT 1", (t["owner"], t["id"], t["attempt"])) is not None


def turn_before(t):
    """The turn state (turn_state) of the newest attempt before the current one of task row `t` that has one, or None:
    the session whose window T-<id> its helper can still list while the start of the current attempt waits in the hub
    (attempt_began). A turn can run there: one that ran when a reminder or a restart made the new attempt, or one that
    a line typed into the window began. Each task call of it gets STOP, but a restart of the hub would cut the call."""
    row = q1("SELECT MAX(attempt) AS attempt FROM attempts WHERE task=? AND attempt<? AND turn IS NOT NULL",
             (t["id"], t["attempt"]))
    return turn_state(t["id"], row["attempt"]) if row and row["attempt"] is not None else None


def first_line_waits(t):
    """True while the session of task row `t` stands at its empty prompt, for all that the hub can tell (plan P0): a
    session that starts idle (the table's fact starts_idle, which fleet.session_command reads too: a Claude task, whose
    first turn is its helper's signal line: a helper from before architecture item R18 typed it into the session's
    terminal at a poll, and since R18 the session's runner sends it at the session's start, read_messages first, so
    that its read of the start ends this soon), whose helper took the start of the current
    attempt (events.helper_ack, after the poll answer that handed it out), which has not read that start, and into
    whose window no later poll answer can have had its helper type a line (events.signalled). A helper types a line
    into a task window only for an event of the poll answer that it handles (fleet.Helper.handle_events): that task's
    start again, which brings its first line, or a message for that task. So while a hold of the poll keeps those
    events (a usage limit, a shared OS user, a sign-in, a held task), such a session runs nothing, however long the
    hold lasts. A helper that says in its poll that it typed no line into the window yet (`first`,
    fleet.Helper.first_lines) takes the mark back when that poll's answer has it type none either: a hold that begins
    after the mark and before the first line keeps the session out too. A session that starts with its prompt (Codex,
    a runner, an ACP program) runs from its start, so this is never true for it. The runtime is the agent's now, and
    never one that its helper has not loaded yet (runtime_pending): while a switch to a runtime that starts idle waits
    for the helper's update, a window of the previous runtime can run, and after a switch away from one a session of
    before counts as before.

    Until 19 November 2026 running_turns counted such a session as its first turn for as long as the hold lasted: no
    release landed, and its helper's own update waited too (update_busy reads `turns`), for days at a weekly limit."""
    conf = agents().get(t["owner"]) or {}
    if not runtime_fact(conf.get("runtime"), "starts_idle") or app_server_task(conf, t["needs"]):
        return False
    start = q1("SELECT MAX(handed IS NOT NULL AND helper_ack IS NOT NULL) AS took, "
               "MAX(signalled IS NOT NULL OR read_at IS NOT NULL) AS moved FROM events WHERE task=? AND kind='task' AND "
               "agent=? AND COALESCE(json_extract(extra, '$.attempt'), 1)=?", (t["id"], t["owner"], t["attempt"]))
    return bool(start["took"]) and not start["moved"] and not runtime_pending(t["owner"])


def conversation_signalled(t):
    """Whether the session of conversation task row `t` (AUTONOMY.md P2) can have begun a turn on it: a poll answer
    handed the signal of one of its messages to its helper (events.handed), an older helper acknowledged one, or the
    session read one (the task is no longer submitted). Its window C-<id> outlives each task, so an open window says
    nothing about this one, and while the hub holds every signal of it (a usage limit, settings that wait, an update
    run) nothing runs it, for days at a weekly limit."""
    return t["state"] != "submitted" or bool(q1(
        "SELECT 1 FROM conversation_messages m JOIN events e ON e.id=m.event WHERE m.task=? AND "
        "(e.handed IS NOT NULL OR e.helper_ack IS NOT NULL OR e.read_at IS NOT NULL) LIMIT 1", (t["id"],)))


def checks_running(runner=None, online=True):
    """The check runs that a helper holds now, by id (plan P0): sent and not finished. A run that still waits for its
    helper runs nothing yet. With `online`, only a run whose helper is online counts: an offline helper's run does not
    reach the hub, and its result waits in that helper until the hub takes it (plan C12)."""
    t0 = now()
    return [r["id"] for r in q("SELECT r.id, t.agent, t.check_spec FROM trigger_runs r JOIN triggers t ON "
                               "t.id=r.trigger_id WHERE r.state='sent' ORDER BY r.id")
            if (runner is None or runner_of(r) == runner) and (not online or helper_online(runner_of(r), t0))]


def fleet_idle():
    """(True, []) when no task session of this fleet runs a turn and no helper runs a check now (plan P0), else
    (False, the tasks whose turn runs). An update waits for those, so no release lands in the middle of a turn
    (PRODUCT.md P6). A session between turns survives the hub's restart, so an open task alone no longer keeps the
    fleet from its releases."""
    busy = running_turns()
    return not busy and not checks_running(), busy


def release_running():
    """True while a check or an update of this fleet is going, or the hub's restart that restart_hub_soon asked for
    has not run yet (teams_restarts), or the restart in place of an update waits for its moment (SWITCHING): a run
    that began then would be cut halfway by that exec; and from the stop of a restart in place to its exec
    (SERVING exec), whose drain and wait for LOCK take up to 2 * DRAIN_MOST after a cut's thread ended (reader B of
    T-9324, 4)."""
    return _release["thread"] is not None and _release["thread"].is_alive() or SWITCHING.locked() or \
        teams_restarts() or bool(SERVING["exec"])


def release_applying():
    """True for the whole length of an update run after its look for a release that a run sent before
    (release_finds), which reads this fleet's own ref and holds nothing: the poll, the merge, the checks, the push, and
    the hub's own restart at the end; and for a look, from the moment it puts a release in place (release_lands).

    No session of a task starts while this is true (`Handler.events`), because the restart would drop it. The run
    begins only when no task is open, so with this gate nothing of the fleet's is live when the hub restarts: a
    task that is created in between stays submitted, its start waits in the queue, and the helper is given it
    two seconds after the run ends, however the run ended. A plain check publishes nothing and restarts nothing,
    so it holds no work."""
    return release_running() and _release["applying"]


def release_waiting():
    """{revision, since} of the release that waits for the turns that run now (plan P0), or None. Only the automatic
    sweep makes one, for a release that no run has tried yet (release_work)."""
    try:
        waits = json.loads(kv_get("release_waits") or "null")
    except ValueError:
        return None
    return waits if isinstance(waits, dict) and finite(waits.get("since")) else None


def release_wait(row):
    """Inside LOCK: this release waits for the turns that run now (plan P0). The time it began stays while the same
    release waits, so its hold on new sessions (release_holds_starts) lasts one RELEASE_POLL however often the sweep
    finds it again. A newer release that takes the place of the one that waits keeps that time too, for two RELEASE_POLL
    after it: so a hold never begins again in the middle of a hold, and one poll time with no hold comes after each.
    Until 19 November 2026 each newer release began the wait and its hold again: on the owner's fleet, which takes the
    early track, releases came 5 to 12 minutes apart from 07:25 UTC, and from then until 08:33 only the task sessions
    of a duty's case started; 22 other starts waited, for up to 68 minutes."""
    waits = release_waiting()
    if waits and waits.get("revision") == row["revision"] and waits["since"] <= now():
        return
    since = waits["since"] if waits and 0 <= now() - waits["since"] < 2 * RELEASE_POLL else now()
    kv_set("release_waits", json.dumps({"revision": row["revision"], "since": since}))
    log("hub", f"release {row['version']} ({row['revision'][:12]}) waits for the turns that run now" +
               ("; meanwhile only a duty's case starts a new task session" if now() - since < RELEASE_POLL else ""))


def release_rolled_said():
    """{revision, runs, passed} of the release whose last run failed on this hub before its push (release_rolled):
    how many of its runs ended so, and how many automatic polls passed it over since the last one. None when no run
    ended so."""
    try:
        said = json.loads(kv_get("release_rolled") or "null")
    except ValueError:
        return None
    if not isinstance(said, dict) or not all(isinstance(said.get(k), int) and not isinstance(said.get(k), bool)
                                             and said[k] >= 0 for k in ("runs", "passed")):
        return None
    return said


def release_rolled(row):
    """Inside LOCK: one more run of this release failed on this hub before its push: it ended rolled back
    (finish_release), or a stop of the hub or an error in it cut it off (settle_releases).

    By the kind of its cause (releases.CAUSES, the reliability plan of 21 November 2026, 3.2): a run that had no room
    on this machine rests the rest of its day (release_room_rests), with the machine's memory of that moment, and the
    count of the release's own failures starts from zero after it. A run that a network cause ended after its fetch
    (a push that the fleet's own repository refused) counts as before: the probe asks the published repository, which
    says nothing of that one. release_work also counts here a run that a passed probe started and whose fetch failed
    for the network again (release_unreached)."""
    kind = releases.kind(row["cause"])
    if kind == "room":
        room = releases.memory_room()
        kv_set("release_rolled", json.dumps({"revision": row["revision"], "runs": 0, "passed": 0,
                                             "room_day": release_day(now()), "room_total": room and room["total"]}))
        return
    said = release_rolled_said()
    runs = said["runs"] + 1 if said and said.get("revision") == row["revision"] else 1
    kv_set("release_rolled", json.dumps({"revision": row["revision"], "runs": runs, "passed": 0}))


def release_day(t):
    """The day of time `t` on this hub's clock, as text: a room rest lasts until it changes (release_room_rests)."""
    return time.strftime("%Y-%m-%d", time.localtime(t))


def release_room_rests(row):
    """Inside LOCK: True while the last run of this release, which had no room on this machine (the cause `memory` or
    `disk`), rests: for the rest of the day of that run, unless this machine has more memory now than then (its
    server was given more). A rest that ends starts the release from zero (release_again)."""
    said = release_rolled_said()
    if not said or said.get("revision") != row["revision"] or not said.get("room_day"):
        return False
    room, total = releases.memory_room(), said.get("room_total")
    grew = bool(room) and isinstance(total, int) and room["total"] > total
    return said["room_day"] == release_day(now()) and not grew


def release_rests(row):
    """Inside LOCK: True when the automatic sweep leaves this release alone at this poll, which it counts.

    Until 15 November 2026 the sweep ran a release whose merge or checks had failed on this hub again at every poll,
    15 minutes apart, for as long as the channel offered it. Each run copies the records, runs the checks for a
    minute or more and holds the start of every session meanwhile, and a failure that is the machine's own comes back
    each time: on a hub with 1 GB of memory the self-test of each release had no room and ended at its 300 seconds,
    and the hub answered nothing for five minutes of every fifteen. So the polls that pass between two automatic runs
    of one release double with each run of it that failed before its push (release_rolled): none after the first,
    then 1, 3, 7 and so on, to RELEASE_REST_MOST at most, about a day. It is a count of polls, so a hub that was off
    loses none of it, and it does not go down for one release: after a cause that passed (a push that an outage
    refused), the release waits about as long again as that cause took. The owner's own Update runs the release at
    once, and so does the sweep for another release. The caller asks only for a release whose last run failed so."""
    said = release_rolled_said()
    if not said or said.get("revision") != row["revision"]:
        return False
    rest = min(2 ** min(max(said["runs"] - 1, 0), 16), RELEASE_REST_MOST) - 1
    if said["passed"] >= rest:
        return False
    kv_set("release_rolled", json.dumps(dict(said, passed=said["passed"] + 1)))
    return True


RELEASE_MACHINES_SAID = 5       # machines that the words of a waiting release name, before "and N more"
RELEASE_MACHINES_WAIT = 3 * 86400       # seconds that a release waits for machines (release_machines)


def release_machines():
    """The machines of this fleet that do not hold the release keys of the hub's own checkout yet, each in the words of
    the owner's Updates page: [] when each one does, and while the hub asks at the first release address
    (releases.SECOND_ADDRESS). Never called under LOCK, because the first read of a commit starts git.

    A machine checks a release with the two key files of the commit that it runs (lifecycle.may_take), so it refuses one
    whose key came with a later commit. What a machine runs is the revision of its newest report: each agent's helper
    reports one (machine_status), and so does each server's own service (server_status). An agent whose helper never
    reported counts too, but not one in setup, and a server that has no service has none to wait for. Both files count
    as one list, so an early-key.pub that is empty or not there lacks nothing by itself.
    **What the hub cannot read does not hold the keys**: a report with no whole commit id, a commit that this repository
    does not have, which a fetch brings (fetch_soon), and a release-key.pub with no key. A silent machine whose last
    report holds them is not waited for, however old that report is, and for one that does not, the owner sees which
    one it is.

    **A server's service that the hub's own release floor shuts out is not waited for** (passed). It is one OS user
    with the hub (floor_members), whose floor file names a release with the keys: the hub took it first.
    The service then checks that release with the keys that it brings, which did not sign it, and refuses it for good:
    only the release after it, which this wait would hold back, brings that service on. It is left out only when its
    own report says that it heard of the release and is not in the middle of its update, and when it checks from that
    floor (floor_checks): one that runs older code, or no release yet, takes the release by itself, and would refuse the
    next one. The helpers there still count, and so does the service of a Mac without the hub: no report says what its
    floor names.

    **A server's vault program counts too**, with the server's name, while its helper says that it runs one from before
    the release that brought the keys (broker_old): after that release it has them, or gets them on its own server.

    **Root's own clone counts too**, where the central vault stands on this server and a timer of root's moves the
    clone (release_root_clone). Until it takes a release with kit_steps, its program knows only the hub's newest one.

    **The wait ends by itself after RELEASE_MACHINES_WAIT** (release_waited), so a machine that never comes back holds
    no release from its fleet, and the owner has nothing to do. The hub names the commit that brings the keys to a
    machine that wakes after that (machine_commit)."""
    if not releases.SECOND_ADDRESS:
        return []
    need, held, t0, lacking = set(releases.every_key(kit_dir())), {}, now(), []

    def holds(rev):
        if not (isinstance(rev, str) and COMMIT_ID.fullmatch(rev)):
            return False
        if rev not in held:
            files = kit_files(rev, (releases.KEY_FILE, releases.EARLY_KEY_FILE))
            own, early = (releases.parse_keys((files[name] or b"").decode("utf-8", "replace"))
                          for name in (releases.KEY_FILE, releases.EARLY_KEY_FILE))
            held[rev] = set(own + early) if own else None
            if files[releases.KEY_FILE] is None:
                fetch_soon()
        return held[rev] is not None and need <= held[rev]

    def runs(row):
        return holds(json.loads(row["data"]).get("revision") if row else None)

    def says(what, row):
        if row is None:
            return f"{what} (no report yet)"
        return f"{what} (last report on {owner_day(row['reported'])})" if t0 - row["reported"] > MACHINE_STALE else what

    def passed(name):
        data = json.loads(services[name]["data"])
        floor = floor_members("server", name)[1]
        return holds(floor) and holds(data.get("heard")) and not data.get("updating") and \
            floor_checks(data.get("revision"), floor)
    services = {r["server"]: r for r in q("SELECT server, data, reported FROM server_status")}
    helpers = {r["agent"]: r for r in q("SELECT agent, data, reported FROM machine_status")}
    without = [name for name in server_names() if name in services and not runs(services[name]) and not passed(name)]
    lacking += [says(f"server {name}", services[name]) for name in without]
    for name, agent in agents().items():
        row = helpers.get(name)
        if unplaced(name) or agent.get("machine") in without or (row is None and not agent_active(name)) or runs(row):
            continue            # its server is named already, or it carries no key files, or it holds the keys
        lacking.append(says(f"{agent_name(name)} on server {agent.get('machine') or name}", row))
    lacking += [f"server {name}" for name, broker in sorted(broker_programs(t0).items())
                if name not in without and broker_old(broker["source"])]
    clone = release_root_clone()
    if clone is not None and not need <= clone:
        lacking.append("the central vault's program on this server")
    return [] if lacking and release_waited(holds) else lacking


def release_root_clone():
    """The release keys of root's own clone on this server (hubsetup.kit_clone), as a set, where the central vault takes
    its program from it by a timer of root's (hubsetup.maintain_central_vault), or None: there is no such clone, vault
    or timer, or its key file gives no key, so that no release moves it and none waits for it."""
    if not (os.path.isfile(hubsetup.CENTRAL_CONF) and any(os.path.isfile(path) for path in lifecycle.UPKEEP_TIMERS)):
        return None
    return set(releases.every_key(hubsetup.ROOT_KIT)) or None


def release_waited(holds):
    """True when the machines of this fleet had RELEASE_MACHINES_WAIT to take the release that brought the hub's keys:
    since the first release with them that this fleet took, or, in a fleet that took none (it was made with them),
    since the first release that waited. `holds`: whether a commit carries the keys (release_machines), which starts
    git, so never under LOCK."""
    began, over = None, now() - RELEASE_MACHINES_WAIT
    for row in q("SELECT revision, finished FROM releases WHERE state=? AND finished IS NOT NULL ORDER BY finished DESC, "
                 "id DESC", (releases.DONE,)):
        if began is not None and began < over or not holds(row["revision"]):
            break
        began = row["finished"]
    if began is None:
        began = q1("SELECT MIN(finished) t FROM releases WHERE state=? AND cause=?",
                   (releases.KEPT, releases.MACHINES))["t"]
    return began is not None and began < over


def release_machines_words(version, lacking):
    """Why the hub waits with release `version` (release_machines), as the owner's Updates page says it."""
    more = len(lacking) - RELEASE_MACHINES_SAID
    named = lacking[:RELEASE_MACHINES_SAID] + ([f"{more} more"] if more > 0 else [])
    return (f"release {version} waits until each machine of your fleet has the update before it. Not yet: " +
            ", ".join(named) + (". Your fleet then takes it by itself" if releases_automatic() else
                                ". Press Update again after that") +
            f", or without them after {RELEASE_MACHINES_WAIT // 86400} days.")


def release_stops(manifest, room, disk, lacking=()):
    """Inside LOCK: the answer that ends this release before a run of it starts, in the form of releases.Update's, or
    None: it is held, so no fleet takes it, with room or without; or a machine of this fleet could not take it after
    the hub (`lacking`, release_machines); or this server has too little free for its checks: memory and swap (`room`,
    releases.memory_room), or the disk of the records, for the copy that the schema check reads (`disk`, records_room).
    What the system does not say is no lack."""
    run, version = releases.Update(kit_dir(), manifest), manifest["version"]
    if manifest["hold"]:
        return run.before()         # its first line, which answers with no step of git
    if lacking:
        return run.answer(releases.KEPT, "machines", release_machines_words(version, lacking), releases.MACHINES)
    if room is not None and room["free"] < releases.CHECK_NEED:
        return run.answer(releases.KEPT, "room", f"this server has {room['free'] >> 20} MB of memory and swap free, "
                          f"and the checks of release {version} need {releases.CHECK_NEED >> 20} MB, so this fleet did "
                          f"not take it; it takes it when the memory is free", releases.MEMORY)
    if disk is not None and disk["free"] < disk["need"]:
        return run.answer(releases.KEPT, "room", f"this server has {size_words(disk['free'], 'down')} free on the disk "
                          f"of the records, and the checks of release {version} need {size_words(disk['need'], 'up')} "
                          f"there, so this fleet did not take it" +
                          ("; it takes it when that room is free" if releases_automatic() else ""), releases.DISK)
    return None


def release_again(row):
    """Inside LOCK, for the automatic sweep: how it takes a release whose last run did not end done, by the kind of
    that run's cause (releases.CAUSES; the reliability plan of 21 November 2026, 3.2). One of:

    - "probe": not now. Its last run could not reach the published repository, and nothing said since that it can:
      the hub probes it (release_probe), and a probe that passes makes the sweep take the release at its next tick,
      as does a probe that fails while the release channel's file gives the release's commit (release_bundle_work).
    - "rests": not now, and counted, as before for a release whose run failed on this hub (release_rests), or for
      the rest of the day for one that had no room here (release_room_rests).
    - True: as a new release, which waits for the first moment no turn runs (release_wait): a release whose last run
      failed for the network once a probe passed, one that had too little memory or disk to start or that waits for a
      machine of the fleet, which release_work reads again before it starts any, and one that had no room once its rest
      ended.
    - False: as before: the sweep runs it at a poll at which no turn runs.

    Until this, a release kept at its fetch was never "fresh", so on a fleet that worked at each poll it was never
    taken, and nothing took it when the network came back (the owner's test hub, 15 to 21 November 2026, which lost
    its IPv4 route: every release from 2026.11.714 on stopped `kept` at the fetch)."""
    ended = row["state"] in (releases.KEPT, releases.ROLLED_BACK) or \
        (row["state"] == releases.FAILED and not row["reached"])
    kind = releases.kind(row["cause"]) if ended else None
    if release_unreached(row):
        # A fetch that fails again and again while the probe passes (an early EOF, an RPC that failed, the fetch's own
        # limit) rests by the count of such runs, from the second (release_work counts them), and holds no start
        # at every poll.
        if release_rests(row):
            return "rests"
        return True if release_reached(row) else "probe"
    if row["state"] == releases.KEPT and (row["cause"] in (releases.MEMORY, releases.MACHINES) or
                                          row["cause"] == releases.DISK and row["step"] == "room"):
        return True             # nothing ran, and nothing does until what it lacked is there (release_stops)
    if kind == "room" and row["state"] != releases.KEPT:
        return "rests" if release_room_rests(row) else True
    if row["state"] == releases.ROLLED_BACK or (row["state"] == releases.FAILED and not row["reached"]):
        return "rests" if release_rests(row) else False
    return False


_release_probe = {"thread": None}       # the one probe of the published repository that may run at a time


def release_unreached(row):
    """True for a release whose last run stopped at its fetch for a network cause: the run that the probe of the
    published repository is for (release_again). A network cause at a later step, such as a push that the fleet's
    own repository refused, keeps its code and rests as before: the probe would say nothing of that repository."""
    return row["state"] == releases.KEPT and row["step"] == "fetch" and releases.kind(row["cause"]) == "network"


def release_reached(row):
    """True when a probe of the published repository passed after the last run of this release ended
    (release_probe_work)."""
    try:
        reach = json.loads(kv_get("release_reach") or "null")
    except ValueError:
        return False
    return isinstance(reach, dict) and reach.get("revision") == row["revision"] and finite(reach.get("at")) \
        and reach["at"] >= (row["finished"] or 0)


def release_probe(row):
    """The probe of the published repository for this release (releases.reaches), in a thread of its own, unless one
    runs. It is no check and no run of the release channel (release_running, release_applying): it holds the start of
    no session and no press of the owner's while it waits for the network, PROBE_WAIT seconds at most."""
    with _release_lock:
        if _release_probe["thread"] is not None and _release_probe["thread"].is_alive():
            return False
        thread = _release_probe["thread"] = threading.Thread(
            target=release_probe_work, args=(row["revision"], row["version"]), name="release-probe", daemon=True)
        thread.start()
    return True


def release_probe_work(revision, version):
    """The thread of release_probe. A probe that passes writes `releases_found`, the key that makes the sweep poll at
    its next tick (release_sweep), and `release_reach`, which makes that poll take the release as a new one
    (release_again). A probe that fails tries the second route (release_bundle_work), in this thread too."""
    try:
        if not releases.reaches(kit_dir(), release_upstream(), run=release_run):
            release_bundle_work(revision, version)
            return
        with LOCK:
            kv_set("release_reach", json.dumps({"revision": revision, "at": now()}))
            kv_set("releases_found", now())
            log("hub", f"the published repository answers again: release {version} is taken at the first moment no "
                       f"turn runs")
    except Exception:
        print_fault()


def release_bundle_work(revision, version):
    """The second route of a release's code (W12 of the reliability plan of 21 November 2026), for a release whose
    fetch failed for the network while the probe of the published repository fails too: the release file of this
    fleet's own release channel (releases.take_bundle), and from it the one commit that the signed manifest names.
    When this checkout holds that commit, `release_reach` says so with the route `bundle`, and the next tick takes the
    release as a new one (release_again), with a run that fetches nothing (release_bundled). A 404, a file that does
    not give that commit, or any other failure writes nothing: the row stays as the network left it, and the next poll
    probes, and tries this again. It runs in the probe's thread, so its download holds no session start either.

    The file is asked for only when this fleet's own repository, where the run pushes, is a folder of this machine
    (a hub that hub.sh installed) or answers a probe now (releases.reaches). A fleet whose own repository is a network
    address that does not answer either would run the whole checks of the release from the file and end at the push,
    about seven times on the first day before its rests (release_rests)."""
    code, origin, _ = git_kit("remote", "get-url", "origin")
    origin = origin if code == 0 else ""
    if not origin or (releases._host(origin) and not releases.reaches(kit_dir(), origin, run=release_run)):
        why = f"this fleet's own repository {'does not answer either' if origin else 'is not set'}, so no release " \
              f"could be pushed"
    else:
        why = releases.take_bundle(kit_dir(), release_channel(), revision, run=release_run)
    if why:
        if _release_probe.get("said") != why:       # the hub's own log once, not at each poll of a day without it
            _release_probe["said"] = why
            print(f"the second route of release {version} gave nothing: {why}", flush=True)
        return
    _release_probe["said"] = None
    with LOCK:
        kv_set("release_reach", json.dumps({"revision": revision, "at": now(), "route": "bundle"}))
        kv_set("releases_found", now())
        log("hub", f"the published repository does not answer, and release {version} came from the release channel's "
                   f"file instead: it is taken at the first moment no turn runs")


def release_bundled(row):
    """True when the reach that makes the sweep take this release now came from the second route
    (release_bundle_work): its run then fetches nothing (releases.Update's `bundled`)."""
    try:
        reach = json.loads(kv_get("release_reach") or "null")
    except ValueError:
        return False
    return release_reached(row) and isinstance(reach, dict) and reach.get("route") == "bundle"


def release_holds_starts():
    """True while no new session starts, because the hub restarts soon (plan P0): for the whole update run
    (release_applying), and for the first RELEASE_POLL of a wait for the turns that run now (release_wait), so that
    those turns end without new sessions beginning new ones. After that the release still takes the first moment no
    turn runs (release_sweep), and holds nothing: a turn that does not end cannot stop the fleet's new work. A wait
    that began after now (the clock went back) holds nothing."""
    if release_holds_sessions():
        return True
    return release_hold_until() is not None


def release_switches():
    """True when an update run need not wait for the turns that run now: the hub's restart at its end runs in place
    and waits for a moment with no open request (switch_in_place), and no helper runs a check. A running turn is a
    session that calls the hub now and then; between two calls nothing of it is open at the hub, and a session
    survives the restart (test_release_turns.SessionSurvivesRestart)."""
    return restart_keeps_port() and not checks_running()


def release_holds_sessions():
    """release_applying, but for a run whose restart switches in place (release_switches when it began): no session
    start and no line waits for that run, because its restart cuts no request."""
    return release_applying() and not _release["switch"]


def release_hold_until():
    """When the last timed hold on new sessions will end. None where the hub's restart runs in place
    (restart_keeps_port): the hold lets the running turns end, and that restart waits for no turn (switch_in_place).
    What else keeps such a release waiting, a helper's check or a copy on its way, no new session begins or ends
    sooner, so it holds nothing (Milo's reading T-9308, F1 and F2). restart_keeps_port reads the code on the disk, so
    only a hold that would be is checked so: each delivery reads this."""
    waits, t0 = release_waiting(), now()
    until = max((since + RELEASE_POLL for since in (waits and waits["since"], _release["found"])
                 if since is not None and 0 <= t0 - since < RELEASE_POLL), default=None)
    return None if until is not None and restart_keeps_port() else until


def release_found(since):
    """Wake deliveries when a release starts or ends its in-memory hold."""
    if _release["found"] != since:
        _release["found"] = since
        TOPICS.bump(EVERY_AGENT)


def release_notes(row):
    """The page of a release for a person: its notes, or its commit when they say only whom it is for, at an address
    that no page answers (releases.TRACK_NOTES)."""
    if (row["notes"] or "").startswith(releases.TRACK_NOTES):
        return releases.DEFAULT_UPSTREAM.removesuffix(".git") + "/commit/" + row["revision"]
    return row["notes"]


def release_row_view(row):
    return {"id": row["id"], "revision": row["revision"], "version": row["version"], "notes": release_notes(row),
            "minimum": row["minimum"], "hold": bool(row["hold"]), "state": row["state"], "step": row["step"],
            "says": row["says"], "pinned": row["pinned"], "reached": row["reached"], "seen_at": row["seen"],
            "started_at": row["started"], "finished_at": row["finished"], "automatic": bool(row["automatic"]),
            "applied": row["state"] == releases.DONE, "cause": row["cause"]}


def release_view(limit=RELEASE_ROWS):
    """The whole state of GET /ui/releases. P3 draws the screen; this is everything it reads."""
    idle, busy = fleet_idle()
    checked = kv_get("releases_checked")
    return {"revision": kit_revision(), "branch": config_branch(), "channel": release_channel(),
            "upstream": release_upstream(), "automatic": releases_automatic(), "early": setting("releases.early"),
            "have_release_key": bool(release_keys()), "idle": idle, "open_tasks": busy,
            "running": release_running(),
            "last_check": {"at": float(checked) if checked else None, "says": kv_get("releases_said") or None,
                           "status": int(kv_get("releases_status") or 0) or None},
            "entitlement": entitlement_view(),
            "releases": [release_row_view(r) for r in q("SELECT * FROM releases ORDER BY id DESC LIMIT ?", (limit,))],
            **teams_code_view()}


def record_manifest(manifest, t0=None):
    """One row for each release this fleet learned about, by its revision: a poll that finds the same one again
    only moves its `seen`, and never undoes what a run of it came to."""
    t0 = t0 or now()
    state = "held" if manifest["hold"] else "verified"
    row = q1("SELECT * FROM releases WHERE revision=?", (manifest["revision"],))
    if row:
        q("UPDATE releases SET seen=?, version=?, notes=?, minimum=?, hold=?, "
          "state=CASE WHEN state IN ('verified','held') THEN ? ELSE state END WHERE id=?",
          (t0, manifest["version"], manifest["notes"], manifest["minimum"], 1 if manifest["hold"] else 0,
           state, row["id"]))
        return q1("SELECT * FROM releases WHERE id=?", (row["id"],))
    rid = ins("INSERT INTO releases(seen,revision,version,notes,minimum,hold,state) VALUES(?,?,?,?,?,?,?)",
              (t0, manifest["revision"], manifest["version"], manifest["notes"], manifest["minimum"],
               1 if manifest["hold"] else 0, state))
    log("hub", f"release {manifest['version']} ({manifest['revision'][:12]}) is on the channel"
               + (", and it is held" if manifest["hold"] else ""))
    return q1("SELECT * FROM releases WHERE id=?", (rid,))


def pass_held_releases():
    """Inside LOCK: each release that this fleet learned about and no run took, whose code its checkout runs all the
    same, is `passed`: its revision is an ancestor of HEAD, as releases.Update's step `already` reads it. That is a
    release that a later one holds, and it is not one to take.

    Until 15 November 2026 such a release stayed `verified` for ever. A release that comes while turns run waits
    (plan P0), and the next release can come before the fleet is idle, so on the owner's fleet 2026.11.482 to .488
    stood `verified` under 2026.11.494, which the fleet ran. Every reader took them for releases still to take: the
    Updates page offered "Update to 2026.11.488", and his press found nothing to take. A revision that this checkout
    does not have is no ancestor (git answers 128), so a release that is really newer stays `verified`. A poll, a run
    that reached its release, and the hub's start call this. Returns how many rows it passed."""
    passed = 0
    for row in q("SELECT id, revision FROM releases WHERE state='verified'"):
        if git_kit("merge-base", "--is-ancestor", row["revision"], "HEAD")[0] == 0:
            q("UPDATE releases SET state=? WHERE id=? AND state='verified'", (PASSED, row["id"]))
            passed += 1
    if passed:
        log("hub", f"{passed} release(s) that no run took are passed: this fleet runs a later release that holds them")
    return passed


def poll_release(fetch=None):
    """One poll of the channel, and what the hub keeps of it. Returns (the answer, the release's row or None).

    It is never called under LOCK, because it reaches the network. A manifest that does not verify leaves one line
    in `releases_said` and nothing else: the hub does not record text it could not check.

    The release it answers is the one this fleet takes next. The newest one is not taken while this fleet lacks its
    minimum (releases.Update step `minimum`), and the channel offers only the newest one, so the poll asks for the
    release at that minimum, and so on back, and answers the first one whose minimum this fleet has (a marked
    commit, COORDINATION.md "Readiness"). The rows are recorded oldest first, as the releases came.

    Each of these questions goes to one release address, the second one while releases.SECOND_ADDRESS is on, and none
    to the other when it gave nothing: the next poll asks again. There an answer that does not verify and names a
    release that this fleet has already is no news, and leaves no line: nothing in it could be taken."""
    token = entitlement_token()
    ask = {"fetch": fetch} if fetch else {}
    ask["early"] = setting("releases.early")            # PRODUCT.md 4.3 "Two tracks": which track this fleet asks
    ask["second"] = releases.SECOND_ADDRESS
    answer = releases.latest(release_channel(), release_keys(), token, **ask)
    if ask["second"] and answer.get("named") and \
            git_kit("merge-base", "--is-ancestor", answer["named"], "HEAD")[0] == 0:
        answer = dict(answer, says=None)
    if ask["second"] and answer["status"] == 404:       # nothing is out at the second address yet, which is no error
        answer = dict(answer, says=None)
    chain, missed = [answer["manifest"]] if answer["manifest"] else [], None
    while chain and len(chain) < RELEASE_WALK and not chain[-1]["hold"] and chain[-1]["minimum"] and \
            git_kit("merge-base", "--is-ancestor", chain[-1]["minimum"], "HEAD")[0] != 0:
        before = releases.latest(release_channel(), release_keys(), token, revision=chain[-1]["minimum"], **ask)
        if not before["manifest"]:
            missed = before["says"]
            break
        chain.append(before["manifest"])
    t0, row = now(), None
    with LOCK:
        kv_set("releases_checked", t0)
        kv_set("releases_status", answer["status"])
        kv_set("releases_said", answer["says"] or None)
        q("UPDATE entitlement SET channel_said=?, channel_at=? WHERE id=1", (answer["says"], t0))
        if answer["entitlement"] and answer["entitlement"] != token and teams_kept() and \
                not teams_token(answer["entitlement"]):
            # While the row holds a licence of Founderizer for Teams, only a licence takes its place (the
            # coordinator's decision of 22 November 2026): a token of another plan would turn Teams off with no word.
            log("hub", "the release channel sent a token that is not this fleet's licence of Founderizer for Teams, "
                       "so the hub did not keep it")
        elif answer["entitlement"] and answer["entitlement"] != token:
            try:
                store_entitlement(answer["entitlement"])        # 4.5: a fresh one for the old one, near expiry
            except (Refusal, releases.Untrusted) as e:
                log("hub", f"the release channel sent an entitlement that the hub did not keep: {e}")
        if answer["manifest"]:
            row = [record_manifest(manifest, t0) for manifest in reversed(chain)][0]
            if pass_held_releases():    # a release this fleet runs already, which the channel may still answer
                row = q1("SELECT * FROM releases WHERE id=?", (row["id"],))
            answer = dict(answer, manifest=chain[-1])
            if missed:
                log("hub", f"release {chain[-1]['version']} needs the release at {chain[-1]['minimum'][:12]} first, "
                           f"and the release channel did not give it: {missed}")
        elif answer["says"]:
            log("hub", "the release channel: " + answer["says"])
    return answer, row


def start_release_work(applying, automatic=False, fetch=None, take=False, look=False):
    """Start the poll — and, when `applying`, the update that follows it — in a thread of its own. `take`: a check
    whose release the automatic sweep takes at its next tick (release_work, POST /ui/releases/check). `look`: no poll
    and no update, only the look for a release that a run sent (release_finds). No run holds a session start while that
    look reads the ref, which can take minutes on a network that does not answer: a look holds them from the moment it
    lands a release (release_lands), and an update run from the end of its look (release_work).

    Called under LOCK, so it only checks what is cheap and starts the thread: an update takes a minute or more,
    because `selftest.py` and `fleet.py verify` run on the released code before anything is published."""
    with _release_lock:
        if release_running():
            raise Refusal(409, "Founderizer is already checking for updates or installing one. Wait for it to finish.")
        if applying and not automatic:      # the automatic sweep polls first: a release it finds may wait (plan P0)
            idle, busy = fleet_idle()
            if not idle and not release_switches():     # it waits for a gap, as the sweep (reader B, 4)
                raise Refusal(409, "The update will start when your team finishes its current work. "     # no task code: the owner reads it
                                   + ("%d task%s still running." % (len(busy), " is" if len(busy) == 1 else "s are")
                                      if busy else "A check is already in progress."))
            going = copies_going()
            if going:
                raise Refusal(409, code="update_waits_for_copy", names={"copy": ", ".join(going)})
        thread = threading.Thread(target=release_work, name="release-update", daemon=True,
                                  args=(applying, automatic, fetch, take, look))
        # before start: see release_applying. An update run holds every start only after its look (release_work)
        _release["thread"], _release["applying"], _release["switch"] = thread, False, False
        thread.start()
    changed()                   # a run that goes on is on the owner's Updates page at once (live_changes)
    return {"started": True, "applying": bool(applying), "automatic": bool(automatic),
            "revision": kit_revision(), "channel": release_channel()}


# The room that a run's schema steps may take beside the copy of the records that they run on (records_room): new
# tables, an index, a column, and SQLite's journal of them. It is no bound for every step: one that writes the largest
# table again can need more when the records are large, so a release before the one with such a step must raise this.
SCHEMA_GROWS = 2 * 1024 ** 3


def records_room(folder, read):
    """{free, need} in bytes: what the disk of `folder` has free, and what the copy of the records for a release's
    schema check needs there; or None when the system does not say what is free. `read` gives the one row of a PRAGMA
    of the records. The need is the pages of the records in use (a copy leaves the free ones out), what the released
    code's schema steps take beside them (as much again, and SCHEMA_GROWS at most), and COPY_RESERVE for what the hub
    writes meanwhile, because a full disk stops the hub itself. It is less than a run needed until 24 December 2026,
    two copies and verify.DISK_FAIL beside them, so a disk that had the room for them has it now."""
    used = (read("PRAGMA page_count")[0] - read("PRAGMA freelist_count")[0]) * read("PRAGMA page_size")[0]
    free = disk_room(folder)
    return None if free is None else {"free": free, "need": used + min(used, SCHEMA_GROWS) + COPY_RESERVE}


def records_copy(path):
    """VACUUM INTO `path`: the records as they were at one moment, for a release's schema check (release_work). With
    records in WAL mode (readers_for) it runs on a read-only connection of its own and holds no lock of the hub: in
    WAL mode a reader holds back no writer, and SQLite gives the copy from the one read transaction of its statement.
    A read-only connection, because a connection with query_only refuses VACUUM INTO. Records in another journal mode
    (a test's own database), and a copy that the read-only connection could not make, are copied on DB under LOCK,
    as before; the file of a copy that failed is removed first, because VACUUM INTO refuses a file that is there.

    With too little room for it (records_room) no copy begins on either connection, and this raises what SQLite says
    of a full disk. A full disk, read before the copy or met in it, is the one fault with no second try under LOCK: that
    try would fill the same disk again while no request of the hub gets an answer.

    Why: under LOCK the copy held every request of the hub for its whole time, 776 ms for records of 358 MB on the
    owner's hub (18 November 2026), at each release that it takes."""
    def fits(read):
        room = records_room(os.path.dirname(os.path.abspath(path)), read)
        if room is not None and room["free"] < room["need"]:        # SQLite's words first, for releases.room_cause
            raise sqlite3.OperationalError(f"database or disk is full: {size_words(room['free'], 'down')} free, and "
                                           f"the copy needs {size_words(room['need'], 'up')}")
    with READERS_LOCK:
        source = READERS["path"] if READERS["db"] is DB else None
    lost = None
    if source is not None:
        try:
            with contextlib.closing(sqlite3.connect(f"file://{urllib.parse.quote(os.path.abspath(source))}?mode=ro",
                                                    uri=True, isolation_level=None)) as conn:
                fits(lambda pragma: conn.execute(pragma).fetchone())
                conn.execute("VACUUM INTO ?", (path,))
            return
        except sqlite3.Error as e:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)
            if releases.room_cause(None, str(e)) == releases.DISK:
                raise
            lost = str(e)
    fits(q1)
    if lost is not None:
        print(f"WARNING: the records were copied for the schema check under the hub's lock, because their read "
              f"connection could not copy them: {lost}", flush=True)
    q("VACUUM INTO ?", (path,))


def release_work(applying, automatic=False, fetch=None, take=False, look=False):
    """The thread. Nothing in it holds LOCK while it waits for the network, for git, or for a check. An update run marks
    itself (release_applying) under LOCK after its look for a release that a run sent before (release_finds), and
    before it checks the turns under LOCK, so that no session start goes out that its check did not see, and its look,
    which reads this fleet's own repository, holds nothing. `sent`: the pushes of this run (release_pushing); `run`:
    the id of the row that it marked updating."""
    sent, run = [], None
    try:
        if applying and release_finds() or look:
            return              # a release that a run sent before is on the ref: it ended now, or waits for the turns
        if applying:
            with LOCK:
                _release["applying"], _release["switch"] = True, release_switches()
                TOPICS.bump(EVERY_AGENT)
        answer, row = poll_release(fetch)
        if take and not applying and row is not None and row["state"] == "verified" and releases_automatic():
            with LOCK:
                kv_set("releases_found", now())         # a check found a release no run has tried: release_sweep
        if applying and automatic and (row is None or row["state"] in (releases.DONE, PASSED)):
            with LOCK:
                kv_set("release_waits", None)           # plan P0: nothing to take, so nothing waits
        if not applying or row is None:
            return
        manifest = answer["manifest"]
        # A write of the hub's own that a cut left on the ref is taken back first: the run merges onto the ref's tip,
        # and would carry that write in without the steps it never ran. One cut during the run is not followed (own).
        settle_kit_push()
        room = releases.memory_room()       # the machine's memory now, read outside the lock (W2)
        lacking = release_machines()        # and so is what each machine of the fleet runs
        with LOCK:
            if row["state"] in (releases.DONE, PASSED):
                return                                  # this fleet runs this release already, or one that holds it
            if automatic and release_unconfirmed(row):
                kv_set("release_waits", None)
                return                                  # its push may have landed: the look comes first, not a run
            again = release_again(row) if automatic else False
            if again in ("probe", "rests"):
                kv_set("release_waits", None)
                if again == "probe":
                    release_probe(row)                  # its run could not reach the network: the probe first
                return                                  # else its runs failed here: it rests at this poll
            idle, busy = fleet_idle()
            going = copies_going()          # a copy on its way holds the update as a turn does (copies_going)
            idle = (idle or _release["switch"] and release_switches()) and not going
            fresh = automatic and (row["state"] == "verified" or again is True)    # taken as a new release
            probed = again is True and release_unreached(row)       # a run that a passed probe starts
            bundled = release_unreached(row) and release_bundled(row)   # or the second route took its commit (W12)
            # W2: under the memory that a release's checks need, with free swap, no automatic run starts. A run that
            # did not fit ended after 300 s of a server that swapped, and the hub answered nothing meanwhile (15
            # November 2026). A run that the owner pressed (Update, take_release) runs all the same, inside its scope
            # (releases.check_prefix). With too little room on the disk for the copy of the records none starts, also
            # not a pressed one: a disk that the copy or its check fills stops the hub itself. That room is not read
            # while another copy of the records may stand there, the owner's or the one of a Teams package's check: it
            # takes its own until it ends, the update waits for that end, and records_copy reads the room again then.
            stops = release_stops(manifest, room if automatic else None,
                                  None if going or teams_sweeps() else records_room(records_folder(), q1), lacking)
            # A release that was kept because its run met the full disk is no new one, so it holds no session start,
            # until a poll reads that the disk is too full: then its row says so, and it is taken as one that never
            # started (release_again).
            if not idle and not fresh and not (stops and stops["cause"] == row["cause"] == releases.DISK):
                if automatic:       # as before plan P0: the sweep tries it again when no turn runs at its poll
                    kv_set("release_waits", None)
                    return
                finish_release(row["id"], releases.KEPT, "hold", "this fleet started working before the update "
                               "did: " + (", ".join([tref(t) for t in busy[:6]] + going) or "a check runs now"),
                               automatic, cause="busy")
                return
            if stops:               # a row that says so already is not written again at each poll
                kv_set("release_waits", None)
                if not automatic or any(row[key] != stops[key] for key in ("state", "step", "cause")):
                    finish_release(row["id"], stops["state"], stops["step"], stops["says"], automatic, stops)
                elif stops["cause"] == releases.DISK:
                    release_disk_told(row)      # a message that was not written with the row comes at the next poll
                elif stops["cause"] == releases.MACHINES and row["says"] != stops["says"]:
                    # the same wait with other machines: no new end, which the hub would count as one more run
                    q("UPDATE releases SET says=? WHERE id=?", (stops["says"], row["id"]))
                return
            if idle:
                kv_set("release_waits", None)
                pinned = kit_revision(fresh=True)
                q("UPDATE releases SET state='updating', step=NULL, says=NULL, pinned=?, reached=NULL, started=?, "
                  "finished=NULL, automatic=?, cause=NULL WHERE id=?",
                  (pinned, now(), 1 if automatic else 0, row["id"]))
                run = row["id"]
            origin = git_kit("remote", "get-url", "origin")[1] or None
        if not idle:
            # plan P0: a release that no run has tried yet waits for the turns that run now, and no new session starts
            # meanwhile (release_holds_starts). One that the run would refuse before it touches anything is answered
            # now instead, as the run would answer it, so that nothing waits for it.
            refused = releases.Update(kit_dir(), manifest, origin=origin, upstream=release_upstream(),
                                      floor=kit_floor(), bundled=bundled, run=release_run).before()
            with LOCK:
                if refused:
                    kv_set("release_waits", None)
                    release_count_unreached(probed, finish_release(row["id"], refused["state"], refused["step"],
                                                                   refused["says"], automatic, refused))
                else:
                    release_wait(row)
            return
        teams_sweep_ends()      # Founderizer for Teams: a run that starts waits for the check of a package, if one runs
        waits = teams_package_for(manifest, origin, bundled)    # Founderizer for Teams: the release's package first
        if waits:
            release_ends(row["id"], waits, automatic, probed, pushed=False)
            return
        import shutil
        # The copy the released code's schema is checked against: the one file of it, which the run takes for its own
        # (releases.Update, `throwaway`) and removes when that check ends. It is a copy that this hub writes on its own
        # machine, in a folder of mode 700 beside the records, as the owner's copy and its restore do (copy_folder): on
        # the disk whose room was read above, and gone before this function returns, or at the hub's next start when
        # the hub was killed — which is what the owner's rule about copies on hosts asks of work like this. VACUUM INTO
        # and not DB.serialize(), because it streams page by page: a grown database must not be held in memory to make
        # an update safe. Until 24 December 2026 it stood in the system's temporary folder, which is memory on some
        # systems, and a hub that was killed in a run left it there.
        folder = copy_folder()
        try:
            path = os.path.join(folder, "pilot.db")
            try:
                records_copy(path)
            except sqlite3.Error as e:
                # No copy, no schema check, and the one thing worse than an unchecked release is an unchecked
                # release on a hub that cannot even read its own records. The fleet keeps what it runs.
                release_ends(row["id"], {"state": releases.KEPT, "step": "schema", "says": (
                             "Founderizer couldn't copy your team's data to check whether the update is compatible. "
                             f"The update wasn't installed. {e}"),
                             "cause": releases.room_cause(None, str(e))}, automatic, pushed=False)
                return
            # W2: the checks run at the lowest priority and, where systemd gives it, in a scope with a memory limit
            # and no swap. A machine that gives no scope says so in the hub's log once, and the run goes on.
            limit, plain = releases.check_prefix(room)
            if plain and not _release.get("said_scope"):
                _release["said_scope"] = True
                with LOCK:
                    log("hub", plain)
            before = release_attempts(row)
            result = releases.Update(kit_dir(), manifest, origin=origin, upstream=release_upstream(),
                                     database=path, throwaway=True, floor=kit_floor(), run=release_run,
                                     # the record of the hub's own commits first (kit_mark_own), which no
                                     # settling of the row takes away
                                     pushing=lambda attempt: kit_mark_own(attempt["commit"]) or
                                     sent.append(attempt) or release_pushing(row["id"], before, attempt),
                                     pushed=lambda merged: release_pushed(row["id"], merged),
                                     own=kit_own, held=kit_held, limit=limit, bundled=bundled).apply()
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        release_ends(row["id"], result, automatic, probed, pushed=bool(sent))
    except Exception:
        print_fault()
        # This process runs the code it started with, so a run whose push had landed ends as each found release does:
        # the machines are asked and the hub restarts (release_finds). Any other run that the error cut off ends failed,
        # also one whose row keeps the push of an earlier run, which the next look settles (`run`).
        with contextlib.suppress(Exception):
            if applying and sent:
                release_finds()
        settle_releases("the update ended with an error in the hub; read the hub's own log",
                        ended=None if sent else run)
    finally:
        with LOCK:
            if _release["thread"] is threading.current_thread() and _release["applying"]:
                _release["applying"] = False
                TOPICS.bump(EVERY_AGENT)


def release_ends(rid, result, automatic, probed=False, pushed=True):
    """In the thread of a run, outside LOCK: the end of that run, `result` (releases.Update). A run that took the
    release, or that left it on the ref with this checkout behind it, ends as it says, and so does a run that pushed
    nothing (`pushed`), with its own cause, also when its row keeps the push of an earlier run, which the next look
    settles. Any other whose row names a push (release_attempts) is placed by the ref first: its push, or an earlier
    run's, can have landed (release_settles)."""
    row = q1("SELECT * FROM releases WHERE id=?", (rid,))
    if result["state"] in (releases.DONE, releases.FAILED) or not row["attempted"] or not pushed:
        own = "own" if row["attempted"] and result["state"] not in (releases.DONE, releases.FAILED) else None
        with LOCK:
            release_count_unreached(probed, finish_release(rid, result["state"], result["step"], result["says"],
                                                           automatic, result, placed=own))
    else:
        release_settles(row, result, automatic, probed)


def release_count_unreached(probed, row):
    """Inside LOCK: a run that a passed probe started (`probed`) whose fetch failed for the network again counts as a
    run that failed here (release_rolled), so that the next ones rest by release_rests from the second: the probe's
    `ls-remote` can pass while the fetch fails each time (an early EOF, an RPC that failed, the fetch's own limit), and
    each such run held the start of sessions."""
    if probed and release_unreached(row):
        release_rolled(row)


def release_pushed(rid, merged):
    """releases.Update's `pushed`: the push of this run landed, and the release is on the configuration ref as
    `merged`. The row keeps it now and not only at finish_release, because every machine takes that ref at its next
    sync from this moment on, and a run that is cut off before its end must still ask each one (settle_releases)."""
    q("UPDATE releases SET reached=? WHERE id=?", (merged, rid))


# **A push whose end no run saw** (the audit of 24 November 2026, finding 4). The push of a release is the step that
# leaves this machine, and its run can end without knowing whether it landed: the ref could not be read after a push
# that failed, or the hub stopped in between. Until then such a run ended rolled back, or failed, while the ref could
# hold the release: no machine was asked, the hub did not restart, commit_kit_file refused every write of the owner's,
# and with automatic updates off that lasted until a person acted. So the row of a release keeps each push before it is
# made (release_pushing, as KIT_PUSHED keeps a write of the hub's own), and keeps it until something settles it:
#
#   - the ref's tip, or this checkout, holds that commit and the code there is still its own: all of the end of a run
#     that took the release (release_lands), at the first moment no turn runs;
#   - the ref moved on without it: that push can never land, because a push is a fast-forward. It goes from the list;
#   - the ref stands where the push found it: the push did not land, and the run is rolled back. It stays in the list
#     until the ref moves, so one that lands late is found all the same;
#   - the ref cannot be read: nothing is known, and nothing is said of it but that (releases.unconfirmed). The row stays
#     `updating` until the next look, so for one RELEASE_POLL at most; a look that cannot read the ref either ends it
#     `failed` at the step push. The apps show an `updating` row as a run that goes on, with no button, and this row
#     must not hide the owner's Update for a newer release; the record stays, and each later look settles it;
#   - a later release that this fleet took holds it: its row is `passed` (release_done), and never `done` after the
#     later one, whose row must stay the newest that this hub applied (applied_release, and the publisher's job, which
#     sends a release to customers only then).
#
# No rest is counted and no cause is set before a look says rolled back. The same release is not run again by itself
# while its push is not settled; a newer one is, and the owner's press runs either, after a look.


def release_attempts(row):
    """The pushes of this release that nothing settled yet, oldest first, each {"commit", "base": the ref's tip that it
    went onto, "ref"}: the row's `attempted`, as release_pushing wrote it. One for each run that did not see its end."""
    try:
        kept = json.loads(row["attempted"] or "[]")
    except ValueError:
        kept = []
    return [one for one in (kept if isinstance(kept, list) else ())
            if isinstance(one, dict) and all(isinstance(one.get(k), str) for k in ("commit", "base", "ref"))
            and COMMIT_ID.fullmatch(one["commit"])]


def release_pushing(rid, before, attempt):
    """releases.Update's `pushing`: this run pushes `attempt` next. `before`: the row's pushes of earlier runs. An
    earlier push of this run was refused because the ref moved, so it can never land, and only its newest is kept;
    the run asks again only after its read of the ref showed that push not there, so its mark in the record of the
    hub's own commits goes too (Door's readers of round 12)."""
    row = q1("SELECT attempted FROM releases WHERE id=?", (rid,))
    earlier = [one for one in (release_attempts(row) if row else []) if one not in before]
    q("UPDATE releases SET attempted=? WHERE id=?", (json.dumps([*before, attempt][-RELEASE_SENT_MOST:]), rid))
    # only one that the ref, fetched now, does not hold: a ref set back while the server still holds the earlier push
    # (Door's readers of rounds 13 and 14)
    kit_unmark_own(*(one["commit"] for one in earlier if one["commit"] != attempt["commit"] and
                     kit_fetched_lacks(one["commit"], one["ref"])))


def release_sent():
    """The rows of the releases with a push that nothing settled yet, the newest run first."""
    return q("SELECT * FROM releases WHERE attempted IS NOT NULL ORDER BY started DESC, id DESC")


def release_unconfirmed(row):
    """True for a row whose run ended, or was cut off, without knowing whether its push landed: the only rows that say
    so, beside those whose push is settled and kept in case it lands late. Ask it only while no run of it goes on."""
    return bool(row["attempted"]) and (row["state"] == "updating" or
                                       row["state"] == releases.FAILED and row["step"] == "push")


def kit_holds(commit, rev="HEAD"):
    """True when `rev` of the hub's repository has `commit` in its history; false for a commit it does not have."""
    return git_kit("merge-base", "--is-ancestor", commit, rev)[0] == 0


def release_stands(commit, rev):
    """True when the code at `rev` is the code of the release commit `commit`: what came after it is the fleet's own
    data (lifecycle.data_path), so no later release took its place there."""
    code, out, _ = git_kit("diff", "--no-renames", "--name-only", "-z", commit, rev)
    return code == 0 and all(lifecycle.data_path(one) for one in out.split("\0") if one)


def release_sent_here(rev, remote):
    """For commit_kit_file, in its turn: True when what the ref's tip `remote` has over the hub's checkout `rev` is a
    release that a run of this hub sent and that nothing settled yet, with no Fleet file changed after it, and each
    commit of the line from `rev` the hub's own (hub_made, per commit: another writer's skill, knowledge or output is no
    data of the hub's). On the configuration ref commit_kit_file moved such commits off before it asks this."""
    return any(kit_holds(one["commit"], remote) and not kit_holds(one["commit"], rev) and
               kit_holds(rev, one["commit"]) and same_code(one["commit"], remote) and
               hub_made(rev, remote)        # each commit of the line is the hub's own: no other writer's before or after
               for row in release_sent() for one in release_attempts(row))


RELEASE_LOOK = "refs/fleet/release-look-"       # + a ref: where a look fetches that ref's tip (release_tip)


def release_tip(url, ref):
    """The tip of `ref` in this fleet's own repository at `url`, fetched by its address into a ref of the look's own
    (RELEASE_LOOK), as releases.Update.ref_now fetches into MOVED: so git writes no remote-tracking ref of origin and no
    FETCH_HEAD, and no other fetch of the hub (commit_kit_file's, fetch_soon's) meets this one on a lock. READS tries;
    None when it cannot be read."""
    mine = RELEASE_LOOK + ref
    if not url or not BRANCH_NAME.match(ref):
        return None
    for left in range(releases.READS - 1, -1, -1):
        if git_kit("fetch", "-q", "--no-write-fetch-head", url, f"+refs/heads/{ref}:{mine}",
                   timeout=releases.READ_WAIT)[0] == 0:
            code, tip, _ = git_kit("rev-parse", "--verify", "--quiet", mine + "^{commit}")
            return tip if code == 0 else None
        if left:
            time.sleep(releases.READ_PAUSE)
    return None


def release_place(row, read=True):
    """Outside LOCK and KIT: where the pushes of this release came to rest. {"where": "on" (with `attempt`, the push,
    and `tip`, what holds it: HEAD, or the ref's tip), "off" (with `rest`, the pushes that can still land), None: the
    ref could not be read, or "later": this checkout holds none of them, and `read` is false}. The newest push first.
    The ref is read only when this checkout holds none of them."""
    attempts = release_attempts(row)
    for one in reversed(attempts):
        if kit_holds(one["commit"]):
            return {"where": "on", "attempt": one, "tip": "HEAD"}
    if not read:
        return {"where": "later"}
    code, url, _ = git_kit("remote", "get-url", "origin")
    rest, tips = [], {}
    for one in reversed(attempts):
        if one["ref"] not in tips:
            tips[one["ref"]] = release_tip(url if code == 0 else "", one["ref"])
        tip = tips[one["ref"]]
        if tip is None:
            return {"where": None}
        if kit_holds(one["commit"], tip):
            return {"where": "on", "attempt": one, "tip": tip}
        if tip == one["base"]:
            rest.insert(0, one)
    return {"where": "off", "rest": rest}


def release_finds():
    """In the thread of a run or a look, outside LOCK and KIT, before anything else: the look for each release with a
    push that nothing settled (release_settles), the newest run first. True when that thread goes no further now: one
    of them is on the ref, and it ended (the hub restarts) or waits for the turns that run. It costs one read of the
    records while there is none.

    The hold of a release that waits (`found`) stays while the look reads, which can take minutes (a ref that does not
    answer, a write that holds the turn), and is written at its end: kept for a release that still waits, ended when
    none does, unless a write took one in meanwhile and asked for the next look (commit_kit_file). This pass is the
    look that such a flag asks for, so it clears the flag first: a flag that stayed would keep an old hold for good,
    and a later release that waits would take that old time, past RELEASE_POLL, and hold nothing."""
    since, said = _release["found"], None
    _release["look"] = False
    for row in release_sent():
        try:
            said = release_settles(row)
        except Exception:
            print_fault()       # its record stays: the next look settles it
            continue
        if said:
            break
    if said == "waits":
        release_found(since or now())
    elif not _release["look"]:
        release_found(None)
    return bool(said)


def release_settles(row, result=None, automatic=None, probed=False, start=False):
    """Outside LOCK and KIT: the pushes of this release by what the ref holds now, as the comment above says, in the
    turn of the hub's writes (kit_lock), which it takes itself. `result` is the run of it that ends now (release_ends),
    whose own answer stands when none of them landed. `start`: at the hub's start, which reads no repository: only a
    push that this checkout holds is settled then. Returns "done" for a release that was found and ended, "waits" for
    one that waits for the turns that run, else None."""
    place = release_place(row, read=not start)
    if place["where"] == "later":
        return None
    with kit_lock():
        row = q1("SELECT * FROM releases WHERE id=?", (row["id"],))
        automatic = row["automatic"] if automatic is None else automatic
        if place["where"] != "on" and row["attempted"]:
            again = release_place(row, read=False)      # a write took the push in since the ref was read
            place = again if again["where"] == "on" else place
        if place["where"] == "on" and row["attempted"]:
            return release_lands(row, place, start=start)
        if place["where"] is None:
            if result:
                finish_release(row["id"], releases.UNCONFIRMED, "push", None, automatic, result)
                return None
            if row["state"] != "updating":
                return None
            if row["reached"]:          # the push landed (release_pushed): only the follow is missing, which a look does
                finish_release(row["id"], releases.FAILED, "follow", releases._said(releases.not_followed(
                    row["version"], config_branch(), row["reached"], kit_dir())), automatic,
                    {"reached": row["reached"]}, placed="on")
                return None
            finish_release(row["id"], releases.FAILED, "push", releases._said(releases.unconfirmed(row["version"])),
                           automatic, placed="unread")
            return None
        rest = json.dumps(place["rest"]) if place.get("rest") else None
        unsettled = release_unconfirmed(row)
        if rest != row["attempted"]:
            q("UPDATE releases SET attempted=? WHERE id=?", (rest, row["id"]))
        if result and result["state"] != releases.UNCONFIRMED:
            release_count_unreached(probed, finish_release(row["id"], result["state"], result["step"], result["says"],
                                                           automatic, result, placed="off"))
        elif result or unsettled:
            finish_release(row["id"], releases.ROLLED_BACK, "push", f"Release {row['version']} passed every check, and "
                           f"its push did not reach this fleet's own ref. The fleet stays at "
                           f"{(row['pinned'] or '')[:12]}.", automatic, {"pinned": row["pinned"]}, placed="off")
    return None


def release_lands(row, place, start=False):
    """Inside KIT and LOCK: the release of this row is on the ref, or in this checkout, as the push of `place`, and the
    end of its run was never done. All of it now (finish_release): this checkout onto that commit, the machines'
    requests, the row and the hub's restart; at the first moment no turn runs, as a release is taken, and new sessions
    wait meanwhile for one RELEASE_POLL at most (release_holds_starts). `start`: at the hub's start, whose process runs
    this checkout already. "done", "waits", or None when nothing more can be done now: the checkout did not move (the
    row is failed at the step follow, as after a run), or a later change took the release's place on the ref."""
    commit, ref = place["attempt"]["commit"], place["attempt"]["ref"]
    here = kit_holds(commit)
    if not release_stands(commit, place["tip"]):
        if here:                    # this checkout runs a later release, which holds this one
            release_passes(row)
            return None
        problem = "a later change took its place"
    else:
        # The check of every move first (local, and cheap): a follow that it refuses ends now, and holds no start. A
        # follow that failed before waits for nothing either: the first look at a moment that no turn runs tries it
        # again. Else a follow that failed at each try held new sessions for up to RELEASE_POLL at each busy poll.
        problem = None if here else may_take(kit_dir(), commit, run=git_plain_run, floor=kit_floor())
        if not problem and not start and not ((fleet_idle()[0] or release_switches()) and not copies_going()):
            if not here and (row["state"], row["step"]) == (releases.FAILED, "follow"):
                return None     # a write that takes it in (commit_kit_file) waits as a found release: below
            says = releases._said(f"release {row['version']} arrived. This fleet goes over to it when no task runs.")
            if (row["state"], row["says"]) != ("updating", says):
                q("UPDATE releases SET state='updating', step='push', says=?, finished=NULL WHERE id=?",
                  (says, row["id"]))
                log("hub", f"release {row['version']} ({row['revision'][:12]}) is on the ref, and waits for the turns "
                           f"that run now")
            return "waits"
        if not problem:
            if _release["thread"] is threading.current_thread():
                # the thread of a look or a run: from here it holds every start, but where its restart switches in place
                _release["applying"], _release["switch"] = True, release_switches()
                TOPICS.bump(EVERY_AGENT)
            problem = None if here else move_kit(commit)
    result = {"pinned": row["pinned"], "reached": commit}
    if problem:
        if (row["state"], row["step"]) != (releases.FAILED, "follow"):
            finish_release(row["id"], releases.FAILED, "follow", releases._said(releases.not_followed(
                row["version"], ref, commit, kit_dir())), row["automatic"], result, placed="on")
        return None
    finish_release(row["id"], releases.DONE, "follow", releases._said(releases.followed(
        row["version"], ref, commit, row["pinned"] or "")), row["automatic"], result,
        placed="start" if start else "on")
    return "done"


def release_passes(row):
    """Inside LOCK: a later release that this fleet took holds this one, whose push nothing settled. Its record ends.
    A row that did not know whether its push landed (release_unconfirmed) is `passed`, as pass_held_releases marks a
    release that no run took; one whose run ended, rolled back, keeps what it said."""
    if not release_unconfirmed(row):
        q("UPDATE releases SET attempted=NULL WHERE id=?", (row["id"],))
        return
    q("UPDATE releases SET state=?, step=NULL, says=NULL, cause=NULL, attempted=NULL, finished=COALESCE(finished,?) "
      "WHERE id=?", (PASSED, now(), row["id"]))
    log("hub", f"release {row['version']} ({row['revision'][:12]}) is passed: this fleet runs a later release that "
               f"holds it")


def release_look_sweep(t0):
    """A step of release_sweep, inside LOCK: the look for a release whose push nothing settled, in the thread of the
    release work. A fleet that takes releases by itself looks at each of its polls (release_work); this is the rest of
    it: the first tick after the hub's start (settle_releases) and after a write took such a release in
    (commit_kit_file), the first moment no turn runs for one that was found, and, with automatic updates off, one look
    in each RELEASE_POLL, so that the fleet does not stay between two releases until a person acts. True when this
    tick's look began. One read of the records while there is none."""
    if release_running():
        return False
    if not release_sent():
        _release["look"] = False
        release_found(None)
        return False
    if _release["found"] is not None:
        due = (fleet_idle()[0] or release_switches()) and not copies_going()
    else:
        due = _release["look"] or (not (releases_automatic() and (entitlement_token() or installed_hub()))
                                   and not 0 <= t0 - _release["looked"] < RELEASE_POLL)
    if due:
        _release.update(look=False, looked=t0)
        try:
            start_release_work(True, automatic=True, look=True)
        except Refusal:
            return False
    return due


def settle_releases(says=None, ask=True, ended=None):
    """The runs that ended without finish_release: at the start of the hub (no `says`), and after an error in
    release_work, with what to say of it. An update run lives in the process that started it, and its row says what came
    of it before the hub restarts onto the release. A row that still says updating was a run that a stop of the hub or
    an error cut off, so it ends as a run that ended with an error, and the next run of that release finds out where
    the checkout is.

    **A run that was cut off at or after its push** (release_attempts) **does not end so**: its release can be on the
    ref. At the hub's start, one that this checkout holds ends done here, as release_lands says, and with no restart,
    because this process runs that code already. Any other is looked for at the first tick (release_look_sweep), so
    the start waits for no repository.

    A run whose push had landed (its `reached`, release_pushed) put the release on the configuration ref, and every
    machine takes it at its next sync while its helper keeps the code it started with. So each is asked for its idle
    update now, as finish_release asks it, and before the row ends, so that a stop in between leaves it to the next
    start. A start on restored records does not ask (`ask`), and ends nothing done: the copy's runs are history, and
    their pushes may not be on this hub's ref, so it forgets them, and ends each run that was cut off as before. An ask
    that fails is printed and skipped, because this runs before the hub serves anything: a row left at updating would
    meet the same failure at every later start. `ended`: after an error, the row of the run that it cut off before its
    own push, which ends so too, also when it keeps the push of an earlier run."""
    start = says is None
    if start:
        with LOCK:
            release_switch_ends(ask)    # the run that waited for this start's exec, before anything else reads it
    for row in release_sent() if start and ask else ():
        try:
            release_settles(row, start=True)
        except Exception:
            print_fault()
    with LOCK:
        if not ask:
            q("UPDATE releases SET attempted=NULL WHERE attempted IS NOT NULL")
        for row in q("SELECT reached FROM releases WHERE state='updating' AND reached IS NOT NULL") if ask else ():
            release_asks(row["reached"], skip=True)
        # A run that was cut off before its push took nothing, and the next poll runs its release again. When the run
        # itself is what stops the hub (a server with too little memory for the checks: the system ends one of them,
        # and systemd's default then stops the service that started it, as it did until the hub's unit said
        # OOMPolicy=continue; or the system ends the hub's own process), that is a stop of the hub at every poll: so
        # the run counts as one that failed here, and more polls pass before the next one (release_rests).
        cut = "state='updating' AND (attempted IS NULL OR id=?)"
        for row in q(f"SELECT * FROM releases WHERE {cut} AND reached IS NULL", (ended,)):
            release_rolled(row)
        q(f"UPDATE releases SET state=?, step=?, says=?, finished=? WHERE {cut}",
          (releases.FAILED, "merge", says or "the hub stopped before this update ended; the next update takes it again",
           now(), ended))
        if start and release_sent():
            _release["look"] = True


RELEASE_SMALL_SERVER = 3 << 29     # 1.5 GiB of memory: under it, a type with 2 GB is the step (release_memory_told)


def release_memory_told():
    """Inside LOCK: when the two newest releases that a run ended both ended for `memory` (kept before a run, or
    rolled back when the system ended a check: a hub with 1 GB and swap passes the budget, and its scope ends the
    self-test at each release), the fleet's manager is told once, so that the owner hears it (the reliability plan of
    21 November 2026, 3.5 point 3). A server under RELEASE_SMALL_SERVER is told to take a type with 2 GB; a larger
    one has too little free memory, and a type with more memory or less work beside the hub is the step. Either is
    the owner's own step, and a larger type costs more each month. Once for each size of the server's memory
    (MemTotal, rounded to 256 MiB, so that a kernel update that changes it by a little tells nobody again), not for
    each release: a server that the owner changed is told again if it is still too small. Returns True when it
    told."""
    rows = q("SELECT cause FROM releases WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 2")
    room, manager = releases.memory_room(), manager_name()
    size = room and room.get("ram_total")
    step = 256 << 20
    size = size and max(step, (size + step // 2) // step * step)
    if len(rows) < 2 or any(r["cause"] != releases.MEMORY for r in rows) or not size or not manager or \
            kv_get("release_memory_told") == str(size):
        return False
    kv_set("release_memory_told", size)
    server = (TEAM.get("hub") or {}).get("machine") or "the hub's server"
    mb, need = size >> 20, releases.CHECK_NEED >> 20
    if size < RELEASE_SMALL_SERVER:
        words = (f"Your fleet's server {server} has {mb} MB of memory, and updates need more. Change it at its "
                 f"provider to a type with 2 GB. That is your own step, and it costs more each month.")
    else:
        words = (f"Your fleet's server {server} has too little free memory for updates. A type with more memory, or "
                 f"less work beside the hub on that server, is your own step; a larger type costs more each month.")
    emit(manager, "say", f"[hub] Two releases in a row were not taken because this fleet's server {server}, with "
                         f"{mb} MB of memory, had too little free for their checks, which need {need} MB. Tell the "
                         f"owner once, in plain words: \"{words}\"")
    log("hub", f"the manager was told that this server's {mb} MB of memory left too little free for updates")
    return True


def release_disk_told(row):
    """Inside LOCK: when this fleet did not take the release of `row` because its server's disk has too little room for
    one (no run of it started, release_stops, or its run met the full disk), the fleet's manager is told, so that the
    owner hears it. At the first such release, because no later one is taken either until the room is there. Nothing
    else tells the manager in time: the checks need a copy of the records, so with large records the room for one is
    gone long before the disk is LOAD_FULL percent full, at which the watch of the servers speaks. A copy for the
    owner's backup needs room there too (copy_fits), so the message says that it may fail, and not how much it needs:
    with small records a release ends at its last check, which wants more room (verify.DISK_FAIL) than that copy. Once,
    until this fleet has taken a release again: not at each poll, nor for each release that comes meanwhile. `taken`
    counts the releases that it took, because the newest one can have been seen before the one that it needs first
    (poll_release). For a release of which no run started, the message has the row's sentence, which is the hub's own,
    with its numbers. For a run it names the step and quotes nothing: that row ends with the last words of git or of a
    check, which can hold a path or a line that a remote wrote."""
    taken = q1("SELECT COUNT(*) n FROM releases WHERE state=?", (releases.DONE,))["n"]
    if kv_get("release_disk_told") == str(taken):
        return
    server = (TEAM.get("hub") or {}).get("machine") or "the hub's server"
    why = row["says"].rstrip(".") if row["step"] == "room" else \
        f"its run ended at the step \"{row['step']}\", because the disk was too full"
    words = (f"Your fleet takes no updates now, and a new backup of it may fail too, because the disk of its server "
             f"{server} is too full. It needs more room there: a larger disk, which costs more each month, or fewer "
             f"files on it.")
    with transaction():         # both or none: a hub that stops between two writes would never send the message
        kv_set_rows("release_disk_told", taken)
        emit(manager_name(), "say", f"[hub] This fleet takes no release now, because the disk of its server {server} "
                                    f"has too little free room for one. Release {row['version']}: {why}. A backup for "
                                    f"the owner needs room there too, so it may fail as well. Tell the owner once, in "
                                    f"plain words: \"{words}\"")
    log("hub", "the manager was told that the disk of the records has too little room for updates")


def release_asks(desired, skip=False):
    """Inside LOCK: each machine asked for its idle update onto `desired`, the hub's own included: its agent's helper
    fast-forwards its own checkout and restarts its own user service, exactly as a worker's does (request_update).
    `skip`: an ask that fails is printed and left out, where a row must end all the same. The names that it asked."""
    asked = []
    for name in agents():
        try:
            if request_update(name, desired) == "requested":
                asked.append(name)
        except Exception:
            if not skip:
                raise
            print_fault()
    return asked


def finish_release(rid, state, step, says, automatic, result=None, cause=None, placed=None):
    """Inside LOCK: what came of one update run, and what the fleet does about it. A run that reached the released
    revision asks every machine for its idle update and restarts the hub's own service; any other state leaves the
    fleet exactly as it was. A run that failed after its push (releases.FAILED at the step follow) reached the ref but
    not this hub's own checkout: every machine takes that release at its next sync anyway, so each is asked for its
    idle update too, and its helper restarts onto what its checkout runs; the hub keeps its own process.

    The row keeps the run's cause (`cause`, or the one releases.Update answered): one code of releases.CAUSES, or
    null when nothing says which, and always null for a run that ended done.

    The machines are asked before the row ends: a stop or an error before then leaves it at updating, and
    settle_releases asks them again (request_update asks each one once).

    **A push of this release that may have landed** (release_unconfirmed) lets no run end kept or rolled back: the row
    keeps what it says, or says releases.unconfirmed, and the next look settles it. `placed` says that the look did: it
    found the push on the ref ("on"; "start" at the hub's start, which needs no restart), or found that it did not land
    ("off"), or could not read the ref ("unread"); "own" is the end of a run that pushed nothing, whose own words and
    cause stand. A found release asks the machines for what this checkout holds now, and an ask that fails does not keep
    its row from ending."""
    row = q1("SELECT * FROM releases WHERE id=?", (rid,))
    if placed is None and state not in (releases.DONE, releases.FAILED) and release_unconfirmed(row):
        if row["state"] == "updating":
            q("UPDATE releases SET step='push', says=?, pinned=COALESCE(?,pinned), automatic=?, cause=NULL WHERE id=?",
              (releases._said(releases.unconfirmed(row["version"])), (result or {}).get("pinned"),
               1 if automatic else 0, rid))
        log("hub" if automatic else "owner", f"release {row['version']} ({row['revision'][:12]}): its push may have "
            f"landed, and the ref could not be read; the next look settles it. The run said: "
            f"{(result or {}).get('state') or state} at {(result or {}).get('step') or step} — "
            f"{(result or {}).get('says') or says}")
        return q1("SELECT * FROM releases WHERE id=?", (rid,))
    reached = (result or {}).get("reached")
    cause = cause or (result or {}).get("cause")
    cause = cause if state != releases.DONE and cause in releases.CAUSES else None
    # The hub process is restart_hub_soon below.
    here = kit_revision(fresh=True) if placed in ("on", "start") and state == releases.DONE else reached
    if state == releases.DONE and placed != "start" and \
            release_switch_due((result or {}).get("pinned") or row["pinned"], here):
        return release_switch_waits(row, step, says, automatic, result, here)
    asked = release_asks(here, skip=placed is not None) if reached else []
    q("UPDATE releases SET state=?, step=?, says=?, pinned=COALESCE(?,pinned), reached=?, finished=?, automatic=?, "
      "cause=?, attempted=CASE WHEN ? THEN NULL ELSE attempted END WHERE id=?",
      (state, step, says, (result or {}).get("pinned"), reached, now(), 1 if automatic else 0, cause,
       state == releases.DONE, rid))
    row = q1("SELECT * FROM releases WHERE id=?", (rid,))
    log("hub" if automatic else "owner",
        f"release {row['version']} ({(row['revision'] or '')[:12]}): {state} at {step}"
        + (f" (cause {cause})" if cause else "") + f" — {says}")
    if state == releases.ROLLED_BACK:
        release_rolled(row)     # the sweep runs it again after more polls each time (release_rests)
    if cause == releases.MEMORY:
        release_memory_told()
    if cause == releases.DISK and step != "push":      # a push can meet the full disk of the repository's server
        release_disk_told(row)
    if state != releases.DONE:
        return row
    release_found(None)                 # a take-in's hold (commit_kit_file) ends with the release that it held for
    if kv_get("teams_waited"):
        kv_set("teams_waited", None)    # a taken release ends the count of the runs that waited for their Teams code
    kit_revision(fresh=True)
    pass_held_releases()        # the releases that came while the fleet worked, and that this one holds
    for other in release_sent():
        if kit_holds(other["revision"]):
            release_passes(other)       # and one whose push nothing settled: this one closes it
    # Quiet (QUIET_SAY): it comes with the manager's next read. It woke the manager at every release, ten a day, to
    # read RULES.md and its profile again: each one a turn of the standing session and some 17,000 tokens that stayed
    # in its context, while no release changes a profile and most change no rule. So it names the sections of
    # RULES.md that changed.
    emit(manager_name(), "say", f"[hub] This fleet took release {row['version']} ({row['reached'][:12]}). "
         + rules_news(row["pinned"], row["reached"])
         + (f" {len(asked)} machine(s) update when they are idle." if asked else ""), extra=QUIET_SAY)
    notify_control_signer()     # in a thread of its own, after LOCK: this holds LOCK, and no send waits under it
    if placed != "start":
        restart_hub_soon(row["pinned"], here)
    return row


def release_switch_due(pinned, reached):
    """True when the hub's restart onto `reached` will run in place and wait for a moment with no open request
    (switch_in_place), so the end of the run that took it waits for that restart (release_switch_waits), and the code
    on the disk ends that wait at its start (ENDS_SWITCH): a release back to code from before T-9324 would leave the row
    to its start's cut runs, failed at "merge" with its commit in place (reader A of T-9324, 3)."""
    return restart_wanted(pinned, reached) and restart_keeps_port() and code_keeps_port(line=ENDS_SWITCH)


def release_switch_waits(row, step, says, automatic, result, here):
    """Inside LOCK: the end of a run that took its release (finish_release, done), where the hub's restart switches in
    place. The row stays at updating, step restart, until the new code runs: the start that follows the exec ends it
    done (release_switch_ends, placed "start"), and only then are the machines asked for their update and the manager
    told. Until 15 December 2026 the row said done and the machines were asked first, while the old code served on
    until a gap came, with no bound (Sage's reading T-9306 F1, Milo's T-9308 F3). The wait itself is bounded
    (SWITCH_BOUND). A second run that ends so before that restart (a write that took a newer release in) waits beside
    the first, which its exec ends too (release_switch_said): one key for one run lost the first (reader B, 5)."""
    pinned = (result or {}).get("pinned") or row["pinned"]
    said = [one for one in release_switch_said() if one.get("id") != row["id"]]
    kv_set("release_switch", json.dumps(said + [{"id": row["id"], "step": step, "says": says,
                                                 "automatic": bool(automatic)}]))
    q("UPDATE releases SET state='updating', step='restart', says=?, pinned=?, reached=?, automatic=?, cause=NULL, "
      "attempted=NULL WHERE id=?",
      (releases._said(f"release {row['version']} is in place. This fleet goes over to it when the hub restarts, at "
                      f"the first moment with no open request."), pinned, (result or {}).get("reached"),
       1 if automatic else 0, row["id"]))
    log("hub" if automatic else "owner", f"release {row['version']} ({(row['revision'] or '')[:12]}) is in place, and "
        f"ends done when the hub runs it after its restart")
    restart_hub_soon(pinned, here)
    return q1("SELECT * FROM releases WHERE id=?", (row["id"],))


def release_switch_said():
    """The runs that wait for the hub's restart (release_switch_waits): [{"id", "step", "says", "automatic"}], oldest
    first; none for a key that is missing or damaged."""
    try:
        said = json.loads(kv_get("release_switch") or "null")
    except ValueError:
        return []
    said = [said] if isinstance(said, dict) else said if isinstance(said, list) else []
    return [one for one in said if isinstance(one, dict)]


def release_switch_ends(ask=True, failed=False):
    """Inside LOCK: the end of the runs that waited for the hub's restart (release_switch_waits), at the start that
    follows it: done, as finish_release ends one at a start (placed "start", no restart), for each whose row still
    waits and whose commit this checkout holds. If the service restart failed, the old code still runs. Record the
    failure without sending a success message. Leave restored records (`ask` False) and rows that moved on
    to settle_releases. Each row ends
    alone, a fault printed, and the key clears last (reader B of T-9919, 3). [The rows ended]."""
    ended = []
    for one in release_switch_said() if ask else ():
        try:
            row = q1("SELECT * FROM releases WHERE id=?", (one.get("id"),))
            if not row or (row["state"], row["step"]) != ("updating", "restart") or not row["reached"]:
                continue
            result = {"pinned": row["pinned"], "reached": row["reached"]}
            if failed:
                ended.append(finish_release(row["id"], releases.FAILED, "restart",
                                            "The hub could not restart. It still runs the previous code.",
                                            one.get("automatic"), result, placed="on"))
            elif kit_holds(row["reached"]):
                ended.append(finish_release(row["id"], releases.DONE, one.get("step"), one.get("says"),
                                            one.get("automatic"), result, placed="start"))
        except Exception:
            print_fault()
    if kv_get("release_switch") is not None:
        kv_set("release_switch", None)
    return ended


def rules_sections(text):
    """[(heading, first line, last line, body)] of the "## " sections of RULES.md, lines counted from 1. The text
    before the first heading is the section "" (its opening)."""
    out, lines = [], text.split("\n")
    for number, line in enumerate(lines, 1):
        if line.startswith("## ") or number == 1:
            out.append([line[3:].strip() if line.startswith("## ") else "", number, number, []])
        out[-1][2] = number
        out[-1][3].append(line)
    return [(head, first, last, "\n".join(body).strip()) for head, first, last, body in out]


def rules_news(old, new):
    """One sentence for the manager: which sections of the rules (RULES.md and each part of rules/, P9.3) changed
    from revision `old` to `new`, and their lines now, so that it reads those and not every file. A file that one
    revision has and the other not is all new or all gone. A revision that cannot be read says so."""
    if not old or git_kit("cat-file", "-e", f"{old}^{{commit}}")[0] != 0 or \
            git_kit("cat-file", "-e", f"{new}^{{commit}}")[0] != 0:
        return ("The rules may have changed: read RULES.md and your parts of rules/ again before you act on a rule "
                "you hold from memory. No release changes a profile.")
    said = []
    for path in rules_files(RULES_PARTS) + [f"rules/{pack}.md" for pack in packs_known()]:     # R20: the packs
        texts = []
        for rev in (old, new):
            code, out, _ = git_kit("show", f"{rev}:{path}")
            texts.append(rules_sections(out) if code == 0 else [])
        before = {head: body for head, _, _, body in texts[0]}
        changed = [(head or "the opening", first, last) for head, first, last, body in texts[1]
                   if before.get(head) != body]
        gone = [head or "the opening" for head in before if head not in {h for h, *_ in texts[1]}]
        if changed or gone:
            said.append(f"{path} changed in " + ", ".join(f'"{head}" (lines {first}-{last})'
                                                          for head, first, last in changed)
                        + (("; " if changed else "") + "it no longer has " + ", ".join(f'"{h}"' for h in gone)
                           if gone else ""))
    if not said:
        return "The rules did not change, and no release changes a profile: there is nothing to read again."
    return ("; ".join(said) + ". Read those lines again; the rest of the rules is as it was, and no release changes "
            "a profile.")


# **A copy of the fleet on its way holds an update back as a turn that runs does** (the hub-side second reader's note 3
# and its round 2, 22 November 2026). A restart in place waits DRAIN_MOST seconds for an open request and then cuts it,
# a copy of 2 GB goes out or comes back in minutes on a home line, and his hub restarted 20 to 36 times a day. So each
# place that starts an update (start_release_work, release_work, the sweep's first moment with no turn) and the Teams
# restart (teams_restart) counts the copies on their way (copies_going): a copy that is made and sent (ui_backup), a
# copy that comes back (ui_restore) and the body of a refused restore that is read and dropped (refused_unread). The
# gate waits, and not the restart: a restart that waited after its release run had ended let held tasks start, and
# then cut their turns (round 2, R2-1). A copy bounds itself, because its send and its read end after COPY_IDLE seconds
# of silence, but a thread that is stuck in the copy's code could hold every release for ever: so a copy holds no
# update once RESTART_COPY_MOST seconds passed with no piece of it moved (copy_moved). A copy that moves holds the
# updates for as long as it moves, also a restore of 2 GB on a home uplink of 2 Mbit/s, some 2.3 hours (round 3, R3-4).
# Two known limits. A fresh automatic release that meets a copy waits as for a turn that runs (release_wait), and
# holds the fleet's new sessions meanwhile, for up to RELEASE_POLL (15 minutes) or until the copy ends and the sweep
# takes the release; a copy of 2 GB on a slow line holds them the whole 15 minutes (round 3, R3-3). And a copy that
# starts inside a release run's own minute, after its gate, is still cut at that release's restart, as before F14: by
# his numbers about one daily copy in 40 to 160 days, and the app takes the next one an hour later.
RESTART_COPY_MOST = 3600
COPIES = {}                 # each copy on its way: a key of its own → [what it is, time.monotonic() it last moved]
COPIES_LOCK = threading.Lock()
COPY_MARK = threading.local()   # the key of the copy that this thread moves now (copy_moved)


def copy_clock():
    """The clock of the copies' marks: time.monotonic(), which a test sets in its place."""
    return time.monotonic()


@contextlib.contextmanager
def copy_going(what):
    """The mark of one copy on its way (copies_going): `what` says it in the owner's words. Its time is its start, and
    then the time of each piece of it that moves (copy_moved)."""
    key, outer = object(), getattr(COPY_MARK, "key", None)
    with COPIES_LOCK:
        COPIES[key] = [what, copy_clock()]
    COPY_MARK.key = key
    try:
        yield
    finally:
        COPY_MARK.key = outer
        with COPIES_LOCK:
            COPIES.pop(key, None)


def copy_moved():
    """A piece of the copy that this thread moves went now (send_file, body_to, body_dropped): its mark's time moves."""
    key = getattr(COPY_MARK, "key", None)
    if key is not None:
        with COPIES_LOCK:
            if key in COPIES:
                COPIES[key][1] = copy_clock()


def copies_going():
    """What holds an update back now that is no turn: the copies of the fleet on their way (copy_going) of which a piece
    moved less than RESTART_COPY_MOST seconds ago, in the owner's words, each once."""
    t = copy_clock()
    with COPIES_LOCK:
        return sorted({what for what, moved in COPIES.values() if t - moved < RESTART_COPY_MOST})


def user_systemd_env():
    """Only override a missing or foreign runtime directory when our own is present."""
    own = f"/run/user/{os.getuid()}"
    if os.environ.get("XDG_RUNTIME_DIR") == own or not os.path.isdir(own):
        return None
    return dict(os.environ, XDG_RUNTIME_DIR=own)


def restart_hub_soon(pinned, reached, always=False):
    """The last step of an update: this hub runs the new code.

    The hub serves the revision it started with, so new code reaches it only with a restart of its own service
    (COORDINATION.md rule 6) — and a customer has no console. It is safe to do without a person because, before
    the push, `selftest.py` passed on exactly this tree and starts real hubs from it, so code that cannot even be
    imported never gets this far; and the released code's own schema ran against a copy of *this* database
    (releases.Update step `schema`), so the one thing selftest cannot see — a migration step that only these rows
    refuse — was met while the fleet could still keep its revision. Under both of those the hub's own start takes
    what it can and records what it cannot (build_schema), so the worst a schema surprise costs is a warning on a
    hub that still answers. A release that changed no Fleet file restarts nothing, but on a hub with Founderizer for
    Teams on a release whose lock differs (teams_lock_moved): its Teams code is another package.

    `always` is the restore's restart: there is no revision to compare, and the records only change at a start.

    The restart of the hub's own service (HUB_RESTART) runs in this process where it can (restart_in_place), so
    that the port stays open; else, and for a fleet's own restart command, it runs the command as before. The new
    code compiles part by part at its start (the hub package, R16), so no writer runs before the restart."""
    if not always and not restart_wanted(pinned, reached):
        return None
    argv = CFG.get("hub_restart", HUB_RESTART)
    if not argv:
        if not always:
            with LOCK:
                error_report_runs_old(pinned, failed=False)     # W15: the old code runs on, and its reports say so
        return None
    # A bridge that never sent its code (POST /bridge/status) is older than its own code check, so it runs the code it
    # started with until its server restarts. The hub's own restart takes it to the new code first, once: a bridge
    # that sends its code restarts by itself from then on.
    old_bridge = argv == HUB_RESTART and not kv_get("bridge_code")

    def run():
        if not always:
            try:
                error_report_restarting(pinned)     # W15: until the process ends, its reports name the code that runs
            except Exception:           # and never stops the restart
                print_fault()
        if not always:
            try:
                error_report_before_restart(pinned, reached)    # W15: the error report goes before the new code
            except Exception:           # and never stops the restart either
                print_fault()
        time.sleep(RESTART_DELAY)        # this run's row and the owner's answer are written before the process goes
        if old_bridge:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(BRIDGE_RESTART, capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                               env=user_systemd_env())
        # A restore's and a Teams code's restart (always) go in place at once, as before T-9166: a restore's records
        # move in only at the start, so each write the old code took meanwhile would be lost (Sage F2, Milo F4)
        if argv == HUB_RESTART and (restart_in_place(cut=True) if always else switch_in_place()):
            return                      # main() runs the new code in this process, on the same open port
        try:
            env = user_systemd_env() if argv == HUB_RESTART else None
            done = subprocess.run(argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                                  env=env)
            code, says = done.returncode, (done.stderr or done.stdout or "").strip()
        except (OSError, subprocess.SubprocessError) as e:
            code, says = 1, str(e)
        if code != 0:
            with LOCK:
                log("hub", f"the hub could not restart itself{'' if always else ' onto the new release'}: "
                           f"{says[:200]}. Restart {' '.join(argv)} by hand.")
                if not always:                      # a restore's and a Teams code's restart go onto no new release
                    error_report_runs_old(pinned)   # W15: its reports name the code that still runs
                    release_switch_ends(failed=True)
    threading.Thread(target=run, name="release-restart", daemon=True).start()
    return argv


# **The hub keeps its port open through its own restart** (the owner's "Yes, build both", 16 November 2026). A release
# restarted the hub with `systemctl --user restart fleet-hub`: systemd ended the process, which cut every request that
# was open, and the port stayed closed until the new process had started, about 1.5 seconds on his hub, which
# restarted so 20 to 36 times a day (its journal, 9 to 16 November). On 16 November an agent's owner chat started 0.7
# seconds before such a restart: Claude Code 2.1.325 asked for its tools, met a reset and then two refused
# connections, stopped asking after 0.9 seconds, and the chat ran 6.4 hours with no tools while the app showed
# "Setting up" in place of it. So the hub now restarts in its own process: it stops taking new connections, every long
# wait answers at once (STOPPING), the kept connections that wait end, it waits for the requests that are open
# (calls_drained), and it runs the new code with execve, which keeps the listening socket open. The kernel holds each
# new connection in the socket's queue until the new code takes it: a client waits for the new code's start, a few
# seconds, and is refused nothing; a request that is still open after DRAIN_MOST holds the queue that long. systemd
# sees no restart, because the process stays the same one. A stop of the service (SIGTERM) closes the port at once,
# waits for the open requests in the same way, and then ends the process by that signal, as it ended before. What
# keeps the old gap: a crash, a restart of the service by hand, and the restart through systemd of a release that
# changes the text of the hub's unit (unit_follows_code), whose queue the end of the process resets.
LISTEN_FD = "FLEET_HUB_LISTEN_FD"       # the number of the listening socket, in the new code's environment
CHILDREN = "FLEET_HUB_CHILDREN"         # the child processes of the code before it, which the new code waits for
EXEC_AT = "FLEET_HUB_EXEC_AT"           # the moment of the exec, when the new code began (code_started)
KEEPS_PORT = b'LISTEN_FD = "FLEET_HUB_LISTEN_FD"'   # the line of a code that takes the socket (code_keeps_port)
ENDS_SWITCH = b"def release_switch_ends("       # the line of a code whose start ends a release's wait (T-9324)
DRAIN_MOST = 5          # seconds that a stop waits for the open requests, and then for LOCK (TimeoutStopSec is 15)
FRESH_MOST = 1          # seconds that it waits for a connection that it accepted and that has sent no request yet
REAP_EVERY = 5          # seconds between two looks at the child processes of the code before (reap_children)
SWITCH_MOST = 2         # seconds that a release's restart in place waits for the open requests, then for LOCK
SWITCH_AGAIN = (10,)    # seconds before switch_in_place looks for its next gap, after each try that served again
SWITCH_GAP_SAID = 600   # seconds with no gap after which the hub's output says that the switch still waits
SWITCH_BOUND = 300      # seconds after the first look for a gap at which the switch restarts as before (switch_cut)
SWITCH_BACK = threading.Event()     # after_serving: a request stayed open, so the hub serves again with its old code
SWITCHING = threading.Lock()        # held by the one switch_in_place that waits for its moment
SWITCH_TURN = threading.Lock()      # a restart_in_place's stop, or after_serving's serve-on: one, then the other
SWITCH_STOP_LOOK = 0.1  # seconds between two looks of a try (switch_quiet) at a SIGTERM's mark (SERVING exit)


class Stopping(threading.Event):
    """STOPPING: its set() wakes each long wait of TOPICS and of CHANGES too, which reads it when it wakes. A signal
    handler only marks it (`signalled`, on_stop_signal): a plain value, which is_set reads at once and which takes no
    lock, so a second SIGTERM, or one that comes while the main thread is inside Event.set, waits for nothing.
    after_serving sets it."""
    signalled = False

    def is_set(self):
        return self.signalled or super().is_set()

    def set(self):
        super().set()
        TOPICS.wake_all()
        with CHANGES:               # and each wait on CHANGES: GET /ui/wait and an open /ui/stream end now
            CHANGES.notify_all()
        with PAGE_CHANGES:          # and each twin artifact wait: GET /ui/pages/PG-<id>/wait ends now
            PAGE_CHANGES.notify_all()

    def clear(self):
        self.signalled = False
        super().clear()


STOPPING = Stopping()                       # the hub takes no new connection: a long wait answers now
# main()'s server; a restart in place; a stop (SIGTERM); and whether this process's code began by exec (code_started)
SERVING = {"server": None, "exec": False, "exit": False, "execed": False, "cut": False, "held_at": None}
CALLS = threading.Condition()
CALLS_OPEN = [0]        # the requests that a Handler reads or answers now (Handler.parse_request)
LONG_WAITS_OPEN = [0]   # of those, the long waits for news (Handler.waits_long), which a stop answers at once
# The socket of each connection that the hub's server accepted and that sent no request yet (HubServer.process_request,
# Handler.fresh_ends), under CALLS. The socket itself and not a count: each end of it is a discard, which can come
# twice or for a socket that was never added, so an interrupt at any step counts it neither twice nor for ever.
CALLS_FRESH = set()
CONNECTIONS = set()     # the Handler of each open connection, with its state: fresh, head, busy or idle (under CALLS)
CLOSING = threading.Event()     # the stop's drain ended: no request begins from now on (Handler.parse_request)


def code_started():
    """When this code began to run, for main()'s read-back of what it compiled (compiled_checked): the moment of the
    exec that started it in this process (EXEC_AT), else the start of the process (process_started). An exec keeps
    the process and its start time, so without it the new code would read back every file that the process had
    compiled since its first start, and keep their memory. The name leaves the environment."""
    try:
        at = float(os.environ.pop(EXEC_AT))
    except (KeyError, ValueError):
        return process_started()
    SERVING["execed"] = True        # the restart in place started this code: a planned stop (error_reports_started)
    return at


def calls_begin():
    with CALLS:
        CALLS_OPEN[0] += 1


def calls_end():
    with CALLS:
        CALLS_OPEN[0] -= 1
        CALLS.notify_all()


def calls_waiting(n):
    """A long wait for news begins (1) or ends (-1): switch_gap does not wait for it, because STOPPING answers it."""
    with CALLS:
        LONG_WAITS_OPEN[0] += n
        CALLS.notify_all()


def switch_gap(most):
    """True as soon as no request is open but long waits for news (a gap), at the latest after `most` seconds."""
    with CALLS:
        return CALLS.wait_for(lambda: CALLS_OPEN[0] - LONG_WAITS_OPEN[0] <= 0, most)


def fresh_end(sock):
    """The connection of this socket sent its first request, or ended: it is fresh no more (CALLS_FRESH)."""
    with CALLS:
        if sock in CALLS_FRESH:
            CALLS_FRESH.discard(sock)
            CALLS.notify_all()


def calls_asking():
    """Under CALLS: the kept connections whose next request's first bytes came (Handler.heard, reader B of T-9919, 2)."""
    return sum(1 for h in CONNECTIONS if h.conn_state == "idle" and h.asking)


def calls_drained(most=DRAIN_MOST, fresh=FRESH_MOST):
    """True when no request is open and no accepted connection waits for its first request, at the latest after
    `most` seconds. A request that is still open then is cut, as every open request was cut before: a tool call that
    waits for a helper's job, or a clone of the fleet's code; its client asks again, and the new code answers it. A
    connection that has sent nothing counts only for its first `fresh` seconds: one that came just before the stop
    sends its request in that time, and one that a client opens and leaves silent (a browser's) holds no stop."""
    return wait_for_calls(most, fresh, switching=False)


def wait_for_calls(most, fresh, *, switching):
    """A switch also waits for the next request on a kept connection. Check for SIGTERM at short intervals
    because the signal handler does not notify CALLS. A service stop always gets its full drain time."""
    begun = time.monotonic()
    with CALLS:
        while True:
            fresh_left = begun + fresh - time.monotonic()
            if CALLS_OPEN[0] + (calls_asking() if switching else 0) <= 0 and (not CALLS_FRESH or fresh_left <= 0):
                return True
            left = begun + most - time.monotonic()
            if left <= 0 or switching and SERVING["exit"]:
                return False
            wait = min(left, fresh_left) if CALLS_FRESH and fresh_left > 0 else left
            CALLS.wait(min(wait, SWITCH_STOP_LOOK) if switching else wait)


def stop_serving():
    """The restart in place begins (restart_in_place, in the thread of the release): the server takes no new
    connection, and each long wait gives the answer that it gives at its end, now (STOPPING): the helpers' poll of
    their events, GET /ui/wait, the bridge's poll, a hook's poll, and a tool call that waits for a helper's job that
    goes on by itself. The listening socket stays open, so a new connection waits in the kernel's queue. It returns
    at once: the end of serve_forever waits for that loop, so a thread of its own waits. False when no server serves
    in this process."""
    server = SERVING["server"]
    if server is None:
        return False
    SERVING["exec"] = True
    STOPPING.set()
    threading.Thread(target=server.shutdown, name="hub-stop", daemon=True).start()
    return True


def code_keeps_port(path=None, line=KEEPS_PORT):
    """True when the hub's code on the disk now, which the next start runs, takes the socket by LISTEN_FD: a file of
    the hub package in the code's folder holds that line (R16), or, where a release went back to code from before the
    package, its one hub.py. A release that goes back to code from before this one does not: that code would bind the
    port that this process holds, fail, and leave the hub down until systemd started it again. `path`: the one file to
    read; `line`: another line to look for (ENDS_SWITCH)."""
    folder = os.path.join(CODE_DIR, "hub")
    try:
        paths = [path] if path else [os.path.join(folder, name) for name in sorted(os.listdir(folder))
                                     if name.endswith(".py")]
    except OSError:                 # no package: the code of before it
        paths = []
    for one in paths or [os.path.join(CODE_DIR, "hub.py")]:
        try:
            with open(one, "rb") as f:
                if line in f.read():
                    return True
        except OSError:
            continue
    return False


def restart_wanted(pinned, reached):
    """True when a release from `pinned` to `reached` needs the hub's restart: its code or its Teams lock moved."""
    return not same_code(pinned, reached) or teams_lock_moved(pinned, reached)


def restart_in_place(cut=False):
    """The release's restart of the hub in this process, with its port open (the lines above this function). True
    when the server stops for it: main() then runs the new code (after_serving). False where it cannot be so, and the
    caller restarts the service as before: no server serves in this process (a test's hub, or a start that has not
    come so far), this Python does not say how it was started (sys.orig_argv, since Python 3.10), or the code on the
    disk does not take the socket (code_keeps_port), or a copy is on its way back (RESTORE_LOCK): its push may still
    run, so the service's restart takes its place (Door's MUST 1 of round 11). `cut`: the drain of DRAIN_MOST and the
    exec, and a request still open then is cut (SERVING cut), as before T-9166; else after_serving waits for a moment
    with no open request and serves on when none comes (switch_quiet)."""
    held = time.monotonic()
    if not restart_keeps_port(False):
        return False
    with SWITCH_TURN:                   # after_serving's serve-on reads the cut and clears the stop in one step
        SERVING["held_at"] = held       # the steps' line before the exec counts from here (switch_steps_said)
        if cut:
            SERVING["cut"] = True   # and a try of switch_in_place that comes after it takes it back no more
        return stop_serving()


def restart_keeps_port(configured=True):
    """True when this hub's restart onto a release runs in its own process, with its port open (restart_in_place).
    `configured`: and the fleet's restart command is the hub's own (CFG hub_restart), which a release runs so."""
    if configured and CFG.get("hub_restart", HUB_RESTART) != HUB_RESTART:
        return False
    return SERVING["server"] is not None and bool(getattr(sys, "orig_argv", None)) and code_keeps_port() and \
        not RESTORE_LOCK.locked()       # a copy on its way back: the service's restart, never an exec beside it


def switch_in_place(again=SWITCH_AGAIN):
    """The release's restart in place at a moment when no request is open (switch_quiet), tried until one comes: the
    exec of the new code ends this thread. A try holds new connections in the kernel's queue for SWITCH_MOST seconds
    at most; when a request is still open then, the hub serves again with its old code and cuts nothing, and the next
    try comes after a pause of `again`. At the deadline the restart drains and cuts any remaining requests.
    False when no try can run in place (restart_in_place), and the caller restarts the service as before.
    Until 14 December 2026 the release waited for a moment with no running turn, which a fleet with 3 to 6 turns at
    every moment of an evening never had, and a restart cut a request still open after DRAIN_MOST. One switch waits at
    a time: a second restart finds SWITCHING held and returns True, because the exec of the first runs the code that is
    on the disk then; and no check or update starts meanwhile (release_running)."""
    if not SWITCHING.acquire(blocking=False):
        return True
    try:
        return switch_tries(again)
    finally:
        SWITCHING.release()


def switch_tries(again):
    """Each try begins at a gap (switch_gap), never at a set time, so a client whose calls come at the same times
    cannot meet every try; with no gap, nothing is held and the old code serves on. SWITCH_BOUND seconds after the
    first look, with no try that switched, the restart runs as before T-9166 (switch_cut): the release waits for it
    (release_switch_waits), so its wait has an end (Sage F1 and F5, Milo F3). A word of after_serving that comes late
    still brings the next try (Milo F10): only the exec ends this thread. A try that hears nothing by the bound says
    so and cuts as at the bound (switch_cut), so a word that comes later still finds the cut and serves on no more
    (reader A of T-9324, 2): until then the old code served on, and its release stayed updating."""
    tries, deadline = 0, time.monotonic() + SWITCH_BOUND
    while True:
        while not switch_gap(max(0, min(SWITCH_GAP_SAID, deadline - time.monotonic()))):
            if time.monotonic() >= deadline:
                return switch_cut()
            print(f"The hub's restart onto its new code waits: no moment with no open request came in "
                  f"{SWITCH_GAP_SAID} seconds, so its code of before serves on.", flush=True)
        if time.monotonic() >= deadline:
            return switch_cut()
        SWITCH_BACK.clear()
        if not restart_in_place():
            return False
        if not SWITCH_BACK.wait(max(0, deadline - time.monotonic())):
            print("The hub's restart onto its new code began, and its stop said nothing back by the switch's bound.",
                  flush=True)
            return switch_cut()
        pause = again[min(tries, len(again) - 1)]
        tries += 1
        print(f"The hub's restart onto its new code waits: a request was still open after {SWITCH_MOST} seconds, "
              f"so it serves on and tries again at the first gap after {pause} seconds (try {tries}).", flush=True)
        time.sleep(max(0, min(pause, deadline - time.monotonic())))


def switch_cut():
    """The switch found no moment to run in SWITCH_BOUND seconds: the hub's log says so, and the restart runs in place
    as before T-9166 (restart_in_place cut), where a request still open after DRAIN_MOST is cut. False when it cannot
    run in place, and the caller restarts the service."""
    message = (f"the hub's restart onto its new code found no moment with no open request in {SWITCH_BOUND} "
               f"seconds, so it restarts now, and a request still open after {DRAIN_MOST} seconds is cut")
    # A busy records lock can itself be the reason no gap came. Keep the deadline in that case too.
    with contextlib.ExitStack() as held:
        if LOCK.acquire(blocking=False):
            held.push(LOCK)         # use the lock's normal exit without taking it again
            try:
                log("hub", message)
            except Exception:
                print_fault()
        else:
            print(message, flush=True)
    return restart_in_place(cut=True)


def switch_quiet(most=SWITCH_MOST):
    """after_serving of a restart in place, once the server takes no new connection: True, with LOCK held and CLOSING
    set, when no request is open within `most` seconds and LOCK is free within `most` more, so that no request is open
    and none can begin when the exec comes. False, with nothing held, when a request stays open (one that the drain
    of DRAIN_MOST would cut) or LOCK stays taken: the hub then serves again, and that request ends as with no restart.
    A connection that sends its first request after the drain counts too: CLOSING is set under CALLS only when none is
    open. A kept connection that waits for its next request stays open until CLOSING (after_serving's last pass ends
    it): a try that serves on ended it before, and a request that its client sent at that moment got no answer
    (Milo's T-9308 F5, reader B of T-9324, 1). A SIGTERM ends the wait within SWITCH_STOP_LOOK seconds, so its stop
    keeps the time of the drain (reader A of T-9324, 1). A kept connection whose next request's bytes came counts
    as open (calls_asking, reader B of T-9919, 2); later bytes meet an ended idle one, as at any server's close."""
    if not wait_for_calls(most, FRESH_MOST, switching=True):
        return False
    with contextlib.ExitStack() as held:
        if not lock_within(most, lambda: SERVING["exit"]):
            return False
        held.push(LOCK)
        with CALLS:
            if CALLS_OPEN[0] + calls_asking() > 0:
                return False
            CLOSING.set()
            quiet_connections_mark(fresh=True)      # after_serving's last pass ends them
        held.pop_all()              # after_serving keeps this one hold through exec or exit
        return True


def lock_within(most, give_up):
    """True when this thread took LOCK within `most` seconds; False after them, or as soon as `give_up()` is true."""
    end = time.monotonic() + most
    while True:
        left = end - time.monotonic()
        if LOCK.acquire(timeout=max(0, min(SWITCH_STOP_LOOK, left))):
            return True
        if left <= 0 or give_up():
            return False


def inherited_listener(host, port, environ=None):
    """The listening socket that the code before this one gave (LISTEN_FD), when it listens at the address that this
    start serves (host and port); else None, and a socket that it gave is closed, so that the bind finds the port
    free. The name leaves the environment at once, and the socket is not inherited further, so no program that the
    hub starts gets either."""
    environ = os.environ if environ is None else environ
    given = environ.pop(LISTEN_FD, None)
    try:
        sock = socket.socket(fileno=int(given))
    except (TypeError, ValueError, OSError):
        return None                     # no name, no number, or no socket by that number: nothing was given
    try:
        sock.set_inheritable(False)
        wanted = {info[4][:2] for info in socket.getaddrinfo(host, port, sock.family, socket.SOCK_STREAM)}
        if sock.type == socket.SOCK_STREAM and sock.getsockname()[:2] in wanted:
            # It listens, and with the hub's queue: listen() again keeps the connections that wait. macOS answers no
            # question of SO_ACCEPTCONN (ENOPROTOOPT, measured on 16 November 2026), so this asks none.
            sock.listen(HubServer.request_queue_size)
            return sock
    except OSError:
        pass
    sock.close()
    return None


def hub_server(host, port, listener=None):
    """main()'s server: on the socket that the code before this one gave (inherited_listener), else on a new bind of
    host and port, as always."""
    if listener is None:
        return HubServer((host, port), Handler)
    server = HubServer((host, port), Handler, bind_and_activate=False)
    server.socket.close()
    server.socket = listener
    server.server_address = listener.getsockname()[:2]
    server.server_name, server.server_port = host, server.server_address[1]
    return server


def children_now():
    """The ids of this process's child processes, read from /proc (Linux), or from `ps` where there is no /proc (a hub
    that runs by hand on a Mac); none when neither answers."""
    me, kids = os.getpid(), []
    try:
        names = os.listdir("/proc")
    except OSError:
        try:
            ps = subprocess.Popen(["ps", "-A", "-o", "pid=,ppid="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  stdin=subprocess.DEVNULL, text=True)
        except OSError:
            return kids
        try:
            listed = ps.communicate(timeout=10)[0]
        except subprocess.SubprocessError:
            ps.kill()
            ps.wait()
            return kids
        pairs = [line.split() for line in listed.splitlines()]
        return [int(p[0]) for p in pairs if len(p) == 2 and p[1] == str(me) and p[0].isdigit() and int(p[0]) != ps.pid]
    for name in names:
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat", "rb") as f:
                    if int(f.read().rpartition(b")")[2].split()[1]) == me:     # the parent's id, after the name
                        kids.append(int(name))
            except (OSError, ValueError, IndexError):
                continue
    return kids


def reap_children(environ=None):
    """The child processes that the code before this one left running (CHILDREN). This process is still their parent,
    and nothing of this code waits for them, so each would stay a zombie until the hub ends: a thread waits for
    exactly those ids, and for no child of this code's own. The thread, or None when there are none."""
    environ = os.environ if environ is None else environ
    pids = {int(p) for p in environ.pop(CHILDREN, "").split(",") if p.isdigit()}
    if not pids:
        return None

    def reap():
        while pids:
            for pid in list(pids):
                try:
                    if os.waitpid(pid, os.WNOHANG)[0]:
                        pids.discard(pid)
                except ChildProcessError:
                    pids.discard(pid)       # no child of this process (any more): nothing to wait for
            if pids:
                time.sleep(REAP_EVERY)
    thread = threading.Thread(target=reap, name="children-before", daemon=True)
    thread.start()
    return thread


def exec_again(server):
    """The new code in this process, started as this code was (sys.orig_argv), with the listening socket open and
    named in LISTEN_FD, the moment of the exec in EXEC_AT, and the child processes named in CHILDREN. Every file that
    the hub opened is closed by the exec (Python opens them so), and with it the records' lock (hub_lock), which the
    new code takes again; the files that the process got at its start stay open (systemd's output, and a test's
    --parent-pipe). Returns only when execve failed, by raising OSError."""
    fd = server.socket.fileno()
    os.set_inheritable(fd, True)
    environ = dict(os.environ, **{LISTEN_FD: str(fd), EXEC_AT: repr(time.time())})
    environ.pop(CHILDREN, None)
    if CONTROL_SIGN_GIVEN:          # the signer's socket, which this start took out of the environment, to the new code
        environ[CONTROL_SIGN_SOCKET_VAR] = CONTROL_SIGN_GIVEN
    kids = children_now()
    if kids:
        environ[CHILDREN] = ",".join(str(pid) for pid in kids)
    sys.stdout.flush()
    sys.stderr.flush()
    sd_before_exec()                # the new code's start has the start's time, not the watchdog's
    os.execve(sys.executable, list(sys.orig_argv), environ)


def on_stop_signal(signum, frame):
    """SIGTERM, systemd's stop of the service. A handler runs in the main thread between two steps of whatever that
    thread does, which can hold a lock (Thread.start in process_request takes one, and Event.set the lock of its
    Event, also inside an earlier run of this handler), so it only sets three values and takes no lock and starts no
    thread: STOPPING's mark, a stop, and the flag that ends serve_forever within its half second of polling, as
    server.shutdown() sets it without its wait. after_serving does the rest, and ends the process by this signal."""
    SERVING["exit"] = True
    STOPPING.signalled = True           # is_set from now on; the long waits wake in after_serving (Stopping)
    if SERVING["server"] is not None:
        SERVING["server"]._BaseServer__shutdown_request = True


def quiet_connections_end(fresh):
    """The kept connections that wait for their next request end now (shutdown), and with `fresh` (the stop's last
    pass, once its drain ended) also the accepted ones that have sent nothing yet and those whose head still comes:
    no request can then begin on a connection of this code, also not while the stop waits for LOCK, where a request
    that took LOCK first could write and then lose its answer at the exec. Their clients see the end of the
    connection and send their next request on a new one, which waits in the queue. A request that arrives at the same
    moment is cut, as at any stop. The hub's port only: the connected apps' socket takes no new request after the
    stop's start (after_serving), and its open ones are not waited for."""
    for h in quiet_connections_mark(fresh):
        with contextlib.suppress(OSError):
            h.connection.shutdown(socket.SHUT_RDWR)


def quiet_connections_mark(fresh):
    """The connections that quiet_connections_end ends, marked `late` under CALLS: switch_quiet marks them in the hold
    of CALLS that reads no request open, so a next request's bytes came before it (calls_asking) or meet an end."""
    with CALLS:
        quiet = [h for h in CONNECTIONS if h.conn_state == "idle" or fresh and h.conn_state in ("fresh", "head")]
        for h in quiet:
            h.late = True       # Linux still reads what waits in the socket after a shutdown: parse_request refuses it
    return quiet


def switch_steps_said(held, steps):
    """The line that after_serving prints just before the exec of a restart in place: each step's end, in seconds from
    the moment the hold began (restart_in_place, SERVING held_at; else the end of the serve loop). T-9309's evening
    run sw12 found 14.3 seconds between the gap and the exec with no try again, where about 1.2 seconds is usual: this
    line names the step that takes them. `steps`: (name, monotonic time) in their order."""
    start = steps[0][1] if held is None else held
    return "The hub's restart in place runs its new code now; its steps ended at " + \
        ", ".join(f"{name} +{moment - start:.2f} s" for name, moment in steps) + " from the hold."


def after_serving(server):
    """The end of the stop, after serve_forever. A stop of the service (SIGTERM) closes the listening socket at once:
    the process ends, and a client that waited in its queue would only be reset after the drain, where it is refused
    now and finds the next process, as before. Then the kept connections that wait end (quiet_connections_end), the
    open requests end (calls_drained), the accepted connections that are still silent end, and this thread takes
    LOCK, so that no write that holds it is cut halfway; each wait has its DRAIN_MOST seconds. Then the hub runs its
    new code in this process (exec_again), unless a stop came meanwhile, or it ends by SIGTERM, as systemd's stop
    ended it before. From the last check of a stop on, SIGTERM has its default action, so a stop at that moment ends
    the process, or the new code's start before its handler is in place. An exec that fails ends the process, and
    its service starts it again. A release's restart in place (SERVING exec) first waits for a moment with no open
    request (switch_quiet); when none comes, it returns False with the old code serving on (main() serves again)."""
    steps = [("loop", time.monotonic())]
    if STOPPING.signalled:
        STOPPING.set()                  # the Event of a SIGTERM's mark, outside the handler (on_stop_signal)
    with CHANGES:
        CHANGES.notify_all()            # GET /ui/wait reads STOPPING when it wakes
    with PAGE_CHANGES:
        PAGE_CHANGES.notify_all()       # GET /ui/pages/PG-<id>/wait reads STOPPING when it wakes
    TOPICS.wake_all()                   # and so does every other long wait (WaitTopics), after a SIGTERM too
    steps.append(("woken", time.monotonic()))
    trying = SERVING["exec"] and not SERVING["exit"] and not SERVING["cut"]
    switched = trying and switch_quiet()
    steps.append(("quiet", time.monotonic()))
    back = False
    if trying and not switched:
        with SWITCH_TURN:               # a restore's cut that came meanwhile, or comes now, goes on below (reader B, 3)
            back = not SERVING["cut"]
            if back:
                STOPPING.clear()        # a request stayed open: serve on with the old code (switch_in_place)
                SERVING["exec"] = False
    if back:
        if not SERVING["exit"]:
            SWITCH_BACK.set()
            return False
        STOPPING.set()                  # a SIGTERM before the clear, whose mark it took (Sage F6, Milo F7): stop
    capp = CONNECT["server"]           # once: another thread can set it to None (capp_close)
    if capp is not None:                # the connected apps' socket takes no new request either; its own loop ends
        capp._BaseServer__shutdown_request = True       # as shutdown() ends it, without its wait
    global CLOUD_SOCKET_ACTIVE
    CLOUD_SOCKET_ACTIVE = False
    cloud_srv = CLOUD["server"]         # once: stop accepting cloud Unix-socket connections alongside the hub
    if cloud_srv is not None:
        cloud_srv._BaseServer__shutdown_request = True
    if SERVING["exit"]:
        server.socket.close()
    if not switched:                    # a switch drained in switch_quiet, and the last pass below ends its kept ones
        quiet_connections_end(fresh=False)
    if not switched and not calls_drained():
        print(f"The hub stops with {CALLS_OPEN[0]} request(s) still open after {DRAIN_MOST} seconds.", flush=True)
    if SERVING["exit"]:
        server.socket.close()           # a stop that came during the drain of a restart in place
    with CALLS:
        CLOSING.set()                   # a connection whose thread or head comes after this ends there (Handler)
    quiet_connections_end(fresh=True)
    steps.append(("drained", time.monotonic()))
    if switched or LOCK.acquire(timeout=DRAIN_MOST):
        steps.append(("lock", time.monotonic()))
        error_reports_stopping()        # a stop that the hub planned: its next start sends no early report for it
    steps.append(("records", time.monotonic()))
    if SERVING["exit"]:
        server.socket.close()           # a stop that came during the wait for LOCK
    cloud_stop(unlink=bool(SERVING["exit"]))    # drain cloud Unix socket thread & release FD cleanly before exec/exit
    steps.append(("cloud", time.monotonic()))
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    if SERVING["exec"] and not SERVING["exit"] and not RESTORE_LOCK.locked():   # never an exec beside a restore
        print(switch_steps_said(SERVING["held_at"], steps), flush=True)
        try:
            exec_again(server)
        except OSError as e:
            print(f"WARNING: the hub could not run its new code in its own process ({type(e).__name__}: {e}), so it "
                  f"ends, and its service starts it again.", flush=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os.kill(os.getpid(), signal.SIGTERM)
    os._exit(128 + signal.SIGTERM)      # not reached where the signal ends the process, as it does


TEAM_DEFAULT = os.path.join(CODE_DIR, "team.json")      # main()'s --team
DB_DEFAULT = os.path.join("~", ".fleet", "pilot.db")                                       # main()'s --db


def memory_given_back():
    """The memory that this process holds and no longer uses goes back to the system (glibc's malloc_trim). True
    when the system's C library did it. One call, at the end of the start.

    What it gives back is the compiler's working memory, which stays with the process as free space of its heap.
    Measured on Linux with Python 3.12 on 15 November 2026, 8 seconds after a hub's start:
    - `python3 -m hub`, the first start in a folder: 172 MB without this call, 54 MB with it. selftest.py starts its
      hubs so, beside the fleet's own hub, and on a server with 1 GB those 118 MB were room that its run lacked.
    - `python3 -m hub`, a later start: 40 MB. Python read what the first start had compiled, so nothing was to give.
    - `python3 hub.py`, as a hub's service started it until its unit became `python3 -m hub`
      (lifecycle.hub_start): 189 MB without, 178 MB with. Python keeps the syntax tree of a file that it runs by
      its path until that file ends, so that memory is in use and stays.
    Another C library has no such call, and the hub runs as before."""
    try:
        import ctypes
        return bool(ctypes.CDLL("libc.so.6").malloc_trim(0))
    except (OSError, AttributeError, ImportError, MemoryError):     # MemoryError: ctypes where no page may be both
        return False                                                # written and run


def installed_hub():
    """True when this process is a hub as hub.sh installs one: its service runs <checkout>'s hub with no argument,
    so main() read the team.json of the code's own folder and keeps its records at the default place. Only such a hub
    takes a release by itself when it holds no entitlement (release_sweep): an update merges into that checkout and
    restarts the hub onto it. A test's or a scratch hub is not so: selftest.py, each test that starts a hub, a hub
    that somebody starts by hand with records of its own and the app's fixtures give it a --team or a --db of their
    own, and a test that imports the hub sets its own or none (kit_dir then gives the code's folder; this does not)."""
    team, db = CFG.get("team_path"), CFG.get("db_path")
    if not (team and db):
        return False
    return os.path.realpath(os.path.dirname(os.path.abspath(team))) == \
        os.path.realpath(os.path.dirname(TEAM_DEFAULT)) and \
        os.path.realpath(os.path.expanduser(db)) == os.path.realpath(os.path.expanduser(DB_DEFAULT))


UNIT_WAIT = 60                          # seconds for one call of systemctl at the hub's start
START_CHECK = "--start-check"           # main(): say which file runs, and stop (the proof of a start line)
START_CHECK_WAIT = 120                  # seconds for that proof, which compiles this file (as releases.SCHEMA_WAIT)
UNIT_STATE = "hub-unit-state"           # beside the records: what this hub did since a start found its unit current
UNIT_CHECK = "fleet-hub_unit_check.service"     # the new text under a name that nothing starts and no agent has
GIT_UNIT_STATE = "git-unit-state"   # beside the records: fleet-git's new text is written, and its restart waits


def process_started():
    """When this process began, as a time of the system's clock, or None where nothing says it (a system that is not
    Linux). The system counts it in ticks since its start (the 22nd field of /proc/self/stat)."""
    try:
        with open("/proc/self/stat", "rb") as f:
            ticks = int(f.read().rsplit(b")", 1)[1].split()[19])
        return time.time() - (time.clock_gettime(time.CLOCK_BOOTTIME) - ticks / os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def compiled_checked(since, folder=None):
    """The compiled files of the code's folder that this process wrote (since the time `since`) and that this Python
    cannot read back are removed, so that the next start compiles them again. Returns their names. With no time
    (process_started on a system that is not Linux) it reads nothing. It raises nothing.

    Python keeps what it compiled of a module in __pycache__ and reads it at the next start. A file there whose first
    bytes are whole and whose rest is cut makes that import fail at every start, for ever: Python does not compile
    again over it. A hub that runs as a module (lifecycle.hub_start) reads such a file of hub.py itself, and then it
    never starts. A file can be cut when the disk was full at the moment Python wrote it (Python sees a write that
    was shorter than it asked for only since 3.12.8, 3.13.1 and 3.14: not the Python of Ubuntu 22.04 and 24.04 or of
    Debian 12). A hub that ran by its path did not read a compiled file of hub.py at its start, and it came back by
    itself when the disk had room again. So a start reads back what it wrote, as the first step of main(): before
    anything that a full disk can stop, because the start after a stopped one would read the cut file. The proof of
    a start line (START_CHECK) and the schema check of a release are starts of this file too, and read back what
    they wrote. A file that this process did not write is not read here: the start took its module from that file
    already, where it took the module at all. What stays open is a file that another program cut after this start
    read it (an installer's step that takes hub as a module), a process that the system ends between its write and
    this step, a server that loses its power before the file is on its disk, and a module that the hub takes
    later, inside a function: as for each other module of the hub before this. A check that runs before Python
    takes the module (a line ExecStartPre of the unit) would close those too.

    Only the files of this start, because the read of every file costs memory that stays: measured on 16 November
    2026 for the 19 files of a hub's folder (5.8 MB), 0.06 seconds and 5 MB more for as long as the hub runs. The
    one start that pays this is the start after the hub's move of its unit (unit_follows_code): the proof of the
    start line wrote the file of hub.py less than two seconds before it."""
    import marshal
    removed = []
    if since is None:
        return removed
    if folder is None:      # the code folder's own modules, and the parts of the hub package (R16): as code/name
        return [os.path.join(place, name) for place in ("__pycache__", os.path.join("hub", "__pycache__"))
                for name in compiled_checked(since, os.path.join(CODE_DIR, place))]
    ending = "." + (sys.implementation.cache_tag or "") + ".pyc"
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return removed
    for name in names:
        if not name.endswith(ending):
            continue
        file = os.path.join(folder, name)
        try:
            if os.stat(file).st_mtime < since - 2:      # two seconds: a clock that the system set meanwhile, and a
                continue                                # file system that keeps whole seconds
            with open(file, "rb") as f:
                data = f.read()
            if len(data) >= 16:             # a shorter file has no whole first bytes: Python compiles again over it
                marshal.loads(data[16:])
        except (OSError, MemoryError):      # not read: nothing says that the file is cut
            continue
        except Exception:                   # EOFError or ValueError for a cut file; what else marshal may say of one
            with contextlib.suppress(OSError):
                os.remove(file)
                removed.append(name)
    return removed


def command_line():
    """The words that started this process, as Python keeps them (3.10 and later), or None."""
    words = getattr(sys, "orig_argv", None)
    return list(words) if words else None


def unit_follows_code(run=subprocess.run):
    """At the start of a hub that its own service started with no argument, on Linux: the unit of that service has
    the text that this code writes (lifecycle.hub_unit, which `fleet.py service hub` writes at an install), and
    systemd started the hub as that text says.

    A release moves the code and nothing else: no installer runs again, so a change of the unit's text reached only
    the hubs that were installed after it. So the hub does it at its start, before it takes its records. When the
    file has the text of an earlier release (lifecycle.unit_of_a_release), the hub proves the new start line on this
    machine, asks systemd if it takes the new text, writes that text, tells systemd to read it (daemon-reload) and
    restarts its own service: systemd
    ends this process and starts the hub as the new unit says. That start finds the text and its own start line in
    order: it asks systemd one time if it is the unit's own process, and ends the record. This is how a hub that
    an earlier release started by its path (`python3 <folder>/hub.py`) runs as a module (`python3 -m hub`,
    lifecycle.hub_start) after its first start on the release that brought this, with one more restart of some
    seconds. Proved on servers with 1 GB on 16 November 2026 (Ubuntu 24.04 and Debian 12): the hub held 185 MB
    before and 46 MB after, and it answered again 5 seconds after the release's restart. A unit that the hub does
    not move (one with a drop-in, a link, a text of the owner's, or one whose proof failed) keeps its start by the
    path, which the small hub.py beside the hub package runs as the package (R16).

    **The proof comes before the file changes.** A unit whose start line does not run is a hub that is gone, with
    nobody at a console. So the hub runs the new line, in the unit's folder, with START_CHECK: the line must end well
    and name this very file. Only then is the unit written. The proof compiles the hub and keeps the result
    (__pycache__), which the start after it reads; it reads that file back first (compiled_checked in main()). It is
    the system's first choice when memory runs out (oom_score_adj), and it runs in a unit of its own (`systemd-run
    --scope`), not as a process of the hub's service: with the unit of before, the end of one process of that service
    for lack of memory stops the hub (lifecycle.service_unit), and the proof must not be what does that. Measured on
    16 November 2026 with a real such end inside the scope: the hub's unit got no event and kept its process. The
    scope form needs only the socket of the user's systemd, which `systemctl --user` needs too. The form that waits
    for a service (`--wait --pipe`) connects to the user's D-Bus: with no address of that bus in its environment it
    said "Failed to connect to bus" (measured the same day), and a server without dbus-user-session has no such
    bus. A machine whose Python cannot run the module form at all does not come this far: selftest.py starts its
    hubs with the same words (`python3 -m hub`), and a hub takes a release only after that self-test passed on its
    own machine.

    **And systemd says that it takes the text, before the file changes.** A unit whose text systemd refuses never
    starts again (LoadState bad-setting: a restart of it fails and leaves the process, and after the next stop
    nothing starts). So the hub writes the new text under another name, which nothing starts (UNIT_CHECK), asks
    systemd for the LoadState of that name, and removes the file: only "loaded" lets the unit's own file change.
    After the write and the read, it asks the same of the unit's own name, and restarts only into "loaded".
    Measured on 16 November 2026 on systemd 252 and 255: "loaded" for this text, "bad-setting" for a folder that is
    not absolute, and "loaded" for a value of OOMPolicy that systemd does not know (it leaves the line out).

    It changes nothing, and says nothing:
    - for a process that is not the main process of the hub's unit: a test's hub, a hub that somebody starts by
      hand, the schema check of a release;
    - for a hub whose unit gives it an argument: somebody wrote that unit for other records or another port;
    - where the user has no such unit or the file is no text, and on a system that is not Linux.
    Where systemd does not say which process is the unit's own, it changes nothing and says that.
    It changes nothing, and says so in the hub's log at each start, for a unit that is somebody's own:
    - a text that no release wrote (a line of the operator's own in the file);
    - a unit with a drop-in file, a unit that is a link, or one that systemd reads from another place. A drop-in can
      change the folder or the start line, so the proof would not be a proof of what systemd then starts. A drop-in
      that a package of the system brought for every service (a folder service.d under /usr/lib or /lib, which some
      systems have) is not the operator's for the hub, and does not count. Before it writes, the hub asks for the
      drop-ins a second time, after systemd read its files again for the question about the text: a file that
      somebody wrote is in the answer only then. (A hub that only asks for the read of a unit that has the text
      already does not ask a second time: it writes nothing.)
    Such a hub keeps its unit until somebody writes it again: python3 fleet.py service hub.

    **A unit that has the text and a hub that did not start by it** is a systemd that did not read the file (a stop
    between the write and the daemon-reload, or a daemon-reload that failed): the hub asks for the read and the
    restart, with no write.

    **No start can restart the hub without an end.** UNIT_STATE, beside the records, holds what this hub did since a
    start found the unit in order. After one restart for a text, no later start restarts for that text again: when
    the hub still did not start by it, something is not as this code reads it, and the hub runs as it started and
    says so. And a start that ended in the middle of its proof (the system ended the hub) is not followed by a
    second proof at once: the next start runs as it started, and the one after it tries again.

    Returns None when there was nothing to do, and else one line that says which step did not work: the hub then
    runs as it started. When systemd takes the restart, this does not return."""
    try:
        if not sys.platform.startswith("linux") or len(sys.argv) != 1:
            return None
        home = os.path.expanduser("~")
        path = os.path.join(home, ".config", "systemd", "user", lifecycle.HUB_UNIT)
        kept = os.path.join(os.path.dirname(os.path.expanduser(DB_DEFAULT)), UNIT_STATE)
        try:
            with open(path, encoding="utf-8") as f:
                before = f.read()
        except (OSError, ValueError):
            return None
        kit = os.path.realpath(CODE_DIR)
        wanted, start = lifecycle.hub_unit(kit, sys.executable, home), lifecycle.hub_start(sys.executable)
        words = command_line()
        by_unit = words is None or words[1:] == start[1:]       # what cannot be read says nothing against it
        in_order = before == wanted and by_unit
        check = os.path.join(os.path.dirname(path), UNIT_CHECK)
        if in_order and not os.path.exists(kept) and not os.path.exists(check):
            return None                 # every start but the first after a change of the unit: nothing is asked

        def ran(argv, wait, **more):
            try:
                done = run(argv, capture_output=True, text=True, errors="replace", timeout=wait,
                           stdin=subprocess.DEVNULL, env=user_systemd_env(), **more)
                return done.returncode, (done.stdout or "").strip(), (done.stderr or "").strip()
            except (OSError, subprocess.SubprocessError) as e:
                return 1, "", str(e)

        def systemctl(*asked):
            return ran(["systemctl", "--user", *asked], UNIT_WAIT)

        code, out, err = systemctl("show", "-p", "MainPID", "-p", "FragmentPath", "-p", "DropInPaths",
                                   lifecycle.HUB_UNIT)
        shown = dict(line.partition("=")[::2] for line in out.split("\n"))
        if code != 0 and not in_order:
            return (f"systemd did not say if this process is the hub's service ({releases._line(err or out) or code}), "
                    f"so the hub did not change its unit {path}. The next start asks again.")
        if code != 0 or shown.get("MainPID") != str(os.getpid()):
            return None
        with contextlib.suppress(OSError):      # left by a start that was ended in its question to systemd
            os.remove(check)
        if in_order:
            with contextlib.suppress(OSError):
                os.remove(kept)
            return None
        mark = hashlib.sha256(wanted.encode()).hexdigest()
        try:
            with open(kept, encoding="utf-8") as f:
                did = json.load(f)
            proving, restarted = did.get("proving"), did.get("restarted")
        except (OSError, ValueError, AttributeError):
            proving, restarted = None, None

        def keep(proving=None, restarted=None):         # False when the file could not be written
            try:
                with open(kept + ".new", "w", encoding="utf-8") as f:
                    json.dump({"proving": proving, "restarted": restarted}, f)
                os.replace(kept + ".new", kept)
                return True
            except OSError:
                return False

        def forget():                   # the record ends: a removal works on a full disk too
            with contextlib.suppress(OSError):
                os.remove(kept)

        own = unit_drop_ins

        def put(text):
            unit_put(path, text)

        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
        except (ImportError, KeyError):
            user = os.environ.get("USER") or "fleet"
        as_user = f"runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/{os.getuid()}"   # measured: it needs that folder
        again = (f"To write the unit again and restart the hub, run as root: {as_user} {shlex.quote(sys.executable)} "
                 f"{shlex.quote(os.path.join(kit, 'fleet.py'))} service hub && {as_user} systemctl --user restart "
                 f"fleet-hub")       # one line to copy, with no mark of a sentence beside a word of it
        wrote = before != wanted
        if wrote and not lifecycle.unit_of_a_release(before, kit, sys.executable, home):
            return (f"The unit {path} does not have the text that an earlier release of Founderizer wrote. The hub "
                    f"did not change it. Keep a setting of your own in a drop-in file. {again}")
        fragment = shown.get("FragmentPath") or ""

        def with_drop_in(found):
            return (f"The unit {path} has a drop-in file ({' '.join(found)}). The hub cannot test its new start "
                    f"line with that file, so it did not change the unit. {again}")

        if own(shown.get("DropInPaths")):
            return with_drop_in(own(shown.get("DropInPaths")))
        if os.path.islink(path) or os.path.realpath(fragment or os.sep) != os.path.realpath(path):
            return (f"The unit {path} is a link, or systemd reads the hub's unit from another file "
                    f"({fragment or 'none'}). The hub did not change it.")
        if restarted == mark:           # before each step that does something: one restart for one text
            return (f"The hub restarted its service one time for the unit {path}. This start still does not use that "
                    f"unit. The hub does not restart again by itself. {again}")
        if wrote:
            if proving == mark:
                forget()
                return (f"The start before this one ended before its test of the new start line of {path} ended. "
                        f"This start changes nothing. The next start tests the line again.")
            if not keep(proving=mark):
                return f"The hub could not write {kept}. It did not change the unit {path}."
            try:
                code, out, err = ran(["systemd-run", "--user", "--scope", "--quiet", "--collect", "/bin/sh", "-c",
                                      'echo 1000 > /proc/self/oom_score_adj; exec "$@"', "sh", *start, START_CHECK],
                                     START_CHECK_WAIT, cwd=kit)
            finally:
                forget()            # this process is here, so the proof ended
            if code != 0 or out.split("\n")[-1] != os.path.realpath(__file__):
                return (f"The test of the new start line of the hub's unit ({' '.join(start)} in {kit}) failed "
                        f"(status {code}: {releases._ended(code, out, err)}). The hub did not change the "
                        f"unit {path}. The next start tests the line again.")
            try:                    # does systemd take the new text: asked under a name that nothing starts
                with open(check, "w", encoding="utf-8") as f:
                    f.write(wanted)
                code, out, err = systemctl("daemon-reload")
                if code != 0:
                    return (f"systemd did not read its units again ({releases._line(err or out) or code}), so the hub "
                            f"did not ask it about the new text of its unit. The hub did not change the unit {path}. "
                            f"The next start asks again.")
                code, out, err = systemctl("show", "-p", "LoadState", "--value", UNIT_CHECK)
            except OSError as e:
                return (f"The hub could not write {check} ({e}), so it did not ask systemd about the new text of its "
                        f"unit. The hub did not change the unit {path}. The next start tries again.")
            finally:
                with contextlib.suppress(OSError):
                    os.remove(check)
            if code != 0 or out != "loaded":
                return (f"systemd did not take the new text of the hub's unit, which the hub gave it as {UNIT_CHECK} "
                        f"({releases._line(out or err) or code}). The hub did not change the unit {path}. The next "
                        f"start asks systemd again.")
            # For that question systemd read its files again. A drop-in file that somebody wrote and that systemd did
            # not hold before is in its answer only now.
            code, out, err = systemctl("show", "-p", "DropInPaths", "--value", lifecycle.HUB_UNIT)
            if code != 0:
                return (f"systemd did not say which drop-in files the hub's unit has "
                        f"({releases._line(err or out) or code}). The hub did not change the unit {path}. The next "
                        f"start asks again.")
            if own(out):
                return with_drop_in(own(out))
            try:
                put(wanted)
            except OSError as e:
                return (f"The hub could not write the unit {path} ({e}). The unit keeps its text. The next start "
                        f"tries again.")
        code, out, err = systemctl("daemon-reload")
        if code != 0:               # the file keeps this code's text: the next start asks for the read again
            return (f"systemd did not read the unit {path} again ({releases._line(err or out) or code}). The hub "
                    f"did not restart. The next start asks systemd again.")
        code, out, err = systemctl("show", "-p", "LoadState", "--value", lifecycle.HUB_UNIT)
        if code != 0 or out != "loaded":    # no restart into a unit that systemd does not hold as loaded
            return (f"systemd does not hold the unit {path} as loaded after it read the file again "
                    f"({releases._line(out or err) or code}). The hub did not restart. A unit that systemd refuses "
                    f"does not start again after its next stop: look at systemctl --user status fleet-hub")
        if not keep(restarted=mark):        # first: no restart without its record
            return (f"The unit {path} has its new text and systemd read it, but the hub could not write {kept}. The "
                    f"hub does not restart by itself. Its next start uses the new unit.")
        print(f"The unit {path} has the text of this code{' now' if wrote else ', and systemd read it again'}. The "
              f"hub's service restarts with it.", flush=True)
        code, out, err = systemctl("restart", lifecycle.HUB_UNIT)       # systemd ends this process here
        return (f"The hub's service did not restart with its unit ({releases._line(err or out) or code}). The next "
                f"start of the hub uses the unit.")
    except Exception:           # a hub that cannot start cannot be reached: this step never stops a start
        print_fault()
        return "The check of the hub's own unit ended with an error (the journal has it). The hub did not restart."



def unit_drop_ins(paths):
    """The drop-in files of systemd's answer DropInPaths that count: each but a package's own for every service (a
    folder service.d under /usr/lib or /lib, which some systems have)."""
    return [one for one in (paths or "").split()
            if not (one.startswith(("/usr/lib/", "/lib/")) and os.path.basename(os.path.dirname(one)) == "service.d")]


def unit_put(path, text):
    """The unit file `path` gets the whole `text`, or stays as it was: never a part of a text. It raises the OSError."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        with open(path + ".new", "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())    # on the disk before it takes the unit's name: a stop of the server
        os.chmod(path + ".new", mode)                           # now leaves a whole unit, not an empty one
        os.replace(path + ".new", path)
    except OSError:
        with contextlib.suppress(OSError):
            os.remove(path + ".new")
        raise


def git_unit_follows_code(run=subprocess.run):
    """At the start of a hub that its own service started with no argument, on Linux: fleet-git's unit (the hub's git
    service, git daemon) has the text that this code writes (lifecycle.git_unit, which `fleet.py service git` writes
    at an install), and git daemon runs as that text says.

    A release moves the code and nothing else, and only `fleet.py service git` wrote this unit: so the unit of every
    hub that an earlier release installed set no gitconfig, and git daemon's upload-pack read the hub user's own,
    whose uploadpack.packObjectsHook a session of that user can set (Door's readers of round 19). So the hub does it
    at its start, as for its own unit (unit_follows_code), and before it takes its records: when the file has the
    exact text of an earlier release (lifecycle.git_unit_of_a_release), the hub writes the new text, tells systemd to
    read it (daemon-reload), and ends every process of fleet-git, the git daemon that listens and each upload-pack of
    a connection of before, as step (c) does (`systemctl --user kill --kill-whom=all`): systemd starts git daemon
    again by the unit's Restart=always, as the new text says, and a connection of before reads no refs of the old
    process any more. The hub's own service does not restart. A fleet-git that does not run is not started: its next
    start takes the new text. Nothing here touches a repository's settings, so a `daemon.uploadpack false` of step
    (c) stays.

    It changes nothing, and says nothing:
    - for a process that is not the main process of the hub's unit (a test's hub, a hub that somebody starts by
      hand), and on a system that is not Linux;
    - where the user has no such unit (a hub whose server runs no git service), or its text is this code's;
    - for step (c)'s code-only unit (its git daemon serves with lifecycle.CODE_ONLY_WORD), which route 2 writes with
      an environment of its own and keeps itself.
    It changes nothing, and says so in the hub's log at each start, for a unit that is somebody's own: a text that no
    release wrote, a unit with a drop-in file (before the write the hub asks for the drop-ins again, after systemd read
    its files again), a unit that is a link or that systemd reads from another place. Such a unit keeps its text until
    somebody writes it again: python3 fleet.py service git.

    GIT_UNIT_STATE, beside the records, says that the new text is written and that fleet-git's end waits: a start
    that a stop cut after the write asks for the read and the end again, with no write. Returns None when there was
    nothing to do or when it was done (a line of the log says so), and else one line that says which step did not
    work: the hub runs on, and the next start tries again."""
    try:
        if not sys.platform.startswith("linux") or len(sys.argv) != 1:
            return None
        home = os.path.expanduser("~")
        path = os.path.join(home, ".config", "systemd", "user", lifecycle.GIT_UNIT)
        kept = os.path.join(os.path.dirname(os.path.expanduser(DB_DEFAULT)), GIT_UNIT_STATE)
        try:
            with open(path, encoding="utf-8") as f:
                before = f.read()
        except (OSError, ValueError):
            return None
        parts = lifecycle.unit_parts(before)
        if parts and lifecycle.CODE_ONLY_WORD in parts[0]:
            return None             # step (c)'s code-only unit is route 2's: its own environment, its own steps
        wanted = lifecycle.git_unit(parts[0], parts[1], lifecycle.service_path(home)) if parts else None
        wrote = before != wanted
        if not wrote and not os.path.exists(kept):
            return None             # every start but the first after a change of the unit: nothing is asked

        def systemctl(*asked):
            try:
                done = run(["systemctl", "--user", *asked], capture_output=True, text=True, errors="replace",
                           timeout=UNIT_WAIT, stdin=subprocess.DEVNULL, env=user_systemd_env())
                return done.returncode, (done.stdout or "").strip(), (done.stderr or "").strip()
            except (OSError, subprocess.SubprocessError) as e:
                return 1, "", str(e)

        def said(code, out, err):
            return releases._line(err or out) or code

        code, out, err = systemctl("show", "-p", "MainPID", "--value", lifecycle.HUB_UNIT)
        if code != 0:
            return (f"systemd did not say if this process is the hub's service ({said(code, out, err)}), so the hub "
                    f"did not change fleet-git's unit {path}. The next start asks again.")
        if out != str(os.getpid()):
            return None
        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
        except (ImportError, KeyError):
            user = os.environ.get("USER") or "fleet"
        as_user = f"runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/{os.getuid()}"
        kit = os.path.realpath(CODE_DIR)
        again = (f"To write it again, run as root: {as_user} {shlex.quote(sys.executable)} "
                 f"{shlex.quote(os.path.join(kit, 'fleet.py'))} service git && {as_user} systemctl --user restart "
                 f"fleet-git")
        if wrote and not lifecycle.git_unit_of_a_release(before, kit, home):
            return (f"The unit {path} does not have the text that an earlier release of Founderizer wrote. The hub "
                    f"did not change it, so git daemon reads the gitconfig of the hub's user. {again}")
        code, out, err = systemctl("show", "-p", "FragmentPath", "-p", "DropInPaths", lifecycle.GIT_UNIT)
        if code != 0:
            return (f"systemd did not say which files fleet-git's unit has ({said(code, out, err)}). The hub did not "
                    f"change the unit {path}. The next start asks again.")
        shown = dict(line.partition("=")[::2] for line in out.split("\n"))

        def with_drop_in(found):
            return f"The unit {path} has a drop-in file ({' '.join(found)}). The hub did not change it. {again}"

        if unit_drop_ins(shown.get("DropInPaths")):
            return with_drop_in(unit_drop_ins(shown.get("DropInPaths")))
        fragment = shown.get("FragmentPath") or ""
        if os.path.islink(path) or os.path.realpath(fragment or os.sep) != os.path.realpath(path):
            return (f"The unit {path} is a link, or systemd reads fleet-git's unit from another file "
                    f"({fragment or 'none'}). The hub did not change it.")
        if wrote:
            try:
                with open(kept + ".new", "w", encoding="utf-8") as f:
                    f.write(hashlib.sha256(wanted.encode()).hexdigest())
                os.replace(kept + ".new", kept)
            except OSError as e:
                return f"The hub could not write {kept} ({e}). It did not change fleet-git's unit {path}."
            # systemd read its files again, so a drop-in file that somebody wrote since its last read is in its
            # answer only now (as for the hub's own unit)
            code, out, err = systemctl("daemon-reload")
            if code == 0:
                code, out, err = systemctl("show", "-p", "DropInPaths", "--value", lifecycle.GIT_UNIT)
            if code != 0 or unit_drop_ins(out):
                with contextlib.suppress(OSError):
                    os.remove(kept)
                return with_drop_in(unit_drop_ins(out)) if code == 0 else (
                    f"systemd did not read its units again ({said(code, out, err)}). The hub did not change "
                    f"fleet-git's unit {path}. The next start asks again.")
            try:
                unit_put(path, wanted)
            except OSError as e:
                with contextlib.suppress(OSError):
                    os.remove(kept)
                return f"The hub could not write the unit {path} ({e}). The unit keeps its text."
        code, out, err = systemctl("daemon-reload")
        if code == 0:
            code, out, err = systemctl("show", "-p", "LoadState", "-p", "ActiveState", lifecycle.GIT_UNIT)
        if code != 0:
            return (f"systemd did not read fleet-git's unit {path} again ({said(code, out, err)}). git daemon runs as "
                    f"it started. The next start asks systemd again.")
        shown = dict(line.partition("=")[::2] for line in out.split("\n"))
        if shown.get("LoadState") != "loaded":     # a unit that systemd refuses never starts again
            if wrote:
                with contextlib.suppress(OSError):
                    unit_put(path, before)
                    systemctl("daemon-reload")
            with contextlib.suppress(OSError):
                os.remove(kept)
            return (f"systemd did not take the new text of fleet-git's unit ({shown.get('LoadState') or 'no word'}). "
                    f"The unit {path} keeps the text it had. {again}")
        if shown.get("ActiveState") in ("active", "activating", "reloading", "deactivating"):
            code, out, err = systemctl("kill", "--kill-whom=all", "--signal=SIGTERM", lifecycle.GIT_UNIT)
            # step (c)'s fallback where systemd did not end them: each process of fleet-git's cgroup, read by its pidfd
            # or /proc (config_git_sessions_ended; that function's records are not open yet at this step)
            if code != 0 and not config_git_cgroup_ended():
                return (f"fleet-git's unit {path} has the text of this code, but systemd did not end git daemon and "
                        f"its connections ({said(code, out, err)}). They run with the gitconfig of the hub's user. The "
                        f"next start tries again.")
            words = "git daemon starts again with it, and its connections of before ended"
        else:
            words = "git daemon does not run now, and its next start uses it"
        with contextlib.suppress(OSError):
            os.remove(kept)
        print(f"The unit {path} has the text of this code{' now' if wrote else ', and systemd read it again'}: "
              f"{words}.", flush=True)
        return None
    except Exception:           # a hub that cannot start cannot be reached: this step never stops a start
        print_fault()
        return "The check of fleet-git's unit ended with an error (the journal has it). fleet-git runs as it started."


def release_sweep(t0):
    """The automatic poll, unless the owner turned it off. A fleet asks with its entitlement and without one: the
    channel answers every fleet (the website's docs/CONTRACTS.md, "A call with no token"), and a fleet that holds an
    entitlement still sends it as the bearer, as before.

    **A fleet with no entitlement asks only when it can take a release by itself**: its hub runs as hub.sh installs
    it (installed_hub), and its checkout is on the configuration ref, which an update merges into. Until the release
    that brought this (the owner, 10 November 2026: Founderizer is free, with no account), a fleet with no
    entitlement did not ask at all, and that also kept each test's and scratch hub with no entitlement off the
    network: without this condition its first tick would ask founderizer.com. A fleet that holds an entitlement asks
    as before, whatever its checkout and its records (a fixture that holds one asks too).

    **The gate is the sweep's own key, and that is the whole point of `releases_swept`.** This sweep is the only
    thing that ever applies a release by itself, and it reaches `start_release_work` only past the gate. While the
    gate read the key that *every* poll writes (`releases_checked`, which is what `release_view` shows the owner as
    `last_check.at`), the owner's own Check now postponed the automatic update by up to RELEASE_POLL, and anything
    that checked more often than that stopped it for ever -- pressing Check now while waiting for a release is the
    one thing an owner does most. On this fleet 2026.11.27 is still `verified` and unapplied with later releases
    gone past it, and 2026.11.32 had to be forced through by hand. So the two readings are two keys:
    `releases_checked` is when the channel was last asked, by anybody, and `releases_swept` is when this sweep last
    asked, which is all the gate is about.

    Plan P0: the sweep polls also while turns run. A release that no run has tried yet then waits (release_wait),
    and every tick looks for the first moment no turn runs, past the gate, to take it.

    **A release that a check found to take is taken at the next tick** (16 November 2026, owner API 1.194). A check
    with `"take": true` that finds a release that no run has tried, while automatic updates are on, writes
    `releases_found` (release_work). The sweep then polls and takes it at its first tick after that check's thread
    has ended, with the waits of this poll, and not at the next poll, up to RELEASE_POLL later. The publisher's
    release job asks each early hub for that check after each release that it sends to the early track: on that day
    a release waited 6 minutes on average and 13 at most for this poll. The owner's own Check sends no `take`, and
    changes nothing here. The sweep's own poll writes no `releases_found`, and the sweep writes `releases_swept` past
    it, so a found release makes one poll and never a loop. While a check or an update runs, the sweep waits for its
    end: a poll beside it would be refused, and would close the gate for RELEASE_POLL with nothing taken.

    **A release whose last run could not reach the network is probed for, not run** (the reliability plan of 21
    November 2026, W11): at each poll, `git ls-remote` of the published repository runs in a thread of its own that
    holds nothing (release_probe), and a probe that passes writes `releases_found` too, so the next tick polls and
    takes the release as a new one (release_again). A probe that fails tries the second route in the same thread
    (W12, release_bundle_work): the release's commit from the release channel's file, which writes `releases_found`
    in the same way when it gives that commit.

    **A release that a run sent, and whose end nobody saw, is looked for first** (release_look_sweep), whatever the
    owner's setting: that look asks this fleet's own repository and no channel."""
    if release_look_sweep(t0):
        return
    token = entitlement_token()
    if not releases_automatic() or not (token or installed_hub()):
        if release_waiting():
            kv_set("release_waits", None)       # plan P0: nothing waits while the owner turned it off, or on a hub
        return                                  # that takes no release by itself (a test's or a scratch hub)
    if release_waiting() and not release_running() and (fleet_idle()[0] or release_switches()) and \
            not copies_going():
        try:
            start_release_work(True, automatic=True)        # plan P0: the first moment no turn runs takes it
        except Refusal:
            pass
        return
    if release_running():
        return                  # the poll comes at the first tick after the check or the update that runs now
    swept, found = float(kv_get("releases_swept") or 0), float(kv_get("releases_found") or 0)
    if t0 - swept < RELEASE_POLL and found <= swept:
        return
    kv_set("releases_swept", max(t0, found))        # a channel that hangs is not polled again at every tick
    if not token and config_branch() != CONFIG_BRANCH:
        return          # no release can be merged into this checkout; the next look is one RELEASE_POLL later
    try:
        start_release_work(True, automatic=True)
    except Refusal:
        pass            # a run is going, or the fleet is working: the next sweep asks again


# ---- Founderizer for Teams: the hub gets its package (teams-design-2-code-home.md, 3.5 and 3.11)
#
# A hub with a live licence runs the Teams parts of one package: the one that the lock of its code names (TEAMS_LOCK),
# in teams_dir()/<sha256>/, which the seam loads at the hub's start (teams_schema). This block gets that package and
# keeps the folder in order:
#
# - teams_sweep, a step of tick(), for the package of the code that runs. Under LOCK it only decides; a thread of its
#   own makes the call of the network, the check and the writes.
# - teams_package_for, a step of release_work before the records are copied, for the package of the release that the
#   run takes: the release's schema check loads it in the clone (TEAMS_DIR_VAR), and the restart onto the release finds
#   it. A run whose package is not there waits for it, TEAMS_WAIT_MOST runs in a row at most, and then takes Core.
# - restart_hub_soon restarts a hub with Teams on for a release that changes only the lock (teams_lock_moved), and
#   release_view has the key teams_code while teams_on().
#
# A fleet with no licence makes no new call, has no folder of packages, gets no new key and restarts as before
# (3.11): each of these asks teams_up() first. The token goes only into the Authorization header of teamspack.fetch,
# never into an address, a file, a log or the arguments of a process. A 401, a 402, a 503 or no answer changes nothing
# of the licence (only the signed word does: take_ended_word) and removes nothing.
#
# Two known limits (the second read of P3, 22 November 2026):
# - Records that cannot answer teams_on() (sqlite3.Error) are taken as Teams off by teams_up(): teams_package_for then
#   lets the release go on without its package, and the parts are off after its restart until the sweep gets the
#   package again. The sweep and teams_remove read such records as no answer, and remove nothing (rule 5).
# - A package for the lock of the code that runs, which an update placed in teams_dir() and whose release check hung,
#   stays there unchecked until the sweep's next look at it, one RELEASE_POLL at most; a start of the hub in that
#   time loads it with no limit.
#
# A part reads no file of its package by a path (its __file__ or the folder's name): the load checked those bytes one
# time and runs the texts that it checked (TeamsFiles), and this block removes the folder at a cancel and after a
# release whose lock names another package. Data that a part needs stands in a Teams .py file, and its own files in
# teams_data_dir(), which nothing here touches.

TEAMS_LOCK_FILE = "teams.lock"      # publish.TEAMS_LOCK: the file of each published tree that holds the lock
TEAMS_WAIT_MOST = 96                # runs of an update in a row that wait for their package (a day of polls); then Core
TEAMS_CHECK_WAIT = releases.SCHEMA_WAIT     # seconds for the check of a package before the hub restarts onto it
TEAMS_TIMEOUTS_MOST = 3             # checks of a package in a row that end at TEAMS_CHECK_WAIT; then it is refused
# The sweep's one thread; the last try of this code's package that failed for a cause that can pass (a GET, a write, a
# copy of the records), with the SHA-256 of the token that it was made with; and the package that passed its check in
# this process, for which the hub restarts at the first moment no turn runs.
_teams = {"thread": None, "later": None, "ready": None}
_teams_disk = threading.Lock()      # each change of teams_dir()'s folder, and each read whose answer it depends on


def teams_loaded():
    """The SHA-256 of the package whose files this process loaded at its start (teams_load), or None: no load (Teams was
    off, or the hub has no teams_dir()), a load that found no whole package, or a rig's own folder (--teams-source). A
    load whose parts failed loaded the package all the same, and the health warning says why."""
    finder = TEAMS_LOAD.get("finder")
    name = os.path.basename(getattr(finder, "folder", None) or "")
    return name if finder is not None and re.fullmatch(r"[0-9a-f]{64}", name) else None


def teams_up():
    """teams_on() for this block, and False when the records cannot answer it: a column of the entitlement that
    migrate() could not add raises sqlite3.OperationalError there (teams_schema catches the same). Without this, such
    records would end each release run in an error, also on a fleet with no licence, and the release that would
    repair them could not land."""
    try:
        return teams_on()
    except sqlite3.Error:
        return False


def teams_waited():
    """The runs of an update in a row that waited for their package (teams_package_for), 0 when none."""
    try:
        return max(0, int(kv_get("teams_waited") or 0))
    except ValueError:
        return 0


def teams_once(sha256, refused=False):
    """True when this hub restarted for the package `sha256`, or its check refused it (teams_sweep_work), in this
    generation of the records: the sweep does nothing more for it. With `refused`, only for a package whose check
    refused it: an update then takes it as not there, and fetches it not again (teams_package_for). A restore is
    another generation (kv db_id), so the record of the copy's hub does not keep a restored hub from its package."""
    try:
        once = json.loads(kv_get("teams_once") or "null")
    except ValueError:
        return False
    return isinstance(once, dict) and once.get("sha256") == sha256 and once.get("db") == kv_get("db_id") and \
        (not refused or once.get("refused") is True)


def teams_once_set(sha256, refused=False):
    """Inside LOCK: the record of teams_once."""
    kv_set("teams_once", json.dumps({"sha256": sha256, "db": kv_get("db_id"), "refused": bool(refused)}))


def teams_timeouts(sha256):
    """The checks in a row of the package `sha256` that ended at TEAMS_CHECK_WAIT (teams_sweep_work), in this
    generation of the records; 0 for another package or none. A count, kept in the records, so that a restart of the
    hub between two checks does not start it again."""
    try:
        kept = json.loads(kv_get("teams_check_timeouts") or "null")
    except ValueError:
        return 0
    if not (isinstance(kept, dict) and kept.get("sha256") == sha256 and kept.get("db") == kv_get("db_id")):
        return 0
    count = kept.get("count")
    return count if isinstance(count, int) and count > 0 else 0


def teams_timeouts_set(sha256, count):
    """Inside LOCK: the record of teams_timeouts; None for no count."""
    kv_set("teams_check_timeouts", json.dumps({"sha256": sha256, "db": kv_get("db_id"), "count": count})
           if count else None)


def teams_digest(token):
    return hashlib.sha256(token.encode()).hexdigest() if token else None


def teams_address(sha256):
    """The channel's address of one package (design 2, 3.8), on the release channel of this fleet."""
    return release_channel().rstrip("/") + "/releases/teams/" + sha256


def teams_fetch(lock):
    """Outside LOCK: one GET of the package that `lock` names, with the licence as its bearer (teamspack.fetch). (the
    bytes, None), or (None, the reason in words that hold no token). Whatever the channel answers, it changes nothing
    of the licence."""
    import teamspack
    token = teams_licence()
    if not token:
        return None, "this fleet holds no licence of Founderizer Business now"
    status, body = teamspack.fetch(teams_address(lock["sha256"]), lock, token)
    if status == 200 and isinstance(body, bytes):
        return body, None
    return None, body if isinstance(body, str) else f"the channel answered {status}"


def teams_place(data, lock, root):
    """The package `data` in `root`/<sha256>/ (teamspack.place, which checks its size and its SHA-256 against `lock`
    before it writes a byte). None, or the reason."""
    import teamspack
    try:
        teamspack.place(data, lock, root)
    except ValueError as e:
        return f"the channel gave other bytes than the package that the lock names ({e})"
    except OSError as e:
        return f"this server could not write the package ({e})"
    return None


def teams_check(root, folder=None):
    """Outside LOCK: the limit of the hub's restart onto a package that the sweep got. The hub's start loads its Teams
    parts before it serves (teams_schema): a part whose import does not end holds the port that the restart keeps open,
    with no answer, and one that ends the process stops the hub at each start. A release meets such a part in the
    schema check of its run, which ends after releases.SCHEMA_WAIT seconds; a restart for a package of the sweep has no
    such run, so this is its check: `python3 -m hub --check-schema` of the code in `folder` (the code that runs, which
    the restart runs again), on a copy of the records, with the packages of `root` (TEAMS_DIR_VAR), under the limits of
    a release's checks (releases.check_prefix) and TEAMS_CHECK_WAIT seconds at most. Where `timeout` is there, the
    child also ends by itself a little later, so that no stop of the hub leaves it running.

    The copy of the records, with their tokens, stands in a folder of teams_dir() whose name begins as a write's
    leftover (teamspack.PART), so that the next sweep removes it when a stop of the hub left it (teams_sweep_work).

    None when the check ended with its line, with refused steps or with none: the restart is safe, and the warning of
    the steps that the records refused says why after it. ("refused", why) for a check that did not end with its line:
    no start of this code can take the package. ("timeout", why) for a check that the limit ended (releases.timed_out):
    a part whose import never ends, or a server that was busy at that moment, which the sweep tells apart by a count
    (TEAMS_TIMEOUTS_MOST). ("later", why) when no check could be made, or this server's room ended it
    (releases.room_cause: no memory, or a full disk), which says nothing of the package: and with less free memory
    than a release's checks need (releases.CHECK_NEED), no check starts."""
    import tempfile
    import teamspack
    room = releases.memory_room()
    if room is not None and room["free"] < releases.CHECK_NEED:
        return "later", (f"this server has {room['free'] >> 20} MB of memory and swap free, and the check of the "
                         f"package needs {releases.CHECK_NEED >> 20} MB")
    folder = folder or CODE_DIR
    work = tempfile.mkdtemp(prefix=teamspack.PART, dir=teams_dir() or None)
    try:
        path = os.path.join(work, "pilot.db")
        try:
            records_copy(path)
        except sqlite3.Error as e:
            return "later", f"the records could not be copied for its check ({e})"
        limit, _ = releases.check_prefix(room)
        # --foreground: GNU timeout puts itself in a process group of its own otherwise, which _run's kill of the
        # check's group at TEAMS_CHECK_WAIT does not reach, and the child would live 30 s more beside an update
        bound = ["timeout", "--foreground", "-s", "KILL", str(TEAMS_CHECK_WAIT + 30)] if shutil.which("timeout") else []
        code, out, err = releases._run([*limit, *bound, sys.executable, "-m", "hub", "--check-schema", path],
                                       timeout=TEAMS_CHECK_WAIT, cwd=folder, env={TEAMS_DIR_VAR: root})
        if releases.schema_summary(out) is None:
            words = releases._ended(code, out, err)
            return ("later" if releases.room_cause(code, out, err) else "timeout" if releases.timed_out(err) else
                    "refused"), words
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def teams_sweeps():
    """True while the sweep's thread runs (teams_sweep). Its check of a package holds a copy of the records."""
    return _teams["thread"] is not None and _teams["thread"].is_alive()


def teams_sweep_ends():
    """Outside LOCK, in the thread of an update run that starts (its row says updating, so a poll that takes nothing
    waits for nothing): the end of the sweep's thread, when one runs. Its
    check of a package takes up to TEAMS_CHECK_WAIT seconds, in a child with a copy of the records, and an update
    beside it would run a second check at once and restart the hub under it, which leaves the child and the copy.
    The sweep starts no thread while a check or an update runs (teams_sweep), so after this none runs beside the
    update."""
    thread = _teams["thread"]
    if thread is not None and thread is not threading.current_thread():
        thread.join()


def teams_restarts():
    """True while a restart of the hub that restart_hub_soon asked for has not run yet: its thread waits RESTART_DELAY
    first, and a second restart beside it would run the restart twice."""
    return any(thread.name == "release-restart" and thread.is_alive() for thread in threading.enumerate())


def teams_restart(sha256):
    """Inside LOCK: the hub's restart in its own process (restart_hub_soon, as for a restore) onto the package
    `sha256`, which passed its check in this process, when no turn runs, no check or update of a release runs and no
    restart is under way; and its record (teams_once), written first, so that it is one time for that package. True
    when it asked for the restart. A signed word that ended the licence during the check ends it here too."""
    if not teams_up() or not fleet_idle()[0] or copies_going() or release_running() or teams_restarts():
        return False
    teams_once_set(sha256)
    log("hub", f"the Teams code of the release that this hub runs ({sha256[:12]}) is on this server: the hub restarts "
               f"in its own process to load it")
    restart_hub_soon(None, None, always=True)
    return True


def teams_later(lock, digest, why):
    """Inside LOCK: a try of the package of this code failed for a cause that can pass. The sweep tries again one
    RELEASE_POLL later, or at once for a new token or a new lock; a reason that is new goes into the hub's log. The
    sizes in it (what the memory or the disk has free) move at each try, a unit with them, and make it no new one."""
    sizes = re.compile(r"[\d,.]+ [KMGTP]?B\b")      # as size_words writes one, from "0 B"
    said = (_teams["later"] or {}).get("says") if (_teams["later"] or {}).get("sha256") == lock["sha256"] else None
    _teams["later"] = {"sha256": lock["sha256"], "token": digest, "at": now(), "says": why}
    if said is None or sizes.sub("", why) != sizes.sub("", said):
        log("hub", f"the Teams code of the release that this hub runs ({lock['sha256'][:12]}) is not on this server: "
                   f"{why}. The hub runs Core, and tries again in {RELEASE_POLL // 60} minutes.")


def teams_sweep(t0):
    """A step of tick(), inside LOCK: the package of the code that runs (design 2, the table of 3.5). Here it reads the
    licence, the names of the folder and this process's memory, and starts at most one thread of its own, which makes
    each call of the network, each check and each write. In order:

    - a hub with no teams_dir() (each hub of a test, of selftest.py and of a scratch run): nothing;
    - Teams off: nothing while the folder holds no package (a fleet with no licence stops here, with no call and no
      folder made); else each package goes, with one line in the hub's log (teams_remove). The parts that this process
      loaded stay until its next restart, and teams_part gives None for them;
    - Teams on, and a check or an update of a release runs: nothing;
    - Teams on, and this process loaded this code's package, or the lock of this code names no part: each other
      package goes, but the one that an update fetched last (teams_fetched);
    - Teams on, and this code's package is not loaded: the thread gets it with one GET and teams_licence() as its
      bearer, checks it and puts it in its place (teams_sweep_work); after a failure the next try is one RELEASE_POLL
      later, and at once for a new token or a new lock. Then the hub restarts in its own process when no turn runs
      (teams_restart). One time for a package: after that restart, or after its check refused it, the sweep does
      nothing more for it (teams_once), and the health warning or the hub's log says why it did not load."""
    root = teams_dir()
    if not root or teams_sweeps():
        return
    import teamspack
    try:
        on = teams_on()
    except sqlite3.Error:
        return              # records that cannot answer are no signed word: rule 5, nothing is removed
    if not on:
        if any(teamspack.SHA256.fullmatch(name) or name.startswith(teamspack.PART) for name in teams_names(root)):
            teams_thread(teams_remove, root)
        return
    if release_running():
        return
    lock = TEAMS_LOCK
    sha = lock["sha256"] if lock is not None and lock["files"] else None
    if sha is None or teams_loaded() == sha:
        keep = {sha, kv_get("teams_fetched")}
        if any(teamspack.SHA256.fullmatch(name) and name not in keep or name.startswith(teamspack.PART)
               for name in teams_names(root)):
            teams_thread(teams_prune, root, sha)
        return
    if teams_once(sha):
        return
    if _teams["ready"] == sha:
        teams_restart(sha)
        return
    digest, later = teams_digest(teams_licence()), _teams["later"]
    if later and later["sha256"] == sha and later["token"] == digest and 0 <= t0 - later["at"] < RELEASE_POLL:
        return
    teams_thread(teams_sweep_work, lock, root, digest)


def teams_names(root):
    try:
        return os.listdir(root)
    except OSError:
        return []


def teams_thread(target, *args):
    """Inside LOCK: the sweep's one thread, which prints a fault of its own and stops nothing else."""
    def run():
        try:
            target(*args)
        except Exception:
            print_fault()
    thread = _teams["thread"] = threading.Thread(target=run, name="teams-sweep", daemon=True)
    thread.start()


def teams_remove(root):
    """The sweep's thread, after the signed word that the licence ended: each package of `root` goes, and the leftovers
    of a write, and the records of the sweep with them. Nothing else of `root`, and nothing of teams-data/ beside it,
    where a part keeps its own files (teams_data_dir): a cancel takes no key file of a customer's. Only the signed
    word does this (design 2, 3.5): records that cannot answer teams_on() remove nothing and clear no record."""
    import teamspack
    with _teams_disk:
        try:
            if teams_on():
                return              # a new licence came in the meantime: its code is the same
        except sqlite3.Error:
            return                  # records that cannot answer are no signed word: rule 5, nothing is removed
        gone = [name for name in teamspack.prune(root, set()) if teamspack.SHA256.fullmatch(name)]
    with LOCK:
        for key in ("teams_once", "teams_fetched", "teams_check_timeouts"):
            kv_set(key, None)
        _teams.update(later=None, ready=None)
        if gone:
            log("hub", f"Founderizer for Teams is off: the hub removed its Teams code from this server ({len(gone)} "
                       f"package(s)). The parts that this process loaded stay until its next restart, and Core calls "
                       f"none of them.")


def teams_prune(root, sha256):
    """The sweep's thread, while this process runs the package `sha256`, or None while the lock of its code names no
    part: each other package of `root` goes, but the one that an update fetched last (teams_fetched: the code of a
    release that waits or that its checks refused), and the leftovers of a write."""
    import teamspack
    with _teams_disk:
        teamspack.prune(root, {sha256, kv_get("teams_fetched")})


def teams_sweep_work(lock, root, digest):
    """The sweep's thread, for the package of this code (`lock`), which this process did not load: from `root` when it
    is whole there, else one GET of it into a folder of its own; then its check (teams_check), from that folder, and
    only then its place in `root`, where a start of the hub loads it. So no start of this code meets a package whose
    load does not end: a refused package is not kept in `root`, the sweep does nothing more for it, and an update does
    not fetch it again (teams_once). `digest` is the SHA-256 of the token of the sweep's decision (teams_later).

    First the leftovers of a process that a stop ended in such a step (a folder of its own, a copy of the records)
    go. Any fault of this thread (a full disk at a folder of its own, a write) is a try that failed for a cause that
    can pass: so the next try comes one RELEASE_POLL later, and not with a GET at each tick."""
    import tempfile
    import teamspack
    sha, data, staging = lock["sha256"], None, None
    try:
        with _teams_disk:
            teamspack.prune(root, {name for name in teams_names(root) if teamspack.SHA256.fullmatch(name)})
            there = teamspack.have(lock, root) is not None
        if not there:
            data, why = teams_fetch(lock)
            if why is None:
                os.makedirs(root, mode=0o700, exist_ok=True)
                staging = tempfile.mkdtemp(prefix=teamspack.PART, dir=root)
                why = teams_place(data, lock, staging)
            if why is not None:
                with LOCK:
                    teams_later(lock, digest, why)
                return
        said = teams_check(staging or root)
        if said is not None and said[0] == "timeout":
            # The check runs at nice 19 on a copy of the whole records: a server that is busy at that moment ends it
            # at its limit as a part whose import never ends does (the second read of P3 and H1, 22 November 2026).
            # So only the TEAMS_TIMEOUTS_MOST-th such check in a row refuses the package; the others come again one
            # RELEASE_POLL later, as a try that failed for a cause that can pass. A copy that was already in `root`
            # goes at each such check, as a refused one does, so that no start of the hub loads a package whose check
            # did not end: the next try gets it again with its GET.
            if there:
                with _teams_disk:
                    shutil.rmtree(os.path.join(root, sha), ignore_errors=True)
            with LOCK:
                count = teams_timeouts(sha) + 1
                teams_timeouts_set(sha, count)
                if count < TEAMS_TIMEOUTS_MOST:
                    teams_later(lock, digest, f"its check did not end in time ({said[1]}), {count} of "
                                              f"{TEAMS_TIMEOUTS_MOST} checks in a row; this server may have been busy")
                    return
            said = ("refused", f"{said[1]}, in {count} check{'s' if count != 1 else ''} in a row")
        if said is not None and said[0] == "later":
            with LOCK:
                teams_later(lock, digest, said[1])
            return
        if said is not None:
            with _teams_disk:
                if there:
                    shutil.rmtree(os.path.join(root, sha), ignore_errors=True)
            with LOCK:
                teams_once_set(sha, refused=True)
                log("hub", f"the Teams code of the release that this hub runs ({sha[:12]}) did not pass its check "
                           f"before a restart onto it: {said[1]}. The hub runs Core, keeps no copy of that code, and "
                           f"does not try it again.")
            return
        if data is not None:
            with _teams_disk:
                why = teams_place(data, lock, root)
            if why is not None:
                with LOCK:
                    teams_later(lock, digest, why)
                return
        with LOCK:
            _teams.update(ready=sha, later=None)
            teams_timeouts_set(sha, None)
            teams_restart(sha)
    except Exception as e:
        print_fault()
        with LOCK:
            teams_later(lock, digest, f"this server could not take it in ({type(e).__name__}: {e})"[:400])
    finally:
        if staging:
            shutil.rmtree(staging, ignore_errors=True)


def teams_package_for(manifest, origin, bundled=False):
    """A step of release_work, outside LOCK, after the row says updating and before the records are copied: the
    package that the lock of the release's revision names, for a fleet with Teams on. None: the run goes on. Else the
    answer that the run ends with:

    - what releases.Update.before() refuses (it fetches `upstream`, but for a run whose commit the second route took
      already: `bundled`, release_bundled), as the run would refuse it;
    - KEPT at `hold`, with the sentence of design 2's section 4, while the package is neither in teams_dir() nor given
      by the channel, and this process runs Teams parts (teams_loaded): the wait keeps them on. The sweep runs the
      release again at its next poll. These runs are counted in a row (teams_waited), across releases, and after
      TEAMS_WAIT_MOST of them the next run goes on without the package: the fleet takes Core, its parts are not
      listed, and the sweep gets the package when the channel gives it. A taken release sets the count to zero
      (finish_release). A process that runs no part has none to keep on, so its run goes on at once, and the sweep
      gets the package after the restart.

    The package goes into teams_dir() itself, where the release's schema check loads it from the clone, and that
    check ends a part whose import does not end. A package whose check the sweep refused (teams_once) is taken as not
    there: no fetch and no write of it, so no start of this hub meets it again. A fleet with no licence, and a hub
    with no teams_dir(), returns at once, with no fetch and no call."""
    root = teams_dir()
    if not root or not teams_up():
        return None
    run = releases.Update(kit_dir(), manifest, origin=origin, upstream=release_upstream(), floor=kit_floor(),
                          bundled=bundled, run=release_run)
    refused = run.before()
    if refused:
        return refused
    import teamspack
    code, text, _ = git_kit("show", f"{manifest['revision']}:{TEAMS_LOCK_FILE}")
    lock = teamspack.read_lock(text) if code == 0 else None
    if lock is None or not lock["files"]:
        return None
    with LOCK:
        refused = teams_once(lock["sha256"], refused=True)
    with _teams_disk:
        there = not refused and teamspack.have(lock, root) is not None
    why = "its check before a restart onto it did not end, so this hub does not take it again" if refused else None
    if not there and not refused:
        data, why = teams_fetch(lock)
        if why is None:
            with _teams_disk:
                why = teams_place(data, lock, root)
    if why is None:
        with _teams_disk, LOCK:
            kv_set("teams_fetched", lock["sha256"])
        return None
    if teams_loaded() is None:
        return None         # this process runs no Teams part, so the release turns none off: no wait, only Core later
    with LOCK:
        waited = teams_waited()
        if waited >= TEAMS_WAIT_MOST:
            log("hub", f"release {manifest['version']} goes on without its Teams code after {waited} runs in a row "
                       f"that waited for it ({why}): this fleet takes Core, and its Teams parts are listed again when "
                       f"the hub gets that code")
            return None
        kv_set("teams_waited", waited + 1)
    host = releases._host(release_channel()) or "the release channel"
    return run.answer(releases.KEPT, "hold", f"Release {manifest['version']} waits for its Founderizer Business code, "
                                             f"which this server could not get from {host} ({why}). This fleet stays "
                                             f"at {run.pinned[:12]}.")


def teams_lock_moved(old, new):
    """For restart_hub_soon: True when Teams is on and the lock differs between the revisions `old` and `new`. A
    release that changes only Teams files changes only the lock of the public tree, which is no Fleet file, so
    same_code says "the same", and the hub would run the old package under the new lock. A fleet with no licence asks
    nothing of git here, and restarts as before."""
    return bool(old and new and teams_up()) and git_kit("diff", "--quiet", old, new, "--", TEAMS_LOCK_FILE)[0] == 1


def teams_code_view():
    """The key teams_code of GET /ui/releases, only while teams_on(), as {"teams_code": {...}}; else {}, so a fleet with
    no licence reads no new key. `lock`: the SHA-256 that the lock of the code that runs names (TEAMS_LOCK), or None
    for a tree with no lock; `loaded`: the one of the package that this process loaded (teams_loaded), or None;
    `waited`: the runs of an update in a row that waited for their package (teams_package_for). No screen shows it."""
    if not teams_up():
        return {}
    return {"teams_code": {"lock": TEAMS_LOCK["sha256"] if TEAMS_LOCK else None, "loaded": teams_loaded(),
                           "waited": teams_waited()}}


# The hub's connections (item R11 of the architecture plan of 1 December 2026). Each connection that the hub accepts
# has a thread of its own until it ends, and before, nothing bounded them: a client that opened sockets and sent
# nothing, or that asked and never read its answer, held a thread each, for ever. Now:
# - CONN_MOST connections at a time. One more ends the connection that has been quiet the longest (one that waits for
#   its first request or for its next one, or whose request still comes), and takes its place; with none quiet, it
#   gets 503 at once. A connection that waits for a request ends before one whose client is sending one, and one whose
#   request runs is never ended for another one (HubServer.conn_admitted).
# - LONG_MOST requests at a time that wait for news (Handler.waits_long); one more gets 503 at once. So the long waits
#   never hold more than half of the places.
# - UPLOAD_MOST bodies of files at a time that still come (Handler.do_POST), each of a sender that its route takes, and
#   within BODY_MOST seconds and one more for each UPLOAD_RATE bytes; one more gets 503 at once. Every other body comes
#   whole within BODY_MOST seconds. So a client that sends a byte now and then holds no place for long, and the uploads
#   never hold more than a sixteenth of the places.
# - Handler.timeout: the seconds of silence that one read or one write of a request may take, its head's included,
#   and that a kept connection waits for its next request. A client that keeps an idle connection longer, and sends a
#   POST on it at the moment that the hub closes it, gets the error of a lost connection: URLSession does not send a
#   POST again then (Chat and files, 26 November 2026).
# - SEND_RATE: an answer that its client takes more slowly than this many bytes a second, after the time of one write,
#   ends with its connection (Handler.head_and_body_out); a copy and a fetch of the code have times of their own.
CONN_MOST = 512
LONG_MOST = CONN_MOST // 2
UPLOAD_MOST = CONN_MOST // 16
SEND_RATE = 8192
GIVE_WAIT = 1                   # seconds that an accept waits for the thread of the quiet connection that it ended
BUSY_SEND = 0.5                 # seconds that an accept waits at most to give its 503 to a client
FULL_EVERY = 60                 # seconds between two lines of the hub's output that say that its places are full
BUSY_SAID = refusal_words.answer("hub_busy")      # the body of each 503 of a full hub, its long waits and its uploads
# The 503 of a full hub, which goes before the hub reads the request: BUSY_SAID, the words and the code that each
# refusal that a person can meet has (COORDINATION.md rule 8), or no body for a request that can be a HEAD, whose answer
# has none (RFC 9112, 6.3 and 9.6), and for one whose method did not come yet (busy_bytes).
BUSY_ANSWER = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
BUSY_TEXT = json.dumps(BUSY_SAID).encode()
BUSY_ANSWER_SAID = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 2\r\n"
                    b"Connection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(BUSY_TEXT), BUSY_TEXT))


def busy_bytes(sock):
    """The full hub's 503 for the new connection of this non-blocking socket: BUSY_ANSWER_SAID once the first bytes of
    its request came and they are not those of a HEAD, else BUSY_ANSWER. A peek, with no wait, which takes no byte
    from the socket (refused_end reads them)."""
    try:
        first = sock.recv(5, socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except OSError:                 # BlockingIOError: no byte came yet
        first = b""
    return BUSY_ANSWER if b"HEAD ".startswith(first) else BUSY_ANSWER_SAID


def refused_end(sock):
    """The end of a connection whose answer went and whose request the hub did not read (a 503 of a full hub, or of a
    long wait, whose POST has a body): a socket that closes with bytes that nobody read sends a reset, not the end of
    the connection, and a reset can take the answer from its client before the client reads it (RFC 9112, 9.6). So
    the end of the answer goes first (SHUT_WR), and then the bytes that came are read, with no wait: 64 KiB at most."""
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_WR)
        sock.setblocking(False)         # BlockingIOError once nothing more waits
        for _ in range(16):
            if not sock.recv(4096):
                break


class HubServer(ThreadingHTTPServer):
    """The hub's HTTP server, with a listen backlog of 64 and not socketserver's 5. An app that opens a page reads a
    dozen routes or more at once, and a connection that finds the backlog full is refused: the app reads that as a
    failed read and shows its reading as old ("Last reading") while the hub is well (29 October 2026).

    Its connections are bounded (CONN_MOST, LONG_MOST, UPLOAD_MOST), and each one sends with TCP_NODELAY: Nagle's rule
    held the last small packet of a write until the client had acknowledged the one before it, one round trip more."""
    request_queue_size = 64
    counts_connections = True       # a stop waits for a connection from its accept on (Handler.setup)
    conn_limit, long_limit, upload_limit = CONN_MOST, LONG_MOST, UPLOAD_MOST       # a test's server can take fewer

    def __init__(self, *args, **kwargs):
        # The socket of each connection that holds a place, from its accept to its close, under CALLS: "accepted"
        # until its own thread takes it, then "taken". Its entry is its place: no count of them is kept beside it.
        self.places = {}
        self.long_slots = threading.BoundedSemaphore(self.long_limit)   # a request that waits for news
        self.upload_slots = threading.BoundedSemaphore(self.upload_limit)   # a file's body that still comes
        self.full_said = -FULL_EVERY
        super().__init__(*args, **kwargs)

    turned = None           # the monotonic time of the accept loop's last turn (service_actions): WatchdogPinger

    def service_actions(self):
        """serve_forever calls it after each turn of its loop, at least every half second when idle too."""
        self.turned = time.monotonic()
        super().service_actions()

    def get_request(self):
        try:
            return super().get_request()
        except OSError as e:
            if e.errno in (errno.EMFILE, errno.ENFILE):
                time.sleep(0.05)        # out of files for a moment: never a loop that spins (as gate.py's accept)
            raise

    def process_request(self, request, client_address):
        """The place of a new connection, and its count among the fresh connections, which its Handler ends: its
        socket's entry in `places`, and its socket in CALLS_FRESH. Its own thread takes the place
        (process_request_thread), or this thread gives both back when a step here raised before that thread took it:
        an interrupt in Thread.start's wait (SIGINT on a hub started by hand) can come before that thread began or
        after. Each step adds or changes one entry under CALLS, and each end of one removes it, also twice, so an
        interrupt at any step neither keeps a place or a count for ever nor gives one back twice."""
        with contextlib.suppress(OSError):
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            if not self.conn_admitted(request):
                self.busy_answer(request)
                return
            with CALLS:
                CALLS_FRESH.add(request)        # before its own thread starts: a stop waits for it from now on
            super().process_request(request, client_address)
        except BaseException:
            with CALLS:
                if self.places.get(request) == "accepted":      # its own thread did not take it: no Handler ends it
                    del self.places[request]
                    CALLS_FRESH.discard(request)
                    CALLS.notify_all()
            raise

    def process_request_thread(self, request, client_address):
        with CALLS:
            taken = self.places.get(request) == "accepted"
            if taken:
                self.places[request] = "taken"
        if not taken:           # process_request gave its place back: no Handler for it
            self.shutdown_request(request)
            return
        try:
            super().process_request_thread(request, client_address)
        finally:                # after shutdown_request: its socket is closed too
            with CALLS:
                self.places.pop(request, None)
                CALLS_FRESH.discard(request)    # also when its Handler did not begin: it never ends it twice
                CALLS.notify_all()              # an accept that waits for a place (conn_admitted)

    def conn_admitted(self, request):
        """True when the connection of `request`, which the hub accepts now, got a place: its entry in `places`. When
        each place is taken, a quiet connection ends: of those whose client sent no byte of a request yet (waiting for
        their first request or their next one), the one quiet the longest (quiet_since); with none, of those whose
        request comes (a part of its first line, or of its head), the one whose client sent its last byte the longest
        ago, because a client that is sending loses nothing that it did not send. Its thread then ends at once and
        gives its place. One whose request runs is never ended here: a long wait ends by its own time, and an answer
        that its client does not read by Handler.timeout and SEND_RATE. False when no connection is quiet, or when the
        ended one's thread did not end within GIVE_WAIT seconds."""
        with CALLS:
            if len(self.places) < self.conn_limit:
                self.places[request] = "accepted"
                return True
            quiet = [h for h in CONNECTIONS
                     if h.server is self and not h.late and h.conn_state in ("fresh", "idle", "head")]
            oldest = min(quiet, key=lambda h: (h.asking or h.conn_state == "head", h.quiet_since), default=None)
            if oldest is None:
                return False
            oldest.late = True          # parse_request runs nothing that it still reads (as quiet_connections_end)
        with contextlib.suppress(OSError):
            oldest.connection.shutdown(socket.SHUT_RDWR)
        with CALLS:
            if not CALLS.wait_for(lambda: len(self.places) < self.conn_limit, GIVE_WAIT):
                return False
            self.places[request] = "accepted"
            return True

    def busy_answer(self, request):
        """The 503 of a full hub (busy_bytes), whole, and the end of the connection after it (refused_end): a client
        that sent its request before the accept gets no reset."""
        self.said_full("a new connection got 503: each place is held by a request that runs")
        with contextlib.suppress(OSError):
            request.setblocking(False)      # the peek waits for nothing
            answer = busy_bytes(request)
            request.settimeout(BUSY_SEND)   # a new socket takes these few bytes at once: never a long wait
            request.sendall(answer)
            refused_end(request)
        self.shutdown_request(request)

    def said_full(self, line):
        """A line in the hub's output while its places are full, once a minute at most."""
        if time.monotonic() >= self.full_said + FULL_EVERY:
            self.full_said = time.monotonic()
            print(f"The hub is full: {line}.", flush=True)

    def handle_error(self, request, client_address):
        """A client that ended its connection is no error of the hub's. do_GET and do_POST say so for an answer that
        nobody reads any more; this is the same for the read of the next request on a kept connection, which is
        outside both. socketserver printed a traceback for each one: 630 in 30 days on the first fleet, which was
        most of the hub's own output and hid the errors that were its own. Every other error prints as before."""
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        diagnostics.record("hub")       # the lane "Bug reports": a fault of the hub's, as the 18 handlers count theirs
        super().handle_error(request, client_address)


# The owner API's large answers go compressed to a client that asks (Handler.json). GZIP_MIN: the bytes of JSON above
# which an answer is compressed; a smaller one goes in the first flight of packets of a connection, so it would arrive
# no sooner. GZIP_LEVEL: zlib's fastest. On the first fleet's state of 1.4 MB it gave 29% of the size in 8 ms on an M4;
# level 6 gave 24% in 27 ms, which is more work at each read for a small part of the gain.
GZIP_MIN, GZIP_LEVEL = 8192, 1
GZIP_NAMED = re.compile(r"[ \t]*gzip[ \t]*(?:;[ \t]*q=(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)[ \t]*)?", re.I)


def accepts_gzip(lines):
    """True when the Accept-Encoding lines of a request name gzip with a quality above zero, in the grammar of RFC
    9110, 12.5.3. When a request names gzip more than once, the first mention decides: that rule is this function's
    own. Everything else is a no: no line at all, `identity`, `gzip;q=0`, `*` without the name, and a quality that
    the grammar does not allow. A no is always safe, because every client reads an answer that is not compressed."""
    for part in ",".join(lines or ()).split(","):
        named = GZIP_NAMED.fullmatch(part)
        if named:
            return named.group(1) is None or float(named.group(1)) > 0
    return False


# Python's interpreter lock: a thread that waits for it while another runs Python code gets it after at most this many
# seconds (sys.setswitchinterval; Python's own default is 0.005). The hub serves each request in a thread of its own,
# and while one read of the state builds and writes its answer (scrub, json_text), a call that came in waited up to
# 5 ms for each of its turns: on the first fleet a call that came 40 ms after a read of the state took 15 to 18 ms more
# (three runs, 11 November 2026). Measured with the hub alone in a Linux container on two cores and a copy of that
# fleet's database with 2.3 times its rows, so that the work takes about as long as on that hub, and 16 calls 10 ms
# apart after each of 25 reads: the calls that came 30 to 50 ms after the request took 25 to 31 ms more in all with
# 0.005 (three runs), and 10 to 13 ms with 0.001 (five runs). The read itself took about as long. 0.0005 gave 6 to
# 12 ms in three runs: not clearly better, for twice as many switches.
SWITCH_INTERVAL = 0.001
JSON_SLICE = 32         # items of a list that json_text writes with one json.dumps
JSON_KEYS_MOST = 64     # keys of a dict that json_text writes one at a time; a dict with more goes whole


class InParts(dict):
    """An answer that Handler.json writes in parts (json_text). Each dict and list in it is its route's own, made for
    this answer, so that no other thread changes one while it is written: json.dumps writes in one piece, and nothing
    else runs while it does. ui_state's answer is scrub()'s copy of the state."""


def json_text(obj):
    """json.dumps(obj), the same text, written in parts: a dict of str keys one key at a time, and each list in it that
    has more than JSON_SLICE items that many items at a time.

    json.dumps keeps Python's interpreter lock until its whole text is made, and no other thread of the hub runs in that
    time: 4.4 ms for the state of 1.7 MB on the owner's Mac (10 November 2026), and the first fleet's hub did the same
    work about twice as slowly (with the code before release 2026.11.298: 0.27 s of its own work for one read there, and
    139 ms for one read in one process on the Mac with a copy of its database). Between two parts another thread can
    take the interpreter lock (SWITCH_INTERVAL). The text is the same: json.dumps writes a dict as `{"key": value, ...}`
    and a list as `[item, item, ...]`, with `", "` between two items and `": "` after a key, and each part here is a
    json.dumps of its own. A dict with a key that is not a str goes whole, because json.dumps writes such a key in a way
    of its own; so does a dict with more than JSON_KEYS_MOST keys, because a json.dumps for each of 5,000 small keys
    took 4.0 ms where one json.dumps took 0.35 ms.

    The dict's items are read once, before the first part, and each long list once, before its first slice, so that
    the parts of a list are of one moment: no other thread changes the dicts and lists of an InParts answer anyway.
    On an error the whole value goes to json.dumps once more, so that the error is that of json.dumps, with its notes
    (Python 3.14 adds notes that name the item, and a part knows only its own items)."""
    if not (isinstance(obj, dict) and len(obj) <= JSON_KEYS_MOST and all(isinstance(key, str) for key in obj)):
        return json.dumps(obj)
    try:
        parts = []
        for key, value in list(obj.items()):
            if isinstance(value, list) and len(value) > JSON_SLICE:
                value = list(value)
                value_text = "[" + ", ".join(json.dumps(value[at:at + JSON_SLICE])[1:-1]
                                             for at in range(0, len(value), JSON_SLICE)) + "]"
            else:
                value_text = json.dumps(value)
            parts.append(json.dumps(key) + ": " + value_text)
        return "{" + ", ".join(parts) + "}"
    except Exception:
        pass                # outside this block, so that json.dumps raises its error with no other one chained to it
    return json.dumps(obj)


def gzip_body(body):
    """These bytes in the gzip format. zlib writes the gzip header and trailer itself (wbits 31), with no time in the
    header, so the same bytes always give the same answer. zlib releases the interpreter lock while it works, so the
    hub's other threads go on (measured: a thread beside it ran at its full speed)."""
    packer = zlib.compressobj(GZIP_LEVEL, zlib.DEFLATED, 31)
    return packer.compress(body) + packer.flush()


