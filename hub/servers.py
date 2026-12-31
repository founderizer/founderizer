# hub/servers.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds servers; the
# outgoing gate's records; the home reading; the records server-made; the end of an install.

import base64, contextlib, errno, functools, hashlib, hidden, hmac, ipaddress, json, lifecycle, math, os, re, secrets
import select, shlex, shutil, signal, sqlite3, stat, subprocess, sys, threading, time, zlib


# ---------------------------------------------------------------- servers (owner feature servers)
#
# A server is a machine of team.json "addresses", except the owner's own computer ("owner"), and it can have no agent.
# A server that joined with a join code (POST /join) has an entry in "servers" ({kind, user}), a server key (the hub
# keeps only its SHA-256) and a server service (server.py): it sends the server's reading and installs agents, one
# server job at a time. A server takes as many agents as the owner adds: it is available when it has no open job and a
# current reading of its own service, and, once it has an agent, when that service gives a new agent its key
# (INSTALL_KEY: on a machine with several agents a helper cannot register its own, helper_key) and no agent holds Fix
# there through the door (fix_holders, DevOps plan C4). A second job kind prepares the other runtime of an agent on its
# server before the owner switches it (owner feature runtime_switch), with no SSH from the owner's computer.

SERVER_NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
SERVER_KINDS = ("linux", "mac")
JOIN_LIFE = 1800                # seconds a join code works
MAC_JOIN_LIFE = 7200            # a bare Mac installs its tools before the join, so its code works for longer
JOIN_TRIES = 5                  # wrong join codes from one address in JOIN_WINDOW seconds; then the address waits
JOIN_WINDOW = 600
JOIN_CODE = re.compile(r"[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{12}")       # LINK_ALPHABET: 12 characters, 60 bits
FLEET_TAG = "tag:founderizer"  # the app's PrivateNetwork.tag: asked for where the hub has no tag and the tailnet has it
TAILNET_TAG = re.compile(r"tag:[a-z0-9][a-z0-9-]{0,62}")    # a tag as the app reads one (PolicyFile.isTag)
# A tag of one machine's part is no tag of every machine. The hub's own tag of the connected apps (the Mac app's
# TailscaleFleetKey.hubTag) gives the hub's machine alone the right to publish an address with Tailscale Funnel: a
# server that joined with it would ask Tailscale for a tag that its join key does not carry, or would get that right.
ONE_MACHINE_TAG = re.compile(r"tag:(founderizer-hub)")
JOB_OPEN = ("queued", "running", "needs_owner")
JOB_STEPS = ("user", "runtime", "checkout", "service", "sign_in",       # `user`: the agent's own OS user, on Linux
             "files")          # agent_remove: a removal's steps are service, files and, on Linux, user
JOB_SILENT = 1800               # seconds after which an open job of a server without the job heartbeat has failed
INSTALL_KEY = "install_key"     # a server service whose install job registers the new agent's key: server.INSTALL_KEY
CODEX_SIGN_IN = RUNTIMES["codex"]["sign_in"]["url"]     # the link of its own device sign-in (sign_in_prompt)
# A new agent's profile names no browser and no screen: what it holds is in its start text, from team.json
# (holdings_start_text), and the agents of a Mac hold what that Mac can do (desktop_defaults). The words "It has no browser and no
# screen" and "reject" such a task made ivy refuse the browser of its own Mac.
SERVER_PROFILE = """# Profile: %(name)s

Written by the owner. Agents cannot change it.

**Character.** Fast and exact. Text in, text out.

**Responsible for.** Research, writing, code and files on its server.

**May do without asking.** Anything its access allows: files, shell, git and the web, and every repository, service and login that it holds.

**Must ask first.** New money, a new account, or a step that only the owner can take.

**Logins it may use.** None until the owner adds them here.
"""
# A Mac server comes with its desktop (the owner, 28 October 2026: "a mac studio server should come by default with
# computer and browser use"): Google Chrome for a browser task, and for a screen task Codex with Computer Use, which
# the ChatGPT app keeps here. A Linux server has neither.
MAC_SCREEN_COMMAND = SCREEN_COMMANDS[0]      # lifecycle.SCREEN_COMMANDS: the one program a screen runtime may be


def mac_desktop(machine):
    """A Mac's own reading of its desktop, from its server service; None from any other: what only hands there can put
    right, and the ChatGPT app's sign-in, which the owner's sign-in of Codex puts right too."""
    st = q1("SELECT data FROM server_status WHERE server=?", (machine,))
    return (json.loads(st["data"]).get("security") or {}).get("desktop") if st else None


def mac_chatgpt(machine):
    """Whether this Mac's own reading says that the ChatGPT app is signed in: None from a Mac that does not say."""
    return (mac_desktop(machine) or {}).get("chatgpt")


def desktop_defaults(team, machine, runtime):
    """The desktop that an agent on this machine holds by default, beyond the shell and the web: none on Linux or on
    a machine of no known kind; on a Mac, the browser and the screen that its runtime can use (RUNTIME_CAN). The screen
    follows the Mac's real state: it comes when the ChatGPT app there is signed in, so a Mac that its owner set up for
    Claude alone holds no screen, and adding ChatGPT later is that sign-in (default_access_sweep)."""
    if server_kind_of(team, machine) != "mac":
        return []
    return [c for c in ("browser", "screen") if c in RUNTIME_CAN.get(runtime, set())
            and (c != "screen" or mac_chatgpt(machine) is not False)]


def owner_boxes(team, a, name=None):
    """The Tools boxes that the owner's app shows for an agent (owner API 1.216), in CAPABILITIES order. `on`: the boxes
    that it has in effect: its Tools list, or, for an entry with no list, the shell and the web of its runtime (shell_off
    reads such an entry as Shell on). `offered`: each box that does something for it, and each box that it has, so that
    the owner can always turn one off. A box does something when its runtime can use it (RUNTIME_CAN), the browser and
    the screen on a Mac (as desktop_defaults gives them, which also waits for the ChatGPT app's sign-in before it
    gives the screen), and the screen only with the Shell box on (fleet.closed_task_command refuses a screen task of a
    closed session); a Codex worker or lead on app-server runs browser tasks in its runner too (runtime_switch says so).
    On a Linux server the browser does something where the Linux default would give the agent one (build plan 04,
    linux_browser_works), and a box that it lacks there shows once the default is done with it (his own removal, or
    its done mark after the release's clear of the old ones): before that, the default gives the browser at its next
    passes or waits for the agent's setup, so the box never shows off and then goes on by itself, and the box that he
    took off stays on his page. `name`: the agent's name, found in `team` when it is not given. `idle`: the boxes of `offered` that do nothing for it now. `stays_on`: Shell, where no
    box turns it off: for a runtime with no closed version or whose owner chat has no locked form
    (lifecycle.CLOSED_OWNER_CHAT), whose Shell off save_agent_settings refuses, and for the manager, whose sessions have
    the shell and the web whatever its boxes say (the app shows no Capabilities for it). A closed agent whose closed form
    has no browser (not lifecycle.CLOSED_WITH_EXTRAS) has its Browser box in `idle`, and its Web box too when that form
    has no web search either (not lifecycle.CLOSED_WEB_SEARCH)."""
    can, runtime = a.get("can"), a.get("runtime")
    runs = RUNTIME_CAN.get(runtime, set())
    on = list(can) if isinstance(can, list) else [c for c in ("shell", "web") if c in runs]
    kind = server_kind_of(team, a.get("machine"))
    mac = kind == "mac"
    closed = "shell" not in on
    if name is None:
        name = next((n for n, x in (team.get("agents") or {}).items() if x is a), None)

    def works(box):
        if box == "browser" and kind == "linux":
            return name is not None and linux_browser_works(team, name)
        runner = box == "browser" and app_server_task(a, "browser")
        return (box in runs or runner) and (mac or box in ("shell", "web")) and not (box == "screen" and closed)
    does = {c: works(c) for c in CAPABILITIES}        # once each: a Linux browser's reads run under LOCK
    lacks = kind == "linux" and "browser" not in on and does["browser"]
    mark = str(kv_get(f"default_desktop:{name}")) if lacks else ""
    decided = mark == "2" or (mark == "1" and bool(kv_get(BROWSER_DONE_CLEARED)))
    shows = dict(does, browser=does["browser"] and (not lacks or decided))
    offered = [c for c in CAPABILITIES if shows[c] or c in on]
    worker = a.get("role") in ("worker", "lead")
    # A worker's list without the shell reads off, and goes on again; the manager's shell is on whatever it says.
    # (and for a runtime whose owner chat has no locked form: lifecycle.CLOSED_OWNER_CHAT)
    stays = "shell" in offered and ("shell" in on or not worker) and \
        not (worker and closed_versions(runtime) and runtime in lifecycle.CLOSED_OWNER_CHAT)
    # A closed agent whose closed form has no browser (not lifecycle.CLOSED_WITH_EXTRAS): its Browser box does nothing,
    # and its Web box neither when that form has no web search (lifecycle.CLOSED_WEB_SEARCH), and the page says so;
    # never a box that shows on and working while no session uses it
    if closed and worker:
        runs_closed = closed_runtime_of_entry(a, name)
        if runs_closed not in lifecycle.CLOSED_WITH_EXTRAS:
            does = dict(does, browser=False, web=does["web"] and runs_closed in lifecycle.CLOSED_WEB_SEARCH)
    return {"on": [c for c in CAPABILITIES if c in on], "offered": offered,
            "idle": [c for c in offered if not does[c]], "stays_on": ["shell"] if stays else []}


def screen_waits(team, a):
    """True for an agent of a Mac whose screen waits only for the ChatGPT app's sign-in there: its default stays open."""
    return server_kind_of(team, a.get("machine")) == "mac" and "screen" in RUNTIME_CAN.get(a.get("runtime"), set()) and \
        "screen" not in (a.get("can") or []) and mac_chatgpt(a.get("machine")) is False


def with_desktop(entry, team):
    """Give a team.json entry the desktop of its Mac (desktop_defaults), in place: those capabilities, the screen
    runtime for the screen, and for the browser {chrome} in a start that takes {settings} (Claude Code's), which gives
    a browser task its browser and nothing more (full_access reads a start without it the same). Only a runtime that
    runs browser tasks gets the browser (RUNTIME_CAN). The names of what it added, [] for nothing."""
    desktop, can = desktop_defaults(team, entry.get("machine"), entry.get("runtime")), list(entry.get("can") or [])
    added = [c for c in desktop if c not in can]
    if added:
        entry["can"] = can = can + added
    if "screen" in desktop and "screen" in can and not entry.get("screen_command"):
        entry["screen_command"] = MAC_SCREEN_COMMAND
        if "screen" not in added:
            added.append("screen runtime")
    start = entry.get("start") or ""
    if "browser" in desktop and "browser" in can and "{chrome}" not in start and "{settings}" in start:
        entry["start"] = start.replace("{settings}", "{chrome} {settings}", 1)
        if "browser" not in added:
            added.append("Chrome")
    return added


# ---- one sitting at a new Mac (the owner, 31 October 2026: "it has to be truly smooth!")
#
# The app names the first agent with the join code, and from there the hub carries the setup by itself, so the owner's
# Mac need not stay awake or in reach. The row of mac_setups moves through these states:
#
#   add        the Mac joined; its first reading adds the agent, with its install job (mac_setup_add)
#   waiting    the job runs, and the installer leads the owner through the sitting at the Mac
#   finished   the owner pressed Finish, and the Mac restarts: its new boot and a connected Chrome end this state
#   checking   a setup check of the agent; it activates the agent
#   proving    a browser task opens a page that only a real browser can answer
#   done       the manager tells the owner; stopped: the manager is told what stopped it
MAC_SETUP_READINGS = 3          # readings of a Mac whose Chrome does not connect before the manager is told
MAC_SETUP_FAULTS = {}           # server -> (state, reading) of a step whose commit met a short fault of git (KitFault)
MAC_SETUP_PAGE = ("<!doctype html><html><head><meta charset='utf-8'><title>Mac setup</title></head>"
                  "<body style='font:16px sans-serif;margin:40px'><h1 id='w'>Wait</h1><script>fetch(location.pathname,"
                  "{method:'POST'}).then(r=>{document.getElementById('w').textContent=r.ok?'Done':'Try again'})"
                  "</script></body></html>")


def mac_setup_set(server, **fields):
    q(f"UPDATE mac_setups SET {', '.join(k + '=?' for k in fields)}, updated=? WHERE server=?",
      (*fields.values(), now(), server))


def mac_setup_stop(row, why, hands=False):
    """The setup stopped. The manager is told in words that it can pass on, and the owner's app still has the agent's
    own setup page, which needs no sitting. The state comes last: a restart here repeats the message, and loses nothing."""
    log("hub", f"the setup of {row['server']} stopped: {why}")
    emit(manager_name(), "say", f"[hub] The setup of the new Mac {row['server']} stopped: {why} Tell the owner in one "
                                f"line." + (" Only hands at that Mac, or the app's Screen Sharing button, can put this "
                                            "right." if hands else ""))
    mac_setup_set(row["server"], state="stopped")


def mac_setup_fault(row):
    """A step of this setup met a short fault of git (KitFault). True the first time in this state and reading: the
    next pass tries the step again, with no count. A fault that is still there at that pass takes the way of a
    refusal that can pass: the step waits for the Mac's next reading, and a count of readings ends the setup with
    git's words for the manager. So a git that stays broken costs at most two tries for each reading, and still ends."""
    st = q1("SELECT reported FROM server_status WHERE server=?", (row["server"],))
    key = (row["state"], st["reported"] if st else None)
    if MAC_SETUP_FAULTS.pop(row["server"], None) == key:
        return False
    MAC_SETUP_FAULTS[row["server"]] = key
    return True


def mac_setup_add(row, t0):
    """The Mac has joined, and its first reading says that its service runs: the owner's first agent is added as the
    app adds an agent, with the owner's word from the join code. A refusal can pass (a release on its way, a fault of
    git that lasts), so it goes again at the next reading, and a count of readings ends it. A short fault of git goes
    again at the next pass first, with no count (mac_setup_fault)."""
    reading = server_reading(row["server"], [])
    if reading is None or reading["stale"]:
        return
    if row["agent"] in server_agents(row["server"]):        # a restart of the hub came between the two writes below
        return mac_setup_set(row["server"], state="waiting", tries=0)
    seen = q1("SELECT reported FROM server_status WHERE server=?", (row["server"],))["reported"]
    if seen == row["reported"]:
        return
    _, current, _ = team_view(kit_revision(fresh=True))
    try:
        add_server_agent(row["server"], {"agent": row["agent"], "runtime": row["runtime"], "role": "worker",
                                         "reports_to": None, "base_sha256": current})
    except Conflict:
        return                          # team.json moved between the two reads: the next pass reads it again
    except Refusal as e:
        # KitLater too (a KitFault): its first pass of a reading counts nothing, since the minute's look restores, and
        # one that stays counts once for each reading, so a look that can never restore ends the setup (Door's readers
        # of round 12: it went on again at each pass for ever)
        if isinstance(e, KitFault) and mac_setup_fault(row):
            return                      # git's fetch or push failed now: the next pass, with no count
        if row["tries"] + 1 >= MAC_SETUP_READINGS:
            return mac_setup_stop(row, f"{shown_role(row['agent'])} could not be added: {e}.")
        return mac_setup_set(row["server"], reported=seen, tries=row["tries"] + 1)
    mac_setup_set(row["server"], state="waiting", tries=0)


def mac_setup_installing(row):
    """The agent's install runs while the owner sits at the Mac. If it fails, the installer waits for a runtime that
    does not come, so the manager is told. The app's own page gives the install again."""
    job = q1("SELECT state, detail FROM server_jobs WHERE server=? AND agent=? ORDER BY id DESC LIMIT 1",
             (row["server"], row["agent"]))
    if job and job["state"] == "failed":
        mac_setup_stop(row, f"{shown_role(row['agent'])} could not be installed: {job['detail']}")


def server_needs(server):
    """What this server needs, from the one truth of its agents and, while a sitting runs, from the owner's choice for
    it. browser: a runtime that works in Chrome, so its sign-in and its extension. chatgpt: the ChatGPT app and Computer
    Use. own_copy: an agent's runtime is the app's own, so the agent's copy must be there too. state: the state of its
    sitting, or None: a Mac that never had one. screen_task: a screen task runs there now, so the installer takes no
    screenshot of its own. locked: its last reading found its screen locked, the one thing that says that its Lock
    Screen setting is wrong."""
    here = server_agents(server)
    row = q1("SELECT * FROM mac_setups WHERE server=?", (server,))
    open_sitting = row is not None and row["state"] != "done"
    runtimes = {agents()[a].get("runtime") for a in here} | ({row["runtime"]} if open_sitting else set())
    browser = any("browser" in RUNTIME_CAN.get(r, set()) for r in runtimes)
    own_copy = any("browser" not in RUNTIME_CAN.get(r, {"browser"}) for r in runtimes)
    chatgpt = own_copy or any("screen" in (agents()[a].get("can") or []) for a in here) or \
        (open_sitting and row["chatgpt"] != 0)
    desktop = mac_desktop(server) or {}
    marks = ",".join("?" * len(here))
    busy = bool(here) and q1(f"SELECT 1 FROM tasks WHERE needs='screen' AND owner IN ({marks}) AND state NOT IN "
                             f"({','.join('?' * len(TERMINAL))}) LIMIT 1", (*here, *TERMINAL)) is not None
    return {"agents": here or ([row["agent"]] if row else []), "browser": browser, "chatgpt": chatgpt, "own_copy": own_copy,
            "state": row["state"] if row else None, "screen_task": busy, "locked": desktop.get("locked") is True}


def mac_setup_finish(server, boot, restarts):
    """(status, answer) of the installer's last press. Pressing it again changes nothing."""
    row = q1("SELECT * FROM mac_setups WHERE server=?", (server,))
    if row is None:
        return 404, {"error": f"{server} has no setup"}
    if row["state"] == "add":
        return 409, {"error": "Your hub has not added this Mac's agent yet. Try again in a minute."}
    if row["state"] in ("waiting", "stopped"):          # stopped: the owner put it right at the Mac, and tries once more
        if not (isinstance(boot, str) and boot) or not isinstance(restarts, bool):
            return 400, {"error": "boot is this boot of the Mac, and restarts is true or false"}
        mac_setup_set(server, state="finished", boot=boot, restarts=int(restarts), tries=0, checks=0, token=None,
                      task=None, seen=None)
    return 200, {"ok": True}


def mac_setup_returned(row):
    """True once the Mac has done what its setup waits for: a new boot, where it restarts, and Chrome connected. The
    manager is told when Chrome does not connect in MAC_SETUP_READINGS new readings."""
    st = q1("SELECT data, reported FROM server_status WHERE server=?", (row["server"],))
    if not st or st["reported"] == row["reported"]:
        return False
    data = json.loads(st["data"])
    if row["restarts"] and (data.get("os") or {}).get("boot") in (None, row["boot"]):
        return False
    desktop = (data.get("security") or {}).get("desktop") or {}
    screen_alone = "browser" not in RUNTIME_CAN.get(row["runtime"], set())
    if desktop.get("browser") is not False and not (screen_alone and desktop.get("chatgpt") is False):
        mac_setup_set(row["server"], reported=st["reported"])
        return True                     # a reading that says nothing goes on to the real task, which is the proof
    if row["tries"] + 1 >= MAC_SETUP_READINGS:
        mac_setup_stop(row, "ChatGPT on that Mac is signed out." if screen_alone else
                       f"Chrome on that Mac does not answer {shown_role(row['agent'])}'s account.", hands=True)
    else:
        mac_setup_set(row["server"], reported=st["reported"], tries=row["tries"] + 1)
    return False


def mac_setup_check(row):
    """The agent's setup check, on the Mac as it stands now."""
    start_machine_check(row["agent"])
    mac_setup_set(row["server"], state="checking")


def mac_setup_activate(row):
    """The check is back: the agent goes active as the owner's own Activate would, on the same conditions."""
    agent = agents().get(row["agent"])
    if agent is None:
        return mac_setup_stop(row, f"{shown_role(row['agent'])} is no longer in your fleet.")
    check = q1("SELECT state FROM machine_checks WHERE agent=? ORDER BY id DESC LIMIT 1", (row["agent"],))
    if not check or check["state"] == "requested":
        return
    if agent.get("active", True) is False:
        missing, _ = activation_missing(row["agent"])
        if missing:
            # What is missing can pass by itself: an update on its way to this Mac, a check that came too late. So the
            # next reading of the Mac checks again, and only a count ends it.
            if row["checks"] + 1 >= MAC_SETUP_READINGS:
                return mac_setup_stop(row, f"{shown_role(row['agent'])} cannot start: "
                                           + " ".join(str(m["detail"]) for m in missing)[:300])
            return mac_setup_set(row["server"], state="finished", checks=row["checks"] + 1)
        _, current, _ = team_view(kit_revision(fresh=True))
        try:
            save_agent_settings(row["agent"], {"active": True, "base_sha256": current})
        except Conflict:
            return                      # it moved between the reads: the next pass reads it again
        except KitFault as e:
            if mac_setup_fault(row):
                return                  # git's fetch or push failed now: the next pass, with no count
            # git's fault lasts: as for what is missing, the next reading checks again, and only a count ends it
            if row["checks"] + 1 >= MAC_SETUP_READINGS:
                return mac_setup_stop(row, f"{shown_role(row['agent'])} could not be activated: {e}.")
            return mac_setup_set(row["server"], state="finished", checks=row["checks"] + 1)
    mac_setup_prove(row)


MAC_PROOF_TITLE = "Open the last page of this Mac's setup"      # agent_first_message_sweep knows the proof by it


def mac_setup_prove(row):
    """One real task of the agent: it opens a page of this hub in Chrome. The page's script answers the hub, so a task
    that never reached a real browser proves nothing, whatever its result says."""
    token, ip_port = secrets.token_urlsafe(18), hub_address()
    url = f"http://{ip_port[0]}:{ip_port[1]}/mac-setup/{token}"
    can = (agents().get(row["agent"]) or {}).get("can") or []
    if "browser" not in can and "screen" not in can and not kv_get(f"default_desktop:{row['agent']}"):
        try:                            # ChatGPT's sign-in can have reached the hub just now
            give_defaults(row["agent"], False, True)
        except Refusal:                 # a commit that failed now: the next pass tries again
            return
        can = (agents().get(row["agent"]) or {}).get("can") or []
    if "browser" not in can and "screen" not in can:
        return mac_setup_stop(row, f"{shown_role(row['agent'])} has no browser and no screen on that Mac.", hands=True)
    browser = "browser" in can
    task = check_task(manager_name(), {
        "owner": row["agent"], "needs": "browser" if browser else "screen", "title": MAC_PROOF_TITLE,
        # A screen agent's Codex once tried Chrome's browser access, which needs OpenAI's extension that the sitting
        # skips, and stopped to ask its manager (4 November 2026): its words say how, with the screen alone.
        "details": f"Open {url} in Google Chrome with your browser tools, and wait until the page says Done. Use no "
                   f"other tool." if browser else
                   f"In Google Chrome, with Computer Use's mouse and keyboard alone, click the address bar, type {url} "
                   f"and press Return, then wait until the page says Done. Use no browser access and no other tool.",
        "done_when": "The page says Done."})
    with transaction():
        tid = admit_task(manager_name(), task)
        DB.execute("UPDATE mac_setups SET state='proving', token=?, task=?, updated=? WHERE server=?",
                   (token, tid, now(), row["server"]))


def mac_setup_proved(row):
    """The page answered: the manager tells the owner, in one line. The owner's next message goes to a Mac that works."""
    if row["seen"] is None:
        t = q1("SELECT state FROM tasks WHERE id=?", (row["task"],))
        if t and t["state"] in ("completed", "failed", "rejected", "canceled"):
            mac_setup_stop(row, f"{shown_role(row['agent'])}'s task ended, and the page never opened in Chrome.")
        return
    mac_setup_set(row["server"], state="done")
    line = f"{shown_role(row['agent'])} is ready on {row['server']}."
    if not row["restarts"]:
        line += " The restart was not proved: with FileVault on, a person must unlock this Mac after a power cut."
    log("hub", f"the setup of {row['server']} is proved")
    emit(manager_name(), "say", f"[hub] The new Mac {row['server']} passed its last proof. Tell the owner these words "
                                f"with message_owner, and nothing more: {line}")


# mac_setup_sweep's rows
MAC_SETUPS_OPEN = "SELECT * FROM mac_setups WHERE state IN ('add','waiting','finished','checking','proving')"


def mac_setup_sweep(t0):
    """Each pass moves each open setup one step, from what the hub reads. Nothing here waits on a clock. No pass runs
    while an owner's write runs (kit_flying): its commit would be refused (KIT_BUSY). A refusal that a step
    does not take itself stops the setup; a short fault of git (KitFault) in the commit of a step stops none at once
    (mac_setup_fault)."""
    if kit_flying():
        return
    for row in q(MAC_SETUPS_OPEN):
        try:
            if row["state"] == "add":
                mac_setup_add(row, t0)
            elif row["state"] == "waiting":
                mac_setup_installing(row)
            elif row["state"] == "finished":
                if mac_setup_returned(row):
                    mac_setup_check(row)
            elif row["state"] == "checking":
                mac_setup_activate(row)
            else:
                mac_setup_proved(row)
        except (ToolError, Refusal) as e:
            mac_setup_stop(row, f"{e}.")
        except Exception:
            print_fault()       # one setup must not stop the others: the next pass tries it again


# The one screen task that macOS's setup screens let through (setup_click): the owner's yes of 7 November 2026 to the
# screen agent of a Mac pressing Continue on "Update Complete" after an update (owner-contact plan A1). Every other
# setup screen stays the owner's, because one of them can hold terms to accept (desktop_refusal).
SETUP_CLICK = {
    "title": "Press Continue on macOS's Update Complete screen",
    "details": "macOS installed an update on this Mac and restarted it, and its setup screens are open. The owner lets "
               "you press one button on them, and no other. Look at the screen with Computer Use. While it shows "
               "progress and no button, wait and look again. When it shows the screen titled \"Update Complete\", which "
               "says that this Mac was updated, click its Continue button one time. On every other screen, click "
               "nothing: terms, FileVault, Apple Account, Siri, Screen Time, appearance and all the others stay as they "
               "are, for the owner. Type nothing, sign in to nothing, and use no shell command and no other tool. Then "
               "say which screen shows.",
    "done_when": "You clicked Continue on Update Complete one time, or you left another screen as it was, and your result "
                 "names the screen that shows now.",
    "why": "The hub gave this task: the owner lets the screen agent of a Mac press Continue on Update Complete after a "
           "macOS update (7 November 2026). Every other setup screen stays the owner's."}


def setup_click(name, here, desktop, reported):
    """Before the manager hears that the setup screens of macOS are open on the Mac `name`, the Mac's own screen agent
    gets the task SETUP_CLICK. None while that task comes first: given now, still open, or ended with no reading of the
    Mac after its end. Then the words that name it for the manager, or "" when no agent of the Mac could take it: none
    with a screen, ChatGPT signed out (Computer Use runs through it), the desktop held by another task (desktop_busy),
    or a task that the hub could not give. One task each time the screens open: mac_desktop_sweep forgets it when they
    close."""
    key = f"desktop_click:{name}"
    held = kv_get(key)
    if held is None:
        agent = next((a for a in here if "screen" in (agents()[a].get("can") or [])), None)
        if agent is None or desktop.get("chatgpt") is False or desktop_busy(agent, "screen"):
            return ""
        try:
            task = check_task(manager_name(), dict(SETUP_CLICK, owner=agent, needs="none"))
            task["needs"] = "screen"        # check_task refuses every screen task while these screens are open
            with transaction():
                tid = admit_task(manager_name(), task)
                DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                           (key, json.dumps([tid, None])))
        except (ToolError, Refusal):
            return ""
        log("hub", f"the setup screens of macOS are open on {name}: {tref(tid)} presses Continue on Update Complete")
        return None
    tid, after = json.loads(held)
    t = q1("SELECT owner, state FROM tasks WHERE id=?", (tid,))
    if t and t["state"] not in TERMINAL:
        return None
    if after is None:                       # the next reading is the first that surely came after the task's end
        kv_set(key, json.dumps([tid, reported]))
        return None
    if after == reported:
        return None
    return setup_click_words(tid, t)


def setup_click_words(tid, task):
    """The words of setup_click that name its task `tid` (its row `task`, None when it is gone) for the manager."""
    who = shown_role(task["owner"]) if task else "its screen agent"
    return (f" (still open after {who}'s task {tref(tid)}, which was to press Continue on Update Complete: its result "
            f"names the screen that shows)")


def setup_click_said(name):
    """The words of setup_click in the first tell of the setup screens of the Mac `name`, for the line said again
    (told_again): "" when no task came first. It never gives a new screen task, as setup_click can."""
    held = kv_get(f"desktop_click:{name}")
    tid, after = json.loads(held) if held else (None, None)
    if after is None:
        return ""
    return setup_click_words(tid, q1("SELECT owner FROM tasks WHERE id=?", (tid,)))


CHATGPT_SIGNED_OUT = "ChatGPT is signed out"    # the words of mac_desktop_sweep for a false `chatgpt` reading
CHATGPT_NO_APP = "the ChatGPT app is not installed"     # and for one of a Mac that says that it has no such app
# What puts each of the two right, and both for a Mac whose server service does not say which it is (chatgpt_app).
CHATGPT_SIGN_IN = ("A new sign-in of Codex for an agent of that Mac puts this right, with no hands at that Mac, and it "
                   "is the owner's own step.")
CHATGPT_INSTALL = "Founderizer's installer at that Mac brings the app, and it is the owner's own step at that Mac."
CHATGPT_EITHER = ("With the ChatGPT app on that Mac, a new sign-in of Codex there puts this right, and it is the "
                  "owner's own step; a Mac without the app needs the app first, at that Mac.")
# The words of mac_desktop_sweep for a Mac whose Chrome answers no Claude Code (`browser` false): they name the account
# and the organization of Claude Code there, so that a change of that account is news again (lifecycle.claude_account).
EXTENSION_UNLINKED = "Claude's extension in Chrome is not linked to Claude Code there"
# mac_desktop_sweep's records of a Mac, by its name: a rename moves them, a removal deletes them. desktop_linked holds
# the account that its extension last worked with, which a new Mac of the same name never had.
DESKTOP_KV = ("desktop_seen:", "desktop_told:", "desktop_click:", "desktop_linked:")


def account_words(account):
    """An account of a Mac's desktop reading (desktop_account) as the manager and the owner read it."""
    return account["email"] + (f", organization {account['org']}" if account.get("org") else "")


def unlinked_words(account):
    """The words of an extension that is not linked, with the account that Claude Code of that Mac is signed in to."""
    return EXTENSION_UNLINKED + (f", which is signed in as {account_words(account)}" if account else "")


def unlinked_steps(name, account, linked, blocked=False, sharers=(), unknown=False):
    """What the manager hears after unlinked_words: the cause and the owner's exact steps with the account and the
    organization to use. linked: the account that the extension last worked with, when Claude Code changed account
    since; then signing Claude Code in again as that account is the other way, for when the new one is not meant for
    this Mac. blocked: the Mac's last reading could not reach the link server (lifecycle.bridge_reachable). It is a
    note after the steps and never in their place: a Mac behind a proxy reads it so while Chrome may reach the server,
    and a reading that changes from one time to the next would hold back the message, which waits for the same words
    twice. sharers: the agents on other machines with the same Claude account (account_sharers), whose sessions could
    reach this Chrome, since the link goes by account (WORKER-INSTALL.md: a Claude account of its own for each Mac).
    unknown: the Mac could not read whether Chrome has the extension (macOS 27 refuses its service a list of Chrome's
    own folder), so step 1 says what to do when Chrome has none.

    Why (19 November 2026): the hub said only "signed out", and the manager could not read the account (see_capacity
    gave none then). Its five cards in 19 days named no account, and the last one blamed Claude Desktop and macOS's
    Automation settings, which are no part of this link. Claude Code there had changed account meanwhile, to an
    account that five agents shared."""
    changed = bool(linked and account and linked != account)
    before = (f"When the extension last worked there, Claude Code was signed in as {account_words(linked)}: the "
              f"extension most likely still uses that account. If that is the account meant for this Mac, the other "
              f"way is Use another account on the page of that Mac's agent in the app, signed in to claude.ai as "
              f"{account_words(linked)}: then Chrome needs no step. " if changed else "")
    shared = (f"{account['email']} is also the Claude account of {', '.join(shown_role(n) for n in sharers)} on "
              f"other machines. The link "
              f"goes by account, so their sessions could reach this Chrome and its signed-in sites, and the install "
              f"guide asks for a Claude account of its own for each Mac: put that choice on the card too. "
              if account and sharers else "")
    want = account_words(account) if account else \
        "the account and organization of Claude Code on that Mac (its agent's account email is in see_capacity)"
    log_in = (f"Log in as {account['email']} and select the organization {account['org']}." if account and
              account.get("org") else f"Log in as {account['email']} and select its organization." if account else
              "Log in with that account and select that organization.")
    return (f"{before}{shared}Its tasks in Chrome wait. The extension links to Claude Code only while it is signed in "
            f"to the same claude.ai account and organization: it is signed out, uses another account or organization, "
            f"or lost its link. Only hands at that Mac, or the app's Screen Sharing button, can put this right: raise "
            f"it for the owner with raise_needs_you, with these steps. 1. In Chrome on {name}, open Claude's "
            f"extension and read which account and organization it uses"
            + (" (if Chrome has no Claude extension, add it from the Chrome Web Store first)" if unknown else "")
            + f". 2. If it is signed in, but not as {want}, "
            f"log out in the extension's settings. 3. {log_in} 4. If it already used that account and organization, "
            f"quit Chrome and open it again. Claude Desktop and macOS's Automation settings are no part of this link: "
            f"leave them out of the steps."
            + (f" Also, the Mac's last reading could not reach {BRIDGE_HOST}, Anthropic's server that links the two, "
               f"on port 443. If the steps do not put it right, the Mac's network, a firewall or a filter blocks that "
               f"server, and the owner allows connections from {name} to it. Keep that address in the card's details "
               f"and out of its steps: raise_needs_you refuses a sign-in beside a site that is no AI provider's."
               if blocked else ""))


def account_sharers(server, email):
    """The agents on other machines whose account reading of a runtime that works in Chrome through Claude's extension
    (its fact browser_tabs) names this email (usage_routes): Claude's extension on this server links to every session
    of that account. An agent in setup counts too: its activation brings its
    sessions on the same account."""
    here, email = set(server_agents(server)), email.lower()
    return sorted(n for n in agents() if n not in here and any(
        runtime_fact(runtime, "browser_tabs") and str((reading or {}).get("account_email") or "").lower() == email
        for _route, runtime, reading in usage_routes(n)))


# What stops Fleet Vault on a Mac whose agent works in Chrome, in the words of the vault's own refusals (VaultFailure's
# chromeJavaScriptOff and chromeRefused, app/Sources/FleetVaultCore/VaultProtocol.swift). The words say no "sign in"
# beside a site: the manager's card of them passes card_sign_in.
VAULT_JAVASCRIPT_OFF = ("Chrome's menu item View, Developer, Allow JavaScript from Apple Events has no tick in a profile "
                        "that has a window, so Fleet Vault fills no password there")
VAULT_REFUSED = "macOS does not let Fleet Vault control Chrome, so it fills no password there"
VAULT_NOT_ASKED = ("macOS has not yet asked if Fleet Vault may control Chrome, so it fills no password there: the vault's "
                   "next job there makes macOS ask, and a person at that Mac clicks Allow")
VAULT_WORDS = (VAULT_JAVASCRIPT_OFF, VAULT_REFUSED, VAULT_NOT_ASKED)
# Chrome takes that menu item only from the Mac's own keyboard, mouse or trackpad (Chromium's browser_commands_mac.mm
# refuses an event of another process), and per profile: Screen Sharing cannot tick it.
VAULT_HANDS_ONLY = ("Only a person at that Mac itself, with its own keyboard or mouse, can tick it, in a window of each "
                    "Chrome profile that has one: the tick belongs to a profile, and Chrome ignores that menu item through "
                    "Screen Sharing")


def screen_sign_in_agent(names):
    """The agent that a Mac's line of a signed-out ChatGPT names for the card of its Codex (SIGN_IN_ASK), of that Mac's
    active agents `names`: the first with the screen whose reading says that Codex is signed out, else the first with
    no reading of it; None when the hub reads each of them signed in, as need_sign_in then refuses the card. The first
    agent with the screen was the one before (the validation of F6, piece 1, round 2): while it read signed in and a
    second one read signed out, the line asked the manager for a card that the tool refused."""
    said = {a: signed_in_now(a, APP_SERVER_RUNTIME) for a in names if "screen" in (agents()[a].get("can") or [])}
    return next((a for a in said if said[a] is False), next((a for a in said if said[a] is None), None))


def desktop_line(name, words, desktop, active, account, hidden, click):
    """mac_desktop_sweep's line to the manager of `words` on the Mac `name`, without its "[hub] ", from the readings of
    now: its first tell, and the line said again (told_line)."""
    # A signed-out ChatGPT is the one item that needs no hands at a Mac that has the ChatGPT app: the owner's sign-in of
    # Codex for an agent of that Mac runs the app's own copy there (fleet.Helper.login_program), and the reading is
    # false also while the provider ended a sign-in that the Mac still keeps (lifecycle.Lifecycle.chatgpt). The reading
    # is false with no app too: the Mac's `chatgpt_app` says which of the two it is, and a server service that does not
    # say it yet gets the words of both.
    route = (CHATGPT_INSTALL if words == CHATGPT_NO_APP else
             CHATGPT_SIGN_IN if desktop.get("chatgpt_app") is True else CHATGPT_EITHER)
    # F6, piece 1: that sign-in is the hub's own card, for an agent of that Mac whose screen tasks wait
    eye = screen_sign_in_agent(active) if words == CHATGPT_SIGNED_OUT else None
    ask = SIGN_IN_ASK.format(agent=eye) if eye else "Raise it for the owner with raise_needs_you."
    linked = kv_get(f"desktop_linked:{name}")
    return (f"On the Mac {name}, {words}. Its tasks on its screen wait. {route} {ask}"
            if words in (CHATGPT_SIGNED_OUT, CHATGPT_NO_APP) else
            f"On the Mac {name}, {words}. "
            + unlinked_steps(name, account, json.loads(linked) if linked else None, desktop.get("bridge") is False,
                             account_sharers(name, account["email"]) if account else (), hidden)
            if words.startswith(EXTENSION_UNLINKED) else
            f"On the Mac {name}, {words}. "
            + (VAULT_HANDS_ONLY if words == VAULT_JAVASCRIPT_OFF else
               "Only hands at that Mac, or the app's Screen Sharing button, can put this right")
            + ": raise it for the owner with raise_needs_you."
            if words in VAULT_WORDS else
            f"On the Mac {name}, {words}{click}. Its tasks in Chrome and on its screen wait. Only hands at that Mac, "
            f"or the app's Screen Sharing button, can put this right: raise it for the owner with raise_needs_you.")


def desktop_acted(name, words, active):
    """What acts on the line of `words` on the Mac `name`, for told_again: a card of the manager's that names the Mac.
    For a signed-out ChatGPT, also the hub's own sign-in card of Codex with that Mac, and, while the hub reads no screen
    agent there signed out at the crossing (screen_sign_in_agent: the hub then refuses that card, and its refusal sends
    the manager to message_owner), a message to the owner that names the Mac."""
    chatgpt = words == CHATGPT_SIGNED_OUT
    return lambda since: told_acted([name], since, sign_in=(name, APP_SERVER_RUNTIME) if chatgpt else None,
                                    owner=chatgpt and screen_sign_in_agent(active) is None)


def desktop_told_before(name, words, reading, t0):
    """A record of desktop_told from before the lines said again holds the words alone. At its first read it becomes a
    record of told_mark, written at once. Its count starts at the newest line to the manager that told those words
    (substr, never LIKE, whose _ matches any character of an email; and no full stop after the words, so that the
    click suffix of the setup words matches too), else now. `reported` is the reading of now, so that read counts
    nothing. One read of the manager's events for each such record, once."""
    prefix = f"[hub] On the Mac {name}, {words}"
    row = q1("SELECT created FROM events WHERE agent=? AND kind='say' AND substr(text, 1, length(?))=? "
             "ORDER BY id DESC LIMIT 1", (manager_name(), prefix, prefix))
    with area("quiet"), transaction():
        told_mark(f"desktop_told:{name}", words, reading, float(row["created"]) if row and row["created"] else t0)


def mac_desktop_sweep():
    """What only hands at a Mac can put right reaches the manager in the second reading that shows it: a Mac that is
    reopening Chrome is no news. A Mac whose owner sits at it, and a Mac with no agent that works in its Chrome, are
    none either. macOS's setup screens go to the Mac's screen agent first (setup_click). A signed-out ChatGPT reaches
    the manager in the same way, with words of its own: the owner's sign-in of Codex puts it right where the Mac has
    the ChatGPT app, and a Mac that says that it has no such app gets the words of that. A Chrome that answers no
    Claude Code reaches the manager with its cause, an extension that is not signed in to Claude Code's account and
    organization, with that account, the owner's exact steps and a note when the Mac could not reach the link server
    (unlinked_steps). Those words name the account, so a change of Claude Code's account is news again.

    While the words stay and the manager has not acted on them, the line comes again (told_again), quiet, in one
    message for each pass: an open card of the manager's that names the Mac holds it (desktop_acted). Why (the design
    of 28 November 2026): event 35417 told the manager on 23 November that the extension was not linked on a Mac,
    no card for the extension followed, and the signed-in work of that Mac stopped for 5 days with no word again. One
    Mac that raises costs only its own first tell, count and line of that pass."""
    t0, writes, again = now(), {}, []

    def mac(name):
        """One Mac of the pass: its first tell, or one step of its count (told_again)."""
        st = q1("SELECT data, reported FROM server_status WHERE server=?", (name,))
        desktop = ((json.loads(st["data"]).get("security") or {}).get("desktop") or {}) if st else {}
        setup = q1("SELECT state FROM mac_setups WHERE server=?", (name,))
        active = [a for a in server_agents(name) if agents()[a].get("active", True) is not False]
        browser = any("browser" in (agents()[a].get("can") or []) and browser_tabs(a) for a in active)
        screen = any("screen" in (agents()[a].get("can") or []) for a in active)
        signs = any(login_signs_in(a) for a in active)     # an agent whose vault fills its logins (t_sign_in)
        if not desktop or not (browser or screen) or (setup and setup["state"] in ("add", "waiting")):
            return
        account = desktop.get("claude_account") if browser else None
        if account and desktop.get("browser") is True:
            # The account that the extension works with now: after a change of Claude Code's account, the manager
            # hears which account the extension most likely still uses (unlinked_steps).
            linked = json.dumps(account, sort_keys=True)
            if kv_get(f"desktop_linked:{name}") != linked:
                kv_set(f"desktop_linked:{name}", linked)
        unlinked = browser and desktop.get("browser") is False
        # macOS hides Chrome's folder from the Mac's service (lifecycle.chrome_hidden): its extension is not known, and
        # it reads the link all the same, which a Mac that finds no extension does not.
        hidden = desktop.get("extension") is None and desktop.get("browser") is not None
        words = ("the setup screens of macOS are open on its screen, as after a macOS update"
                 if desktop.get("setup") else
                 "its screen is locked" if desktop.get("locked") else
                 "Claude's extension is off in Chrome" if browser and desktop.get("extension") is False else
                 "Chrome does not run" if browser and (desktop.get("extension") or hidden) and
                 desktop.get("chrome") is False else
                 unlinked_words(account) if unlinked else
                 VAULT_JAVASCRIPT_OFF if signs and desktop.get("vault_chrome") == "javascript_off" else
                 VAULT_REFUSED if signs and desktop.get("vault_chrome") == "refused" else
                 VAULT_NOT_ASKED if signs and desktop.get("vault_chrome") == "not_asked" else
                 CHATGPT_NO_APP if screen and desktop.get("chatgpt") is False and desktop.get("chatgpt_app") is False
                 else CHATGPT_SIGNED_OUT if screen and desktop.get("chatgpt") is False else None)
        if not desktop.get("setup") and kv_get(f"desktop_click:{name}"):
            kv_set(f"desktop_click:{name}", None)       # the screens of the next update get a task of their own
        key = f"desktop_told:{name}"
        seen, told, record = kv_get(f"desktop_seen:{name}"), kv_get(key), told_record(key)
        told = record["fault"] if record else told      # a record of before holds the words alone
        if not words:
            # A vault with no clear word now (busy, starting, no window, a Chrome that does not run, an error, none) has
            # not put its cause right: only `ok` ends what the manager heard of it, so such a reading between two of the
            # same tells the manager nothing again.
            if signs and desktop.get("vault_chrome") != "ok" and \
                    {told, json.loads(seen)[0] if seen else None} & set(VAULT_WORDS):
                return
            if seen or told:
                kv_set(f"desktop_seen:{name}", None)
                kv_set(key, None)
            return
        if told == words:
            # One reading with other words between two of these is no first reading of those words for a later day:
            # without this, a single such reading then told the manager at once.
            if seen and json.loads(seen)[0] != words:
                kv_set(f"desktop_seen:{name}", None)
            if record is None:
                desktop_told_before(name, words, st["reported"], t0)
            due = told_again(key, words, st["reported"], desktop_acted(name, words, active), t0, writes)
            if due:
                # the setup screens: the click words of the first tell, and no new screen task (setup_click_said)
                click = setup_click_said(name) if desktop.get("setup") else ""
                again.append(told_line(due, name, desktop_line(name, words, desktop, active, account, hidden,
                                                               click), t0))
            return
        said = json.dumps([words, st["reported"]])
        if not seen or json.loads(seen)[0] != words:
            kv_set(f"desktop_seen:{name}", said)
        elif json.loads(seen)[1] != st["reported"]:
            click = setup_click(name, active, desktop, st["reported"]) if desktop.get("setup") else ""
            if click is None:
                return
            line = "[hub] " + desktop_line(name, words, desktop, active, account, hidden, click)
            # the record, then its line, in one commit: a crash between the two cannot leave a record with no line.
            # Loud, as before.
            with transaction():
                told_mark(key, words, st["reported"], t0)
                event_rows([(manager_name(), "say", None, line, None)], t0)
    for name in server_names():
        before = len(again)
        try:
            mac(name)
        except Exception:
            # one Mac must not stop the others: only its own count and line of this pass are lost
            writes.pop(f"desktop_told:{name}", None)
            del again[before:]
            print_fault()
    told_say(writes, again, t0)


def server_names(team=None):
    """The servers, in the order of team.json "addresses": every machine but the owner's own computer."""
    return [m for m in (team or team_read()).get("addresses") or {} if m != "owner"]


def server_agents(name, team=None):
    """The agents on this server, in team order. An agent with no server yet is on none (unplaced), also not on the
    hub's machine that its entry names until it has one."""
    return [n for n, a in ((team or team_read()).get("agents") or {}).items()
            if a.get("machine") == name and a.get("placed") is not False]


def server_key_matches(name, token):
    row = q1("SELECT sha256 FROM server_keys WHERE server=?", (name,))
    return bool(row and token) and hmac.compare_digest(row["sha256"], hashlib.sha256(token.encode()).hexdigest())


def server_kind(reading):
    """linux or mac, from the system name of a reading; None without one."""
    name = ((reading or {}).get("os") or {}).get("name") or ""
    return "mac" if name.startswith("macOS") else "linux" if name else None


def server_features(name):
    """The features of the newest reading of this server's own service, [] without one."""
    row = db_read_one("SELECT data FROM server_status WHERE server=?", (name,))
    return (json.loads(row["data"]).get("features") or []) if row else []


def server_reading(name, here):
    """The newest reading of a server: its server service's, else the reading of the first of its agents whose helper
    reported one (a machine from before the servers feature). None without any."""
    row, source = q1("SELECT data, reported FROM server_status WHERE server=?", (name,)), "server"
    for agent in [] if row else here:
        row, source = q1("SELECT data, reported FROM machine_status WHERE agent=?", (agent,)), "agent"
        if row:
            break
    if not row:
        return None
    data = json.loads(row["data"])
    runtimes = data.get("runtimes")
    if runtimes is None and (data.get("runtime") or {}).get("name"):        # a helper from before runtime_switch
        rt = data["runtime"]
        runtimes = {rt["name"]: {"version": rt.get("version"), "signed_in": rt.get("signed_in")}}
    return {"source": source, "revision": data.get("revision"), "os": data.get("os") or {"name": None, "kernel": None},
            "security": data.get("security"), "runtimes": runtimes or {},
            "user": (data.get("access") or {}).get("user"), "reported_at": row["reported"],
            "stale": now() - row["reported"] > MACHINE_STALE, "load": data.get("load") if source == "server" else None,
            # what the owner's Mac reads to put a Linux server's browser parts in place (its ServerBrowser): the parts,
            # and whom each agent there runs as
            "browser": data.get("browser") if source == "server" else None,
            "agents": data.get("agents") if source == "server" else None,
            # its server service's last start check of a release (lifecycle.keep_start_check), as it sent it, the
            # revision that it moves to now (server.Service.update), and the hub's revision that it knew as it read,
            # each or null
            "start_check": data.get("start_check") if source == "server" else None,
            "updating": data.get("updating") if source == "server" else None,
            "heard": data.get("heard") if source == "server" else None}


HUB_LOAD = {"at": None, "load": None}      # the hub's last measurement of its own machine (server_load)
HUB_LOAD_KEEP = 10                          # seconds it is kept: a Mac hub runs sysctl and vm_stat for it, under LOCK


def server_load(name, reading, t0):
    """A server's load (lifecycle.machine_load) with when it was read, or None: the hub's own machine measured by the
    hub itself, which needs no service there, and every other server as its own service measured it at its newest
    reading."""
    if name == (team_read().get("hub") or {}).get("machine"):
        if HUB_LOAD["at"] is None or not 0 <= t0 - HUB_LOAD["at"] < HUB_LOAD_KEEP:
            HUB_LOAD.update(at=t0, load=lifecycle.machine_load(sys.platform))
        return dict(HUB_LOAD["load"], at=HUB_LOAD["at"])
    load = (reading or {}).get("load")
    return dict(load, at=reading["reported_at"]) if isinstance(load, dict) else None


UPKEEP_STALE = 2 * 3600     # seconds after which a run of root's upkeep says nothing: one starts every 15 minutes
UPKEEP_AHEAD = 600          # how far a server's clock may be ahead of the hub's


def upkeep_newest(*said):
    """Of these readings of root's upkeep (upkeep_status; None: one that does not say it), the one of the newest run,
    and of two of one run the first."""
    return max(filter(None, said), key=lambda one: one["ran_at"] or 0, default=None)


def upkeep_whole(machine):
    """What the hub's own read of its own machine, or the server's service, says of root's upkeep of a whole server, or
    None."""
    row = q1("SELECT data FROM server_status WHERE server=?", (machine,))
    hub_own = machine == (team_read().get("hub") or {}).get("machine")
    return upkeep_newest(HUB_HARDENING.get("upkeep") if hub_own else None,
                         json.loads(row["data"]).get("upkeep") if row else None)


def upkeep_helper(agent):
    """What an agent's own helper says of it, or None. The agent can write that itself, so it speaks for that agent's
    user alone."""
    row = q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
    return json.loads(row["data"]).get("upkeep") if row else None


def server_upkeep(machine, here):
    """What the reading of the newest run says of root's upkeep of this server, or None (upkeep_whole). Only where
    neither of those says it, the newest of the helpers of its agents `here` names the run, and no other agent's state."""
    return upkeep_whole(machine) or upkeep_newest(*map(upkeep_helper, here))


def upkeep_state(said, user, t0):
    """(state, why) of the settings of one agent's OS user: "on", "waits for a restart", "off" with the reason, or "not
    known". Only a run of the last UPKEEP_STALE seconds says "on": an older helper, a server with no run and an old run
    never do."""
    if said is None:
        return "not known", "its server does not say it"
    if not said["timer"]:
        return "off", "the upkeep is not installed on this server"
    if said["ran_at"] is None:
        return "not known", "no run of the upkeep is recorded there"
    if not -UPKEEP_AHEAD <= t0 - said["ran_at"] <= UPKEEP_STALE:
        return "not known", f"its last run was at {clock(said['ran_at'])}"
    if user is None:
        return "not known", "its user is not known"
    if user not in said["agents"]:
        return "off", "the upkeep found no agent's user of its name"
    return lifecycle.UPKEEP_STATES.get(said["agents"][user], ("not known", "a newer release's word"))


def upkeep_line(machine, on, shown, t0):
    """The line of see_capacity on root's upkeep of one server: when it last ran, what the server lacks for it, and each
    agent of `shown`, with the time of its run where that is another one; `on`: every agent of the server. None for a
    Mac, which has no such upkeep."""
    team = team_read()
    hub_own = machine == (team.get("hub") or {}).get("machine")
    if (server_kind_of(team, machine) or (HUB_KIND if hub_own else None)) == "mac":
        return None
    said, whole, facts = server_upkeep(machine, on), upkeep_whole(machine), []
    if said is None:
        facts.append("not known, its server does not say it")
    elif not said["timer"]:
        facts.append("the upkeep is not installed")
    else:
        facts.append(f"last ran {span(max(0, t0 - said['ran_at']))} ago" if said["ran_at"] is not None else
                     "no run is recorded")
    if said and said["off"]:
        facts.append("switched off on this server")
    if said and not said["lock"]:
        facts.append("the shared heavy-job lock is not in place")
    if said and said.get("lists") == "old":
        facts.append("root's lists there still hold the release keys of before")
    each = []
    for agent in shown:
        named = agent_os_user(team, agent)
        user = named[1] if named and named[1] != OS_USER_UNKNOWN else os_user_name_own(agent)
        own = upkeep_newest(whole, upkeep_helper(agent))
        state, why = upkeep_state(own, user, t0)
        if own and said and own["ran_at"] not in (None, said["ran_at"]) and state != "not known":
            why = "; ".join(filter(None, (why, f"by the run {span(t0 - own['ran_at'])} ago")))
        each.append(f"{agent} {state}" + (f" ({why})" if why and own is not None else ""))
    return f"  {machine}: {', '.join(facts)}." + (f" {'; '.join(each)}." if each else "")


def server_kind_of(team, machine):
    return ((team.get("servers") or {}).get(machine) or {}).get("kind") or \
        server_kind(server_reading(machine, server_agents(machine, team)))


def expire_server_jobs(t0):
    """An open job fails on its own failure report, or when its server service stops answering (plan C2). A server
    that reports its status while a job runs (server.JOB_HEARTBEAT) has stopped when its newest report and the job's
    own last word are both older than MACHINE_STALE, so a first install or clone that takes an hour stays open while
    its server lives. One that does not report that keeps JOB_SILENT, the time since the job's own last word."""
    for job in q("SELECT id, server, updated FROM server_jobs WHERE state IN ('queued','running','needs_owner')"):
        st = q1("SELECT data, reported FROM server_status WHERE server=?", (job["server"],))
        beats = bool(st) and "job_heartbeat" in (json.loads(st["data"]).get("features") or [])
        last = max(job["updated"], st["reported"]) if beats else job["updated"]
        if t0 - last > (MACHINE_STALE if beats else JOB_SILENT):
            q("UPDATE server_jobs SET state='failed', prompt=NULL, updated=?, detail=? WHERE id=? AND state IN "
              "('queued','running','needs_owner')", (t0, "The server service stopped answering. Check that the server "
                                                         "is on, then try again.", job["id"]))
            team_plan_job(job["id"], "failed")          # owner API 1.214: a plan's job reaches the manager


def job_view(row, team=None):
    """One job of a server as the apps read it; a job of an agent on an account with a kind with the fields of
    model_job_view (UI-API.md 1.186)."""
    return None if row is None else model_job_view({
        "id": row["id"], "kind": row["kind"], "agent": row["agent"], "runtime": row["runtime"], "state": row["state"],
        "step": row["step"], "detail": row["detail"], "prompt": json.loads(row["prompt"]) if row["prompt"] else None,
        "created": row["created"], "updated": row["updated"], "timed_out": bool(row["timed_out"])}, row,
        team if team is not None else team_read())


def join_view(row, t0):
    """The newest join code, without the code: open, joined, expired or canceled."""
    if row is None:
        return None
    state = "joined" if row["used"] else "canceled" if row["canceled"] else "expired" if row["expires"] <= t0 else "open"
    return {"name": row["name"], "kind": row["kind"], "created": row["created"], "expires_at": row["expires"],
            "state": state, "server": (machine_at(row["address"]) or None) if row["used"] else None}


# The servers' own baseline, watched by the hub (the owner, 3 November 2026: Add server ends at the baseline, and "this
# app needs to work for ANY user", so no monitoring host and no Telegram route of one owner's). Each server's reading
# says what holds, and the manager hears once of each thing that stops holding and once when it holds again.
WATCH_EVERY = 60                # seconds between two passes of server_watch_sweep
SERVER_QUIET = 1800             # seconds without a reading after which a server with no agent is quiet
UPDATES_STALLED = 3 * 86400     # seconds since its last good security update after which a server's updates stopped
RESTART_WAIT = 7 * 86400        # seconds that a server may wait for its restart before the manager hears of it
MACOS_UPDATE_WAIT = 14 * 86400  # seconds that a Mac's macOS update may wait before the manager hears of it
# Seconds after its join in which a server is still being set up: its service reads it as soon as it starts, which is
# before the join's updates, firewall and hardening (join.sh), so a reading of that time is no news.
JOIN_GRACE = 3600
# What the owner's Mac puts right by itself on a joined Linux server (the owner, 14 November 2026: "Yes, all of it",
# after a join kept password login and the manager asked the owner for a root command): the Mac app runs the join's
# hardening again there as root, over the SSH connection that it has to each server, in its first rounds after
# JOIN_GRACE, and tries six times at most (ServerHardening in the app). So the manager takes no step and raises no
# Needs-you item for these, and hears of them once more only when one still stands MENDED_WAIT after it was said. On
# the hub's own server too, by the hub's own read of it (HUB_HARDENING), from JOIN_GRACE after the hub's claim.
MENDED_BY_MAC = ("ssh", "npm")
# Three days: the app puts it right only while it runs on the owner's Mac, and a Mac can stay shut over a weekend
# (Friday evening to Monday morning is about 64 hours); and 3 days is UPDATES_STALLED, the hub's measure of a fact that
# should heal by itself and has not. On a Mac that runs, the app has done its six tries within about an hour.
MENDED_WAIT = 3 * 86400
MENDED_WORDS = ("The owner's Mac puts this right by itself: while the Founderizer app runs there, it runs the join's "
                "hardening again on this server, as root. Take no step for it and raise no Needs-you item: if it still "
                "stands in 3 days, the hub tells you again.")
MENDED_LATE = ("The owner's Mac has not put it right: it does so only while the Founderizer app runs there, and it "
               "stops after six tries. Tell the owner once with message_owner, in plain words and with no step by "
               "hand, and raise no Needs-you item: this server is a fleet machine, where agents run, and the owner's "
               "Mac is what puts its SSH and npm right, because the door's forms there do not change them.")
# The same two messages for the hub's own server, which no join hardened: until release 2026.11.441 the hub's installer
# did not harden it at all, and the owner's Mac gives it what every server of the fleet gets.
MENDED_WORDS_HUB = ("The owner's Mac puts this right by itself: while the Founderizer app runs there, it gives the hub's "
                    "own server the hardening of every fleet server, as root. Take no step for it and raise no Needs-you "
                    "item: if it still stands in 3 days, the hub tells you again.")
MENDED_LATE_HUB = ("The owner's Mac has not put it right: it does so only while the Founderizer app runs there, and it "
                   "stops after six tries. Tell the owner once with message_owner, in plain words and with no step by "
                   "hand, and raise no Needs-you item: this is the hub's own server, where the hub runs, and the "
                   "owner's Mac is what puts its SSH and npm right.")
WATCH = {"at": 0.0}
WATCH_WORDS = {                 # what stopped holding, and what holds again
    "quiet": ("it has sent no reading for 30 minutes", "it sends its readings again"),
    "firewall": ("its firewall is off", "its firewall is on"),
    "network": ("it is off the private network", "it is on the private network"),
    "ssh": ("its SSH lets passwords in", "its SSH takes keys only"),
    "npm": ("npm has no seven-day rule", "npm has its seven-day rule"),
    "updates_off": ("its automatic security updates are off", "its automatic security updates are on"),
    "updates": ("no security update has ended well on it for 3 days", "its security updates run again"),
    "restart": ("it has waited 7 days for a restart", "it no longer waits for a restart"),
    "disk": ("its disk is {share}% full ({used} of {total} GB)", "its disk is under 85% full"),
    "memory": ("{share}% of its memory is in use ({used} of {total} GB)", "its memory in use is under 85%"),
    "macos_update": ("a macOS update has waited 14 days: macOS has not installed it, and only the owner can, by Screen "
                     "Sharing with the Mac user's password", "its macOS update is installed"),
    "egress": ("its outgoing gate does not answer, so its agents reach the hub and nothing else (`journalctl -u "
               "fleet-egress` there says why)", "its agents' connections go out again"),
    "egress_table": ("its outgoing gate's table is not loaded, so its agents connect with no record (`journalctl -u "
                     "fleet-egress-rules` there says why; where it has no gate, root's `python3 -I "
                     "/usr/local/lib/fleet-vault/vault.py configure --egress on` there makes one, and on the hub's own "
                     "server where no gate step ran, the owner's Mac's next key swap round does)",
                     "its outgoing gate has its table again, or the gate is off"),
}
# Percent of a server's disk or memory (lifecycle.machine_load): it needs care from the first, and holds again under the
# second, so a figure that moves about 90 is said once (the owner, 4 November 2026: the manager must "see if there are
# issues").
LOAD_FULL, LOAD_EASED = 90, 85


def load_troubles(load, told, memory=True):
    """The disk and the memory of a server's newest reading that need care, as WATCH_WORDS keys. A Mac's memory is no
    trouble of its own: Activity Monitor's Memory Used says nothing of memory pressure (78% used while memory_pressure
    said 84% free), so it stays a figure on the screens."""
    found = []
    for key in ("disk", "memory") if memory else ("disk",):
        used, total = ((load or {}).get(f"{key}_{part}") for part in ("used", "total"))
        if used is None or not total:
            found += [key] if key in told else []       # a reading that cannot say keeps what was said
        elif used * 100 >= (LOAD_EASED if key in told else LOAD_FULL) * total:
            found.append(key)
    return found


def watch_words(key, load, ended=False):
    """The words of one WATCH_WORDS key, with the load's own figures in GB where the words carry them."""
    words = WATCH_WORDS[key][1 if ended else 0]
    if key in ("disk", "memory") and not ended:
        used, total = load[f"{key}_used"], load[f"{key}_total"]
        words = words.format(share=round(used * 100 / total), used=gb(used), total=gb(total))
    return words


def egress_troubles(server, t0, told=(), hub_own=False):
    """The server's facts of its outgoing gate, as WATCH_WORDS keys, from its own service's posts, each after two posts
    in a row (one is a restart, or a load that runs): "egress_table" while a gate that answers has no table in the
    kernel (its agents then connect with no record), and it holds while the gate does not answer; and "egress" while
    the gate does not answer and its table is there, so that the server's agents reach the hub and nothing else
    (VAULT.md, "The outgoing gate"). Only a post ends a fact: a server whose service posts nothing for SERVER_QUIET
    while it reads keeps what was said, and one that said that it has no gate (`--egress off`) has no row, so
    neither. `hub_own`: the hub's own server of a hub that takes agents, whose gate root's steps make (hub.sh,
    `hubsetup.py one-server`, and the owner's Mac's key swap round there): no row there is no gate, so its agents
    connect with no record, "egress_table" in the words that the manager has (the reads of the areas "Vault, keys and
    access", MUST 2, and "Door and security", M2, of 23 November 2026: a hub that took agents later had none, and
    nothing said so)."""
    row = q1("SELECT down, unloaded, reported FROM egress_servers WHERE server=?", (server,))
    if row is None:
        return {"egress_table"} if hub_own else set()
    if row["reported"] <= t0 - SERVER_QUIET:
        return set(told) & {"egress", "egress_table"}
    return {"egress_table"} if row["unloaded"] >= 2 else {"egress"} if row["down"] >= 2 else set()


def server_troubles(reading, joined, restart_since, t0):
    """What of the baseline a Linux server's reading says does not hold, as WATCH_WORDS keys. A fact that the reading
    does not carry (an older helper) or cannot read says nothing; the watch keeps a fault that was said while the
    reading leaves its fact out (left_out, READING_FACTS). A server with no good update yet counts from its join."""
    sec = reading.get("security") or {}
    found = [key for key, bad in (("firewall", sec.get("firewall") == "inactive"),
                                  ("network", sec.get("tailscale") is False),
                                  ("ssh", sec.get("ssh_keys_only") is False),
                                  ("npm", sec.get("npm_rule") is False),
                                  ("updates_off", sec.get("unattended_upgrades") is False)) if bad]
    if sec.get("unattended_upgrades") and ("upgraded_at" in sec or "os_updates" in sec):
        os_up = sec.get("os_updates") if isinstance(sec.get("os_updates"), dict) else None
        at = os_up.get("at") if os_up is not None and os_up.get("at") is not None else sec.get("upgraded_at")
        last = at if at is not None else joined
        if last is not None and t0 - last > UPDATES_STALLED:
            found.append("updates")
    if restart_since is not None and t0 - restart_since > RESTART_WAIT:
        found.append("restart")
    return found


# The hub's own server against the two facts that the owner's Mac puts right (the owner, 14 November 2026: "get some
# opus 5.5 extra thread to fix them"). That server has no server service, so no reading says how its SSH and npm stand,
# and a hub that was installed before its installer hardened it (hub.sh's step 15, release 2026.11.441) kept the SSH of
# its image. So the hub reads the two facts itself, as its own user, with the function that a server's service reads
# them with (lifecycle.hardening), on Linux only. That function runs systemctl, which can wait for systemd, so a thread
# reads them outside LOCK, one at a time, and the watch and GET /ui/servers read what it left.
HUB_KIND = "mac" if sys.platform == "darwin" else "linux"      # the hub's own machine: a hub runs on Linux or on a Mac
HUB_HARDENING = {"read": None, "thread": None}  # the newest read (lifecycle.hardening's facts and `at`), and the thread
HUB_CLAIM = "hub_claim"         # kv: the owner's address that the hub's claim wrote into team.json, and since when


def hub_hardening_read(t0):
    """Outside LOCK, in its own thread: the facts of the hub's own server as the hub's own user reads them
    (lifecycle.hardening), with the time of the pass that asked for them."""
    HUB_HARDENING["read"] = dict(lifecycle.hardening(), at=t0)
    HUB_HARDENING["upkeep"] = lifecycle.upkeep()        # a key of its own: the owner API hands `read` on whole


def hub_hardening_ask(t0):
    """Inside LOCK: a thread reads the hub's own server again (hub_hardening_read), on Linux and while no other read of
    it runs. The thread, else None."""
    if HUB_KIND != "linux" or (HUB_HARDENING["thread"] is not None and HUB_HARDENING["thread"].is_alive()):
        return None
    thread = HUB_HARDENING["thread"] = threading.Thread(target=hub_hardening_read, args=(t0,), name="hub-hardening",
                                                        daemon=True)
    thread.start()
    return thread


def hub_claimed(t0, keep=False):
    """When the owner's Mac that team.json names claimed this hub, or when its records were restored, if that is later.
    A claim (the install's, or a second one) writes that Mac's address into team.json before the hub starts, so the
    first pass of the watch that sees an address that it has not kept keeps it with its own time (keep: inside LOCK,
    the watch's own pass). A hub from before this record keeps the time of the oldest line of its log, which its first
    start wrote after its claim. None until the watch kept one."""
    owner = address_of_machine("owner")
    try:
        kept = json.loads(kv_get(HUB_CLAIM) or "{}")
    except ValueError:
        kept = {}
    kept = kept if isinstance(kept, dict) else {}
    at = kept.get("at") if kept.get("owner") == owner and isinstance(kept.get("at"), (int, float)) else None
    if at is None and keep:
        first = None if kept else q1("SELECT MIN(ts) AS t FROM log")["t"]
        at = first if isinstance(first, (int, float)) and first <= t0 else t0
        kv_set(HUB_CLAIM, json.dumps({"owner": owner, "at": at}))
    if at is None:
        return None
    try:
        restored = float(kv_get("restored_at") or 0)
    except ValueError:
        restored = 0.0
    return max(float(at), restored)


# The name in a reading of each fact that the owner's Mac puts right. A null says nothing (OpenSSH does not run there,
# or npm is not there). A reading that leaves one out cannot say: a server's service and the hub leave out
# ssh_keys_only when systemctl gives no answer (lifecycle.hardening), and a null there would end a fault that still
# stands with a false "in order again" and start its MENDED_WAIT again (14 November 2026, measured on the hub).
MENDED_FACTS = {"ssh": "ssh_keys_only", "npm": "npm_rule"}
# And in a joined server's own reading, the automatic updates too: its service leaves unattended_upgrades out when
# `systemctl is-enabled` gives no word (lifecycle.Lifecycle.security), so neither of the two faults that rest on it,
# "updates_off" and "updates", ends on that reading (15 November 2026, the owner's "Yes, fix it").
READING_FACTS = dict(MENDED_FACTS, updates_off="unattended_upgrades", updates="unattended_upgrades")


def left_out(security, told, facts=MENDED_FACTS):
    """The keys of facts that were said and that this reading leaves out: they hold."""
    return {k for k, fact in facts.items() if k in told and fact not in security}


def hub_hardening_troubles(read, claimed, told, t0):
    """SSH and npm of the hub's own server, as MENDED_BY_MAC keys, from the hub's own newest read while it counts
    (MACHINE_STALE, as a reading), from JOIN_GRACE after the hub's claim: its install hardens it after the claim, as a
    join hardens a server after that server's service starts. A null fact says nothing, as in a reading
    (server_troubles), and one that the read leaves out keeps what was said (left_out). With no read that counts, or
    before that hour, what was said holds."""
    if read is None or not 0 <= t0 - read["at"] < MACHINE_STALE or claimed is None or t0 - claimed < JOIN_GRACE:
        return {k for k in told if k in MENDED_BY_MAC}
    return {k for k, fact in MENDED_FACTS.items() if read.get(fact) is False} | left_out(read, told)


def hub_hardening_view(t0):
    """GET /ui/servers `hardening` on the hub's own row (owner API 1.170): the hub's newest read of its own server, when
    it was read and when the hub was claimed (hub_claimed), or None before the first read and on a hub on a Mac. The
    app's sweep reads it (ServerHardening); no page reads it."""
    read = HUB_HARDENING["read"]
    return dict(read, claimed_at=hub_claimed(t0)) if read else None


def server_watch_sweep(t0):
    """Inside LOCK, once a minute: each joined Linux server against its own baseline (server_troubles), from its
    newest reading, once its join is JOIN_GRACE old, and the disk and memory of every joined server and of the hub's
    own machine, which may have no service, a Mac's disk only (load_troubles), by the hub's own measurement also
    while a service of that machine is quiet. The SSH and npm of the hub's own server
    on Linux come from the hub's own read of it, also when that server has a service of its own
    (hub_hardening_troubles). SSH and npm that a reading or a read leaves out hold as they were said (left_out). A
    server with no agent whose reading stops is quiet; one with agents is offline_sweep's.
    The manager hears once when something stops holding and once when it holds again, and gives it first to the agent
    whose duty covers that server (the coordinator of the DevOps plan, 3 November 2026: the owner asked why he gets so
    many Needs-you items). Returns the thread that reads the hub's own server again, else None."""
    if t0 - WATCH["at"] < WATCH_EVERY:
        return None
    WATCH["at"] = t0
    # What the newest read of the hub's own server left, before this pass asks for the next one, which the next pass
    # reads: a pass never reads half of a read.
    hub_read, claimed = HUB_HARDENING["read"], hub_claimed(t0, keep=True)
    asked = hub_hardening_ask(t0)
    joined = {r["server"]: r["created"] for r in q("SELECT server, created FROM server_keys")}
    state = json.loads(kv_get("server_watch") or "{}")
    kept, hub_machine = {}, (TEAM.get("hub") or {}).get("machine")
    for name in server_names():
        own = name == hub_machine       # its disk holds the hub's records: the hub measures it, joined or not
        watched = name in joined and t0 - joined[name] >= JOIN_GRACE
        if not watched and not own:
            continue
        here = server_agents(name)
        reading = server_reading(name, here) if watched else None
        kind = HUB_KIND if own else server_kind(reading)
        if kind is None:
            continue
        load = server_load(name, reading, t0)
        was = state.get(name) or {}
        told, since, macos = set(was.get("told") or []), was.get("restart"), was.get("macos")
        if reading is None or kind == "mac":        # its load alone: the baseline is a joined Linux server's
            now_found = set(load_troubles(load, told, memory=kind != "mac"))
            update = (reading.get("security") or {}).get("macos_update") if reading else None
            if update is None:          # an older helper, or no file to read, says nothing: what was said holds
                waited = "macos_update" in told
            else:                       # since it was first seen waiting, a newer one in its place included
                macos = (macos or t0) if update.get("waiting") else None
                waited = macos is not None and t0 - macos >= MACOS_UPDATE_WAIT
            if waited:
                now_found.add("macos_update")
            # The hub's own server with no reading of a service of its own now: in the hour after that service's
            # record is made again (its installer's step after a lost key file, a restore that keeps the record) a
            # fault that only a reading says holds, where it ended with an "in order again" that nothing had read
            # (15 November 2026, seen on a real server by the session "One server for all: the hub's open parts").
            if own and reading is None:
                now_found |= told - {"disk", "memory", "macos_update"}
        elif reading["source"] == "server" and t0 - max(reading["reported_at"], STARTED) > SERVER_QUIET:
            now_found = (told - {"quiet"}) | ({"quiet"} if not here else set())    # nothing else is read while quiet
            if own:     # but the hub measures its own disk and memory itself (server_load), whatever its service says
                now_found = (now_found - {"disk", "memory"}) | set(load_troubles(load, told))
        else:
            sec = reading.get("security") or {}
            since = (since or t0) if sec.get("reboot_required") else None
            now_found = set(server_troubles(reading, joined[name], since, t0) + load_troubles(load, told))
            now_found |= left_out(sec, told, READING_FACTS)     # what this reading cannot say holds
            now_found |= egress_troubles(name, t0, told, hub_own=own and hub_shared(TEAM))
        if own and kind == "linux":     # its SSH and npm by the hub's own read, never by a reading of its service
            now_found = (now_found - set(MENDED_BY_MAC)) | hub_hardening_troubles(hub_read, claimed, told, t0)
        new, ended = sorted(now_found - told), sorted(told - now_found)
        mended = [k for k in new if k in MENDED_BY_MAC]         # the owner's Mac puts these right
        other = [k for k in new if k not in mended]
        if other:
            names = [shown_role(a) for a in here] if {"disk", "memory"} & set(other) else []    # what runs there
            runs = f" It runs {', '.join(names[:-1])} and {names[-1]}." if len(names) > 1 else \
                f" It runs {names[0]}." if names else ""
            emit(manager_name(), "say", f"[hub] The server {name} needs care: "
                                        f"{'; '.join(watch_words(k, load) for k in other)}.{runs} Give it to the agent "
                                        f"whose duty covers this server; fix it yourself when no duty covers it; raise "
                                        f"Needs-you only for a step that no agent can take.")
            log("hub", f"the server {name} needs care ({', '.join(other)}); the manager was told")
        if mended:
            emit(manager_name(), "say", f"[hub] The server {name} needs care: "
                                        f"{'; '.join(watch_words(k, load) for k in mended)}. "
                                        f"{MENDED_WORDS_HUB if own else MENDED_WORDS}")
            log("hub", f"the server {name} needs care ({', '.join(mended)}), which the owner's Mac puts right; the "
                       f"manager was told")
        # Since when what the owner's Mac puts right stands, and whether the manager heard that it still does.
        standing = [k for k in sorted(now_found) if k in MENDED_BY_MAC]
        mend = (was.get("mend") or t0) if standing else None
        late = bool(standing and was.get("late"))
        if standing and not late and t0 - mend >= MENDED_WAIT:
            emit(manager_name(), "say", f"[hub] The server {name} still needs care after 3 days: "
                                        f"{'; '.join(watch_words(k, load) for k in standing)}. "
                                        f"{MENDED_LATE_HUB if own else MENDED_LATE}")
            log("hub", f"the server {name} still needs care after 3 days ({', '.join(standing)}); the manager was told")
            late = True
        if ended:
            emit(manager_name(), "say", f"[hub] The server {name} is in order again: "
                                        f"{'; '.join(watch_words(k, None, ended=True) for k in ended)}.")
            log("hub", f"the server {name} is in order again ({', '.join(ended)})")
        if now_found or since or macos:
            kept[name] = dict({"told": sorted(now_found), "restart": since}, **({"macos": macos} if macos else {}),
                              **({"mend": mend} if mend else {}), **({"late": True} if late else {}))
    if kept != state:
        kv_set("server_watch", json.dumps(kept, sort_keys=True) if kept else None)
    return asked


def not_shareable(team, here):
    """The agents of a server that a second agent there would lock out: on a machine that agents share, a helper needs
    its own agent key (allowed), and a broker that serves several callers (broker_serves). An agent alone on its
    server may have neither, and nothing gives it one when another agent arrives."""
    return [n for n in here if not agent_key(n) or
            ((team["agents"].get(n) or {}).get("vault") == "broker" and not broker_serves(n, team))] if here else []


def installing(job, agent):
    """This server's newest job installs this agent now: the job gives it its key (install_key)."""
    return bool(job and job["state"] in JOB_OPEN and job["kind"] == "install" and job["agent"] == agent)


# ---------------------------------------------------------------- the outgoing gate's records
#
# Step 1 of agent-outgoing-connections-proposal.md (the owner's "Yes, all nine" of 17 November 2026). On a Linux server
# with the gate (vault.py, "the outgoing gate"), the server's own service takes the gate's counts with each of its
# readings and posts them here (POST /server/<name>/egress), each row named by its agent, which only that service can
# say: the gate counts by OS user, and the service user's key is one that no agent user reads. The hub keeps one row
# for each agent, registrable domain (the Public Suffix List, psl/), port, verdict and kind of address, with the DNS
# questions, the connections, the bytes in each direction, the first and the last time, the number of different full
# names under the domain and the length of its longest label, and those names up to EGRESS_NAMES_MOST. So the rows grow
# with the domains, not with the traffic, and many names with long labels under one domain show data that a program
# put into names. The owner reads them with GET /ui/hosts (his MCP server's fleet_read): nothing of it is on his screen
# (his decision 8). The hub never decides access by a record, and in this step its policy is "records" for each gate.

EGRESS_POLICY = {"version": 1, "mode": "records"}
EGRESS_ROWS_MOST = 2000         # rows of one post of a server
EGRESS_NAMES_MOST = 1000        # full names under one domain and agent; past it, `over` counts the rest
EGRESS_PAGE = 200               # rows of each agent on GET /ui/hosts when no agent is named
EGRESS_ONE_AGENT = 5000         # rows of the one agent that GET /ui/hosts?agent=<name> names
EGRESS_AGENT_ROWS = 20000       # rows that the hub keeps for one agent; past it a new one counts as EGRESS_MORE: the
                                # rows that the hub has stay, so an agent cannot push its own record out with new names
EGRESS_LOCAL_PORTS = 32768      # from this port on, the ports of the agent's own machine (class "local") are one port,
                                # 0, in its rows: Linux gives a program that asks for any free port one of 32768 to
                                # 60999, and no port from 49152 on is registered for a service, so such a port does
                                # not name one, and each start of a test server on a new one took a row of
                                # EGRESS_AGENT_ROWS for ever. A port below it names a service and keeps its row, as
                                # does each port of another machine
EGRESS_AGENT_NAMES = 50000      # full names that the hub keeps for one agent; past it no new one, and `over` says so
EGRESS_AGENT_VIAS = 20000       # rows of egress_vias that the hub keeps for one agent; past it no new one (the
                                # connection still counts in egress_hosts)
EGRESS_VERDICTS = ("pass", "busy")      # step 1 refuses no host: busy is an agent past its own limit of connections
EGRESS_CLASSES = ("", "public", "local", "metadata", "link-local", "fleet", "private", "reserved")
EGRESS_HELD = "(a name that holds the value of a login)"       # a name that secret_hit finds is kept as this
EGRESS_MORE = "(more hosts)"    # the gate's one row of a batch past its limits for an agent (vault.EGRESS_MORE)
PSL_FILE = os.path.join(CODE_DIR, "psl", "public_suffix_list.dat")


@functools.lru_cache(maxsize=1)
def public_suffixes():
    """(rules, wildcards, exceptions) of the Public Suffix List, each in its ASCII form. Both of its sections count:
    a name that a provider gives its users (github.io) is a registrable domain of each user."""
    rules, wild, exceptions = set(), set(), set()
    try:
        with open(PSL_FILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        lines = []
    for line in lines:
        rule = line.strip().lower()
        if not rule or rule.startswith("//"):
            continue
        kind = exceptions if rule.startswith("!") else wild if rule.startswith("*.") else rules
        rule = rule[1:] if rule.startswith("!") else rule[2:] if rule.startswith("*.") else rule
        try:
            rule = ".".join(label.encode("idna").decode("ascii") if not label.isascii() else label
                            for label in rule.split("."))
        except UnicodeError:
            continue
        kind.add(rule)
    return frozenset(rules), frozenset(wild), frozenset(exceptions)


def registrable_domain(host):
    """The registrable domain of a host's name by the Public Suffix List's own rule: the public suffix with one more
    label; the name itself when it is a public suffix; an address as it is."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    rules, wild, exceptions = public_suffixes()
    labels = host.lower().rstrip(".").split(".")
    for i in range(len(labels)):
        here = ".".join(labels[i:])
        if here in exceptions:
            return here
        if here in rules or (i + 1 < len(labels) and ".".join(labels[i + 1:]) in wild):
            return ".".join(labels[i - 1:]) if i > 0 else host
    return ".".join(labels[-2:])


def mcp_site():
    """registrable_domain, for the consent page of an MCP server on another host (mcp.discover). None without the Public
    Suffix List: each name of two labels would be one site then, also a shared one (github.io)."""
    return registrable_domain if public_suffixes()[0] else None


def egress_row(r, agents_here):
    """One row of a server's post, checked, or None."""
    if not isinstance(r, dict) or r.get("agent") not in agents_here:
        return None
    host, port, verdict, cls = r.get("host"), r.get("port"), r.get("verdict"), r.get("cls", "")
    numbers = [r.get(k, 0) for k in ("dns", "conns", "up", "down")]
    times = [r.get(k) for k in ("first", "last")]
    # a name as the gate read it: its case kept, and each byte of a label that is no letter, digit, - or _ as DNS's
    # own escape \DDD, so a name that carries data in its labels is kept and shown as it went out
    if not isinstance(host, str) or not 0 < len(host) <= 1024 or \
            (host != EGRESS_MORE and not re.fullmatch(r"[A-Za-z0-9_.:\[\]\\-]+", host)):
        return None
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port < 65536 or verdict not in \
            EGRESS_VERDICTS or cls not in EGRESS_CLASSES:
        return None
    if not all(isinstance(n, int) and not isinstance(n, bool) and 0 <= n < 2 ** 62 for n in numbers) or \
            not all(isinstance(t, (int, float)) and not isinstance(t, bool) for t in times):
        return None
    # the address that connected, where the gate's fallback took another one than the agent's destination: an IP
    # address with no scope (the gate strips it), else no `via`, and the row stays with its counts. ip_address takes
    # `fe80::1%<any text with no %>`, a new line too, and str() keeps it: a scope would be free text of the server's
    via = r.get("via")
    try:
        via = str(ipaddress.ip_address(via)) if isinstance(via, str) and len(via) <= 64 and "%" not in via else None
    except ValueError:
        via = None
    # the check of a login's value is exact, so it reads the name as it went out, and with its \DDD escapes undone
    # too (a value with '/', '+' or '=' in a label comes escaped); the hub keeps it in lower case
    plain = re.sub(r"\\([0-9]{3})", lambda m: chr(int(m.group(1)) % 256), host)
    host = host.lower() if not secret_hit(host, plain) else EGRESS_HELD   # before the transaction: secret_hit reads
    return dict(agent=r["agent"], host=host, port=0 if cls == "local" and port >= EGRESS_LOCAL_PORTS else port,
                verdict=verdict, cls=cls, via=via, **dict(zip(("dns", "conns", "up", "down"), numbers)),
                first=float(times[0]), last=float(times[1]))


def egress_keep(server, gate, rows, other_users, table=False, counted=True):
    """A server's post into the records, inside one transaction (DB.execute only: q and q1 commit at once). Its gate's
    state, and each row under its registrable domain. A name that holds a login's value came as EGRESS_HELD
    (egress_row): the record says that such a name left, and the hub keeps no copy of the value. table: root's word
    on the table, which the service posts when the gate does not answer; counted: the first part of a report, the one
    that moves the counts of the server watch."""
    in_transaction("egress_keep")
    # For the server watch (egress_troubles): `down`, the reports in a row whose gate did not answer, and `unloaded`,
    # the reports in a row with no table in the kernel, by the gate's word or, when it does not answer, by root's
    # (a service from before that word leaves `unloaded` as it was). Each report counts once, by its first part.
    was = DB.execute("SELECT down, unloaded FROM egress_servers WHERE server=?", (server,)).fetchone()
    down, unloaded = (was[0], was[1]) if was else (0, 0)
    if counted:
        loaded = gate.get("table") if gate is not None else table
        down = down + 1 if gate is None else 0
        if gate is not None or table is not False:
            unloaded = unloaded + 1 if loaded is None else 0
    DB.execute("INSERT INTO egress_servers(server,gate,other_users,reported,down,unloaded) VALUES(?,?,?,?,?,?) "
               "ON CONFLICT(server) DO UPDATE SET gate=excluded.gate, other_users=excluded.other_users, "
               "reported=excluded.reported, down=excluded.down, unloaded=excluded.unloaded",
               (server, json.dumps(gate) if gate is not None else None, other_users, now(), down, unloaded))
    counts, names, totals, vias = {}, {}, {}, {}    # counted once in each post, then kept here (the 4th review round)
    for r in rows:
        name = r["host"]
        domain = registrable_domain(name) if name not in (EGRESS_HELD, EGRESS_MORE) else name
        if r["agent"] not in counts:
            counts[r["agent"]] = DB.execute("SELECT COUNT(*) FROM egress_hosts WHERE agent=?",
                                            (r["agent"],)).fetchone()[0]
        if counts[r["agent"]] >= EGRESS_AGENT_ROWS and not DB.execute(
                "SELECT 1 FROM egress_hosts WHERE agent=? AND domain=? AND port=? AND verdict=? AND cls=?",
                (r["agent"], domain, r["port"], r["verdict"], r["cls"])).fetchone():
            name = domain = EGRESS_MORE                 # one row of the rest, so the hub's rows stay bounded
            r = dict(r, port=0)
        elif not DB.execute("SELECT 1 FROM egress_hosts WHERE agent=? AND domain=? AND port=? AND verdict=? AND "
                            "cls=?", (r["agent"], domain, r["port"], r["verdict"], r["cls"])).fetchone():
            counts[r["agent"]] += 1
        longest = max((len(label) for label in name.split(".")), default=0) if name not in (EGRESS_HELD,
                                                                                           EGRESS_MORE) else 0
        DB.execute("INSERT INTO egress_hosts(agent,domain,port,verdict,cls,dns,conns,up,down,first,last,longest,server) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent,domain,port,verdict,cls) DO UPDATE SET "
                   "dns=dns+excluded.dns, conns=conns+excluded.conns, up=up+excluded.up, down=down+excluded.down, "
                   "first=MIN(first,excluded.first), last=MAX(last,excluded.last), "
                   "longest=MAX(longest,excluded.longest), server=excluded.server",
                   (r["agent"], domain, r["port"], r["verdict"], r["cls"], r["dns"], r["conns"], r["up"], r["down"],
                    r["first"], r["last"], longest, server))
        if r.get("via") and domain != EGRESS_MORE:
            key = (r["agent"], domain, r["port"], r["verdict"], r["cls"], r["via"])
            if r["agent"] not in vias:
                vias[r["agent"]] = DB.execute("SELECT COUNT(*) FROM egress_vias WHERE agent=?",
                                              (r["agent"],)).fetchone()[0]
            there = DB.execute("SELECT 1 FROM egress_vias WHERE agent=? AND domain=? AND port=? AND verdict=? AND "
                               "cls=? AND via=?", key).fetchone()
            if there or vias[r["agent"]] < EGRESS_AGENT_VIAS:
                vias[r["agent"]] += 0 if there else 1
                DB.execute("INSERT INTO egress_vias(agent,domain,port,verdict,cls,via,conns,first,last,server) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent,domain,port,verdict,cls,via) DO UPDATE SET "
                           "conns=conns+excluded.conns, first=MIN(first,excluded.first), last=MAX(last,excluded.last), "
                           "server=excluded.server", (*key, r["conns"], r["first"], r["last"], server))
        if name == domain or DB.execute("SELECT 1 FROM egress_names WHERE agent=? AND domain=? AND name=?",
                                        (r["agent"], domain, name)).fetchone():
            continue
        if (r["agent"], domain) not in names:
            names[r["agent"], domain] = DB.execute("SELECT COUNT(*) FROM egress_names WHERE agent=? AND domain=?",
                                                   (r["agent"], domain)).fetchone()[0]
        if r["agent"] not in totals:
            totals[r["agent"]] = DB.execute("SELECT COUNT(*) FROM egress_names WHERE agent=?",
                                            (r["agent"],)).fetchone()[0]
        if names[r["agent"], domain] < EGRESS_NAMES_MOST and totals[r["agent"]] < EGRESS_AGENT_NAMES:
            DB.execute("INSERT INTO egress_names(agent,domain,name) VALUES(?,?,?)", (r["agent"], domain, name))
            names[r["agent"], domain] += 1
            totals[r["agent"]] += 1
        else:                           # a flag: the hub keeps no more names of this domain, and more came
            DB.execute("UPDATE egress_hosts SET over=1 WHERE agent=? AND domain=?", (r["agent"], domain))


EGRESS_COLUMNS = ("domain", "port", "verdict", "cls", "dns", "conns", "up", "down", "first", "last", "longest",
                  "server")


def hosts_view(agent=None):
    """GET /ui/hosts: each server's gate as its service last read it, and each agent's rows, the newest first. With an
    agent: that agent's rows only, each with its full names. `names` is counted here, from the kept names of the
    row's agent and domain, and `over` says that more names came than the hub keeps. `more` is the number of rows that
    the list leaves out, `rest` says how to read them, and `hosts_count` is the number of all rows: a list shorter than
    its count is the mark by which the owner's tools, those from before it too, say that an answer is not complete."""
    servers = [{"server": r["server"], "gate": json.loads(r["gate"]) if r["gate"] else None,
                "other_users": r["other_users"], "reported": r["reported"]}
               for r in q("SELECT server,gate,other_users,reported FROM egress_servers ORDER BY server")]
    names = [agent] if agent else [r["agent"] for r in q("SELECT DISTINCT agent FROM egress_hosts ORDER BY agent")]
    out = []
    for name in names:
        most = EGRESS_ONE_AGENT if agent else EGRESS_PAGE
        rows = [dict(r) for r in q("SELECT * FROM egress_hosts WHERE agent=? ORDER BY last DESC, domain LIMIT ?",
                                   (name, most))]
        total = q1("SELECT COUNT(*) AS n FROM egress_hosts WHERE agent=?", (name,))["n"]
        counted = {r["domain"]: r["n"] for r in q("SELECT domain, COUNT(*) AS n FROM egress_names WHERE agent=? "
                                                  "GROUP BY domain", (name,))}
        over = {r["domain"] for r in q("SELECT DISTINCT domain FROM egress_hosts WHERE agent=? AND over=1",
                                       (name,))}
        full = {}
        if agent:                               # the names of the rows shown, in parts: q holds the lock each time
            shown = sorted({r["domain"] for r in rows})
            for start in range(0, len(shown), 500):
                part = shown[start:start + 500]
                for r in q(f"SELECT domain, name FROM egress_names WHERE agent=? AND domain IN "
                           f"({','.join('?' * len(part))}) ORDER BY domain, name", (name, *part)):
                    full.setdefault(r["domain"], []).append(r["name"])
        hosts = []
        for r in rows:
            row = {k: r[k] for k in EGRESS_COLUMNS}
            row.update(names=counted.get(r["domain"], 0), over=1 if r["domain"] in over else 0)
            if r["cls"] == "local" and r["port"] == 0 and r["domain"] != EGRESS_MORE:
                row["ports_from"] = EGRESS_LOCAL_PORTS     # all ports of the own machine from this one on (egress_row)
            if agent:
                row["full_names"] = full.get(r["domain"], [])
            hosts.append(row)
        shown, _, at = name.partition(":deleted:")     # a deleted agent's records, once its name went free
        rest = ("The hub keeps the older rows, but no read gives them." if agent or at else
                f"A read with agent={shown} gives its newest {EGRESS_ONE_AGENT} rows.")
        out.append(dict({"agent": shown, "hosts": hosts, "hosts_count": total, "more": max(0, total - len(rows))},
                        **({"rest": rest} if total > len(rows) else {}), **({"deleted": float(at)} if at else {})))
    return {"servers": servers, "agents": out, "policy": EGRESS_POLICY}


def egress_local_merge(problems):
    """At the hub's start (migrate): the rows from before EGRESS_LOCAL_PORTS, one for each port of the agent's own
    machine, go into the row of port 0 that egress_row gives such a connection now. The counts add up and the first and
    the last time stay, as egress_keep adds a post to a row, and so do the longest label, the flag `over` and the server
    of the newest row. So an agent at EGRESS_AGENT_ROWS has room for a new name again before the first post.

    One transaction for each agent writes the new rows and takes the old ones out: a hub that stops in the middle has
    the rows of an agent as they were or merged, never both, and its next start goes on with the others. No mark says
    that it ran, because an older hub, after a rollback, writes such rows again: the next start of this code merges them
    too, and a start that finds none writes nothing."""
    old = " WHERE agent=? AND cls='local' AND port>=?"
    same = ("DO UPDATE SET conns=conns+excluded.conns, first=MIN(first,excluded.first), last=MAX(last,excluded.last), "
            "server=CASE WHEN excluded.last>=last THEN excluded.server ELSE server END")
    try:
        for r in read_rows("SELECT DISTINCT agent FROM egress_hosts WHERE cls='local' AND port>=?",
                           (EGRESS_LOCAL_PORTS,)):
            which = (r["agent"], EGRESS_LOCAL_PORTS)
            with transaction():
                DB.execute("INSERT INTO egress_hosts(agent,domain,port,verdict,cls,dns,conns,up,down,first,last,over,"
                           "longest,server) SELECT agent,domain,0,verdict,cls,dns,conns,up,down,first,last,over,"
                           f"longest,server FROM egress_hosts{old} ON CONFLICT(agent,domain,port,verdict,cls) {same}, "
                           "dns=dns+excluded.dns, up=up+excluded.up, down=down+excluded.down, "
                           "over=MAX(over,excluded.over), longest=MAX(longest,excluded.longest)", which)
                DB.execute("INSERT INTO egress_vias(agent,domain,port,verdict,cls,via,conns,first,last,server) SELECT "
                           f"agent,domain,0,verdict,cls,via,conns,first,last,server FROM egress_vias{old} "
                           f"ON CONFLICT(agent,domain,port,verdict,cls,via) {same}", which)
                DB.execute("DELETE FROM egress_hosts" + old, which)
                DB.execute("DELETE FROM egress_vias" + old, which)
    except Exception as e:      # build_schema raises nothing: the start goes on, and the next one tries again
        problems.append(f"the merge of the own machine's ports in egress_hosts: {e}")


# ---------------------------------------------------------------- the home reading (the session wall, slice 0)
#
# The owner, 20 November 2026 ("Yes, slice 0") of ~/dev/founderizer-plans/agent-runtime-settings-proposal-v2.md:
# today a session of an agent can write its whole home, and nothing records it (VAULT.md, "What a session writes on
# its own machine"). Each server's service now reads, as each agent's own user, a fixed set of what stays there
# (home_reading.py) and posts it with its reading. The hub keeps one row for each agent, kind and name: its size and
# digest, when the hub first saw it, when it last changed, when it was last seen and when it went. A process or a
# listener that is gone leaves no row. No message goes out of it: an agent sets its git name or installs a tool for
# good reasons, and nobody can judge a digest. The owner reads it with GET /ui/homes (his MCP server's fleet_read
# homes); nothing of it is on his screen. To undo it: the service's step goes, and nothing else depends on it.
HOME_KINDS = ("kit_head", "kit", "kit_git", "unit", "bin", "program", "site", "dot", "runtime", "cron", "process",
              "listener")
HOME_PASSING = ("process", "listener")      # kinds whose rows go when they are gone: they come and go with sessions
HOME_ITEMS_MOST = 4000          # items of one agent's reading that the hub takes
HOME_AGENT_ROWS = 6000          # rows that the hub keeps for one agent: at it, the oldest row that went makes room,
                                # and with none such no new row comes and `more` counts it
HOME_PAGE = 300                 # rows of each agent on GET /ui/homes when no agent is named
HOME_ONE_AGENT = HOME_AGENT_ROWS
HOME_NAME = re.compile(r"[\x20-\x7e]{1,420}")
HOME_HELD = "(a name that holds the value of a login)"
HOME_COLUMNS = ("kind", "name", "size", "sha256", "task", "first", "changed", "gone", "server")
HOME_KNOWN = {}                 # commit -> True: commits that the hub has (homes_view); an unknown one is asked again
HOME_HISTORY = {}               # (commit, the hub's revision) -> whether the commit is in the fleet's own history


def home_reading_checked(reading):
    """(the reading's own fields, its items) of one agent's posted home reading, each part checked as the input of a
    program that the agent's user can change; a reading that is no object, or that holds an error, keeps its error
    and no item."""
    if not isinstance(reading, dict):
        return {"error": "no reading"}, None
    error = reading.get("error")
    if error is not None:
        return {"error": " ".join(str(error).split())[:200]}, None
    read, more, items, cut = reading.get("read"), reading.get("more", 0), reading.get("items"), reading.get("cut", [])
    # the range first: a comparison is defined for any number, and an integer of 400 digits makes float() raise
    if isinstance(read, bool) or not isinstance(read, (int, float)) or not 0 <= read < 2 ** 40 or \
            isinstance(more, bool) or not isinstance(more, int) or not 0 <= more < 2 ** 31 or \
            not isinstance(items, list) or not isinstance(cut, list) or len(cut) > len(HOME_KINDS):
        return {"error": "a reading of another shape"}, None
    cut = sorted({k for k in cut if k in HOME_KINDS})
    kept = {}
    for item in items[:HOME_ITEMS_MOST]:
        if not isinstance(item, dict) or item.get("kind") not in HOME_KINDS or \
                not isinstance(item.get("name"), str) or not HOME_NAME.fullmatch(item["name"]):
            more += 1
            continue
        size, sha, task = item.get("size"), item.get("sha256"), item.get("task")
        if size is not None and (isinstance(size, bool) or not isinstance(size, int) or not 0 <= size < 2 ** 62):
            size = None
        if sha is not None and not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha)):
            sha = None
        if task is not None and not (isinstance(task, str) and re.fullmatch(r"T-[1-9][0-9]{0,17}", task)):
            task = None
        name = item["name"]
        if secret_hit(name):        # before the transaction; each such name stays a row of its own
            name = f"{HOME_HELD} {hashlib.sha256(name.encode()).hexdigest()[:12]}"
        kept[item["kind"], name] = (size, sha, task)
    if len(items) > HOME_ITEMS_MOST:
        cut = list(HOME_KINDS)          # the hub took only a part: of no kind can it say that something went
    return {"read": float(read), "more": min(2 ** 31 - 1, more + max(0, len(items) - HOME_ITEMS_MOST)), "cut": cut}, \
        kept


def home_keep(server, agent, reading, items):
    """One agent's home reading into the rows, inside one transaction (DB.execute only). A new item gets a row; an
    item whose size, digest or task moved, or that came back, gets the time that it changed; nothing else is written
    for an item that stayed the same. A file that the reading no longer has is gone, and a process or a listener that
    is gone leaves no row, in each kind that the reading did not cut at its bound (`cut`): what it left out of such a
    kind may still be there. A reading with an error keeps the rows as they are. At HOME_AGENT_ROWS, the oldest row of
    a file that went makes room for a new one, then the oldest row of a process or a listener that this reading does
    not have; with neither the new one is counted in `more`. A row of a file that is still there never goes."""
    in_transaction("home_keep")
    t0 = now()
    DB.execute("INSERT INTO home_readings(agent,server,read,reported,error,more) VALUES(?,?,?,?,?,?) "
               "ON CONFLICT(agent) DO UPDATE SET server=excluded.server, read=COALESCE(excluded.read, read), "
               "reported=excluded.reported, error=excluded.error, more=excluded.more",
               (agent, server, reading.get("read"), t0, reading.get("error"), reading.get("more", 0)))
    if items is None:
        return
    have = {(r[0], r[1]): (r[2], r[3], r[4], r[5]) for r in DB.execute(
        "SELECT kind, name, size, sha256, task, gone FROM home_items WHERE agent=?", (agent,))}
    count, left = len(have), 0
    # what can make room at the bound, the first last (pop): the rows of files that went, the oldest first, then the
    # rows of processes and listeners that this reading does not have; never a row that this reading has
    room = None
    for (kind, name), (size, sha, task) in items.items():
        was = have.get((kind, name))
        if was is None:
            if count >= HOME_AGENT_ROWS:
                if room is None:        # read once for each reading, so a reading of many new names costs one query
                    room = [key for key in ((r[0], r[1]) for r in DB.execute(
                        "SELECT kind, name FROM home_items WHERE agent=? AND gone IS NOT NULL ORDER BY gone",
                        (agent,))) if key not in items]
                    room += sorted(key for key in have if key[0] in HOME_PASSING and key not in items)
                    room.reverse()
                if not room:
                    left += 1           # a row of a file that is still there never goes
                    continue
                old = room.pop()
                DB.execute("DELETE FROM home_items WHERE agent=? AND kind=? AND name=?", (agent, old[0], old[1]))
                have.pop(old, None)
                count -= 1
            count += 1
            DB.execute("INSERT INTO home_items(agent,kind,name,size,sha256,task,first,changed,server) "
                       "VALUES(?,?,?,?,?,?,?,?,?)", (agent, kind, name, size, sha, task, t0, t0, server))
        elif was[:3] != (size, sha, task) or was[3] is not None:
            DB.execute("UPDATE home_items SET size=?, sha256=?, task=?, changed=?, gone=NULL, server=? WHERE agent=? "
                       "AND kind=? AND name=?", (size, sha, task, t0, server, agent, kind, name))
    cut = set(reading.get("cut") or ())
    for (kind, name), was in have.items():
        if (kind, name) in items or kind in cut:
            continue
        if kind in HOME_PASSING:
            DB.execute("DELETE FROM home_items WHERE agent=? AND kind=? AND name=?", (agent, kind, name))
        elif was[3] is None:
            DB.execute("UPDATE home_items SET gone=? WHERE agent=? AND kind=? AND name=?", (t0, agent, kind, name))
    if left:
        DB.execute("UPDATE home_readings SET more=MIN(more+?, 2147483647) WHERE agent=?", (left, agent))


def home_commit_known(rev):
    """True when the hub has this commit. A commit that it has stays known; an unknown one is asked again at the next
    view, so an agent's random HEAD costs one git call for each view and no memory."""
    if HOME_KNOWN.get(rev):
        return True
    if git_kit("cat-file", "-e", f"{rev}^{{commit}}")[0] != 0:
        return False
    if len(HOME_KNOWN) > 4096:
        HOME_KNOWN.clear()
    HOME_KNOWN[rev] = True
    return True


@functools.lru_cache(maxsize=8192)
def home_release_sha(rev, path):
    """The SHA-256 of a kit file at the release `rev`, a commit that the hub has (home_commit_known), or "" when that
    release has no such file: what homes_view compares an agent's kit file with."""
    data = git_blob(rev, path)
    return hashlib.sha256(data).hexdigest() if data is not None else ""


def home_in_history(rev):
    """True when a checkout's HEAD is a commit of the fleet's own configuration history (an ancestor of the hub's
    revision, or that revision), False for another commit (a local commit, or one that the hub does not have). Kept
    for each pair of the commit and the hub's revision, so each view asks git once for each new pair."""
    hub_rev = kit_revision()
    if not hub_rev:
        return None
    key = (rev, hub_rev)
    if key not in HOME_HISTORY:
        if len(HOME_HISTORY) > 4096:
            HOME_HISTORY.clear()
        HOME_HISTORY[key] = rev == hub_rev or (home_commit_known(rev) and
                                               git_kit("merge-base", "--is-ancestor", rev, hub_rev)[0] == 0)
    return HOME_HISTORY[key]


def homes_view(agent=None):
    """GET /ui/homes: each agent's last home reading and its rows, the last changed first. A kit file has `release`:
    "same" or "differs" from that file at the commit that its checkout's HEAD names, "absent" when that commit has no
    such file, or "unknown" when the hub does not have that commit or the reading gave no digest. A checkout's HEAD
    (kit_head) has `release`: "same" when it is a commit of the fleet's own configuration history (home_in_history),
    "differs" for another commit, "unknown" with none. A process's row has `task_open` when it names a task."""
    names = [agent] if agent else [r["agent"] for r in q("SELECT agent FROM home_readings ORDER BY agent")]
    out = []
    for name in names:
        reading = q1("SELECT * FROM home_readings WHERE agent=?", (name,))
        most = HOME_ONE_AGENT if agent else HOME_PAGE
        rows = [dict(r) for r in q("SELECT * FROM home_items WHERE agent=? ORDER BY changed DESC, kind, name LIMIT ?",
                                   (name, most))]
        total = q1("SELECT COUNT(*) AS n FROM home_items WHERE agent=?", (name,))["n"]
        heads = {r["name"]: r["sha256"] for r in q("SELECT name, sha256 FROM home_items WHERE agent=? AND "
                                                   "kind='kit_head'", (name,))}
        known = {h: home_commit_known(h) for h in set(heads.values()) if h and len(h) == 40}
        tasks = {r["task"] for r in rows if r["task"]}
        open_tasks = {tref(r["id"]) for r in q(f"SELECT id FROM tasks WHERE id IN "
                                                 f"({','.join('?' * len(tasks))}) AND state NOT IN "
                                                 f"({','.join('?' * len(TERMINAL))})",
                                                 (*(parse_task(t) for t in tasks), *TERMINAL))} if tasks else set()
        items = []
        for r in rows:
            row = {k: r[k] for k in HOME_COLUMNS}
            if r["kind"] == "kit":
                top, _, path = r["name"].partition("/")
                head = heads.get(top)
                expected = home_release_sha(head, path) if known.get(head) and "\\" not in path else None
                row["release"] = ("unknown" if expected is None or r["sha256"] is None else
                                  "absent" if expected == "" else "same" if expected == r["sha256"] else "differs")
            elif r["kind"] == "kit_head":
                history = home_in_history(r["sha256"]) if r["sha256"] and len(r["sha256"]) == 40 else None
                row["release"] = "unknown" if history is None else "same" if history else "differs"
            if r["task"]:
                row["task_open"] = r["task"] in open_tasks
            items.append(row)
        out.append({"agent": name, "server": reading["server"] if reading else None,
                    "read": reading["read"] if reading else None, "reported": reading["reported"] if reading else None,
                    "error": reading["error"] if reading else None, "items": items,
                    "more": max(0, total - len(rows)) + (reading["more"] if reading else 0)})
    return {"agents": out}


def servers_view():
    """GET /ui/servers: each server with its kind, address, agents, newest reading, availability (why: the codes of
    what stops a new agent) and newest job; whether the hub's own server takes agents (hub_shared), and the step
    of the slider that the owner chose last (shape); on the hub's own
    row the hub's own read of its server (hardening); on each row how the fleet reaches that server, by its own record
    (access); and the state of the newest join code."""
    t0, desired, applied = now(), kit_revision(), applied_release()[0]
    expire_server_jobs(t0)
    team, hub_machine = TEAM, (TEAM.get("hub") or {}).get("machine")
    keys = {r["server"] for r in q("SELECT server FROM server_keys")}
    out = []
    for name in server_names(team):
        here, entry = server_agents(name, team), (team.get("servers") or {}).get(name) or {}
        ways = (team.get("access") or {}).get(name) or {}
        reading = server_reading(name, here)
        load = server_load(name, reading, t0)       # beside the reading, which the hub's own machine may not have
        if reading:                     # the reading's Fleet files are the hub's: same_code, as for a helper
            reading["current"] = same_code(reading["revision"], desired) if reading["revision"] and desired else None
            # the hub's one decision from its service's last start check (start_refused); a helper's reading has none
            reading["release_refused"] = start_refused(reading["start_check"], reading["revision"], reading["stale"],
                                                       desired, applied)
            del reading["load"]
        job = q1("SELECT * FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1", (name,))
        # An agent there already: a new one needs a service that gives it its key, and a server where nobody else has
        # root (add_server_agent).
        # One OS user for each agent: a Mac runs one, so a Mac with an agent says one_per_mac, and has_agent with it,
        # by which an app of today draws no line for that normal state; a server whose agent runs as its service's
        # user takes none, and one whose reading names the other system is refused with its own sentence when an
        # agent goes there (placement_refusal).
        kind = entry.get("kind") or server_kind(reading)
        why = (["hub_machine"] if name == hub_machine and not hub_shared(team) else []) + \
            (["one_per_mac", "has_agent"] if here and kind == "mac" else
             ["has_agent"] if here and INSTALL_KEY not in server_features(name) else
             ["agent_not_ready"] if [n for n in not_shareable(team, here) if not installing(job, n)] or
             service_user_agents(here) else []) + \
            (["fix_holder"] if fix_holders(team, name) else []) + \
            (["door_caller"] if door_callers_at(team, name) else []) + \
            (["manager_alone"] if manager_alone_on(team, name) else [])      # owner API 1.336: no agent beside it
        if name not in keys:
            why.append("no_service")
        elif reading is None or reading["source"] != "server":
            why.append("no_reading")
        elif reading["stale"]:
            why.append("offline")
        if job and job["state"] in JOB_OPEN:
            why.append("busy")
        out.append({"name": name, "kind": entry.get("kind") or server_kind(reading),
                    "address": team["addresses"][name], "user": entry.get("user") or (reading or {}).get("user"),
                    "hub": name == hub_machine, "joined": name in keys, "agents": here, "reading": reading,
                    "load": load, "available": not why, "why": why, "job": job_view(job, team),
                    # owner API 1.186: the providers of an account with a kind that this server can take now
                    "model_providers": server_model_providers(team, name),
                    # owner API 1.170: the hub's own read of its own server, for the app's sweep and no page
                    "hardening": hub_hardening_view(t0) if name == hub_machine else None,
                    # owner API 1.173: how the fleet reaches this server, by its own record (team.json "access"), as
                    # GET /ui/machines gives it for a server that an agent runs on. A server need run no agent, and
                    # then, of the pages that the app reads for it, only GET /ui/vault has it, and only for the hub's
                    # own server: the row's `user` is the OS user of the server's service and its agents, and can
                    # differ from the SSH user. Always an object, so a row without the key is a hub from before it.
                    "access": {"ssh": {"user": ways["ssh_user"], "port": ways.get("ssh_port", 22)}
                               if ways.get("ssh_user") else None},
                    # F17's SP1: the address that a client's install of this server reached at its last step, while
                    # the server is at it (install_ended_keep); a plain mark that proves nothing
                    "install_ended": install_ended_view(name, team),
                    # owner API 1.183, Part B of the changed key swap: the word (the app's reading), the owner's wish,
                    # the agents whose keys with a site hold a switch for the owner's word, and the app's last
                    # reading's reason and time
                    **server_key_swap_view(name, team)})
    return {"desired_revision": desired, "servers": out, "apps": app_servers_view(team),
            "hub_shared": hub_shared(team), "shape": shape_view(team), "model_providers": model_providers_view(),
            "join": join_view(q1("SELECT * FROM join_codes ORDER BY id DESC LIMIT 1"), t0)}


def server_key_swap_view(name, team):
    """The key swap fields of one row of GET /ui/servers (key_swap_waits, the section of server_key_swap)."""
    entry, read = (team.get("servers") or {}).get(name) or {}, key_swap_read(name) or {}
    return {"key_swap": entry.get("key_swap") is True, "key_swap_wish": entry.get("key_swap_wish"),
            "key_swap_waits": key_swap_waits(name, team), "key_swap_reason": read.get("reason"),
            "key_swap_read_at": read.get("at")}


def app_servers_view(team):
    """GET /ui/servers "apps" (version 1.122): each server for apps, which no agent runs on and agents reach through the
    door: a host that an agent holds and that is no machine of the fleet, or one that the owner added for apps and
    whose door parts the app reported. Its holders with their levels, and the app's last word about its door parts. In
    the list of machines it would leave the order in which the app puts the door's parts on servers
    (DoorHosts.order)."""
    machines = set(team.get("addresses") or {})
    held = {}
    for name, a in sorted((team.get("agents") or {}).items()):
        for host, level in sorted((a.get("servers") or {}).items()):
            if host not in machines and level != "patch":       # patch is a machine of the fleet's: no server for apps
                held.setdefault(host, []).append({"agent": name, "level": level})
    words = {}
    for row in q("SELECT k, v FROM kv WHERE k LIKE 'door_host:%'"):
        with contextlib.suppress(ValueError, TypeError, AttributeError):
            word = json.loads(row["v"])
            words[row["k"][len("door_host:"):]] = {k: word[k] for k in ("state", "said", "at", "added") if k in word}
    names = sorted(set(held) | {h for h, w in words.items() if w.get("added") is True and h not in machines})
    # owner feature door_mode_set: the mode of the owner's newest signed statement of each server that the hub
    # carries (auto with no statement), when he signed it, and what the door itself says that it keeps
    # the door's word is null while the door does not answer the hub's read of its record: an old word is no word
    modes, said = door_modes_held(), {} if DOOR["error"] is not None else door_modes_word() or {}

    def door_says(h):
        word = said.get(h)
        return word.get("mode") if isinstance(word, dict) and word.get("mode") in DOOR_MODES else None

    def door_says_at(h):
        # owner feature door_auto: the time of the statement whose mode the door keeps, so that the app tells "the
        # door took this statement" from "the door said that mode before" (null while the door's word gives none)
        word = said.get(h)
        at = word.get("at") if door_says(h) is not None else None
        return at if type(at) is int else None

    def door_says_why(h):
        # T-13475: why the door does not honour the owner's kept Full access, or reset the server to Auto, in the
        # hub's words (DOOR_MODE_WHY), or null
        word = said.get(h)
        why = word.get("why") if door_says(h) is not None else None
        return DOOR_MODE_WHY.get(why) if isinstance(why, str) else None

    def shown_mode(h):
        # T-13475: the mode shows what the door's own word says, in both directions: the hub checks no signature, and
        # on 20 December 2026 it showed Full for five servers whose Full access no door honoured; a signed Auto that the
        # door has not taken (it still says Full) shows Full, because a root script with no box still runs there with no
        # yes. mode_signed keeps what the owner signed last, and mode_at its time, which the Mac's next statement must
        # pass. With no word of the door's (none yet, or the door does not answer) it shows the signed mode, as
        # before, and mode_door is null: nothing in effect is inferred from the signature alone.
        signed = modes[h]["mode"] if h in modes else "auto"
        return door_says(h) or signed
    return [{"name": h, "holders": held.get(h, []), "door": words.get(h),
             "mode": shown_mode(h), "mode_signed": modes[h]["mode"] if h in modes else "auto",
             "mode_at": modes[h]["at"] if h in modes else None,
             "mode_door": door_says(h), "mode_door_at": door_says_at(h), "mode_door_why": door_says_why(h)}
            for h in names]


# ---- the owner's Release B collection reads (SPEC-V34 B3 and B4)
#
# GET /ui/resources, /ui/machines, /ui/servers, /ui/tasks/<id>/events, /ui/mobile/chat/<agent> and /ui/history take
# optional Release B parameters (filters, cursors, slices) for the owner's MCP adapters and for a shell. Three forms
# (3.A1.3, the fifth category): a call with none of them, without clean_hidden=1 and without mcp_pack=2, gets the
# answer of before, byte for byte; clean_hidden=1 alone keeps that answer's order and pages and adds only step 2 (the
# hidden characters, hidden_counted), `_mcp_meta` and applied ["clean_hidden"]; any Release B parameter applies it and
# echoes `applied`, with every item whole. Only mcp_pack=2 packs the answer into OWNER_PACK_MOST double-encoded bytes
# (3.A1.1), with at least one item while one is left (the floor of B3), and gives a long item of a list that has a read
# of one item as its start and digest, which that read gives in full, bound to the digest. scrub() first, always.
OWNER_PACK_ITEM_MOST = 16000        # double-encoded bytes of one item of a packed page above which it is a preview
OWNER_PREVIEW_MOST = 1500           # double-encoded bytes of the start of a long item's text (text_preview)
OWNER_SLICE_CHARS = 8000            # characters of one slice at most (char_limit)
OWNER_PAGE_LIMIT = 50               # items of one list of a collection when the call gives no limit
OWNER_PACK_SLACK = 512              # bytes that packing keeps free for the page's cursors and counts (checked after)
OWNER_TOKEN_MOST = 8192             # characters of an opaque cursor that the hub reads at most
OWNER_DIGEST = re.compile(r"[0-9a-f]{64}")


def owner_b_form(query, names, where):
    """The Release B form of one read that the call asks for (SPEC-V34 B3): None for the call of before (no parameter
    of `names`, no clean_hidden=1, no mcp_pack), else {given, clean, packed, paged, where, applied}. `paged`: a
    Release B parameter or mcp_pack=2, which give the Release B pages; without it the form is clean_hidden=1 alone.
    Each name is read once, in its order, before any check, so a route reads the same words whatever their values.
    Refusal 400 for a clean_hidden other than 0 or 1 and an mcp_pack other than 2."""
    given = [key for key in names if key in query]
    clean = owner_read_flag(query, "clean_hidden")
    packed = "mcp_pack" in query
    if packed and query["mcp_pack"] != "2":
        raise Refusal(400, "mcp_pack must be 2")
    if not (given or clean or packed):
        return None
    return {"given": given, "clean": clean, "packed": packed, "paged": bool(given) or packed, "where": where,
            "applied": owner_read_applied(query, (*names, "clean_hidden", "mcp_pack"))}


def owner_b_limit(query, most, default):
    """The `limit` of a Release B page: 1 to `most`, `default` when the call gives none."""
    return owner_read_number(query, "limit", 1, most) if "limit" in query else default


def owner_b_text(query, key, most=256):
    """A text parameter of a Release B read (a name, a cursor of a name): None when absent, else 1 to `most`
    characters."""
    value = query.get(key)
    if value is not None and not 0 < len(value) <= most:
        raise Refusal(400, f"{key} must be a text of 1 to {most} characters")
    return value


def owner_b_chars(query):
    """(char_offset, char_limit) of a slice, checked: char_offset 0 to OWNER_READ_MAX (0 when absent), char_limit 1 to
    OWNER_SLICE_CHARS (OWNER_SLICE_CHARS when absent)."""
    return (owner_read_number(query, "char_offset", 0, OWNER_READ_MAX) if "char_offset" in query else 0,
            owner_read_number(query, "char_limit", 1, OWNER_SLICE_CHARS) if "char_limit" in query
            else OWNER_SLICE_CHARS)


def owner_b_digest(query, key):
    """The digest parameter `key` of a slice: required, 64 lowercase hex digits."""
    value = query.get(key)
    if value is None or not OWNER_DIGEST.fullmatch(value):
        raise Refusal(400, f"{key} is required: the 64 hex digits that the page gave")
    return value


def owner_b_scrub(value, form):
    """Mask whole values before display or packing. Record any change for the page's _mcp_meta."""
    safe = scrub(value)
    if form is not None and form["clean"] and safe != value:
        form["masked"] = True
    return safe


def owner_clean_only(answer, form):
    """clean_hidden=1 alone on a Release B route (SPEC-V34 B3): the answer of before, after scrub(), in its order and
    whole, with step 2 on each text, applied ["clean_hidden"] and `_mcp_meta`."""
    shown = OwnerShown(True, form["where"])
    out = shown.walk(answer)
    out.update(applied=form["applied"], _mcp_meta=shown.meta(form.get("masked")))
    return out


def owner_pack(items, answer, fit=None, floor=True, slack=OWNER_PACK_SLACK):
    """mcp_pack=2 (SPEC-V34 B3): the leading items of `items` (after steps 1 and 2) that the page answer(kept) has room
    for within OWNER_PACK_MOST double-encoded bytes, as the page gives them. fit(item, room, first): the item within
    `room` bytes (whole, or as a preview of a long item), or None when it has no room; without fit each item is whole
    or not given. With `floor` the first item is given even when the page is then larger: a page moves on while an
    item is left, and a list with no read of one item gives that item whole (the adapter passes such a page on)."""
    kept = []
    used = mcp_double_bytes(answer(kept)) + slack
    for item in items:
        room = OWNER_PACK_MOST - used - (1 if kept else 0)
        first = floor and not kept
        one = fit(item, room, first) if fit else item
        if one is None:
            break
        cost = mcp_double_bytes(one) - 2            # its bytes inside the list: no quotes of its own
        if cost > room and not first:
            break
        kept.append(one)
        used += cost + (1 if len(kept) > 1 else 0)
    while len(kept) > (1 if floor else 0) and mcp_double_bytes(answer(kept)) > OWNER_PACK_MOST:
        kept.pop()
    return kept


def owner_preview(item, key, room, marks):
    """A long item of a packed page as its preview (SPEC-V34 B3): `item` without its text `key`, with `marks` (the
    whole text's length, digest and cut mark) and text_preview, the start of that text (after step 2) within
    OWNER_PREVIEW_MOST bytes and within what `room` leaves."""
    out = dict({k: v for k, v in item.items() if k != key}, **marks, text_preview="")
    left = room - (mcp_double_bytes(out) - 2) + owner_read_bytes("")
    out["text_preview"] = owner_read_cut(item.get(key) or "", max(0, min(OWNER_PREVIEW_MOST, left)))
    return out


def owner_slice(whole, offset, limit, answer, packed):
    """Return the requested characters after scrub(). Only mcp_pack=2 limits the slice by encoded size."""
    total, start = len(whole), min(offset, len(whole))
    low, high = (1 if start < total else 0), min(limit, total - start)
    if not packed:
        return answer(start, high)
    while low < high:
        mid = (low + high + 1) // 2
        if mcp_double_bytes(answer(start, mid)) <= OWNER_PACK_MOST:
            low = mid
        else:
            high = mid - 1
    return answer(start, low)


def owner_slice_fields(whole, start, n, offset, shown):
    """The fields of a slice that answer(start, n) gives (owner_slice): its place, its count and its text, after step 2
    (`shown`, an OwnerShown)."""
    more = start + n < len(whole)
    return {"char_offset": offset, "chars_returned": n, "total_chars": len(whole),
            "next_char_offset": start + n if more else None, "more": more, "text": shown.text(whole[start:start + n])}


def owner_token(value):
    """An opaque cursor of a Release B page (3.A4.5): its JSON list, base64url without padding."""
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def owner_token_read(query, key, size):
    """The JSON list of `size` values of the opaque cursor `key` (owner_token), or a Refusal 400 for a text that is no
    such cursor. The caller checks each value's type and range before SQLite binds it, and its db."""
    text = query.get(key) or ""
    try:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", text) or len(text) > OWNER_TOKEN_MOST:
            raise ValueError(key)
        value = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, list) or len(value) != size or not isinstance(value[0], str):
        raise Refusal(400, f"{key} is not a cursor that this hub gave")
    return value


def owner_token_number(value, low=1):
    """A whole number of a decoded cursor, `low` to OWNER_READ_MAX (no bool), else None."""
    return value if type(value) is int and low <= value <= OWNER_READ_MAX else None


def owner_token_time(value):
    """A time of a decoded cursor: a finite number (no bool), else None."""
    if type(value) is int:
        return value if -2 ** 63 <= value <= OWNER_READ_MAX else None
    return value if type(value) is float and math.isfinite(value) else None


def owner_lists(answer, parts, form):
    """One page of a collection read in its Release B form (SPEC-V34 B3), after scrub(): `answer`, the whole answer;
    `parts`, for each of its lists in page order, (key, the eligible items in page order, more key, next key, the
    item's field that the next cursor is, how many are eligible: None for len(items), else items holds the first
    ones). Each list gives up to form["limit"] items, whole; with mcp_pack=2 they are
    packed in that order into OWNER_PACK_MOST double-encoded bytes, a later list into the room that the earlier ones
    leave, and the first item of the page is given even when it alone is larger (the floor of B3: none of these lists
    has a read of one item). With clean_hidden=1, step 2 on each text and `_mcp_meta`."""
    shown = OwnerShown(form["clean"], form["where"])
    keys = [part[0] for part in parts]
    head = {key: [] if key in keys else shown.walk(value) for key, value in answer.items()}
    rows, forks, counts, taken = {}, {}, {}, {}
    for key, items, _, _, _, count in parts:
        counts[key], rows[key], forks[key] = len(items) if count is None else count, [], []
        for item in items[:form["limit"]]:
            mine = shown.fork()
            rows[key].append(mine.walk(item))
            forks[key].append(mine)
        taken[key] = rows[key]

    def page():
        out, total = dict(head), shown.fork()
        total.add(shown)
        for key in keys:
            out[key] = taken[key]
            for mine in forks[key][:len(taken[key])]:
                total.add(mine)
        for key, _, more_key, next_key, field, _ in parts:
            more = len(taken[key]) < counts[key]
            out[more_key] = more
            out[next_key] = taken[key][-1][field] if more and taken[key] else None
        out["applied"] = form["applied"]
        if form["clean"]:
            out["_mcp_meta"] = total.meta(form.get("masked"))
        return out

    if form["packed"]:
        for key in keys:
            taken[key] = []
        for key in keys:
            def trial(kept, key=key):
                taken[key] = kept
                return page()
            taken[key] = owner_pack(rows[key], trial, floor=not any(taken[k] for k in keys))
    return page()


# GET /ui/machines (SPEC-V34 B3.2): agent (that agent's machine), server (the agents of that machine), limit (1 to 100,
# 50) and after_name (the agents whose name is after it). The Release B form gives the rows in the order of their
# agent's name, which is unique.
MACHINES_READ = ("agent", "server", "limit", "after_name")


def machines_read_form(query):
    """The Release B form of GET /ui/machines that the call asks for (owner_b_form), checked: a Refusal 400."""
    form = owner_b_form(query, MACHINES_READ, "a machine")
    if form is None or not form["paged"]:
        return form
    agent = query.get("agent")
    if agent is not None and not AGENT_NAME.match(agent):
        raise Refusal(400, "agent must be an agent's name")
    form.update(agent=agent, server=owner_b_text(query, "server"), after=owner_b_text(query, "after_name"),
                limit=owner_b_limit(query, 100, OWNER_PAGE_LIMIT))
    return form


def machines_read(answer, form):
    """Filter the machine status rows by agent and server. Page in agent name order only for Release B."""
    if not form["paged"]:
        return owner_clean_only(answer, form)
    rows = [row for row in answer["machines"] if form["agent"] in (None, row["agent"]) and
            form["server"] in (None, row["machine"]) and (form["after"] is None or row["agent"] > form["after"])]
    rows.sort(key=lambda row: row["agent"])
    return owner_lists(answer, [("machines", rows, "more", "next_after_name", "agent", None)], form)


# GET /ui/servers (SPEC-V34 B3.3): server (a name: that server or that server for apps), section (servers | apps),
# limit (1 to 100, 50, for each list), after_name (servers whose name is after it) and after_app (the same for apps).
# The Release B form gives both lists in name order, each with its own cursor.
SERVERS_READ = ("server", "section", "limit", "after_name", "after_app")


def servers_read_form(query):
    """The Release B form of GET /ui/servers that the call asks for (owner_b_form), checked: a Refusal 400 for a
    section that is neither, both cursors, or a cursor of the other section."""
    form = owner_b_form(query, SERVERS_READ, "a server")
    if form is None or not form["paged"]:
        return form
    section, server = query.get("section"), owner_b_text(query, "server")
    after_name, after_app = owner_b_text(query, "after_name"), owner_b_text(query, "after_app")
    if section not in (None, "servers", "apps"):
        raise Refusal(400, "section must be servers or apps")
    if after_name is not None and after_app is not None:
        raise Refusal(400, "after_name pages the servers and after_app the apps: give one of them")
    if after_name is not None and section == "apps" or after_app is not None and section == "servers":
        raise Refusal(400, "after_name goes with section=servers and after_app with section=apps")
    section = section or ("servers" if after_name is not None else "apps" if after_app is not None else None)
    form.update(section=section, server=server, after_name=after_name, after_app=after_app,
                limit=owner_b_limit(query, 100, OWNER_PAGE_LIMIT))
    return form


def servers_read(answer, form):
    """GET /ui/servers in its Release B form (servers_read_form): `answer`, the answer of before after scrub()."""
    if not form["paged"]:
        return owner_clean_only(answer, form)

    def eligible(items, after, section):
        if form["section"] not in (None, section):
            return []
        return [s for s in sorted(items, key=lambda s: s["name"]) if (form["server"] is None or
                s["name"] == form["server"]) and (after is None or s["name"] > after)]
    return owner_lists(answer, [("servers", eligible(answer["servers"], form["after_name"], "servers"), "more",
                                 "next_after_name", "name", None),
                                ("apps", eligible(answer["apps"], form["after_app"], "apps"), "apps_more",
                                 "next_after_app", "name", None)], form)


def hub_tags(status):
    """The tags of the hub's own machine in Tailscale, out of its `tailscale status --json` (tailnet_status), which every
    server of the fleet joins with: the owner's tailnet policy gives the fleet's machines their rights by these tags,
    whoever the owner is, so the product names no tag of one owner's tailnet (the owner, 3 November 2026: "this app
    needs to work for ANY user"). None when the status says nothing, else the tags that the app would take from the
    line. A hub with none asks for FLEET_TAG only where a machine of the tailnet already carries it, which proves that
    the policy defines it (the app writes it there with the owner's Tailscale credential), and else for no tag at all:
    Tailscale refuses a tag that the policy does not define, and a hub that hub.sh put on the network with the owner's
    own key carries none."""
    me = (status or {}).get("Self") if isinstance(status, dict) else None
    if not isinstance(me, dict):
        return None
    tags = me.get("Tags") if isinstance(me.get("Tags"), list) else []
    # A tag of the hub's machine alone (ONE_MACHINE_TAG) is no tag of the fleet: no join line asks for it.
    tags = [t for t in tags if isinstance(t, str) and TAILNET_TAG.fullmatch(t) and not ONE_MACHINE_TAG.fullmatch(t)]
    if tags:
        return tags
    peers = status.get("Peer") if isinstance(status.get("Peer"), dict) else {}
    carried = any(isinstance(p, dict) and isinstance(p.get("Tags"), list) and FLEET_TAG in p["Tags"]
                  for p in peers.values())
    return [FLEET_TAG] if carried else []


def join_tags():
    """Outside LOCK, because the status may take 5 seconds: hub_tags now, else what it gave last (TAILNET_NAMES), else
    no tag."""
    tags = hub_tags(tailnet_status())
    if tags is not None:
        TAILNET_NAMES["tags"] = tags
        return tags
    return TAILNET_NAMES.get("tags") or []


# Tailscale's own installer, on a server that can be new. The installer runs apt-get with no wait for apt's lock, and a
# new server's first updates hold that lock for about 9 minutes after its first start. So each try waits up to 1200
# seconds for the lock first (hubsetup.py APT_LOCK_WAIT), with an `apt-get install` that installs nothing, as the Mac
# app's InstallPlan.tailscaleInstall does. A try counts only when `tailscale` is there after it, because `sh` ends
# with 0 when curl gives it no script. A try that fails (the updates got in its way, or curl got nothing) is made again
# after 20 seconds, three times at most. INSTALL-PROMPT.md A2 and B2 use these words too. They have no ", ', $ or new
# line, which a join line may not have, and which `sudo -i` would change.
TAILSCALE_INSTALL = ("for try in 1 2 3; do DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=1200 -q "
                     "install </dev/null >/dev/null 2>&1; curl -fsSL https://tailscale.com/install.sh | sh && "
                     "command -v tailscale >/dev/null && break; sleep 20; done")


def join_line(code, kind, tags=None):
    """The one line that the owner pastes on the new server. A Mac has Tailscale already. A VPS gets it from Tailscale's
    own installer (TAILSCALE_INSTALL) and joins the private network with the tags of hub_tags, and with no
    --advertise-tags when it gives none (one sign-in link, or none with a key that the app makes), under the name its
    provider gave it, which becomes its name in Fleet. Then the line runs this hub's join script, with the code in that
    script's environment: never in a URL.

    **A VPS's line stops when the join script does not come** (the plan install-auto-repair, part 1, and its live check
    of 17 November 2026). `curl ... | sh` ends with the status of `sh`, and an `sh` that reads no script ends with 0:
    a hub that did not answer at that moment made a join step that passed, and the install stopped later, at its
    checks, which no try repeats. Now a curl that fails prints the sentence of join.sh's own `reach` ("This machine
    cannot reach the Founderizer hub at ..."), which the app reads as `hub_no_answer` and tries again, and gives `sh` an
    empty line and then `exit 1`: the empty line ends a line that a curl cut in its middle left open, so that `exit 1`
    stands on a line of its own (a review of 17 November 2026: "echo par" and "exit 1" ran as "echo parexit 1", and the
    line ended with 0). A curl that works gives `sh` the script as before. The line keeps no `"`, `'`, `$` or new line,
    as INSTALL-PROMPT.md B3 tells the owner's agent. A Mac's line keeps its one shape: the Mac's installer and the app
    check it word for word (setup.sh `join`, `MacInstallerLink`), and that installer reads the join's own server.json in
    place of the line's status."""
    ip, port = hub_address()
    address = f"http://{ip}:{port}"
    if kind == "mac":
        return f"curl -fsS {address}/join | FLEET_JOIN={code} sh"
    unreached = (f"Founderizer join stopped: This machine cannot reach the Founderizer hub at {address}. Check that "
                 "Tailscale is connected, and run the line again.")
    join = f"{{ curl -fsS {address}/join || {{ echo {unreached} >&2; echo; echo exit 1; }}; }} | FLEET_JOIN={code} sh"
    up = "tailscale up" + (f" --advertise-tags={','.join(tags)}" if tags else "") + " --accept-dns=false"
    return f"command -v tailscale >/dev/null || {TAILSCALE_INSTALL}; tailscale status >/dev/null 2>&1 || {up}; " + join


def new_join_code(kind, label="", agent=None, runtime=None, tags=None, chatgpt=None):
    """POST /ui/servers/join: a one-time code for one new server, for 30 minutes, and for a Mac two hours. The server
    gets its name at the join, from Tailscale; the label is the name an older app typed, kept only for that app. The hub
    keeps only the code's SHA-256, and a new code cancels the open one. agent and runtime: the first agent of a new Mac,
    which the hub adds by itself once that Mac reports (mac_setup_add). chatgpt: whether its sitting has ChatGPT as well
    (server_needs), null from an app that offers no choice."""
    t0 = now()
    raw = "".join(secrets.choice(LINK_ALPHABET) for _ in range(12))
    life = MAC_JOIN_LIFE if kind == "mac" else JOIN_LIFE
    with transaction():
        DB.execute("UPDATE join_codes SET canceled=? WHERE used IS NULL AND canceled IS NULL", (t0,))
        DB.execute("INSERT INTO join_codes(sha256,name,kind,created,expires,agent,runtime,chatgpt) VALUES(?,?,?,?,?,?,?,?)",
                   (hashlib.sha256(raw.encode()).hexdigest(), label, kind, t0, t0 + life, agent, runtime, chatgpt))
    log("owner", f"made a join code for a {kind} server")
    code = "-".join(raw[i:i + 4] for i in (0, 4, 8))
    return {"name": label, "kind": kind, "expires_at": t0 + life, "code": code, "line": join_line(code, kind, tags)}


def cloud_join_input(machine, private_ip):
    """The new server of POST /ui/servers/join on a cloud hub (C-M3), by its form: a server's name (never hub, owner
    or the door's), and a host address of the fleet's private range that is not its network's, its broadcast or the
    hub's (cloud_hub.private_host, the rule of root's first boot, hubsetup.cloud_private_ip: `.1` is taken)."""
    if not isinstance(machine, str) or not SERVER_NAME.fullmatch(machine) or machine in ("hub", "owner", DOOR_PIN):
        raise ValueError("machine is the new server's name: 2 to 31 characters a-z 0-9 -, starting with a letter, "
                         "and not hub")
    if not CFG.get("cloud_private_cidr"):
        raise Refusal(503, "this cloud hub has no private range in hub.json")
    cloud_hub.private_host(private_ip, cloud_hub.private_network(CFG["cloud_private_cidr"]), CFG.get("cloud_hub_ip"))
    return {"cloud": True, "machine": machine, "private_ip": private_ip}


def new_cloud_join_code(machine, private_ip):
    """POST /ui/servers/join on a cloud hub (C-M3), under LOCK: one code for one new server, made for its name and its
    private address, for CLOUD_JOIN_LIFE (the owner's launch window). It cancels no other server's open code, so the
    app makes the servers of one launch side by side; a new code for the same name replaces that name's open one. The
    code is CLOUD_JOIN_CODE's: the platform writes it into that server's join.json (CONTRACTS.md), and the hub keeps
    its SHA-256 alone. POST /join then takes the name from the code's row, from that address alone, and reads no
    Tailscale (join_server); its /code/ fetch is keyed with it (code_join)."""
    t0, addresses = now(), TEAM.get("addresses") or {}
    if machine in addresses or q1("SELECT 1 FROM server_keys WHERE server=?", (machine,)):
        raise Refusal(409, f"Your fleet has a server named {machine}.")
    if private_ip in addresses.values():
        raise Refusal(409, f"{private_ip} is the address of a machine of this fleet.")
    if q1("SELECT 1 FROM join_codes WHERE cloud=1 AND used IS NULL AND canceled IS NULL AND expires>? AND address=? "
          "AND name<>?", (t0, private_ip, machine)):
        raise Refusal(409, f"An open join code is for {private_ip} already.")
    raw = secrets.token_urlsafe(CLOUD_JOIN_BYTES)
    with transaction():
        DB.execute("UPDATE join_codes SET canceled=? WHERE cloud=1 AND name=? AND used IS NULL AND canceled IS NULL",
                   (t0, machine))
        DB.execute("INSERT INTO join_codes(sha256,name,kind,created,expires,address,cloud) VALUES(?,?,?,?,?,?,1)",
                   (hashlib.sha256(raw.encode()).hexdigest(), machine, "linux", t0, t0 + CLOUD_JOIN_LIFE, private_ip))
    log("owner", f"made a cloud join code for the server {machine} at {private_ip}")
    return {"name": machine, "machine": machine, "private_ip": private_ip, "kind": "linux",
            "expires_at": t0 + CLOUD_JOIN_LIFE, "code": raw, "line": None}


def join_input(data):
    """The body of POST /join: the code, the SHA-256 of the new server key, the kind and OS user of the server, and
    for Linux its SSH port."""
    code, key, kind, user, port = (data.get(k) for k in ("code", "key_sha256", "kind", "user", "ssh_port"))
    if not isinstance(code, str) or len(code) > (128 if cloud_mode() else 40):        # CLOUD_JOIN_CODE: 128 at most
        raise ValueError("code must be the join code")
    if not (isinstance(key, str) and re.fullmatch(r"[0-9a-f]{64}", key)):
        raise ValueError("key_sha256 must be the SHA-256 of the server key")
    if kind not in SERVER_KINDS:
        raise ValueError("kind must be linux or mac")
    if not (isinstance(user, str) and SSH_USER.fullmatch(user)):
        raise ValueError("user must be the OS user of the server service")
    if port is not None and (kind != "linux" or isinstance(port, bool) or not isinstance(port, int)
                             or not 1 <= port <= 65535):
        raise ValueError("ssh_port is the SSH port of a Linux server, or null")
    return {"code": code, "key_sha256": key, "kind": kind, "user": user, "ssh_port": port}


# The name of the hub's own repository, as its git service serves it. hub.sh gives the repository and the hub's
# checkout one name (repo_name): `founderizer` on a new hub, `fleet-pilot` on each hub made before that name. A hub
# reads the name from where it runs and holds no constant of it, so a hub made before answers its old name, and no
# machine of its fleet changes. The old name is what a hub answers when it cannot read its own.
OLD_REPOSITORY = "fleet-pilot.git"
_SERVED = {}


def served_repository():
    """The path under which the git service of this hub (fleet.py service git) serves its repository: the origin of
    the hub's checkout, a bare repository in the home folder of the hub's user, as hub.sh makes it, which is that
    service's base path. A link to the repository serves under its own name, so the path is not resolved.
    OLD_REPOSITORY when the origin is no such folder (another place, or a folder deeper in that home), as on a hub
    that runs from a copy for a test: then the hub answers what every hub answered before. Read again when the
    checkout's git configuration changes (a new origin), and else from memory: GET /ui/state reads it."""
    kit = kit_dir()
    try:
        stamp = os.stat(os.path.join(kit, ".git", "config")).st_mtime_ns
    except OSError:
        stamp = None
    known = _SERVED.get(kit)
    if known and known[0] == stamp:
        return known[1]
    code, url, _ = git_kit("remote", "get-url", "origin", folder=kit)
    name, home = OLD_REPOSITORY, os.path.expanduser("~")
    if code == 0 and os.path.isabs(url) and os.path.isdir(url):
        inside = os.path.relpath(os.path.abspath(url), home)
        if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,199}\.git", inside):
            name = inside           # one folder of that home: never .., and nothing a URL path reads in another way
    _SERVED[kit] = (stamp, name)
    return name


def repo_address(ip=None):
    """The address from which each machine of this fleet clones and fetches the hub's repository (join.sh, hub.sh):
    git:// on the hub's private address, with the path of served_repository()."""
    return f"git://{ip or hub_address()[0]}/{served_repository()}"


def join_repo(ip, port):
    """The address of the fleet's code that a new machine takes at its join (join.sh's REPO, and `repo` of POST
    /join's answer, which server.py keeps): repo_address() until step (c) holds, and from then on the same repository
    over the hub's own port, because git daemon serves it no more then (config_keyed_only). join.sh builds REPO_HTTP
    from it and tries port 9418 only for a git:// address."""
    return f"http://{ip}:{port}/code/{served_repository()}" if config_keyed_only() else repo_address(ip)


def join_answer(name, row=None):
    """extension: the runtime of a Mac's sitting works in Chrome, so Chrome gets the file that offers its extension
    (server.py, join). reboot_time: the restart time that team.json keeps for this server, or None; join.sh installs
    the fleet patch policy with it."""
    ip, port = hub_address()
    return {"server": name, "hub": f"http://{ip}:{port}", "repo": join_repo(ip, port),
            "extension": row is None or "browser" in RUNTIME_CAN.get(row["runtime"], {"browser"}),
            "reboot_time": ((TEAM.get("servers") or {}).get(name) or {}).get("reboot_time")}


# **The fleet's code over the hub's own port** (owner feature code_over_hub_port; the plan install-auto-repair-plan.md,
# part 2, the owner's "Yes, build it" of 16 November 2026): git's smart HTTP protocol, read only, for the one
# repository that the git service serves (served_repository), at GET /code/<repo>/info/refs?service=git-upload-pack and
# POST /code/<repo>/git-upload-pack. Every machine of a fleet took its code from that service on port 9418 alone, and a
# Tailscale rule that opens the hub's port 8765 and not 9418 (as the owner's Mac wrote it from 4 to 14 November 2026)
# stopped each join at its clone. This serves the same repository to each machine that reaches this port of the
# hub's private address: both refs to a fetch with a key of the fleet, and to a fetch with no key until step (c) of
# CODE_CALLER, nothing after it. join.sh takes it when port 9418 does not answer.
CODE_SERVICE = "git-upload-pack"
CODE_TYPE = "application/x-git-upload-pack-request"
CODE_BODY_MAX = MIB         # git's http.postBuffer: a request within it comes with its length (remote-curl.c)
CODE_RUNS = threading.BoundedSemaphore(8)      # git's runs at once: a whole pack costs a hub of 1 GB memory
CODE_IDLE = 300             # seconds in which git writes nothing, or the client takes nothing: the run then ends
CODE_PATH = "/usr/local/bin:/usr/bin:/bin"
CODE_PASSED = {"content-type", "cache-control", "expires", "pragma"}     # what of git's head the answer carries
CODE_PROTOCOL = re.compile(r"version=[0-9](?::[A-Za-z0-9=._-]{1,64}){0,8}")     # git's own Git-Protocol header
CODE_BACKEND = ["git", "http-backend"]      # the program, which a test replaces


def code_environment(method, path_info, query, length=None, ctype=None, protocol=None):
    """The environment of `git http-backend`, made from nothing: none of the hub's own variables (no GIT_*, no
    GIT_CONFIG_PARAMETERS, no PATH_TRANSLATED; no REMOTE_USER, so git refuses a push by itself; no GIT_HTTP_EXPORT_ALL,
    so git serves only a repository marked as served, as the git service does). The project root is the git service's
    base path (fleet.py service git): the home folder of the hub's user. No HTTP_CONTENT_ENCODING: a gzip request
    reaches git unpacked (code_unpack)."""
    env = {"PATH": CODE_PATH, "GIT_PROJECT_ROOT": os.path.expanduser("~"), "PATH_INFO": path_info,
           "QUERY_STRING": query, "REQUEST_METHOD": method}
    if length is not None:
        env.update(CONTENT_LENGTH=str(length), CONTENT_TYPE=ctype or "")
    if protocol:
        env["HTTP_GIT_PROTOCOL"] = protocol         # version=2: git's protocol of today
    return env


def code_unpack(body):
    """A gzip request, unpacked here and never past CODE_BODY_MAX (a review of 16 November 2026): `git http-backend`
    unpacks one with no limit, so a body of 1 MiB could become about 1 GB of requests inside git. git's client gzips a
    request only when it fits its 1 MiB buffer (remote-curl.c), so a real one unpacks to at most that. None for a body
    that is not one whole gzip stream, and for one that is larger unpacked."""
    unpack = zlib.decompressobj(wbits=31)
    try:
        plain = unpack.decompress(body, CODE_BODY_MAX + 1)
    except zlib.error:
        return None
    if len(plain) > CODE_BODY_MAX or unpack.unconsumed_tail or unpack.unused_data or not unpack.eof:
        return None
    return plain


def code_head(raw):
    """The status and the headers that the answer passes on, from the head that `git http-backend` wrote (CGI)."""
    status, headers = 200, []
    for line in raw.decode("latin-1").splitlines():
        name, _, value = line.partition(":")
        name, value = name.strip().lower(), value.strip()
        if name == "status":
            code = value.split(" ", 1)[0]
            status = int(code) if code.isdigit() and 100 <= int(code) <= 599 else 502
        elif name in CODE_PASSED:
            headers.append((name.title(), value))
    return status, headers


def code_split(raw):
    """git's head and the start of what follows it, or None while the head has no end yet."""
    ends = [(at, len(mark)) for mark in (b"\r\n\r\n", b"\n\n") for at in (raw.find(mark),) if at >= 0]
    if not ends:
        return None
    at, size = min(ends)
    return raw[:at], raw[at + size:]


def code_read(fd):
    """Up to 64 KiB of what git wrote, and b"" at its end. TimeoutError when git writes nothing for CODE_IDLE
    seconds."""
    ready, _, _ = select.select([fd], [], [], CODE_IDLE)
    if not ready:
        raise TimeoutError(f"git wrote nothing for {CODE_IDLE} seconds")
    return os.read(fd, 65536)


def code_feed(pipe, body):
    """The request's body to git, from a thread of its own: git can write before it has read the whole request, and a
    full pipe each way would hold both."""
    try:
        if body:
            pipe.write(body)
    except OSError:
        pass                # git ended, or stopped reading: its answer says why
    finally:
        with contextlib.suppress(OSError):
            pipe.close()


def code_end(proc, ended):
    """The run's last step: git's whole process group ended when the run did not end by itself (`ended`: git wrote
    its whole answer and exited), then its exit read and its pipes closed."""
    if not ended:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(Exception):
        proc.wait(timeout=10)
    for pipe in (proc.stdout, proc.stdin):
        with contextlib.suppress(Exception):
            pipe.close()


# **Only the fleet's own machines read its configuration ref** (a security fix of 28 November 2026, Hub core with
# Release and Setup: ~/dev/founderizer-plans/config-ref-access-2026-11-28/design.md, and the two reads of its first
# build). The ref `config` holds every profile, knowledge/owner/ and the outputs of every task, and /code/ and git://
# gave it to each node that reached the hub's ports, also on a customer's tailnet that lets every node reach every
# other. So a fetch over /code/ says who it is, with Authorization: Bearer <key> and X-Fleet-Caller (CODE_CALLER):
#   agent <name>   that agent's registered key, from the address of its own machine (an agent with no key, or with no
#                  server of its own yet, reads nothing with a key);
#   server         the server key of the server at the request's address; with X-Fleet-Reader: vault (CODE_READER) it
#                  is that server's vault program, a reader of its own;
#   owner          the key of the owner's computer, from its address;
#   join           a join code that waits for its join, has not expired and was not replaced, in any form that POST
#                  /join takes (join.sh sends its twelve capitals). Its first read binds it to that address, which POST
#                  /join then asks too, and the owner's and the hub's own address read nothing with one.
# Such a fetch gets both refs, and each keyed read but a join code's is kept by its reader (config_read_kept).
#
# A key or a header that does not match is refused with words, never answered as a fetch with no key (design R3): a
# helper whose key broke then fails its fetch and says so. The refusal is 403 and not 401: on a 401 git hides the
# answer's words and asks for a user name (it stops with "could not read Username" with no terminal, and waits for one
# in a terminal, such as a session's), and on a 403 it prints each line of the words as "remote: ..." and stops. Only
# values that are no join code count by address, in POST /join's own count (JOIN_TRIES in JOIN_WINDOW): a code has 60
# bits and is guessed in enough tries, a machine key has 256 and is not, and a machine whose key broke must not lock its
# own address out of the join that repairs it (a subnet router can put a whole LAN behind one address, too).
#
# A fetch with neither header gets both refs, as before, until step (c) holds (config_keyed_waits). From then on the
# hub refuses it with words: on a hub from before the split of 17 October 2026 even main's history holds old team.json,
# profiles and outputs (config-ref.sh made `config` at main's commit), so no part of this repository is for a reader
# with no key. One reader with no key still reads both refs then: a machine of team.json, from its own address, that
# reads its status to the hub with its own key now and does not name CODE_FEATURE (code_stranded). Such a machine
# slept through the release that keys its fetches; its release comes only through `config`, and without this it could
# never take it. Its reads are in the log by count, with the machine's name. And git daemon, which cannot check a key,
# serves the repository no more (config_daemon_off).
CODE_CALLER = "X-Fleet-Caller"
CODE_READER = "X-Fleet-Reader"      # `vault`: with X-Fleet-Caller: server, the server's vault program
CODE_AGENT = re.compile(r"agent ([A-Za-z0-9][A-Za-z0-9._-]{0,63})")       # the value of an agent's fetch
CODE_KINDS = ("server", "owner", "join")     # the other values (a session fetches nothing: it has read_output)
CODE_FEATURE = "config_keyed"   # a helper or server service that names it fetches the configuration with a key on
#                                 every path of its machine (Setup's piece C), and step (c) waits for it
CODE_WORDS = {      # the words of each refusal, one line each; Setup's and Release's code and tests read them
    "caller_missing": "This fetch sends a key and does not say whose key it is. Send X-Fleet-Caller with it: "
                      "agent <name>, server, owner or join.",
    "key_missing": "This fetch says who it is and sends no key. Send its key with it as Authorization: Bearer <key>.",
    "caller_unknown": "X-Fleet-Caller is agent <name>, server, owner or join.",
    "reader_unknown": "X-Fleet-Reader is vault, and it comes only with X-Fleet-Caller: server.",
    "agent": "This is not the agent key of {name} from the address of its own machine, so the hub gives this fetch "
             "no configuration.",
    "server": "This is not the server key of the server at this address, so the hub gives this fetch no "
              "configuration.",
    "owner": "This is not the key of the owner's computer from its address, so the hub gives this fetch no "
             "configuration.",
    "join": "This join code is not valid, was used, has expired or was read from another machine, so the hub gives "
            "this fetch no configuration. Copy the newest line from Founderizer: Settings, Servers, Add server.",
    "join_here": "A join code reads nothing from the owner's computer or from the hub: only the machine that joins "
                 "reads with it.",
    "tries": "Too many wrong join codes from this address. Wait 10 minutes, then try again.",
    "key_required": "This fetch sends no key. The hub gives the fleet's code and configuration only to a machine of "
                    "the fleet with its key: Authorization: Bearer <key> and X-Fleet-Caller.",
    "servers_only": "A Cloud server's own way to the hub gives the configuration to that server and its agents only: "
                    "X-Fleet-Caller is agent <name> or server.",
}
CODE_REFUSALS = {}      # (refusal, address) -> the refusals of /code/ since this hub started (code_refused's log)
CODE_STRANDED = {}      # machine -> its fetches with no key after step (c) since this hub started (code_stranded)
CODE_TOOL = "read_output"       # the fleet tool with which a session reads another task's outputs (in place of git)
CODE_APP_FEATURE = "machine_update_keyed"   # the name in X-Fleet-Draws of an owner's app whose machine update fetches
#                                             with the agent's key (APP_DRAWS; Setup's app step adds it)
CODE_APP_SEEN = "config_app_seen"   # kv: when an app of the owner's computer last read the state (config_app_seen)
CODE_APP_EVERY = 3600               # seconds from one write of it to the next: the app reads every few seconds
CODE_VAULT_PROGRAM = "/usr/local/sbin/fleet-vault-program"  # hubsetup.VAULT_UPDATE: the hub machine's vault program
CODE_VAULT_OWNER = 0            # the uid that owns the hub machine's vault program, root (a test puts its own here)
CODE_VAULT_CONF = "/etc/fleet-vault/vault.json"     # hubsetup.VAULT_CONF: the vault broker's own file on the machine
CODE_REPO_SINCE = "founderizer.configKeyedSince"   # in the served repository's own configuration, beside git
CODE_REPO_FLEET = "founderizer.configKeyedFleet"   # daemon's setting: when step (c) began, and for which fleet
CODE_VAULT_TOLD = "config_vault_told"   # kv: when the log last said, after step (c), that the hub's vault program
#                                         cannot fetch (config_keyed_check)
CODE_GIT_LIMIT = 10             # seconds that one git command of a look of step (c) may take in the timers thread
CODE_GIT_TIMEOUT = 124          # code_git's exit code when git took longer than its limit
CODE_GIT_NONE = -1              # and when git did not run: no git, or an OSError (EAGAIN, EMFILE)
CODE_MARK_PART = "part"         # config_repo_mark: a mark of step (c) that is not whole, which no rule reads
CODE_KEYED_LAST = "config_keyed_last"   # kv: the wall time of the last look of step (c) (config_clock)
CODE_KEYED_GAPS = "config_keyed_gaps"   # kv: [[from, to], ...], each time between two looks longer than CODE_KEYED_GAP
#                                         (the hub was off, or its clock went forward), which step (c) does not count
CODE_KEYED_GAP = 300            # seconds between the last look of an earlier process and the first of this one beyond
#                                 which the time between them is no run time
CODE_KEYED_DRIFT = 5            # seconds by which the wall clock may run ahead of or behind time.monotonic between two
#                                 looks of one process before that difference is a gap, or a clock that went back
CODE_KEYED_GAPS_KEPT = 200      # gaps kept at most: beyond, the two oldest become one span (which only adds off-time)
CODE_DAEMON_TOLD = "config_daemon_told"     # kv: when the log last said, after step (c), that git did not answer
CODE_KEYED_LOOK = threading.Lock()          # one look of step (c) at a time (config_keyed_check)
CODE_WAIT_WORDS = {             # what each reader that step (c) waits for has not done yet, in the log's words
    "feature": "does not say config_keyed yet", "read": "has not read it with its key",
    "tool": "is not a tool of this hub yet", "app": "does not say machine_update_keyed yet",
    "git": "still fetches over git://", "unread": "cannot be read by the hub",
    "path": "does not fetch from the hub's repository by its path yet",
    "owner": "is not a file that root alone can write",
    "release": "is the local form of another release: the Mac's next root round writes this release's",
    "vault_read": "sent no keyed vault read yet"}   # a joined server's: the read, not its program (config_wait_words)
CODE_UNSURE = "git gave no answer: the hub's port refuses a fetch with no key until a look gets git's answer"
CODE_RESTORING = "config_keyed_restoring"    # kv: step (c)'s state before a restore's close, while it is in flight
#                                               or while a put-back of it waits (config_keyed_revert)
CODE_RESTORE_UNREAD = ("git gave no answer about the fleet's repository, so the copy was not put back: run the restore "
                       "again in a minute")
CODE_RESTORE_PENDING = ("a restore that did not finish still waits for its values to go back, so this copy was not put "
                        "back: run the restore again in a minute")
CODE_RESTORE_CLOSE = ("git could not close the fleet's repository for the copy, so it was not put back: run the "
                      "restore again in a minute")
CODE_RESTORE_OTHER = ("the hub serves another repository than the one that its checkout pushes to, so a copy from "
                      "after step (c) is not put back here")
CODE_RESTORE_RETRY = 60         # seconds of Retry-After in the 503s of a restore that may pass by itself
CODE_RESTORE_BUSY = "a look of step (c) still runs, so the copy was not put back: run the restore again in a minute"
CODE_RESTORE_LOOK = 30          # seconds that a restore waits for a look of step (c), outside KIT and LOCK, well
#                                 inside the 600 seconds that the owner's app waits for the answer. The app sends the
#                                 copy again by itself after a 503 with Retry-After only from 6fe5dff30 (branch
#                                 restore-retry-after) on: an app before it reads the 503 as a fault, watches the
#                                 generation for 240 s and ends the restore as lost, so rounds 7 and later of step (c)
#                                 ship after that commit is on main
CODE_PUSH_LIMIT = 60            # seconds of a push of commit_kit_file, whose whole process group ends after them
CODE_PUT_BACK_TRIES = 3         # put-backs of a restore that git refused before its refusal names git's error
CODE_DAEMON_BAD = "bad"         # config_daemon_said: a value that is no true or false (git daemon reads it as an error)
CODE_VAULT_FIX = ("Setup's root step (vault.py configure --source local, which the Mac runs as root) writes it again; "
                  "never edit it by hand, since the hub takes only its exact bytes")
CODE_LOCAL_MARK = "# Its source (vault.py configure --source local)"   # Setup's local form says so in its text
CODE_KEYED_SINCE = "config_keyed_since"     # kv: the first time a hub with this change looked (config_keyed_since)
CODE_KEYED_ONLY = "config_keyed_only"       # kv: when step (c) began; absent while a fetch with no key gets both refs
CODE_KEYED_TOLD = "config_keyed_told"       # kv: when the log last named the readers that step (c) waits for
CODE_KEYED_SEEN = 7 * 86400     # a machine whose newest reading is younger counts in step (c), and so does a keyed read
#                                 that is younger: a machine that slept a night or a week through the release that keys
#                                 its fetches is still waited for, and one that went back to an old helper is again
CODE_KEYED_EVERY = 60           # seconds from one look at step (c) to the next (config_keyed_check)
CODE_KEYED_TELL = 86400         # seconds from one line of the log about the readers that step (c) waits for to the next
CODE_KEYED = {"at": None, "told": set(), "app": None,    # its last look, what this start told the log already, the
             "started": None, "clock": None,            # last write of CODE_APP_SEEN, when its looks began to run
             "unsure": True}                            # (config_keyed_timer), (wall, monotonic) of its last look, and
#                                                         whether git's answer about the mark is missing (True until
#                                                         the start's config_keyed_mark: closed until then)


def counted_line(counts, key, words):
    """One line of the log for the first event of `key` in `counts`, then for each tenth up to the hundredth, then for
    each hundredth, with the count (as refuse_counted): never one for each event, and never a long silence."""
    with REFUSED_LOCK:
        count = counts[key] = counts.get(key, 0) + 1
    if count == 1 or count % 100 == 0 or (count < 100 and count % 10 == 0):
        log("hub", words(count))


def code_tries(src, t0):
    """The wrong join codes that this address sent in the last JOIN_WINDOW seconds: POST /join's own count."""
    with area("quiet"):             # no screen shows it: a write of `state` would wake each GET /ui/wait
        q("DELETE FROM join_failures WHERE ts<=?", (t0 - JOIN_WINDOW,))
    return q1("SELECT COUNT(*) n FROM join_failures WHERE address=?", (src,))["n"]


def code_agent_here(name, calls_from):
    """True when `name` is an agent of the team that has a server of its own, and the caller is its machine
    (`calls_from`: the caller's Handler.calls_from, asked as allowed() asks it)."""
    return name in agents() and not unplaced(name) and calls_from(machine_of(name), unpinned=True)


def code_key_caller(calls_from, token, said, reader):
    """(kind, name, key_made) of the reader whose key `token` is, for the X-Fleet-Caller `said` (not `join`), when the
    call comes from its own machine (`calls_from`: the caller's Handler.calls_from), or None. key_made: the time that
    its key was registered (agent_keys, server_keys, the owner's key file), so a read with a key that was replaced
    since, or of an earlier holder of a name, does not count for the key of now (config_keyed_waits). Never the key,
    and never its hash."""
    agent = CODE_AGENT.fullmatch(said)
    if agent:
        name, key = agent.group(1), agent_key(agent.group(1))
        return ("agent", name, key["created"]) if code_agent_here(name, calls_from) and key_matches(name, token) \
            else None
    if said == "server":
        with LOCK:                      # never between a rename's records and its team.json (rename_machine)
            server = next((m for m in server_names() if calls_from(m) and server_key_matches(m, token)), None)
            made = q1("SELECT created FROM server_keys WHERE server=?", (server,)) if server else None
        return ("vault" if reader == "vault" else "server", server, made["created"]) if made else None
    if said != "owner":
        return None
    held = owner_key()
    return ("owner", "owner", held["since"]) if calls_from("owner") and owner_key_matches(token) else None


def join_code_row(token):
    """The join_codes row of a code as a server sends it, or None. A cloud hub takes its cloud codes alone
    (new_cloud_join_code: CLOUD_JOIN_CODE, read as it is, its case and its dashes kept); any other hub takes the
    owner's codes alone (JOIN_CODE, read with no space or dash, in capitals)."""
    if cloud_mode():
        if not isinstance(token, str) or not CLOUD_JOIN_CODE.fullmatch(token):
            return None
        return q1("SELECT * FROM join_codes WHERE sha256=? AND cloud=1", (hashlib.sha256(token.encode()).hexdigest(),))
    raw = re.sub(r"[\s-]", "", token).upper() if isinstance(token, str) else ""
    return q1("SELECT * FROM join_codes WHERE sha256=? AND cloud IS NULL",
              (hashlib.sha256(raw.encode()).hexdigest(),)) if JOIN_CODE.fullmatch(raw) else None


def code_join(src, token, t0):
    """The join code `token`, as POST /join reads it, from `src`: "read" when it waits for its join, has not expired,
    was not replaced, and was read from no other address, and also when it was used from `src` and has not expired yet
    (a join line run again on the same machine, as join_server's replay takes it); "refused" for any other code that
    is one; "none" for a value that is no code at all, the one that counts as a wrong code (join_server counts the
    same). Its first read binds it to `src` (join_codes.address, which join_server asks too), with one line in the
    log: the address, never the code. A cloud code that its server used reads from that server's own address after its
    end too (C2b-S9), while that address is still the machine that it joined as: join.sh fetches with the code at each
    run, and its join is a replay (join_server). A used code never reads where another server, with another key, now
    stands at `src`, and after its end only while its own server does (code_joined_here, backlog 46 L3)."""
    row = join_code_row(token)
    if row is None:
        return "none"
    if row["cloud"] and row["used"] is not None and row["canceled"] is None and code_joined_here(row, src):
        return "read"       # C2b-S9: join.sh, run again after the code's hour, fetches as the server that joined
    if row["canceled"] is not None or row["expires"] <= t0 or row["address"] not in (None, src):
        return "refused"
    if row["used"] is not None:         # used: from the address that used it alone, which join_server kept, while
        return "read" if not code_replaced_here(row, src) else "refused"     # no other server stands there (L3)
    if row["address"] is None:
        with area("quiet"):
            q("UPDATE join_codes SET address=? WHERE id=? AND address IS NULL AND used IS NULL", (src, row["id"]))
        if q1("SELECT address FROM join_codes WHERE id=?", (row["id"],))["address"] != src:
            return "refused"            # another address read it first, in the same moment
        log("hub", f"a join code was read for the first time, from {src}: only that address reads and joins with it")
    return "read"


def code_joined_here(row, src):
    """True while the server that the used join code `row` joined is still the machine at `src`, with the key that it
    joined with (join_codes.key_sha256, server_keys), and for a cloud code by the code's own name (backlog 46 L3). A
    server that left and a new one that joined with the same name and address has its own key, so the old code, from
    a disk or an image of the old server, neither reads /code/ nor joins again as a replay of the new one."""
    machine = machine_at(src)
    if not machine or row["address"] != src or not row["key_sha256"] or (row["cloud"] and machine != row["name"]):
        return False
    key = q1("SELECT sha256 FROM server_keys WHERE server=?", (machine,))
    return key is not None and key["sha256"] == row["key_sha256"]


def code_replaced_here(row, src):
    """True when a machine stands at `src` that is not the server that the used join code `row` joined: one with
    another key, or a code that recorded none (backlog 46 L3). Until its server is there, as while its join line runs
    again on the same machine, a used code that has not expired still reads from its own address (R4)."""
    machine = machine_at(src)
    return machine is not None and not code_joined_here(row, src)


def code_stranded(src, t0):
    """The machine of team.json at `src` that still reads both refs with no key after step (c), or None. Its helper or
    server service is older than the release that keys its fetches (it slept through it), and its next release comes
    only through `config`. All of these must hold: `src` is neither the hub's own address nor the owner's (the hub's
    machine is in team.json, and on a hub with no agent of its own nothing else would ever close its address); that
    machine sent a status reading in the last MACHINE_STALE seconds, and not after now (a clock that went back opens
    nothing with it, while such a reading that names CODE_FEATURE still closes the route), that only its own key could
    send (its server service's, whose route takes the server key alone, or
    the helper's of an agent of it that has a registered key, which allowed() then asks for), so a machine that left
    Tailscale, or whose key broke, opens nothing to the next node that gets its address; and none of those readings
    names CODE_FEATURE, which a machine whose fetches are all keyed names. Something else at that address (another OS
    user, a VM behind its NAT) reads too, as it did before step (c)."""
    machine = machine_at(src)
    if machine is None or src in (address_of("owner"), hub_address()[0]):
        return None
    seen = t0 - MACHINE_STALE
    keyed = [a for a, conf in agents().items() if conf.get("machine") == machine and agent_key(a) is not None]
    rows = [(r["reported"], r["data"]) for r in q("SELECT reported, data FROM server_status WHERE server=? AND "
                                                  "reported>?", (machine, seen))]
    rows += [(r["reported"], r["data"]) for agent in keyed
             for r in q("SELECT reported, data FROM machine_status WHERE agent=? AND reported>?", (agent, seen))]
    if any(CODE_FEATURE in (json.loads(data).get("features") or []) for _, data in rows):
        return None                     # each reading closes it, also one from after now
    return machine if any(at <= t0 for at, _ in rows) else None     # and only one up to now opens it


def config_keyed_since(t0, keep=True):
    """The time from which a keyed read counts in step (c): the first look of a hub that holds this change, kept (with
    `keep`; a read of the state writes nothing, and takes t0)."""
    since = kv_get(CODE_KEYED_SINCE)
    if since is None or float(since) > t0:      # none yet, or one from a clock that went back since: now
        if keep:
            with area("quiet"):
                kv_set(CODE_KEYED_SINCE, t0)
        return t0
    return float(since)


def config_read_kept(caller, t0):
    """One keyed fetch of the configuration (its GET info/refs: one for each fetch, whatever its protocol), kept by
    its reader: its kind, its name, when its key was registered, the count of its reads with that key, and the times of
    the first and the last of them. Never its key, and never the key's hash."""
    config_keyed_since(t0)
    kind, name, made = caller
    with area("quiet"):             # no screen shows it
        q("INSERT INTO config_reads(kind,name,key_made,reads,first,last) VALUES(?,?,?,1,?,?) ON CONFLICT(kind,name) "
          "DO UPDATE SET reads=CASE WHEN key_made IS excluded.key_made THEN reads+1 ELSE 1 END, first=CASE WHEN "
          "key_made IS excluded.key_made THEN first ELSE excluded.first END, key_made=excluded.key_made, "
          "last=excluded.last", (kind, name, made, t0, t0))


def config_keyed_reading(t0):
    """Step (c) in GET /ui/health (`config_ref`), so that nobody reads a fleet that still waits as done: {"keyed_only":
    true, "since": when it began, "waits": []} once it holds, else {"keyed_only": false, "since": null, "waits":
    [{"reader": "<kind> <name>", "why": "<what it has not done yet>"}]}, the readers of config_keyed_waits by machine,
    agent or tool and the plain words of CODE_WAIT_WORDS. In the hold after a start (config_keyed_held) it says that
    first, as the hub has not seen the new readings and its own off-time yet. It writes nothing, and runs outside LOCK
    (GET /ui/health): a fault of it is one more item of `waits`, and fails nothing else of that read. No element of the
    owner's screen draws it: the owner's tools read it (fleet_read, page health), and so does each session that reads
    that page."""
    since = kv_get(CODE_KEYED_ONLY)
    try:
        notes = ["no vault broker on the hub's machine: nothing to wait for"] if config_hub_broker() == "none" else []
        vault = config_hub_vault() if since is not None else None
    except Exception:
        notes, vault = [], None
    if vault:                           # after step (c): what its daily line says, here too
        notes.append(f"the vault program of the hub's machine {CODE_WAIT_WORDS[vault]}: {CODE_VAULT_FIX}")
    if CODE_KEYED["unsure"] and since is None:
        notes.append(CODE_UNSURE)
    if since is not None:
        return {"keyed_only": True, "since": float(since), "waits": [], "notes": notes}
    waits = [{"reader": "the hub", "why": f"started less than {MACHINE_STALE // 60} minutes ago: each machine reads "
                                          f"its status again first"}] if config_keyed_held() else []
    try:
        came = []
        waits += [{"reader": f"{kind} {name}", "why": config_wait_words(kind, what)}
                  for kind, name, what in config_keyed_waits(t0, keep=False, came=came)]
        notes += [f"vault {name}: a keyed vault read came (the hub cannot tell which program of that server sent it)"
                  for name in came]
    except Exception:
        print_fault()
        waits.append({"reader": "the hub", "why": "could not read what step (c) waits for"})
    return {"keyed_only": False, "since": None, "waits": waits, "notes": notes}


def config_keyed_held():
    """True in the first MACHINE_STALE seconds after the looks of step (c) began to run in this process
    (config_keyed_timer), and before: no look decides then, as each machine reads its status again first."""
    return CODE_KEYED["started"] is None or time.monotonic() - CODE_KEYED["started"] < MACHINE_STALE


def config_keyed_only():
    """True once step (c) holds: a fetch with no key is refused (code_stranded apart), and git daemon serves the
    repository no more. A cloud hub holds it from its start (C-S6): it runs no git service (hub.json git_daemon false),
    and its code goes over its own port with a key alone, a join code's or a server's."""
    return cloud_mode() or kv_get(CODE_KEYED_ONLY) is not None


def config_keyed_waits(t0, gaps=None, keep=True, came=None):
    """Step (c)'s rule: [(kind, name, what)] of each reader that it still waits for, [] when it holds. `what` is
    "feature" for a machine whose newest reading does not name CODE_FEATURE (some path of it may still fetch with no
    key: the helper's fetch is one reader of many that share its key and its name, such as server.py's checkout, the
    installers' clones and the join's later fetches), or "read" for a reader with no keyed read with its key of now,
    younger than CODE_KEYED_SEEN and since the first look of this change (config_keyed_since).

    Waited for: each agent of the team that has its server of its own, whose helper read its machine in CODE_KEYED_SEEN
    (machine_status), so an agent with no registered key keeps step (c) waiting; each server of the team that its
    service read in that time (server_status), and for a Linux server its vault program too, which the installers put on
    each of them (hubsetup.vault_program_script); the hub's own machine for its word alone, since its service may read
    the repository by its path, and hub.sh's clone of it fetches over git:// until a release moves it; the owner's
    computer only on a fleet that takes releases early (the setting releases.early): only the developers' Mac reads the
    configuration as the owner (autopublish's approvals), and a customer's Mac never does. That wait is the wait for
    autopublish: each of its reads of the fleet (the release.json that a fleet ran, has_taken, config:early-key.pub)
    comes from one keyed fetch of /code/ in each approval pass, with lifecycle.keyed_git, the caller "owner" and the
    owner's key, and no other reader reads as the owner. If one ever does, the owner's wait must count autopublish's
    read by a name of its own (such as X-Fleet-Reader: autopublish). Then the app of the owner's
    computer, ("app", "owner", "app"), while its machine update may fetch with no key (config_app_waits); the vault
    program of the hub's machine, ("vault", <the hub's machine>, "git", "path", "owner" or "unread"), while it names
    another address than the path of the repository that the hub serves (config_hub_vault); and the fleet tool
    CODE_TOOL, ("tool", CODE_TOOL, "tool") while this hub has none: with it a session reads the outputs of other tasks
    that it read with `git fetch origin` before. A machine that was silent for longer is not waited for: after step (c)
    it reads by its own address while it reads its status with its key (code_stranded). `came`: a list that gets the
    name of each joined Linux server whose keyed vault read came (config_keyed_reading's notes)."""
    since, gaps = config_keyed_since(t0, keep), config_gaps() if gaps is None else gaps

    def young(at):                      # the 7 days are of the hub's run time (run_age)
        return run_age(at, t0, gaps) < CODE_KEYED_SEEN
    read = {(r["kind"], r["name"]): r["key_made"]
            for r in q("SELECT kind, name, key_made, last FROM config_reads WHERE last>=?", (since,))
            if young(r["last"])}
    team, servers, here = agents(), set(server_names()), (TEAM.get("hub") or {}).get("machine")
    waits = []

    def wants(kind, name, made, data):
        if CODE_FEATURE not in (data.get("features") or []):
            waits.append((kind, name, "feature"))
        if read.get((kind, name), ()) != made:
            waits.append((kind, name, "read"))
    for r in q("SELECT agent, data, reported FROM machine_status ORDER BY agent"):
        if young(r["reported"]) and r["agent"] in team and not unplaced(r["agent"]):
            key = agent_key(r["agent"])
            wants("agent", r["agent"], key["created"] if key else None, json.loads(r["data"]))
    for r in q("SELECT server, data, reported FROM server_status ORDER BY server"):
        if not young(r["reported"]) or r["server"] not in servers:
            continue
        data, key = json.loads(r["data"]), q1("SELECT created FROM server_keys WHERE server=?", (r["server"],))
        if r["server"] == here:         # its service may read by the repository's path: its word alone, no read
            if CODE_FEATURE not in (data.get("features") or []):
                waits.append(("server", r["server"], "feature"))
            continue
        wants("server", r["server"], key["created"] if key else None, data)
        if (((TEAM.get("servers") or {}).get(r["server"]) or {}).get("kind") or server_kind(data)) == "linux":
            if read.get(("vault", r["server"]), ()) != (key["created"] if key else None):
                waits.append(("vault", r["server"], "read"))
            elif came is not None:
                came.append(r["server"])
    if setting("releases.early"):
        held = owner_key()
        if not (held and held["sha256"]) or read.get(("owner", "owner"), ()) != held["since"]:
            waits.append(("owner", "owner", "read"))
    if config_app_waits(t0, since, gaps):
        waits.append(("app", "owner", "app"))
    vault = config_hub_vault()
    if vault:
        waits.append(("vault", here or "hub", vault))
    if not any(tool[1] == CODE_TOOL for tool in TOOLS):
        waits.append(("tool", CODE_TOOL, "tool"))
    return waits


def config_app_seen(t0):
    """An app of the owner's computer read the state (draws_heard): kept in kv, quietly, at most once in
    CODE_APP_EVERY, for step (c)'s wait for its word (config_app_waits)."""
    if CODE_KEYED["app"] is not None and 0 <= t0 - CODE_KEYED["app"] < CODE_APP_EVERY:
        return
    with area("quiet"):
        kv_set(CODE_APP_SEEN, t0)
    CODE_KEYED["app"] = t0          # after the write: a write that failed is tried again at the next read


def config_app_waits(t0, since, gaps=()):
    """True while step (c) waits for the app of the owner's computer: an app of it read the state in CODE_KEYED_SEEN
    (CODE_APP_SEEN; while no such read is kept, for CODE_KEYED_SEEN after the first look of this change), and its
    newest word (X-Fleet-Draws, app_draws, with the owner's key of now and in this generation) does not name
    CODE_APP_FEATURE. The machine update of both apps of the owner's computer, the Mac app's (MachineInstall.update)
    and the PC app's (Founderizer.Setup's InstallPlan.Update), runs git fetch over SSH as the agent's user, with no key
    until Setup's app step, so after step (c) it would get 403; both apps send X-Fleet-Draws as the owner's computer,
    so step (c) waits for the name from either. An app that was not seen in that time is not waited for: an app that
    comes back takes its own update from the release channel, not from this hub. Any program that reads as the
    owner's computer with the owner's key can send the name: that takes the owner's own authority, and a false word
    makes only that app's machine update fail with 403 until Setup's app step ships, and opens no read. The 7 days are
    of the hub's run time (run_age), so a hub that was off counts no time of it."""
    seen = kv_get(CODE_APP_SEEN)
    if run_age(float(seen) if seen is not None else since, t0, gaps) >= CODE_KEYED_SEEN:
        return False
    held = owner_key()
    key = "" if held is None else (held["sha256"] or None)
    row = q1("SELECT key, db, names FROM app_draws WHERE app=?", (DRAWS_COMPUTER,))
    if row is None or key is None:
        return True
    said = draws_row(row)
    return said[:2] != (key, kv_get("db_id")) or CODE_APP_FEATURE not in said[2]


def config_hub_vault():
    """What step (c) waits for of the vault program of the hub's own machine (CODE_VAULT_PROGRAM, mode 755, which hub.sh
    puts on every Linux hub: in Setup's local form, unless its run of Setup's root step, hubsetup.py vault-source
    --source local, failed), or None. The one text that lets step (c) go is the very text that hubsetup's own
    template writes for the real path of the repository that the hub serves
    (config_vault_text), byte for byte, in a file that root owns and that neither its group nor others can write (else
    "owner": that file is what root runs). So no form of the shell can give `$repo` another value: no second `repo=`,
    no here-document, no `read repo`, `for repo in`, `eval`, sourced file or `unset repo`, no break of a line, no
    quoting and no link to that folder, since each of them makes another text. The hub reads this text alone: whether
    root's fetch from that path works is Setup's check (piece C runs the vault program once). Each other text keeps
    step (c) waiting: "git" where it assigns a git:// address (git daemon serves it nothing after step (c)), "release"
    for Setup's local form of this very path from another release (its text says that it is the local form, and its
    one repo= line is this path's: the Mac's next root round writes this release's, and a hand edit never makes the
    bytes), "path" for any other one (another address or path, the hub's /code/, which the hub's machine cannot fetch
    with no server key on a hub that is not shared). The hub's central vault could take no new vault.py then. "unread"
    for what is not one regular file that the hub can open and read whole as UTF-8 (a link, a folder, a FIFO, a device,
    a byte that is no UTF-8, more than 1 MiB, or a size that changed while the hub read it): the file is opened with
    O_NONBLOCK, O_NOFOLLOW and O_NOCTTY and checked with fstat, so nothing at that path holds the looks. None with no such file (a Mac hub), and None on a machine with no
    vault broker (config_hub_broker), where the program fetches nothing."""
    broker = config_hub_broker()
    if broker != "there":
        return None if broker == "none" else "unread"
    try:
        fd = os.open(CODE_VAULT_PROGRAM, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NOCTTY", 0))
    except FileNotFoundError:
        return None
    except OSError:
        return "unread"
    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode):
            return "unread"
        if held.st_uid != CODE_VAULT_OWNER or held.st_mode & 0o022:
            return "owner"
        if held.st_size > 1 << 20:
            return "unread"
        data = b""
        while len(data) <= held.st_size:
            more = os.read(fd, held.st_size + 1 - len(data))
            if not more:
                break
            data += more
        if len(data) != held.st_size:   # it changed while the hub read it
            return "unread"
        text = data.decode("utf-8")     # strict: a byte that the hub reads otherwise than the shell
    except (OSError, UnicodeDecodeError):
        return "unread"
    finally:
        os.close(fd)
    if text == config_vault_text():
        return None
    lines = text.split("\n")
    if any(line.startswith("repo=git://") for line in lines):
        return "git"
    here = "repo=" + shlex.quote(os.path.realpath(os.path.join(os.path.expanduser("~"), served_repository())))
    return "release" if CODE_LOCAL_MARK in text and lines.count(here) == 1 else "path"


def config_vault_text():
    """The text of the hub machine's vault program that lets step (c) go, or None: Setup's one function for it,
    vault.program_text(vault.local_source(<the repository that the hub serves>, <the hub's own user>)), which the root
    step `vault.py configure --source local` writes with the same two calls and its own defaults (local_source takes
    the real path itself). None while this code has no such function, and None when its output is not a text in which
    the shell reads that one path: exactly one line that starts with `repo=`, equal to `repo=` and shlex.quote of the
    real path, and no other `repo=` anywhere. So a fault of the template keeps step (c) waiting, and never passes."""
    vault = getattr(hubsetup, "vault", None)
    template, source = getattr(vault, "program_text", None), getattr(vault, "local_source", None)
    if template is None or source is None:
        return None
    import pwd                          # here: the hub runs on a POSIX system, and no other part of it needs it
    path = os.path.join(os.path.expanduser("~"), served_repository())
    text = template(source(path, pwd.getpwuid(os.getuid()).pw_name))
    lines = [line for line in text.split("\n") if line.startswith("repo=")]
    if lines != ["repo=" + shlex.quote(os.path.realpath(path))] or text.count("repo=") != 1:
        return None
    return text


def config_hub_broker():
    """Whether the hub's own machine has a vault broker (CODE_VAULT_CONF, read with lstat): "none" when no file is
    there (a hub whose own server takes no agents: hub.sh installs no broker, and the vault program stops at its first
    check and fetches nothing, so step (c) waits for nothing of it), "there" for one regular file, and "unread" for
    anything else (a link, a folder), which keeps step (c) waiting."""
    try:
        held = os.lstat(CODE_VAULT_CONF)
    except FileNotFoundError:
        return "none"
    except OSError:
        return "unread"
    return "there" if stat.S_ISREG(held.st_mode) else "unread"


def code_git(*args, timeout=120):
    """One git command for git daemon's setting, with an environment made from nothing, as code_environment's: no
    variable of the hub's, and no configuration of the machine or of its user. Its exit code, and what it wrote on
    stdout and on stderr; CODE_GIT_TIMEOUT when it took longer than `timeout` seconds (subprocess.run ends it then),
    and CODE_GIT_NONE when it did not run (no git, an OSError), so that no caller reads either as git's own exit 1."""
    program = shutil.which("git", path=CODE_PATH)
    if program is None:
        return CODE_GIT_NONE, "", "this hub has no git"
    env = {"PATH": CODE_PATH, "HOME": os.path.expanduser("~"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_LAZY_FETCH": "1"}        # as git_who_env: kit_ref_lacks' reads of the origin fetch no object
    try:
        r = subprocess.run([program, *args], env=env, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return CODE_GIT_TIMEOUT, "", f"git took longer than {timeout} seconds"
    except OSError as e:
        return CODE_GIT_NONE, "", str(e)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def config_keyed_told(words):
    """One line of the log for each fault of step (c) in each start of the hub, not one for each look."""
    if words not in CODE_KEYED["told"]:
        CODE_KEYED["told"].add(words)
        log("hub", words)


def config_daemon_said(full):
    """git daemon's setting of the repository `full` (daemon.uploadpack), read as git reads a bool (--bool, which git
    2.17 knows too): "false" when git daemon serves it no more, "true" for a true value, "" when git says that the
    repository has no such setting (exit 1 with nothing on stderr), CODE_DAEMON_BAD for a value that is no true or false
    (which git daemon meets as an error, and which counts as no "false"), and None for every other answer: none within
    CODE_GIT_LIMIT seconds, no git, an OSError, a signal, any other exit. So a fault of git never reads as "no
    setting"."""
    code, said, err = code_git("--git-dir", full, "config", "--bool", "--get", "daemon.uploadpack",
                               timeout=CODE_GIT_LIMIT)
    if code == 0:
        return said
    if code == 1 and not err:
        return ""
    if code == 128 and "bad boolean" in err.lower():
        config_keyed_told("git daemon's setting daemon.uploadpack of the fleet's repository is no true or false value; "
                          "the hub reads it as no \"false\", and step (c) writes \"false\" there")
        return CODE_DAEMON_BAD
    return None


def config_git_value(full, key):
    """The value of one key of the repository `full`'s own configuration as git keeps it (no type), for a value that a
    restore may have to put back as it was: "" when git says there is none (exit 1 with nothing on stderr), None for
    every other answer."""
    code, said, err = code_git("--git-dir", full, "config", "--get", key, timeout=CODE_GIT_LIMIT)
    if code == 0:
        return said
    return "" if code == 1 and not err else None


def config_clock(t0):
    """The hub's off-times, which step (c)'s windows do not count (run_age), kept at each look (CODE_KEYED_GAPS).
    Between two looks of one process, the wall time that ran ahead of time.monotonic by more than CODE_KEYED_DRIFT is
    one gap, at the end of that time: the machine slept (time.monotonic stops in a suspend, on Linux and on macOS), or
    the clock went forward, also in small steps; a look that comes a little late adds none, and one that comes more
    than CODE_KEYED_GAP late is a gap of that whole time (a paused machine, a frozen process). Between the last look of
    an earlier process (CODE_KEYED_LAST) and the first of this one, a time longer than CODE_KEYED_GAP is one gap: the
    hub was off, or a copy came back with the time of its last look. A clock that went back cuts each gap at now, so a
    gap of a clock that ran ahead for a while keeps no reading young for longer. The gaps (config_gaps_kept)."""
    gaps, last, mono, back, gap = config_gaps(), kv_get(CODE_KEYED_LAST), time.monotonic(), False, None
    if CODE_KEYED["clock"] is not None:
        wall = t0 - CODE_KEYED["clock"][0]
        off = wall - (mono - CODE_KEYED["clock"][1])
        gap, back = ([t0 - off, t0] if off > CODE_KEYED_DRIFT else None), off < -CODE_KEYED_DRIFT
        if wall > CODE_KEYED_GAP:       # no look for that long: a paused machine or a frozen process, whatever ran
            gap = [CODE_KEYED["clock"][0], t0]
    elif last is not None:
        wall = t0 - float(last)
        gap, back = ([float(last), t0] if wall > CODE_KEYED_GAP else None), wall < -CODE_KEYED_DRIFT
    kept = [[a, min(b, t0)] for a, b in gaps if a < t0] if back else list(gaps)
    kept = config_gaps_kept(kept + ([gap] if gap else []), t0)
    with area("quiet"):
        if kept != gaps:
            kv_set(CODE_KEYED_GAPS, json.dumps(kept))
        kv_set(CODE_KEYED_LAST, t0)
    CODE_KEYED["clock"] = (t0, mono)
    return kept


def config_gaps_kept(gaps, t0):
    """The gaps that can still change the run age of a reading that step (c) counts, in their order: newest first,
    while the run time from a gap's end to now is less than CODE_KEYED_SEEN and a day (a reading from before such a gap
    is older than that whatever came before it). At most CODE_KEYED_GAPS_KEPT, by age and not by count alone, so a
    laptop that sleeps often loses none of a week; beyond that, the two oldest become one span, which only counts more
    time as off, so step (c) only waits more."""
    kept, run, later = [], 0.0, t0
    for a, b in sorted(gaps, reverse=True):
        run += max(0.0, later - b)
        if run >= CODE_KEYED_SEEN + 86400:
            break
        kept.append([a, b])
        later = min(later, a)
    kept.reverse()
    while len(kept) > CODE_KEYED_GAPS_KEPT:
        kept[0:2] = [[kept[0][0], max(kept[0][1], kept[1][1])]]
    return kept


def config_gaps():
    """The gaps that config_clock kept: [[from, to], ...]; [] for a value that cannot be read."""
    try:
        gaps = json.loads(kv_get(CODE_KEYED_GAPS) or "[]")
    except ValueError:
        return []
    return [g for g in gaps if isinstance(g, list) and len(g) == 2 and
            all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in g)] if isinstance(gaps, list) else []


def run_age(at, t0, gaps):
    """Seconds of the hub's run time from `at` to t0: the wall time between them less each gap in it (config_clock),
    and 0 for a time at t0 or after it (the clock went back). So a hub that was off for a week, a copy of a week ago
    that came back with its last look, and a clock that went forward count none of that time, and step (c) still waits
    for each reader that it waited for before."""
    age = t0 - at
    if age <= 0:
        return 0.0
    for a, b in gaps:
        age -= max(0.0, min(b, t0) - max(a, at))
    return max(age, 0.0)


def config_daemon_off(full, told=True):
    """git daemon serves the repository `full` no more: `daemon.uploadpack false` in its own configuration, which git
    daemon reads at each connection (the git service passes no --forbid-override=upload-pack), so it answers "access
    denied or repository not exported" with no new unit and no restart. `git http-backend` reads http.uploadpack
    and not this, so /code/ serves on. A hub.sh that runs again marks the repository served again
    (hubsetup.py EXPORT_OK) and changes nothing of this; a copy of the repository that comes back does, which the next
    look puts right (config_keyed_check). A setting that this call writes reaches new connections only: an idle git://
    session of protocol v2 that opened while it was on reads the refs at each command, so every process of fleet-git
    ends next (config_git_sessions_ended; Door's MUST of round 15: the begin, a restore's close, a start and each look
    after step (c) all come here). "off" when the setting was there (the begin ends the sessions itself then), "set"
    when this call wrote it and they ended, "open" when it wrote it and systemd did not confirm their end
    (CODE_SESSIONS_DUE: each look after step (c) tries again), "gone" with no such folder (one line in the log: step
    (c) then waits, because the git service may serve a folder of another name), and None when git could not read or
    write it, also when it took longer than CODE_GIT_LIMIT seconds: the state stays as it is, and the next look tries
    again."""
    if not config_repo_there(full):
        return "gone"
    said = config_daemon_said(full)
    if said == "false":
        return "off"
    if said is None:
        if told:                    # after step (c) the caller says it, once a day (config_keyed_check)
            config_keyed_told(f"git gave no answer about the setting of git daemon (a fault of git, or none within "
                              f"{CODE_GIT_LIMIT} s); the next look tries again")
        return None
    code, _, err = code_git("--git-dir", full, "config", "daemon.uploadpack", "false", timeout=CODE_GIT_LIMIT)
    if code != 0:
        config_keyed_told(f"git daemon could not be told to serve the fleet's repository no more: {err[:300]}")
        return None
    return "set" if config_git_sessions_ended() else "open"


def config_repo_there(full):
    """Whether the fleet's repository is at the folder `full` that the hub names; else one line in the log for each
    start of the hub, and step (c) waits, because the git service may serve a folder of another name."""
    if os.path.isdir(full):
        return True
    config_keyed_told(f"the fleet's repository is not at {full}, so the hub cannot tell git daemon to serve it no more")
    return False


def config_repo_mark(full):
    """The mark that step (c) wrote into the served repository's own configuration (CODE_REPO_SINCE, CODE_REPO_FLEET):
    (when, the fleet's id) when it is whole; False when git says that it holds none (exit 1 with nothing on stdout and
    stderr); CODE_MARK_PART for a key of it with no other, or a time that is no finite number, which no rule reads;
    None for every other answer of git (none within CODE_GIT_LIMIT seconds, no git, an OSError, exit 128), so a fault
    of git never reads as "no mark"."""
    code, said, err = code_git("--git-dir", full, "config", "--get-regexp", r"^founderizer\.configkeyed",
                               timeout=CODE_GIT_LIMIT)
    if code == 1 and not said and not err:
        return False
    if code != 0:
        return None
    found = dict(line.partition(" ")[::2] for line in said.split("\n") if line)
    try:
        since, fleet = float(found[CODE_REPO_SINCE.lower()]), found[CODE_REPO_FLEET.lower()]
    except (KeyError, ValueError):
        return CODE_MARK_PART
    return (since, fleet) if math.isfinite(since) and fleet else CODE_MARK_PART


def config_repo_mark_cleared(full, told=True):
    """The validator's CH-S11: the mark of step (c) out of the served repository again, its fleet key first (so that
    what is left of it is a part, which no rule reads) and its time after it, at a start or a look that finds it while
    step (c) is not on in the records and git daemon's setting is not false: a hub that stopped inside the first look
    of step (c), or whose write of the setting failed. A key that is not there is no fault (git's exit 5). Best effort:
    one line in the log for each start (told), and the next look tries again; it never stops a look. True when no key
    of the mark is left."""
    left = []
    for key in (CODE_REPO_FLEET, CODE_REPO_SINCE):      # the time stays while the fleet key could not go
        if code_git("--git-dir", full, "config", "--unset-all", key, timeout=CODE_GIT_LIMIT)[0] not in (0, 5):
            left.append(key)
            break
    if told:
        config_keyed_told("git could not take the mark of step (c) out of the fleet's repository; the next look tries "
                          "again" if left else "the fleet's repository held the mark of step (c) while step (c) is not "
                          "on and git daemon serves it: the hub took the mark out")
    return not left


def config_repo_mark_begun(full, since):
    """The first key of the mark of step (c), its time (CODE_REPO_SINCE), before git daemon's setting: the validator's
    CH-S12. The fleet key comes only after the setting (config_repo_mark_kept), so a mark from a hub that stopped before
    the setting is a part, which no rule reads. True when it is there."""
    if code_git("--git-dir", full, "config", "--get", CODE_REPO_SINCE, timeout=CODE_GIT_LIMIT)[1:2] == (repr(since),):
        return True
    return code_git("--git-dir", full, "config", CODE_REPO_SINCE, repr(since), timeout=CODE_GIT_LIMIT)[0] == 0


def config_repo_mark_kept(full, since, fleet=None):
    """The whole mark of step (c) in the served repository (config_repo_mark) with this fleet's id (or `fleet`), its
    time first and its fleet key last, written when it is not there as it is; only once git daemon's setting is false
    (CH-S12). True when it is there."""
    try:
        fleet = fleet or fleet_id()
    except ValueError:              # N2: a cloud hub with no id of its own (fleet_id) writes no mark
        return False
    if config_repo_mark(full) == (since, fleet):
        return True
    for key, value in ((CODE_REPO_SINCE, repr(since)), (CODE_REPO_FLEET, fleet)):
        if code_git("--git-dir", full, "config", key, value, timeout=CODE_GIT_LIMIT)[0] != 0:
            return False
    return True


def config_keyed_mark(t0, full):
    """Records from before step (c) came back (a restore onto the same machine), while git daemon serves the
    repository no more and that repository holds the mark of step (c) with this fleet's id (config_repo_mark): step
    (c) held, and it does not end, so its mark (CODE_KEYED_ONLY) comes back at once, with its time. True when it wrote
    it. A `daemon.uploadpack false` alone does nothing: a person may set it by hand, and then step (c) still decides by
    its rule; so does another fleet's mark, on a repository whose records came from another fleet. A restore onto a new
    machine, whose repository has no mark, gets no mark back either, and step (c) decides again.

    The validator's CH-S11 and CH-S12: the first look of step (c) writes the mark's time, then git daemon's setting,
    then the mark's fleet key. A hub that stopped before the setting, or whose write of it failed, leaves a part of a
    mark, which no rule reads, and this takes any key of a mark out again while step (c) is not on in the records and
    the setting is not false, at each start and each look (config_repo_mark_cleared). So a person who sets
    `daemon.uploadpack false` by hand gets no step (c) from such a mark. The one window left: a hub whose write of the
    fleet key failed after the setting, and a stop in that moment, leave a part too; a hand edit can make nothing whole.
    A stop after the fleet key is a step (c) that held, and the rule above takes it back. While git gives no answer
    about the setting, or about the mark under a setting that is false, nothing is decided: the hub's port refuses a
    fetch with no key until a look gets the answer (CODE_KEYED["unsure"], which is True from the hub's start until
    then, code_allowed). A restore that did not finish comes first (config_keyed_revert): while its put-back waits,
    nothing is taken back."""
    if not config_keyed_revert():
        return False
    if config_keyed_only():
        config_keyed_unsure(False)
        return False
    said = config_daemon_said(full)
    mark = config_repo_mark(full) if said is not None else None
    config_keyed_unsure(said is None or said == "false" and mark is None)
    if said is None or mark is None:
        return False
    if said != "false":                 # "", "true" or CODE_DAEMON_BAD
        if mark:                        # whole or a part
            config_repo_mark_cleared(full)
        return False
    if not isinstance(mark, tuple) or mark[1] != fleet_id():
        return False
    with area("quiet"):
        kv_set(CODE_KEYED_ONLY, min(mark[0], t0))
    log("hub", "Step (c) holds again: git daemon serves the fleet's repository no more, and the records came from a "
               "time before step (c)")
    return True


def config_keyed_unsure(unsure):
    """Whether git gave no answer about step (c)'s state on disk at the start or at a look (config_keyed_mark): while it
    holds, the hub's port refuses a fetch with no key (code_allowed), the log says so once for each start, and
    config_ref says so in its notes."""
    CODE_KEYED["unsure"] = unsure
    if unsure:
        config_keyed_told(CODE_UNSURE)


def config_wait_words(kind, what):
    """The plain words of one reader that step (c) waits for: CODE_WAIT_WORDS, but for the vault program of a joined
    server, of which the hub counts a read with that server's key and `X-Fleet-Reader: vault`, which its service user
    can send too: it never says that the program fetches with the key."""
    return CODE_WAIT_WORDS["vault_read" if (kind, what) == ("vault", "read") else what]


@contextlib.contextmanager
def config_keyed_looked():
    """The look's lock (CODE_KEYED_LOOK) that the caller took, given back at the end."""
    try:
        yield
    finally:
        CODE_KEYED_LOOK.release()


def config_restore_fault(words):
    """A refusal of a restore that may pass by itself: 503 with these words and Retry-After (CODE_RESTORE_RETRY), which
    tells the owner's app that nothing was written and that it may send the copy again."""
    fault = KitFault(503, words)
    fault.retry = CODE_RESTORE_RETRY
    return fault


@contextlib.contextmanager
def config_keyed_restoring(records, fleet, t0):
    """bundle_staged's time from the close of a copy from after step (c) to the end of its staging. The caller holds
    CODE_KEYED_LOOK (ui_restore takes it before KIT and LOCK, waiting outside both for up to CODE_RESTORE_LOOK seconds;
    restore_by_hand takes it too), so no look of step (c) runs in that time. For every copy, keyed or not, a restore
    that did not finish goes first (config_keyed_revert), and while its values wait to go back this one is refused
    (503, config_restore_pending). A copy whose records hold step (c)'s mark (config_copy_keyed) closes the
    configuration before it is committed to the ref, also on a new machine whose repository had no mark: the
    repository's mark (its time, git daemon's setting, its fleet key with the copy's fleet id, config_keyed_close) and
    the running hub's CODE_KEYED_ONLY; a close that git cannot write is refused before any commit, and its values go
    back. It reads each value that it may put back first (config_keyed_before) and refuses before any write when git
    gave no answer. Those values go into kv (CODE_RESTORING) before the close. The function that this yields notes the
    restore's commit there (Door's MUST 1 of round 11): "pushing" with the commit's id before its push starts,
    "rejected" when the push ended and git refused it, "landed" when the commit returned. So a hub that stops, or a push
    whose child outlives its time, keeps step (c) on (config_restore_landed). On an exception in that time,
    config_keyed_revert decides at once. A staging that finished keeps step (c) on, and the start that takes the copy
    finds it in the copy's records. All of this runs git under LOCK (ui_restore holds it): about 10 git commands of up
    to CODE_GIT_LIMIT seconds each for the reads and the close, and 4 more for a put-back."""
    if not config_keyed_revert():
        raise config_restore_pending()
    since = config_copy_keyed(records, t0)
    if since is None:
        yield lambda commit, state: None
        return
    full = os.path.join(os.path.expanduser("~"), served_repository())
    before = config_keyed_before(full, since)       # a refusal: nothing is written yet
    with area("quiet"):
        kv_set(CODE_RESTORING, json.dumps(before))

    def note(commit, state):            # the restore's commit and its push, before and after it
        if not commit and state != "pushing":       # a push with no id is a push all the same (Door's MUST 2)
            return
        row = json.loads(kv_get(CODE_RESTORING) or "null") or dict(before)
        row.update(push=state, pushed=commit or None)
        if state == "landed":
            row["commit"] = commit
        with area("quiet"):
            kv_set(CODE_RESTORING, json.dumps(row))
    try:
        config_keyed_close(full, since, fleet)
        yield note
    except BaseException:
        config_keyed_revert()
        raise
    with area("quiet"):
        kv_set(CODE_RESTORING, None)


def config_restore_head():
    """From a restore's head, before a byte of its body is kept (ui_restore): what step (c) would refuse with no body,
    with no wait before the answer: a look of step (c) that runs now (CODE_KEYED_LOOK, taken with no wait), and the
    values of a restore that did not finish, which still wait to go back (config_keyed_revert tries them first). The
    owner's computer's body is still read and dropped before the answer (refused_unread), so that its upload gets the
    answer and not a lost connection, but none goes into a file and no unpack or wait comes first. The owner's app
    sends the copy again by itself after the 503's Retry-After only from 6fe5dff30 (branch restore-retry-after) on;
    an app before it watches the generation for 240 seconds after the 503 and shows a lost restore (CODE_RESTORE_LOOK).
    None, or (status, body, headers)."""
    if not CODE_KEYED_LOOK.acquire(blocking=False):
        return 503, {"error": CODE_RESTORE_BUSY}, {"Retry-After": str(CODE_RESTORE_RETRY)}
    try:
        if config_keyed_revert():
            return None
        fault = config_restore_pending()
    finally:
        CODE_KEYED_LOOK.release()
    retry = getattr(fault, "retry", None)
    return fault.status, refusal_body(fault), {"Retry-After": str(retry)} if retry else None


def config_restore_pending():
    """The refusal of a restore while the values of one that did not finish wait to go back: a 503 that may pass by
    itself (Retry-After), and after CODE_PUT_BACK_TRIES put-backs that git refused, a 422 with git's own error and the
    way out, with no promise of a minute (Door's SHOULD 3 of round 11): the owner's app shows a 422 at once as a
    refusal before any write (FleetRestore's RestoreRefusal.beforeAnyWrite), and nothing was written."""
    try:
        row = json.loads(kv_get(CODE_RESTORING) or "{}")
    except ValueError:
        row = {}
    if int(row.get("tries") or 0) < CODE_PUT_BACK_TRIES:
        return config_restore_fault(CODE_RESTORE_PENDING)
    return KitFault(422, f"a restore that did not finish could not put its values back into "
                         f"{row.get('full')}'s configuration {row.get('tries')} times (git: {row.get('error')}); if "
                         f"config.lock is in that folder and no git runs, remove it, and the next look of the hub "
                         f"puts them back; then run the restore again")


def config_copy_keyed(records, t0):
    """The time of step (c) in a copy's records (CODE_KEYED_ONLY), no later than now, or None when it holds none. A
    value that is no finite number is a mark all the same (the start that takes the copy reads any value as step (c)
    on), with the time of now."""
    try:
        with contextlib.closing(sqlite3.connect(f"file:{records}?mode=ro", uri=True)) as db:
            row = db.execute("SELECT v FROM kv WHERE k=?", (CODE_KEYED_ONLY,)).fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    try:
        since = float(row[0])
    except (TypeError, ValueError):
        return t0
    return min(since, t0) if math.isfinite(since) else t0


def config_keyed_before(full, since):
    """Step (c)'s values before a restore's close, for config_keyed_revert: this generation of the records (db_id), the
    running hub's CODE_KEYED_ONLY, git daemon's setting and the mark's two keys as git keeps them (put back as they
    were), and the copy's time. Refused: with a Refusal (409) when the repository is not at its folder, or when the
    hub's checkout pushes to another repository than `full` (Door's SHOULD 5 of round 10); with a 503 and Retry-After
    when git gave no answer about the checkout's origin or about one value (CODE_RESTORE_UNREAD): a value that was not
    read is never put back."""
    if not os.path.isdir(full):
        raise Refusal(409, f"the fleet's repository is not at {full}, so a copy from after step (c) cannot be put back "
                           f"here")
    origin = config_kit_origin()
    if origin is None:
        raise config_restore_fault(CODE_RESTORE_UNREAD)
    if origin != os.path.realpath(full):
        raise Refusal(409, CODE_RESTORE_OTHER)
    daemon, since_raw, fleet_raw = (config_git_value(full, key) for key in ("daemon.uploadpack", CODE_REPO_SINCE,
                                                                             CODE_REPO_FLEET))
    if None in (daemon, since_raw, fleet_raw):
        raise config_restore_fault(CODE_RESTORE_UNREAD)
    return {"full": full, "db": kv_get("db_id"), "only": kv_get(CODE_KEYED_ONLY), "daemon": daemon,
            "mark": [since_raw, fleet_raw], "since": since}


def config_kit_origin():
    """The real path of the hub checkout's origin, where commit_kit_file pushes (kit_origin_path: a file:// address as
    its path, a relative one read from the checkout's folder); "" when it is no folder of this machine or when the
    checkout has no origin (git's exit 2); None when git gave no answer within CODE_GIT_LIMIT seconds."""
    code, origin, _ = git_kit("remote", "get-url", "origin", timeout=CODE_GIT_LIMIT)
    if code == 2:
        return ""
    if code != 0:
        return None
    origin = kit_origin_path(origin)
    return os.path.realpath(origin) if os.path.isdir(origin) else ""


def config_keyed_close(full, since, fleet):
    """The close of a restore (config_keyed_restoring): the mark's time, git daemon's setting with the end of every
    process of fleet-git when the setting was on (config_daemon_off: an idle git:// session of protocol v2 that opened
    before would list and fetch the copy's configuration with no key at its next command; Door's MUST of round 15), the
    mark's fleet key with the copy's fleet id (CH-S12's order), then CODE_KEYED_ONLY. A git write that fails, or an end
    of fleet-git that systemd does not confirm ("open"), refuses the restore (503, CODE_RESTORE_CLOSE) before any
    commit, and the values go back (Door's MUST 3 of round 10)."""
    done = config_daemon_off(full) if config_repo_mark_begun(full, since) else None
    if done not in ("off", "set") or done == "off" and not config_git_sessions_ended() or \
            not config_repo_mark_kept(full, since, fleet):     # "off": a setting of before, set by hand while a
        raise config_restore_fault(CODE_RESTORE_CLOSE)        # session stayed idle: its sessions end here too
    with area("quiet"):
        kv_set(CODE_KEYED_ONLY, since)


def config_restore_landed(before):
    """Whether a restore whose staging did not finish may have put the copy's configuration on the ref (Door's MUST 1
    of round 11): True when its commit returned, or when its push started and did not end with git's clean refusal
    (a push that timed out, or a hub that stopped: a child of the push can still update the ref after its parent
    ended); False when no push started, or when the push ended and git refused it."""
    return bool(before.get("commit")) or before.get("push") in ("pushing", "landed")


def config_keyed_revert():
    """A restore whose close did not end with a staging (CODE_RESTORING): one that was refused or failed, or a hub that
    stopped inside it (at its start, config_keyed_start). A row of another generation of the records (a copy of them
    taken in the middle of a restore) goes. While the copy's configuration did not reach the ref
    (config_restore_landed), the values from before the close go back (config_keyed_put_back); a put-back that git
    cannot write keeps the row, with the number of tries and git's error, and each look and each start try it again,
    with nothing else in between. When it may have reached the ref, step (c) stays on, with the copy's time, and the
    row goes. True when no row is left."""
    raw = kv_get(CODE_RESTORING)
    if raw is None:
        return True
    try:
        before = json.loads(raw)
        full, _ = before["full"], (before["only"], before["daemon"], before["since"])
        if len(before["mark"]) != 2:
            raise ValueError("a mark of two keys")
    except (ValueError, TypeError, KeyError):
        before = None
    if before is None or before.get("db") != kv_get("db_id"):
        with area("quiet"):
            kv_set(CODE_RESTORING, None)
        log("hub", "the hub left the state from before a restore that did not finish, which is not of these records; "
                   "step (c) decides by its rule")
        return True
    if config_restore_landed(before):
        with area("quiet"):
            if kv_get(CODE_KEYED_ONLY) is None:
                kv_set(CODE_KEYED_ONLY, before["since"])
            kv_set(CODE_RESTORING, None)
        log("hub", "a restore did not finish after its push started, so step (c) stays on: the copy's configuration "
                   "may be on the configuration ref")
        return True
    failed, error = config_keyed_put_back(before)
    if failed:
        tries = int(before.get("tries") or 0) + 1
        with area("quiet"):
            kv_set(CODE_RESTORING, json.dumps(dict(before, tries=tries, error=error[-300:])))
        config_keyed_told(f"a restore did not finish, and git could not put back {' and '.join(failed)} "
                          f"({error[-300:]}); the next look tries again" + ("" if tries < CODE_PUT_BACK_TRIES else
                                                                            f": if config.lock is in {full} and no "
                                                                            f"git runs, remove it"))
        return False
    with area("quiet"):
        kv_set(CODE_RESTORING, None)
    log("hub", "a restore did not finish, so the hub put step (c)'s state back as it was before it")
    return True


def config_keyed_put_back(before):
    """The values of step (c) from before a restore's close, all of them and as git kept them, since a close can stop
    anywhere: the running hub's CODE_KEYED_ONLY first, then the mark's fleet key (so that what may stay is a part,
    which no rule reads), git daemon's setting, and the mark's time. What git could not write, in words; [] when all
    went back, and git's last error."""
    full = before["full"]
    with area("quiet"):
        kv_set(CODE_KEYED_ONLY, before["only"])
    since_raw, fleet_raw = before["mark"]
    errors = []

    def put(key, value):                # "" is no such key; --replace-all also for a key of more than one value
        args = ("--unset-all", key) if value == "" else ("--replace-all", key, value)
        code, _, err = code_git("--git-dir", full, "config", *args, timeout=CODE_GIT_LIMIT)
        if code not in ((0, 5) if value == "" else (0,)):
            errors.append(err or f"exit {code}")
            return False
        return True
    failed = []
    if not put(CODE_REPO_FLEET, fleet_raw):
        failed.append("the repository's mark")
    if not put("daemon.uploadpack", before["daemon"]):
        failed.append("git daemon's setting")
    if "the repository's mark" not in failed and not put(CODE_REPO_SINCE, since_raw):
        failed.append("the repository's mark")
    return failed, (errors[-1] if errors else "")


def config_keyed_start(t0):
    """At the hub's start, before it serves (main): the mark of step (c) back for records from before it, and git
    daemon off again once step (c) holds, so that no request meets the records of a restore before the first look."""
    if cloud_mode() and kv_get(CODE_KEYED_ONLY) is None:     # C2b-M3: step (c) holds on a cloud hub from its start,
        kv_set(CODE_KEYED_ONLY, t0)                         # so its time is the time of this start
    full = os.path.join(os.path.expanduser("~"), served_repository())
    if not config_keyed_mark(t0, full) and config_keyed_only():
        done = config_daemon_off(full)
        if done in ("set", "open"):
            log("hub", "git daemon was set to serve the fleet's repository again, and the hub set it off again")
        if done == "off":
            config_keyed_sessions_after()


def config_keyed_timer():
    """The looks of step (c), each CFG["tick"] seconds on a thread of their own (main), so that a tick() that fails or
    hangs holds none of them, unless it hangs while it holds LOCK, which stops every request and these looks too. The
    hold after a start (config_keyed_held) begins here, when the hub serves."""
    CODE_KEYED["started"] = time.monotonic()
    while True:
        time.sleep(CFG.get("tick", 5))
        try:
            config_keyed_check(now())
        except Exception:
            print_fault()


def config_keyed_check(t0):
    """One look of step (c), at most one at a time (CODE_KEYED_LOOK, taken with no wait: a second caller does nothing),
    config_keyed_look."""
    if not CODE_KEYED_LOOK.acquire(blocking=False):
        return
    try:
        config_keyed_look(t0)
    finally:
        CODE_KEYED_LOOK.release()


def config_keyed_look(t0):
    """Step (c) of the design, from its own thread (config_keyed_timer) at most each CODE_KEYED_EVERY seconds, outside
    LOCK and outside the timers' other work (a tick() that fails or hangs holds no look). While it waits, the log names
    what it waits for once in CODE_KEYED_TELL. No look decides in the first MACHINE_STALE seconds after the looks began
    (config_keyed_held): each machine reads its status again first. The windows are of the hub's run time (config_clock,
    run_age). Once config_keyed_waits gives nothing, the hub writes the mark's time into the repository, then git
    daemon stops serving it, then the mark's fleet key (CH-S12); then the hub keeps the time (CODE_KEYED_ONLY) and
    writes it into its log, once. It stays so: each look sets git daemon off again, so a
    copy of the repository that comes back while the hub runs cannot serve `config` over git://, records from before
    step (c) that come back with a restore get its mark again at once, and while the hub's vault program cannot fetch,
    the log says it once a day."""
    if CODE_KEYED["at"] is not None and 0 <= t0 - CODE_KEYED["at"] < CODE_KEYED_EVERY:
        return
    CODE_KEYED["at"] = t0
    full = os.path.join(os.path.expanduser("~"), served_repository())
    if not config_keyed_revert():       # a restore that did not finish: nothing else until its values went back,
        if config_keyed_only() and config_daemon_off(full, told=False) == "off":   # but route 1's guard, which only
            config_keyed_sessions_after()                   # closes (Door's SHOULD 2 of round 11 and (a) of round 16)
        return
    if config_keyed_mark(t0, full):
        return
    if config_keyed_only():
        done = config_daemon_off(full, told=False)
        if done in ("set", "open"):
            log("hub", "git daemon was set to serve the fleet's repository again, and the hub set it off again")
        if done == "off":
            config_keyed_sessions_after()
        since = kv_get(CODE_KEYED_ONLY)     # None on a cloud hub until config_keyed_start kept its time (C2b-M3)
        if done in ("off", "set", "open") and since is not None:
            config_repo_mark_kept(full, float(since))
        told = kv_get(CODE_DAEMON_TOLD)
        if done is None and (told is None or not 0 <= t0 - float(told) < CODE_KEYED_TELL):
            with area("quiet"):
                kv_set(CODE_DAEMON_TOLD, t0)
            log("hub", f"git gave no answer about the setting of git daemon (a fault of git, or none within "
                       f"{CODE_GIT_LIMIT} s), or could not write it, so git daemon "
                       f"may still serve the fleet's repository over git://: the next look tries again")
        vault = config_hub_vault()          # Setup's root step did not run or failed, or a release changed the template
        told = kv_get(CODE_VAULT_TOLD)
        if vault and (told is None or not 0 <= t0 - float(told) < CODE_KEYED_TELL):
            with area("quiet"):
                kv_set(CODE_VAULT_TOLD, t0)
            log("hub", f"The vault program of the hub's machine ({CODE_VAULT_PROGRAM}) {CODE_WAIT_WORDS[vault]}, so "
                       f"an update of the hub's central vault cannot fetch its vault.py: {CODE_VAULT_FIX}")
        return
    gaps = config_clock(t0)
    if config_keyed_held():
        return                          # each machine reads its status again after a start first
    waits = config_keyed_waits(t0, gaps)
    if waits:
        told = kv_get(CODE_KEYED_TOLD)
        if told is None or not 0 <= t0 - float(told) < CODE_KEYED_TELL:
            with area("quiet"):
                kv_set(CODE_KEYED_TOLD, t0)
            log("hub", "Only the fleet's own machines will read its configuration once each of these does so with "
                       "its key: " + "; ".join(f"{kind} {name} {config_wait_words(kind, what)}"
                                               for kind, name, what in waits))
        return
    if not config_repo_there(full):             # the git service may serve a folder of another name
        return
    marked = "git could not write the mark of step (c) into the fleet's repository; the next look tries again"
    if not config_repo_mark_begun(full, t0):    # the mark's time first: alone it does nothing
        config_keyed_told(marked)
        return
    done = config_daemon_off(full)              # "set": it ended fleet-git's sessions of before too
    if done not in ("off", "set"):              # git failed, systemd did not end them, or another folder
        return
    if done == "off" and not config_git_sessions_ended():      # a setting of before: its sessions end here
        return
    if not config_repo_mark_kept(full, t0):     # its fleet key last (CH-S12): a whole mark, for a restore
        config_keyed_told(marked)
        return
    with area("quiet"):
        kv_set(CODE_KEYED_ONLY, t0)
    log("hub", "Every machine of the fleet reads the configuration with its key, so from now on only they read it: "
               "the hub's port refuses a fetch with no key, and the git service on port 9418 serves the repository no "
               "more.")


CODE_SESSIONS_DUE = "config_git_sessions_due"     # kv: the time of an end of fleet-git's processes that failed
#                                                   after step (c) (config_keyed_sessions_after), until one works
CODE_GIT_KILL = ["systemctl", "--user", "kill", "--kill-whom=all", "--signal=SIGTERM", "fleet-git.service"]
CODE_GIT_KILL_LIMIT = 20        # seconds of that call, and of CODE_GIT_STATE's
CODE_GIT_STATE = ["systemctl", "--user", "show", "--property=LoadState", "--value", "fleet-git.service"]
CODE_GIT_SYSTEMD = sys.platform.startswith("linux")     # fleet-git is a systemd user unit on a Linux hub alone
CODE_PIDFD = hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")    # pidfds here (a test puts False)


def config_git_unit_path():
    """The path of fleet-git's unit, as `fleet.py service git` writes it on a Linux hub."""
    return os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", "fleet-git.service")


def config_git_sessions_ended():
    """At the begin of step (c), after git daemon's setting of the fleet's repository is false and before the mark's
    fleet key (Door's MUST 1 of route 2, round 4, for both routes): every process of fleet-git ends, the git daemon that
    listens and each upload-pack of a connection of before. git daemon's setting reaches a new connection only: with
    KillMode=process a restart ends the daemon alone, and an upload-pack of before speaks protocol v2, which reads the
    refs at each command, so a connection that stayed open could still list and fetch `config` after step (c).
    `systemctl --user kill --kill-whom=all` (CODE_GIT_KILL) sends SIGTERM to the whole unit, and systemd starts its
    daemon again by its Restart=always, which serves the fleet's repository no more. A hub with no fleet-git unit (a
    Mac, a hub whose own server runs no git service) runs no git daemon of the fleet: nothing to end. True when nothing
    of before runs; False, with one line of the log, when systemd did not say that it was done: step (c) waits, and the
    next look tries again."""
    if not CODE_GIT_SYSTEMD or not config_git_unit_loaded():
        return True
    try:
        r = subprocess.run(CODE_GIT_KILL, capture_output=True, text=True, timeout=CODE_GIT_KILL_LIMIT,
                           stdin=subprocess.DEVNULL, env=config_git_bus_env())
    except (OSError, subprocess.SubprocessError) as e:
        why, ended = type(e).__name__, False
    else:
        why, ended = (r.stderr.strip() or f"exit {r.returncode}")[-200:], r.returncode == 0
    if ended or config_git_cgroup_ended():      # systemd's word, or none of fleet-git's processes left
        if kv_get(CODE_SESSIONS_DUE) is not None:
            with area("quiet"):
                kv_set(CODE_SESSIONS_DUE, None)
        return True
    with area("quiet"):
        kv_set(CODE_SESSIONS_DUE, now())
    config_keyed_told(f"the hub could not end the git:// connections of before step (c) (systemctl: {why}), so step (c) "
                      f"waits; the next look tries again")
    return False


def config_git_unit_loaded():
    """Whether fleet-git is a unit of systemd here: its file is in the user's folder of units, or systemd still has it
    loaded although its file went (CODE_GIT_STATE: LoadState "loaded", Door's NIT of round 15). A home with no such
    folder has no unit of fleet-git: `fleet.py service git` writes it there alone."""
    path = config_git_unit_path()
    if os.path.isfile(path):
        return True
    if not os.path.isdir(os.path.dirname(path)):
        return False
    try:
        r = subprocess.run(CODE_GIT_STATE, capture_output=True, text=True, timeout=CODE_GIT_KILL_LIMIT,
                           stdin=subprocess.DEVNULL, env=config_git_bus_env())
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == "loaded"


def config_git_bus_env():
    """The environment of the hub's systemctl calls of fleet-git: the hub's own, with XDG_RUNTIME_DIR=/run/user/<uid>
    of its own user, so that a hub that a person started by hand (`sudo -iu fleet`, `-m hub --restore`) reaches the
    user's own systemd too, as the repair line of the hub's unit does (Door's SHOULD (b) of round 16)."""
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"   # whatever it was: another user's folder reaches no bus
    return env                                            # of this one's (Door's NIT of round 17)


def config_git_cgroup_pids():
    """The processes of this user whose cgroup names fleet-git.service (KIT_PROC/<pid>/cgroup); None where the system
    has no KIT_PROC (macOS has no fleet-git), and None too when a read fails for another cause than a process that
    ended (ENOENT, ESRCH): under fd pressure (EMFILE, ENFILE) the reads fail while fleet-git's processes run, and a
    list made of the reads that worked would read as "none runs" (Door's MUST of round 17)."""
    if not os.path.isdir(KIT_PROC):
        return None
    found, mine = [], os.getuid()
    try:
        names = os.listdir(KIT_PROC)
    except OSError:
        return None
    for name in names:
        if not name.isdigit():
            continue
        try:
            if os.stat(os.path.join(KIT_PROC, name)).st_uid == mine and config_git_in_cgroup(int(name)):
                found.append(int(name))
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                return None
    return found


def config_git_in_cgroup(pid):
    """Whether the process `pid`'s cgroup (KIT_PROC/<pid>/cgroup) names fleet-git.service. It raises the OSError of a
    read that fails."""
    with open(os.path.join(KIT_PROC, str(pid), "cgroup"), encoding="utf-8", errors="replace") as f:
        return any(line.rstrip("\n").endswith("/fleet-git.service") for line in f)


def config_git_term(pid):
    """SIGTERM to `pid` of fleet-git's cgroup. Where the system has pidfds (CODE_PIDFD: os.pidfd_open, Linux 5.3 on),
    the safety is the order (Door's SHOULD of round 18): the hub opens a pidfd first, then reads by the pid that the
    process is still of this user and still in fleet-git's cgroup, then signals through the pidfd. A pidfd keeps no pid
    number from being taken again, but it names one process: if the process that the scan saw ended and its number is
    another's now, the reads by pid are of the process that the pidfd names, so a stranger gets no signal; and the
    process that the pidfd names gets the signal or none. The pidfd stays open for the check of the end
    (config_git_cgroup_ended), which reads it. Gives the pidfd; "ended" when that process ended or is not fleet-git's
    any more; None with no pidfds, after os.kill. It raises the OSError of a step that failed otherwise (EMFILE): not
    confirmed."""
    if not CODE_PIDFD:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)
        return None
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return "ended"
    try:
        if os.stat(os.path.join(KIT_PROC, str(pid))).st_uid != os.getuid() or not config_git_in_cgroup(pid):
            os.close(fd)                # a hub that runs as root: another user's process took the number
            return "ended"
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    except ProcessLookupError:
        pass                            # it ended between the steps: its pidfd says so
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ESRCH):
            os.close(fd)
            raise
    return fd


def config_git_pid_ended(pid, held):
    """Whether the process that the fallback signalled ended: by its pidfd (`held`), which is readable once the process
    exited, a zombie too; with none, by the state of KIT_PROC/<pid>/stat (no such entry, a zombie or a dead one). True,
    False, or None when the check failed (a read error other than ENOENT and ESRCH): not confirmed. Never by ps, whose
    exit 1 is both "no such process" and its own fault (Door's MUST of round 18)."""
    if held == "ended":
        return True
    if held is not None:
        poller = select.poll()
        poller.register(held, select.POLLIN)
        return bool(poller.poll(0))
    try:
        with open(os.path.join(KIT_PROC, str(pid), "stat"), encoding="ascii", errors="replace") as f:
            state = f.read().rsplit(")", 1)[1].split()[0]
    except OSError as e:
        return True if e.errno in (errno.ENOENT, errno.ESRCH) else None
    except IndexError:
        return None
    return state in ("Z", "X", "x")


def config_git_cgroup_ended():
    """When systemctl could not end fleet-git's processes (Door's SHOULD (c) of round 16): SIGTERM to each process of
    this user in fleet-git's cgroup (config_git_cgroup_pids, config_git_term), and a wait of at most 5 seconds. True
    only when each of those processes ended (config_git_pid_ended: by its pidfd, kept open from the signal to the
    end of the check, or by /proc), whatever the cgroups hold since (a daemon that systemd started again by
    Restart=always is a new process, and no session of before); False with no /proc, when a read of the scan fails
    (config_git_cgroup_pids), or when a check fails."""
    held = {}
    try:
        pids = config_git_cgroup_pids()
        if pids is None:
            return False
        for pid in pids:
            held[pid] = config_git_term(pid)
        deadline = time.monotonic() + 5
        while True:
            ended = [config_git_pid_ended(pid, held[pid]) for pid in pids]
            if None in ended:
                return False
            if all(ended):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False                    # a step that failed under the same pressure: not confirmed
    finally:
        for fd in held.values():
            if isinstance(fd, int):
                with contextlib.suppress(OSError):
                    os.close(fd)


def config_keyed_sessions_after():
    """After step (c), at a start or a look whose git daemon's setting is off: an end of fleet-git's processes that
    systemd did not confirm (CODE_SESSIONS_DUE, kept by config_git_sessions_ended, as after a setting that was on again
    and that config_daemon_off set off: "open") is tried again, until one works."""
    if kv_get(CODE_SESSIONS_DUE) is not None:
        config_git_sessions_ended()


def free_reboot_time(team):
    """The restart time of a Linux server that joins now: the first time of the setting servers.reboot_times that no
    server of team.json has. None when the setting is empty or every time is taken: the join then takes security
    updates only, as before."""
    held = {s.get("reboot_time") for s in (team.get("servers") or {}).values() if isinstance(s, dict)}
    return next((t for t in setting("servers.reboot_times") if t not in held), None)


def join_server(src, body):
    """POST /join, inside LOCK: one new server joins with a join code. Its address is the address of the call, on the
    hub's private network. It gives the server a record in team.json and a server key, and nothing else. A used code
    from the same address with the same server key is a repeat of that join (the line again after a failed step), and
    so is a new code from a server of the fleet with the key it joined with (the app's Try again, or a new line)."""
    t0 = now()
    if src in (address_of("owner"), hub_address()[0]):
        raise Refusal(403, "This address is %s. It cannot join as a server."
                      % ("your own computer" if src == address_of("owner") else "the hub"))
    q("DELETE FROM join_failures WHERE ts<=?", (t0 - JOIN_WINDOW,))
    if q1("SELECT COUNT(*) n FROM join_failures WHERE address=?", (src,))["n"] >= JOIN_TRIES:
        raise Refusal(429, "Too many wrong join codes from this address. Wait 10 minutes, then try again.")
    row = join_code_row(body["code"])
    if row is None:
        ins("INSERT INTO join_failures(address,ts) VALUES(?,?)", (src, t0))
        log("hub", f"REFUSED a join from {src}: not a join code")
        raise Refusal(403, "This join code is not valid. Copy the line again from Founderizer: Settings, Servers, "
                           "Add server.")
    if row["used"] is not None:
        if row["key_sha256"] == body["key_sha256"] and code_joined_here(row, src):     # backlog 46 L3
            return dict(join_answer(machine_at(src), row), replayed=True)
        log("hub", f"REFUSED a join from {src}: the code of {row['name']} was used")
        raise Refusal(410, "This join code was already used. Make a new code in Founderizer: Settings, Servers, "
                           "Add server.")
    if row["canceled"] is not None:
        raise Refusal(410, "A newer join code replaced this code. Copy the newest line from Founderizer.")
    if row["expires"] <= t0:
        raise Refusal(410, "This join code expired. Make a new code in Founderizer: Settings, Servers, Add server.")
    if row["address"] not in (None, src):      # its first read over /code/ bound it to that address (code_join),
        if row["cloud"]:                        # or the code was made for one private address (new_cloud_join_code)
            log("hub", f"REFUSED a join from {src}: its cloud code is for the private address of {row['name']}")
            raise Refusal(403, "This join code is not valid here: it is for another server's private address on this "
                               "fleet's network.")
        log("hub", f"REFUSED a join from {src}: its code was read from another address")
        raise Refusal(403, "This join code is not valid here: it was read from another machine. Make a new code in "
                           "Founderizer: Settings, Servers, Add server.")
    # C-M3: a cloud code names its server, and the hub reads no Tailscale for it
    name = row["name"] if row["cloud"] else body.get("name")
    team, _, _ = team_view(kit_revision(fresh=True))
    known = next((m for m, ip in team["addresses"].items() if ip == src), None)
    if known:
        # A later step of join.sh can stop after the join itself (the vault step, in the proof run of 5 November
        # 2026), and the run after it brings a new code: the server is the same while its key is the one it joined
        # with. The code is used up, and nothing else changes.
        joined = q1("SELECT sha256 FROM server_keys WHERE server=?", (known,))
        if joined and joined["sha256"] == body["key_sha256"]:
            q("UPDATE join_codes SET used=?, address=?, key_sha256=? WHERE id=?",
              (t0, src, body["key_sha256"], row["id"]))
            log("hub", f"server {known} joined again from {src}, with a new code")
            return dict(join_answer(known, row), replayed=True)
        raise Refusal(409, f"This server is in your fleet already, as {known}.")
    if not name:
        raise Refusal(503, "The hub could not read this server's name in Tailscale. Run the line again in a minute; "
                           "the code stays valid.")
    if not SERVER_NAME.fullmatch(name) or name == "owner":
        raise Refusal(409, f"This server is called {name} in Tailscale, and a server's name in Fleet has 2 to 31 "
                           f"characters a-z 0-9 -, starting with a letter. Rename this server in Tailscale, then run "
                           f"the line again.")
    if name == DOOR_PIN:                # the central vault keeps the door's pin and grants under this name (C49)
        raise Refusal(409, code="server_name_kept", names={"name": name})
    if name in team["addresses"] or q1("SELECT 1 FROM server_keys WHERE server=?", (name,)):
        raise Refusal(409, f"Your fleet has a server named {name}. Rename one of the two in Tailscale, then run the "
                           f"line again.")
    # C2b-S4: a cloud code's server is the row's linux, and it gets no SSH access: a cloud fleet has no SSH (C-M11),
    # and join.sh sends its --ssh-port whatever the fleet
    kind = row["kind"] if row["cloud"] else body["kind"]
    team["addresses"][name] = src
    team.setdefault("servers", {})[name] = {"kind": kind, "user": body["user"]}
    reboot = free_reboot_time(team) if kind == "linux" else None
    if reboot:                          # its own time for the fleet patch policy, kept with the server
        team["servers"][name]["reboot_time"] = reboot
    if body["ssh_port"] and not row["cloud"]:       # the join line ran as root: the owner's "Open in Terminal"
        team.setdefault("access", {})[name] = {"ssh_user": "root", "ssh_port": body["ssh_port"]}
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    try:
        commit = commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(), f"Server {name} joined Fleet")
    except Refusal as e:                # the code stays unused: the same line can run again
        if e.status != 409:
            raise
        raise Refusal(409, "The hub cannot save the new server now. Run the line again in a few minutes; the code "
                           "stays valid.") from None      # its configuration ref has commits newer than the hub runs
    apply_team(team)
    with transaction():
        DB.execute("UPDATE join_codes SET used=?, address=?, key_sha256=? WHERE id=?",
                   (t0, src, body["key_sha256"], row["id"]))
        DB.execute("INSERT INTO server_keys(server,sha256,created) VALUES(?,?,?) ON CONFLICT(server) DO UPDATE SET "
                   "sha256=excluded.sha256, created=excluded.created", (name, body["key_sha256"], t0))
        if row["agent"]:
            DB.execute("INSERT INTO mac_setups(server,agent,runtime,chatgpt,state,created,updated) "
                       "VALUES(?,?,?,?,'add',?,?)", (name, row["agent"], row["runtime"], row["chatgpt"], t0, t0))
    log("hub", f"server {name} joined from {src} in {commit[:12]}"
               + (f", with the restart time {reboot}" if reboot else ""))
    return dict(join_answer(name, row), revision=commit, replayed=False)


def sign_in_prompt(prompt):
    """True for the owner's sign-in while a job waits: the link and one-time code of a Codex device sign-in, or the
    sign-in that this hub drives for that agent (`signin`, owner feature agent_signin).

    `signin` is the one mechanism, machine_signin, and not a second one: the server service asked for it on
    POST /server/<name>/signin, the agent's own helper runs the provider's own flow in that agent's own home, the app
    reads the link from GET /ui/machines and sends the code back to POST /ui/machines/<agent>/signin/code. The prompt
    carries nothing of the sign-in itself, only which agent and which sign-in to read there. The `terminal` kind of
    the first version is gone with it: no path of Fleet puts a console line in front of the owner any more."""
    if not isinstance(prompt, dict):
        return False
    if prompt.get("kind") == "open_url":
        return set(prompt) == {"kind", "purpose", "url", "code"} and prompt["purpose"] == "codex_login" and \
            isinstance(prompt["url"], str) and bool(CODEX_SIGN_IN.fullmatch(prompt["url"])) and \
            isinstance(prompt["code"], str) and bool(re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4,6}", prompt["code"]))
    return prompt.get("kind") == "signin" and set(prompt) == {"kind", "purpose", "agent", "login"} and \
        prompt["purpose"] == "claude_login" and isinstance(prompt["agent"], str) and \
        bool(AGENT_NAME.match(prompt["agent"])) and isinstance(prompt["login"], int) and \
        not isinstance(prompt["login"], bool) and prompt["login"] >= 1


def job_input(data):
    """A server's report on one of its jobs: its state, step and detail, the owner's sign-in while it waits, and the
    SHA-256 of the new agent's key (INSTALL_KEY)."""
    state, step, detail, prompt, key = (data.get(k) for k in ("state", "step", "detail", "prompt", "key_sha256"))
    if state not in ("running", "needs_owner", "done", "failed"):
        raise ValueError("state must be running, needs_owner, done or failed")
    if step is not None and step not in JOB_STEPS:
        raise ValueError("step must be user, runtime, checkout, service, sign_in, files or null")
    if detail is not None and not (isinstance(detail, str) and len(detail) <= 500):
        raise ValueError("detail must be text of at most 500 characters, or null")
    if (prompt is not None) != (state == "needs_owner"):
        raise ValueError("a prompt goes with needs_owner, and only with it")
    if prompt is not None and not sign_in_prompt(prompt):
        raise ValueError("prompt must be {kind: open_url, purpose: codex_login, url, code} or {kind: signin, "
                         "purpose: claude_login, agent, login}")
    if key is not None and not (isinstance(key, str) and re.fullmatch(r"[0-9a-f]{64}", key) and state == "running"):
        raise ValueError("key_sha256 must be 64 lowercase hex characters, with state running")
    timed_out = data.get("timed_out", False)
    if not isinstance(timed_out, bool) or (timed_out and state != "failed"):
        raise ValueError("timed_out is true or false, and true only with failed")
    return {"state": state, "step": step, "detail": detail.strip() if detail else None, "prompt": prompt,
            "key_sha256": key, "timed_out": timed_out}


def install_key(row, digest):
    """The key of the agent that this open install job installs, from its server's own service (INSTALL_KEY), which
    made it in that agent's own home: the agent's first key, or the same one again. Its helper cannot register one on a
    machine that other agents share (Handler.helper_key), and nobody else may: a second key stays the owner's."""
    if row["kind"] != "install":
        raise Refusal(409, "only an install job gives an agent its key")
    if first_agent_key(row["agent"], row["server"], digest):
        log("hub", f"server {row['server']} registered {row['agent']}'s agent key (job {row['id']})")


def first_agent_key(agent, machine, digest):
    """The agent's FIRST key from the server side of its own machine `machine` (source "server"), by its SHA-256: the
    one rule of the hub's key store for it, which install_key and the root command reviewer-setup (reviewer_key) both
    follow. The same key again changes nothing; another one is refused, because a second key stays the owner's. True
    when it registered the key now (the caller logs who did), False when the hub held that key already."""
    # An agent that moved away during its install, or was removed: the key of this server is no longer its key.
    if (agents().get(agent) or {}).get("machine") != machine:
        raise Refusal(409, f"{agent} does not run on {machine} any more")
    known = agent_key(agent)
    if known:
        if not hmac.compare_digest(known["sha256"], digest):
            raise Refusal(409, f"{agent} already has another key; only the owner replaces it")
        return False
    ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'server')", (agent, digest, now()))
    return True


def start_server_login(server, agent, runtime):
    """POST /server/<name>/signin: a server service asks the hub to sign one of its agents in, at the sign-in step of
    an install or a prepare job. It is the same sign-in the owner starts on the Machines page (machine_signin), not a
    second one: the agent's own helper runs the provider's own flow in that agent's own home, where the credential
    belongs, and neither this service nor this hub ever holds a link, a code or a credential.

    The agent's helper was started one step earlier, so a helper that has not reached the hub yet is 503 and the
    service asks again; every other refusal is this agent's or this runtime's, and the job's step fails on it. A
    sign-in of another runtime that the owner has open on the Machines page is refused rather than handed back,
    because the job waits for its own runtime and would otherwise wait out its 15 minutes for nothing."""
    if not isinstance(agent, str) or agent not in server_agents(server):
        raise Refusal(404, f"{shown_role(agent)} is not an agent of {server}.")
    if not isinstance(runtime, str):
        raise Refusal(400, "runtime must be claude or codex")
    open_one = open_login(agent)
    if open_one and open_one["runtime"] != runtime:
        raise Refusal(409, f"{shown_role(agent)} has an open {runtime_label(open_one['runtime'])} sign-in. Finish that "
                           f"one or let it run out, then try again.")
    if not open_one and runtime in LOGIN_RUNTIMES and not q1(
            "SELECT last_seen FROM agents WHERE name=? AND last_seen>?", (agent, now() - MACHINE_STALE)):
        raise Refusal(503, f"{shown_role(agent)} has not reached the hub yet. Try again in a minute.")
    return start_machine_login(agent, runtime)


def server_agent_entry(team, agent, server, runtime, role, parent, account=None):
    """The team.json entry of a new agent on a server. How its runtime starts comes from a worker or lead that runs that
    runtime or keeps a policy for it ("start" and "allow"), from a server of the same kind first; never another agent's
    identity, placement or grants, and never the app-server policy. The first worker of a fleet has none to copy from,
    and takes the installer's own worker line (hubsetup.WORKER_STARTS) with the full-access allow list, never the
    manager's. It can use shell and web, and on a Mac its desktop too (with_desktop). It starts inactive and with no
    credential access, and default_access_sweep gives it its machine's vault once that vault can serve it."""
    kind, choices = server_kind_of(team, server), []
    for name, a in team["agents"].items():
        policy = a if a.get("runtime") == runtime else (a.get("runtime_policies") or {}).get(runtime)
        if a.get("role") in ("worker", "lead") and policy and policy.get("start") and policy["start"] != APP_SERVER:
            choices.append((server_kind_of(team, a.get("machine")) != kind,
                            {k: policy[k] for k in ("start", "allow") if k in policy}))
    if choices:
        entry = dict(sorted(choices, key=lambda c: c[0])[0][1])
    else:
        # The first worker of a fleet, where there is nothing to copy: the installer's first team.json holds one
        # manager and nothing else, so without this no customer could ever add their first agent. It takes the
        # installer's own worker line, Fleet's full-access worker form (plan C15: workers act without asking), never
        # the manager's, which runs bypassPermissions with no Fleet deny list.
        start = hubsetup.WORKER_STARTS.get(runtime)
        if not start:
            raise Refusal(409, f"No worker runs {runtime_label(runtime)} yet, so Founderizer has no settings to copy "
                               f"for {shown_role(agent)}.")
        entry = {"start": start}
        if (FULL_ACCESS.get(runtime) or {}).get("allow"):
            entry["allow"] = list(FULL_ACCESS[runtime]["allow"])
    entry.update({"role": role, "machine": server, "runtime": runtime, "can": ["shell", "web"], "active": False,
                  "vault": "none"})
    with_desktop(entry, team)
    if parent:
        entry["reports_to"] = parent
    if account is not None:     # the AI providers build: the account whose program `runtime` is (add_server_agent)
        entry["account"] = account
    return entry


def add_server_refusal(team, server):
    """The checks of the server that a new agent goes to (add_server_agent), with no write: the refusal of the first
    that fails, or None. The manager's team changes run the same checks when the manager writes a plan and again at the
    owner's press (owner API 1.214), so the two never differ."""
    if server not in server_names(team):
        return Refusal(404, code="no_such_server")
    if not q1("SELECT 1 FROM server_keys WHERE server=?", (server,)):
        return Refusal(409, code="server_no_service", names={"server": server})
    last = q1("SELECT * FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1", (server,))
    if last and last["state"] in JOB_OPEN:
        return job_busy(server, last)
    reading = server_reading(server, [])
    if reading is None or reading["stale"]:
        return Refusal(409, code="server_silent", names={"server": server})
    return None


def new_agent_refusal(team, server, agent, parent, account, spelling=None):
    """The checks of a new agent of this name on this server (add_server_agent), with no write: the refusal of the
    first that fails, or None. The manager's team changes run them too, as add_server_refusal says. spelling: the
    owner's spelling of the new name (owner feature agent_spelling), with which the words name it. A name that the
    fleet uses itself stays in small letters: it is the name of a service or a user (fleet-git), not a person's word."""
    if q1("SELECT 1 FROM agents WHERE name=?", (agent,)):     # agent_remove: its work stays under its name
        return Refusal(409, f"An agent named {spelling or shown_name(agent)} was in this fleet before, and its records are still here. "
                            f"Choose another name.")
    here = server_agents(server, team)
    # On the hub's own server the server service runs as the hub's user, whose home has the hub's own services and
    # folders under these names (fleet-git, fleet-channels, fleet-server, fleet-pilot). An agent of such a name
    # there would share them: its removal could end the hub's own git service.
    if server == (team.get("hub") or {}).get("machine") and hub_shared(team) and agent in HUB_OWN_NAMES:
        return Refusal(409, f"The hub uses the name {agent} itself on its own server. Choose another name.")
    if fleet_own_name(agent):           # on each server: its install would fail, or make another service
        return Refusal(409, f"Founderizer uses the name {agent} itself on a server. Choose another name.")
    # On Linux the agent's OS user is fleet-<name>, at most 32 characters (AGENT_OS_USER, as move_refusal has it).
    # A longer name passed this check, its team.json was committed, its install then failed at its user, and that
    # install that had stopped kept the agent from a rename.
    if server_kind_of(team, server) != "mac" and not AGENT_OS_USER.fullmatch(f"fleet-{agent}"):
        return Refusal(409, f"The name {spelling or shown_name(agent)} is too long for a user account of its own on "
                            f"{server}: choose a name of at most 26 characters.")
    refused = placement_refusal(team, server, agent, here)     # one OS user for each agent
    if refused:
        return Refusal(409, refused)
    if here and INSTALL_KEY not in server_features(server):
        return Refusal(409, f"{server} runs an older Founderizer that cannot add a second agent. Update Founderizer "
                            f"on {server}, then try again.")
    if fix_holders(team, server):       # DevOps plan C4: root there through the door would reach the new agent
        return Refusal(409, f"{', '.join(fix_holders(team, server))} holds Fix on {server}: a new agent goes to a "
                            f"server where no other agent has root.")
    if door_callers_at(team, server):   # the door would no longer tell that agent apart by its address
        # why: the code that GET /ui/servers gives this server, so that the app reads the reason and not the words
        return refusal_why(f"{', '.join(shown_role(n) for n in door_callers_at(team, server))} holds servers "
                           f"through the door and runs alone on {server}, by which the door knows it: a new agent "
                           f"goes to another server.", ["door_caller"])
    if not_shareable(team, here):       # its helper or its vault would stop answering beside a second agent
        return Refusal(409, f"{', '.join(shown_role(n) for n in not_shareable(team, here))} on {server} cannot share "
                            f"it yet: an agent beside another needs its own agent key and a vault that serves both.")
    if account is not None and account_placement_refusal(team, account, server):    # the AI providers build
        return account_placement_refusal(team, account, server)
    if open_server_refusal(team, server):       # the owner's sentence 3, with its code (D7)
        return open_server_refusal(team, server)
    boss = team["agents"].get(parent) if parent else None
    if parent and (boss is None or boss.get("role") not in ("manager", "lead")):
        return Refusal(400, "reports_to must be the manager or a lead")
    return None


def add_server_agent(server, body):
    """POST /ui/servers/<server>/agents: a new agent on an available server, beside the agents it has. The hub registers
    it in team.json with its profile, inactive and with no credential access, and gives the server's service the job to
    install it under its own OS user (a Mac runs one agent, as its desktop account), which also gives it its agent
    key. The same command for
    the agent on this server whose last install or rename failed gives that job again, and changes nothing else: its
    `spelling` too stays as team.json has it. `spelling` (owner feature agent_spelling): the name as the owner typed
    it, which team.json keeps beside the name."""
    agent, runtime, role, parent, t0 = body["agent"], body["runtime"], body["role"], body["reports_to"], now()
    account = body.get("account")       # the AI providers build: an account with a key or a model server's address
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    if body["base_sha256"] != current:
        raise Conflict(code="team_changed", sha256=current)
    expire_server_jobs(t0)
    refused = add_server_refusal(team, server)
    if refused:
        raise refused
    last = q1("SELECT * FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1", (server,))
    a, kind, was = team["agents"].get(agent), "install", None
    if a is not None:
        if (a.get("machine"), a.get("runtime"), a.get("role")) != (server, runtime, role) or not last or \
                last["kind"] not in ("install", "rename") or last["agent"] != agent or last["state"] != "failed":
            raise Refusal(409, f"An agent named {agent_name(agent, team['agents'])} exists.")
        commit, digest = rev, current           # the job again: the agent is in team.json already
        kind, was = last["kind"], last["was"]
    else:
        refused = new_agent_refusal(team, server, agent, parent, account, body.get("spelling"))
        if refused:
            raise refused
        boss = team["agents"].get(parent) if parent else None
        team["agents"][agent] = server_agent_entry(team, agent, server, runtime, role,
                                                   parent if boss and boss.get("role") == "lead" else None, account)
        if body.get("spelling"):            # "" is the name in small letters: no spelling (spelling_read)
            team["agents"][agent]["spelling"] = body["spelling"]
        try:
            validate_team(team)
        except ValueError as e:
            raise Refusal(400, str(e)) from None
        data = (json.dumps(team, indent=2) + "\n").encode()
        # A profile that git does not give now is never one that is not there (kit_file): the add waits, and never
        # writes the server's default profile over the owner's words.
        try:
            held = kit_file(rev, f"profiles/{agent}.md") is not None
        except KitUnread:
            raise Refusal(503, code="profile_unread", names={"agent": agent_name(agent, team["agents"])}) from None
        profile = None if held else (SERVER_PROFILE % {"name": body.get("spelling") or agent}).encode()
        with transaction():         # D143: no yes of an earlier agent of the name, before the commit
            action_yes_forget([agent])
        commit = commit_kit_file("team.json", data, f"Owner added agent {agent} on server {server}",
                                 more={f"profiles/{agent}.md": profile} if profile else None)
        apply_team(team)
        digest = hashlib.sha256(data).hexdigest()
        kv_set(AGENT_FIRST_MESSAGE + agent, "wait")     # it writes to the owner first, once (agent_first_message_sweep)
    job = ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated,was) VALUES(?,?,?,?,?,?,?,?)",
              (server, kind, agent, runtime, "queued", t0, t0, was))
    log("owner", f"added agent {agent} ({runtime}) on server {server}: job {job}" if kind == "install" else
        f"asked server {server} again to rename {was} to {agent}: job {job}")
    return {"agent": agent, "server": server, "runtime": runtime, "job": job, "revision": commit, "sha256": digest,
            "spelling": agent_spelling(agent, team["agents"])}


def set_shape(body):
    """POST /ui/servers/shape {base_sha256, step}: the owner chose a step of the slider "Your fleet's servers" for a
    fleet that runs (owner features fleet_shape and hub_shared_later). One commit of team.json keeps the step, and
    with it the one rule that a step has in the hub:

    - **one**, on a hub whose own server takes no agent yet: the word `"hub": {"shared": true}` and that server's
      entry in "servers", as the installer writes them at a first install with FLEET_HUB_SERVER=shared
      (hubsetup.template). The server then still needs its vault broker and its server service, which only root on
      that server makes: `hubsetup.py one-server`, which the owner's Mac runs over its root connection. Until then
      the answer says `root_step`, and the hub's row of GET /ui/servers has `joined` false. Refused, with a code: the
      door runs at the hub's address (validate_door: the hub knows the door by its address, and each agent there
      calls from it), the hub runs on a Mac, an agent on the hub's server has a name that the fleet uses itself
      there, an agent holds Fix on the hub's server, or an agent of the hub's server holds servers through the door.
      A server that has agents already gets its vault broker after their first sessions, so its first key is the
      one that its helpers report then (VAULT.md, limit 21). The step is the owner's own press in the app on a
      computer that runs commands (`pressed`, Handler.owner_press; the Door area's M3 of 23 November 2026): from
      any other hand it is refused with nothing written, as the word is lasting and the Mac runs root's step.
    - **two** or **each**, on a hub whose own server takes agents: the way back. When no agent runs there, the word
      goes, so that no new agent comes onto the hub's server and a door can run there again. While an agent runs
      there, the word stays and the answer says so: the same command again takes it away after the agents left. The
      server's vault broker and its service stay installed, and do nothing.

    The same step again, with nothing to change, makes no commit."""
    step = body["step"]
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    if body["base_sha256"] != current:
        raise Conflict(code="team_changed", sha256=current)
    conf = team["hub"]
    machine, shared = conf["machine"], hub_shared(team)
    here = server_agents(machine, team)
    if step == "one" and not shared:
        if body.get("pressed") is not True:     # an AI session, the owner's tools, a program, a phone, a PC
            raise Refusal(409, "Only the owner chooses one server for the fleet, in Founderizer on the Mac: that app "
                               "runs the step on the hub's server.")
        refused = hub_share_refusal(team)
        if refused:
            raise refused
        share_hub_word(team)
    elif step != "one" and shared and not here:
        team["hub"] = {k: v for k, v in conf.items() if k != "shared"}
    team["shape"] = {"step": step}
    try:
        validate_team(team)
    except ValueError as e:         # a coded refusal keeps its code (build plan 04, S3)
        raise Refusal(400, str(e), extra=getattr(e, "extra", None)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    commit, digest = rev, hashlib.sha256(data).hexdigest()
    if digest != current:
        commit = commit_kit_file("team.json", data, f"Owner chose the fleet's servers: {step}")
        apply_team(team)
        log("owner", f"chose the fleet's servers: {step}"
                     + ("; the hub's own server takes agents now" if hub_shared(team) and not shared else
                        "; the hub's own server takes no agent any more" if shared and not hub_shared(team) else "")
                     + f" in {commit[:12]}")
    return {"step": step, "hub_shared": hub_shared(team),
            "root_step": hub_shared(team) and not q1("SELECT 1 FROM server_keys WHERE server=?", (machine,)),
            "revision": commit, "sha256": digest}


def hub_share_refusal(team, mover=None):
    """Why the own server of this hub may not take agents, as a Refusal with its code in `why`, or None: the checks of
    the step one of set_shape, in their order. `mover`: the agent of a move onto that server, whose own Fix there the
    move ends (move_agent), so it counts as no Fix holder. A move onto that server with the owner's confirmation (move_agent's
    share_hub, F1 of the owner's feedback, 22 November 2026) runs the same checks, before it writes anything: the
    door runs at the hub's address (validate_door: the hub knows the door by its address, and each agent there calls
    from it), the hub runs on a Mac, an agent on the hub's server has a name that the fleet uses itself there, an agent
    holds Fix on the hub's server, or an agent of the hub's server holds servers through the door. The check of a
    manager that runs as the hub's own user (manager_hub_user) is P8's, and off while P8 is held (HUB_MOVE_HELD): the
    step one is then as before P8."""
    machine = team["hub"]["machine"]
    here = server_agents(machine, team)
    if HUB_KIND != "linux":
        return refusal_why("This hub runs on a Mac, and a Mac's agents share one user: its own server takes no agent.",
                           ["hub_on_mac"])
    if not HUB_MOVE_HELD and hub_manager_refusal(team):
        # a fleet from before the per-agent move: the server service there would run as the manager's own user, and
        # its first reading would make the server take no second agent for good (os_user_sweep, placement_refusal),
        # while the word could not go back with the manager there (set_shape)
        return hub_manager_refusal(team)
    if (team.get("door") or {}).get("address") == team["addresses"][machine]:
        return refusal_why("The door runs on the hub's server, and the hub knows the door by that address: an agent "
                           "there would be the door to the hub. A fleet on one server has no door.", ["door_at_hub"])
    named = [n for n in here if fleet_own_name(n)]         # the hub's own names, and the vault's and the group's
    if named:
        return refusal_why(f"Founderizer uses the name {named[0]} itself on the hub's server. Rename "
                           f"{shown_role(named[0])} first.", ["hub_own_name"], agents=named)
    # A server takes a second agent only where no agent has root through the door, and where no agent of it holds
    # servers through the door (add_server_agent): the step is refused here, and not one press later.
    holders = [n for n in fix_holders(team, machine) if n != mover]
    if holders:
        return refusal_why(f"{', '.join(shown_role(n) for n in holders)} holds Fix on the hub's server through the "
                           f"door: an agent goes to a server where no other agent has root.", ["fix_holder"],
                           agents=holders)
    callers = door_callers_at(team, machine)
    if callers:
        return refusal_why(f"{', '.join(shown_role(n) for n in callers)} holds servers through the door and runs "
                           f"alone on its server, by which the door knows it: the hub's server would take no "
                           f"second agent.", ["door_caller"], agents=callers)
    return None


def share_hub_word(team):
    """The word of a hub whose own server takes agents, into this team.json: `"hub": {"shared": true}` and that
    server's entry in "servers", as the installer writes them at a first install with FLEET_HUB_SERVER=shared
    (hubsetup.template). An entry that the server has already (the word was given before and taken away) stays. The
    fleet's `shape` stays as it is: set_shape writes its own step beside it."""
    import pwd                      # the user that the hub runs as: its server service runs as that user too
    conf = team["hub"]
    team["hub"] = dict(conf, shared=True)
    team.setdefault("servers", {}).setdefault(conf["machine"], {"kind": "linux",
                                                                "user": pwd.getpwuid(os.getuid()).pw_name})


def job_busy(server, last):
    """The refusal for a server whose newest job is still open: one job at a time."""
    doing = {"install": f"installs {last['agent']}", "rename": f"renames {last['was']} to {last['agent']}",
             "remove": f"removes {last['agent']}"}.get(
        last["kind"], f"prepares a provider for {last['agent']}")
    return Refusal(409, f"{server} {doing} now")


def prepare_server_agent(server, body):
    """POST /ui/servers/<server>/prepare: the other runtime of an agent on this joined server, before the owner switches
    it (owner feature runtime_switch). The server's service installs that runtime when the server has none and signs
    it in, with the steps of an install job. The hub changes no agent and no team.json: the switch stays the owner's
    own command, with the readiness that the agent's helper then reports. Try again is the same command again."""
    agent, runtime, t0 = body["agent"], body["runtime"], now()
    if server not in server_names(TEAM):
        raise Refusal(404, code="no_such_server")
    if not q1("SELECT 1 FROM server_keys WHERE server=?", (server,)):
        raise Refusal(409, code="server_no_service", names={"server": server})
    a = agents().get(agent)
    if a is None:
        raise Refusal(404, code="no_such_agent")
    if a.get("machine") != server or unplaced(agent):      # its entry names the hub's machine until it has a server
        raise Refusal(409, f"{shown_role(agent)} is not on {server}.")
    if a.get("runtime") == runtime:
        raise Refusal(409, f"{shown_role(agent)} runs {runtime_label(runtime)} already.")
    target = runtime_switch_targets(agent).get(runtime)
    if a.get("runtime") not in RUNTIMES or target is None or target.get("requires_account") or \
            runtime not in SWITCH_RUNTIMES or "runtime_not_supported" in (target.get("missing") or []):
        raise Refusal(409, f"{shown_role(agent)} cannot switch to {runtime_label(runtime)}.")
    expire_server_jobs(t0)
    last = q1("SELECT * FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1", (server,))
    if last and last["state"] in JOB_OPEN:
        raise job_busy(server, last)
    reading = server_reading(server, [])
    if reading is None or reading["stale"]:
        raise Refusal(409, code="server_silent", names={"server": server})
    job = ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) VALUES(?,?,?,?,?,?,?)",
              (server, "prepare", agent, runtime, "queued", t0, t0))
    log("owner", f"asked server {server} to prepare {runtime} for {agent}: job {job}")
    return {"agent": agent, "server": server, "runtime": runtime, "job": job}


# ---------------------------------------------------------------- the records server-made: their rule (Hub core)
#
# F17 design A, Setup's piece SP1 (the owner's rule of 22 November 2026: "my mac is just a client ... we can't rely
# on the current mac!"). Each server that a client of the owner's made at a provider, as the statement server-made
# that the client's key signed (server_made_statement), which the hub keeps for every client of the fleet and, from
# P4, for its keeper. **The hub's copy proves nothing**: a reader counts a row only by a key of its own anchors that
# signed its text, never by the `key` that the row names. So the hub keeps the rows as they came, and its rule is about
# room and order only:
#
# - A row is never deleted: not by a removal of its server (the keeper's remove needs its record after the server
#   left the fleet), not by a rename (a row holds the name that was signed, in its statement, and no other), not by a
#   new generation. A restore of a copy brings back that copy's rows and marks: a row written after the copy is gone,
#   and its client, which keeps each statement that it signed, sends it again.
# - **A row has no end.** It says that its client made the server, and not that the server is the fleet's still: the
#   hub can show the row of a server that the owner removed and kept for other work. Nothing in SP1 lists or deletes a
#   server by a row; a reader that will (P1, SP7) needs a signed end, which the hub cannot hold back.
# - One row for each server and signer (UNIQUE provider, id, by): a repeat keeps the first, also in a full table.
# - Room: at most SERVER_MADE_EACH rows for one signer and SERVER_MADE_SIGNERS signers, so SERVER_MADE_MOST in all. A
#   signer that has a row keeps its own room. **A new signer gets none while SERVER_MADE_SIGNERS signers have rows**, and
#   a caller with the owner's access can fill that room with keys that it throws away, for good: no row is deleted, and
#   the hub knows no list of the owner's keys before P1. A full table refuses the new row (409, words and no code) and
#   says so once in the hub's log for each kind of full; the diagnosis does not count it.
# - Reads are bound (server_made_rows): a read under LOCK reads at most SERVER_MADE_MOST rows.

SERVER_MADE_EACH = 256                  # rows of one signer
SERVER_MADE_SIGNERS = 16                # signers
SERVER_MADE_MOST = SERVER_MADE_EACH * SERVER_MADE_SIGNERS      # 4,096 rows
SERVER_MADE_FULL = []                   # kinds of full that a keep met, for server_made_full_say
SERVER_MADE_FULL_SAID = set()           # the kinds of full that this process said in its log


def server_made_keep(row):
    """Inside the caller's transaction: keeps one record {statement, signature, key, by, provider, id, use, received},
    which server_made_statement checked. True when kept; False when a record of the same server by the same signer is
    there, which stays. Raises Refusal(409) when the record has no room (the section's rule)."""
    in_transaction("server_made_keep")
    if read_rows("SELECT 1 FROM server_made WHERE provider=? AND id=? AND by=?",
                 (row["provider"], row["id"], row["by"])):
        return False
    mine = read_rows("SELECT COUNT(*) AS n FROM server_made WHERE by=?", (row["by"],))[0]["n"]
    signers = read_rows("SELECT COUNT(DISTINCT by) AS n FROM server_made")[0]["n"]
    full = "signer" if mine >= SERVER_MADE_EACH else "signers" if not mine and signers >= SERVER_MADE_SIGNERS else None
    if full:
        SERVER_MADE_FULL.append(full)       # said in the log after the caller's transaction (server_made_full_say)
        raise Refusal(409, "The hub holds no more records of servers made by this key." if full == "signer" else
                      "The hub holds the records of servers made by as many keys as it keeps.")
    DB.execute("INSERT INTO server_made(statement,signature,key,by,provider,id,use,received) VALUES(?,?,?,?,?,?,?,?)",
               tuple(row[k] for k in ("statement", "signature", "key", "by", "provider", "id", "use", "received")))
    return True


def server_made_full_say():
    """The hub's log, once in this process for each kind of full that a keep met (never a name or an id)."""
    while SERVER_MADE_FULL:
        kind = SERVER_MADE_FULL.pop()
        if kind not in SERVER_MADE_FULL_SAID:
            SERVER_MADE_FULL_SAID.add(kind)
            log("hub", "the records of servers that clients made are full: "
                + (f"one key has {SERVER_MADE_EACH}" if kind == "signer" else f"{SERVER_MADE_SIGNERS} keys have records"))


def server_made_rows():
    """The records, oldest first, at most SERVER_MADE_MOST. A read that commits nothing."""
    return [dict(r) for r in read_rows("SELECT statement, signature, key, by, provider, id, use, received "
                                       "FROM server_made ORDER BY rowid LIMIT ?", (SERVER_MADE_MOST,))]


def server_made_swept_keep(by, received):
    """Inside the caller's transaction: the client whose key has this `by` moved its files' records. True when new.
    It can only keep a client from reading its files again, never make one sign. Only for a key that has a record here
    (Refusal 409), so there are at most SERVER_MADE_SIGNERS marks, and none stands without the records that it ends."""
    in_transaction("server_made_swept_keep")
    if not read_rows("SELECT 1 FROM server_made WHERE by=? LIMIT 1", (by,)):
        raise Refusal(409, "The hub holds no record of a server that this key made.")
    if read_rows("SELECT 1 FROM server_made_swept WHERE by=?", (by,)):
        return False
    DB.execute("INSERT INTO server_made_swept(by, received) VALUES(?,?)", (by, received))
    return True


def server_made_swept_rows():
    """The `by` of each such mark, at most SERVER_MADE_SIGNERS. A read that commits nothing."""
    return [r["by"] for r in read_rows("SELECT by FROM server_made_swept ORDER BY rowid LIMIT ?", (SERVER_MADE_SIGNERS,))]


# ---------------------------------------------------------------- the records server-made: their routes (Setup)
#
# POST /ui/servers/made keeps one record, GET /ui/servers/made serves them all with the fleet's id and the marks, and
# POST /ui/servers/made/swept keeps a client's mark (UI-API.md, "the records of the servers that clients made"). The
# form of a record is the statement of FleetCore's ServerMade, with exactly its fields, of this fleet, and its key
# must have signed it (our own ECDSA, before LOCK). That check keeps the table clean and proves nothing to a reader.
# No agent, no device and no tool of the owner's MCP server reads these routes (NOT_TOOLS), and the hub's log names no
# server, provider or id of a record: the fleet manager reads that log.

SERVER_MADE_FIELDS = frozenset({"v", "kind", "fleet", "at", "machine", "provider", "id", "use"})
SERVER_MADE_PROVIDERS = ("hetzner", "digitalocean", "vultr", "akamai", "contabo", "hostinger")  # FleetCore's CloudProvider
SERVER_MADE_USES = ("hub", "agent")                                          # FleetCore's CloudServerUse
SERVER_MADE_ID = re.compile(r"[A-Za-z0-9-]{1,64}")                           # FleetCore's CloudServers.isID
SERVER_MADE_LONGEST = 4096                                                   # characters of one statement
SERVER_MADE_AHEAD = 86400       # seconds that a statement's time may be after the hub's clock (vault.PIN_AHEAD)
SIGNER_BY = re.compile(r"[0-9a-f]{64}")


def server_made_by(key):
    """`by`: SHA-256 of the key's 65 bytes, lower-case hex (FleetCore's ServerMade.by; the form of a client-end's keys
    in F17 design A). ValueError for a text that is not such a key in standard, padded base64."""
    if not isinstance(key, str):
        raise ValueError("key must be the client's public key")
    try:
        vault_owner_key(key)
    except ValueError:
        raise ValueError("key is no uncompressed P-256 point in standard base64") from None
    return hashlib.sha256(base64.b64decode(key)).hexdigest()


def server_made_statement(data):
    """The record of POST /ui/servers/made, {statement, signature, key, by, provider, id, use}, or ValueError:
    `statement` is exactly the canonical text of a server-made of this fleet, and `key` signed it. Run before LOCK."""
    extra = sorted(set(data) - {"request_id", "db", "statement", "signature", "key"})
    if extra:
        raise ValueError(f"unknown field {extra[0]}")
    statement, signature, key = data.get("statement"), data.get("signature"), data.get("key")
    if not isinstance(statement, str) or not isinstance(signature, str) or len(statement) > SERVER_MADE_LONGEST \
            or len(signature) > 256:
        raise ValueError("a record needs its statement and its signature")
    by = server_made_by(key)
    try:
        said = json.loads(statement)
    except (ValueError, RecursionError):
        said = None
    if not isinstance(said, dict) or vault_canonical(said) != statement:
        raise ValueError("the statement is not in its canonical form")
    if set(said) != SERVER_MADE_FIELDS or said["kind"] != "server-made" or type(said["v"]) is not int \
            or said["v"] != 1 or type(said["at"]) is not int or not 0 <= said["at"] <= now() + SERVER_MADE_AHEAD \
            or said["fleet"] != fleet_id() or not isinstance(said["machine"], str) \
            or not SERVER_NAME.fullmatch(said["machine"]) or said["provider"] not in SERVER_MADE_PROVIDERS \
            or not isinstance(said["id"], str) or not SERVER_MADE_ID.fullmatch(said["id"]) \
            or said["use"] not in SERVER_MADE_USES:
        raise ValueError("the statement is not a record server-made of this fleet")
    if not owner_signed({"owner_keys": [key]}, statement, signature):
        raise ValueError("the key did not sign this statement")
    return {"statement": statement, "signature": signature, "key": key, "by": by, "provider": said["provider"],
            "id": said["id"], "use": said["use"]}


def server_made_add(body):
    """POST /ui/servers/made, under LOCK: keeps the record (server_made_keep). Its log line names no server."""
    try:
        with transaction():
            kept = server_made_keep(dict(body, received=now()))
    finally:
        server_made_full_say()
    log("owner", f"{'kept' if kept else 'had'} a record of a server that a client made (its key {body['by'][:12]})")
    return {"kept": kept, "by": body["by"]}


def server_made_swept(body):
    """POST /ui/servers/made/swept, under LOCK: the client's mark that it moved its files' records."""
    with transaction():
        kept = server_made_swept_keep(body["by"], now())
    return {"kept": kept, "by": body["by"]}


def server_made_view():
    """GET /ui/servers/made, under LOCK: the records, the fleet's id and the marks."""
    return {"fleet": fleet_id(), "records": server_made_rows(), "swept": server_made_swept_rows()}


# ---------------------------------------------------------------- the end of an install, as a client saw it (Setup)
#
# F17's SP1, the plan validator's answer 2: the address that a client's install of a server reached at its last
# step, which "Use this server" reads (FleetCore's CloudExisting.reuse, `finished`), so that another client knows it
# too. A plain mark, not a record server-made: it proves nothing, no reader takes it as proof, and it never skips the
# vault's pin, a delete's check or a seal. A wrong mark makes the app place an agent on a server whose last steps may
# not have run, or install again, and the hub's own list decides placement already. The hub takes only the server's
# own address in team.json; Remove deletes the mark, and a rename moves it (INSTALL_ENDED_KV).

INSTALL_ENDED = "install_ended:"        # + the server: {"address", "at"}
INSTALL_ENDED_KV = (INSTALL_ENDED,)


def install_ended_keep(server, body):
    """POST /ui/servers/<server>/install-ended: the mark of the end of a client's install of this server, at the
    address that team.json has for it now."""
    team = TEAM
    if server not in server_names(team):
        raise Refusal(404, code="no_such_server")
    if (team.get("addresses") or {}).get(server) != body["address"]:
        raise Refusal(409, f"{server} is not at that address in your fleet.")
    kv_set(INSTALL_ENDED + server, json.dumps({"address": body["address"], "at": now()}))
    return {"server": server, "address": body["address"]}


def install_ended_view(name, team):
    """The address of the mark of this server's install, while team.json has it at that address; else None."""
    try:
        said = json.loads(kv_get(INSTALL_ENDED + name) or "null")
    except ValueError:
        return None
    address = said.get("address") if isinstance(said, dict) else None
    return address if address and address == (team.get("addresses") or {}).get(name) else None


def remove_server(server, body):
    """POST /ui/servers/<server>/remove: a server with no agent leaves Fleet: its address, entry and access leave
    team.json, the hub forgets its key and reading, and its open jobs end. It can join again with a new code. A Cloud
    server's removal is done once revoked.txt holds its certificates (server_removed): until then each press, also of
    a server that left before, writes that file again. A fault after the commit of team.json takes the records' part
    back (server_records_end), and the press again finds no such server: it does that part first (T-18363)."""
    rev, t0 = kit_revision(fresh=True), now()
    team, current, _ = team_view(rev)
    if body["base_sha256"] != current:
        raise Conflict(code="team_changed", sha256=current)
    if server not in server_names(team):
        # never of the owner's own computer, or under the old name of a server while its rename is not finished
        # (finish_machine_rename): those records are in use
        gone = server not in team["addresses"] and server not in json.loads(kv_get("machine_rename") or "[]")
        with transaction():
            ended = server_records_end(server, t0) if gone else 0
        if not gone or not ended and not q1("SELECT 1 FROM cloud_server_certs WHERE server=?", (server,)):
            raise Refusal(404, code="no_such_server")
        if ended:
            log("owner", f"finished the removal of server {server}")
        return server_removed(server, rev, current)
    if server == (team.get("hub") or {}).get("machine"):
        raise Refusal(409, "The hub's server stays in your fleet.")
    here = server_agents(server, team)
    if here:
        raise Conflict(f"{server} has agents; it stays while they are on it", agents=here)
    for key in ("addresses", "servers", "access", "vault_stores"):
        if server in (team.get(key) or {}):
            del team[key][server]
    if "servers" in team and not team["servers"]:
        del team["servers"]
    unheld = patch_dropped(team, {server})      # the agent that held it as one of the fleet's own servers
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    commit = commit_kit_file("team.json", data, f"Owner removed server {server}")
    apply_team(team)
    with transaction():
        for holder, _server in unheld:
            resource_record(f"server:{server}", holder, None, "owner", commit)
        server_records_end(server, t0)
    log("owner", f"removed server {server} in {commit[:12]}")
    return server_removed(server, commit, hashlib.sha256(data).hexdigest())


def server_records_end(server, ts):
    """Inside the caller's transaction (remove_server): what the records hold of a server ends with its place in the
    fleet. The number of rows that it changed: 0 when all of it ended before, so that a press again can do it too."""
    in_transaction("server_records_end")
    before = DB.total_changes
    DB.execute("DELETE FROM server_keys WHERE server=?", (server,))
    cloud_server_certs_revoke_rows(server, ts)      # T-18135: no certificate of a server outlives its place
    DB.execute("DELETE FROM server_status WHERE server=?", (server,))
    DB.execute("DELETE FROM mac_setups WHERE server=?", (server,))
    DB.execute("DELETE FROM first_stores WHERE machine=?", (server,))      # C9: only this opens its keep again
    DB.execute("UPDATE server_jobs SET state='canceled', prompt=NULL, updated=? WHERE server=? AND state IN "
               "('queued','running','needs_owner')", (ts, server))
    # the key swap's and the desktop sweep's records of the server, and the mark of its install's end (F17's SP1)
    for prefix in KEY_SWAP_KV + DESKTOP_KV + INSTALL_ENDED_KV:
        DB.execute("DELETE FROM kv WHERE k=?", (prefix + server,))
    DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=? WHERE key_swap_server=? AND answer IS NULL",
               ("Closed by the hub: the server left the fleet", ts, "hub", server))
    return DB.total_changes - before


def server_removed(server, revision, sha256):
    """The end of remove_server: the write of revoked.txt, which the servers' gate reads (T-18135), and the answer. While
    that file does not hold each certificate of the server, a restore of older records would let it in again, so the
    removal is not reported as done (T-18292): the server is out and refused, and the timers write the file again."""
    cloud_sync_revocations(best_effort=True)
    if server in cloud_server_certs_unkept().values():
        raise Refusal(500, "This server is out of your team and can't connect. Founderizer couldn't save that for a "
                           "later restore yet and keeps trying. Don't restore a backup now. Try again in a few minutes.")
    return {"server": server, "removed": True, "revision": revision, "sha256": sha256}


