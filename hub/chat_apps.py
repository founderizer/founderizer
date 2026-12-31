# hub/chat_apps.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds chat apps; @ tags in
# a message; a skill in a message; chat apps round 2.

import codecs, collections, contextlib, datetime, hashlib, hidden, hmac, io, json, os, re, refusal_words, secrets
import select, stat, threading, uuid, wakeups, zlib


# ---------------------------------------------------------------- chat apps (owner features chat_apps and people)

CHAT_ACCOUNT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
CHAT_APP_NAMES = {"discord": "Discord", "whatsapp": "WhatsApp", "telegram": "Telegram"}
CHAT_KINDS = ("text", "image", "audio", "file", "other")
# CHAT-APPS.md 8.1: what came with a message of a chat app that the fleet does not pass on to an agent yet, in the words
# of the hub's lines about it (chat_unopened). The words of such a message go on to the agent as any message's do.
CHAT_UNOPENED = {"image": "a picture", "audio": "a voice note or a sound file", "file": "a file",
                 "other": "something other than words (a sticker, a video, a location, a contact or a poll)"}
# P2 piece 7 (CHAT-APPS.md 8.1): the bridge's `reply_to` of a reply to a message that the chat app names by no ID of
# this chat (channels.REPLY_ELSEWHERE), and the hub's own for a `reply_to` that is no ID: either is still a reply to
# another message, and never the person's own answer
REPLY_ELSEWHERE = "elsewhere"
CHAT_QUOTE_DAYS = 30            # days of the owner's chat in which the hub finds the message that a reply names
CHAT_STATES = ("connected", "connecting", "missing_token", "logged_out", "error")
LINK_STATES = ("waiting", "linked", "logged_out", "error")
CHAT_SENDING = 120              # seconds a message item may stay sending before it is unknown
CHAT_TYPING = 120               # seconds of one typing item
CHAT_TEXT_MAX = 4000
# The hub's fixed replies to a message of a chat app, each one sentence that its sender reads: the first three to the
# owner (chat_route) and to a person (person_route), the last two to a person only. A refusal of person_route keeps its
# sentence in the message (m["refusal"]), so that a caller can tell which one it was (Teams design 4, S4).
CHAT_TEXT_ONLY = "I can read text only for now."
CHAT_TOO_LONG = "This message is too long. The limit is 4,000 characters."
CHAT_SECRET_HELD = "That message held a saved secret. It was not stored."
PERSON_DAY_LIMIT = "You reached today's limit. Try again tomorrow."
PERSON_NO_ACCESS = "You have no access to {agent}. Ask {owner}."     # a person of the org, an agent not on their list
# A person of the org on a hub with SHOP_OPEN and no Teams licence (person_licence_paused), once for each stop
LICENCE_PAUSED = ("Your access to this company's agents is paused: the company needs a Founderizer Business licence "
                  "for each person beyond the owner.")
LICENCE_PAUSED_TOLD = "licence_paused_told"     # kv: JSON list of the ids of the people told LICENCE_PAUSED, this stop
# B9's piece 0d (the coordinator's D124, 26 November 2026; ~/dev/founderizer-plans/smb-x100-audit-2026-11-25/
# designs/b9-phone-members.md, section 4): the messages a day of people over all chat apps' accounts grow with the
# people whom the licence counts (people_day_most), and the owner's own messages are in no such count (chat_route).
CHAT_INBOUND_DAY = 500          # the least of the people's messages in a day over all accounts
CHAT_INBOUND_PERSON = 100       # the room in a day's count that each counted person adds, here and for the links
WHATSAPP_PARTS_DAY = 200        # sent WhatsApp parts a day for each account
CHAT_IGNORED_KEEP = 20          # ignored messages kept for each account
LINK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
LINK_LIFE = 600                 # seconds a link code works
LINK_TRIES = 5                  # wrong codes from one sender in one hour
LINK_TEXT = re.compile(r"(?i)^\s*link\s+([A-Z0-9]{4}-?[A-Z0-9]{4})\s*$")
ABOUT_EVENT = re.compile(r"\bM-(\d{1,18})\b")       # at most 18 digits: a longer number is no row id of SQLite
OWNER_MESSAGE = re.compile(r"M-([1-9][0-9]{0,17})")     # in_reply_to of a manager's report: one message, whole


def chat_apps():
    """team.json "chat_apps" (owner feature chat_apps): {account: {"app", "label", "agents", "unknown", "enabled"}}.
    agents has exactly one agent: the account's agent."""
    return team_read().get("chat_apps") or {}


# The account of the conversations that the Teams part person_links writes (Teams design 4, S5). No account of
# team.json can have this ID (CHAT_ACCOUNT has no colon), so no item of a chat app's account is ever one of it.
BUILT_IN_ACCOUNT = "founderizer:"
# The app of a person's Founderizer row of person_handles, whose handle is the id of its link (agent-sharing-spec.md
# 5.4). It is not in CHAT_APP_NAMES: that list also gates the accounts of team.json and the owner's codes and handles,
# and each of them must refuse this app.
BUILT_IN_APP = "founderizer"
# The kind of the Needs-you item that the Teams part person_links raises when a device asks to join a link (Teams
# design 4, S9; agent-sharing-spec.md 5.7). Only the owner's answer, or the end of its invite, closes it: no agent
# reads its answer, withdraws it, replaces it or talks under it.
JOIN_KIND = "join"
# The kind of a Needs-you item that is the card of an artifact: what a yes to it does is what that app does. Nothing
# raises one yet; the rule of who answers it stands first (page_need_held).
PAGE_NEED_KIND = "page"
PAGE_NO_TALK = "the card of an artifact takes an answer and no message under it"        # need_unclarified's line of it
PAGE_NEED_HELD = ("Answer this card in Founderizer, on the owner’s computer or a registered device. AI agents and "
                  "other programs can’t answer it.")
JOIN_ENDED = "Ended"            # the answer of a join item that the end of its invite or of its link closed (D68 c, d)
JOIN_NO_TALK = "a join item takes the code or Refuse"      # need_unclarified's line of it (the area Needs-you)
JOIN_HUB_ONLY = ("N-{nid} is the hub's own item of a device that asks to join: only the owner's answer, or the end of "
                 "its invite, closes it.")


def page_need_held(need, hand):
    """Why the Needs-you item `need` takes no answer from `hand` (request_hand), or None. The card of an artifact takes
    each of its answers, a No too, from a person in Founderizer's own screen or on an enrolled device alone: never from
    the owner's AI tools (owner_tool), which open no artifact, nor from a program, a connected app or a chat app. The
    other cards keep their own rules."""
    return PAGE_NEED_HELD if need["kind"] == PAGE_NEED_KIND and hand not in ("app", "device") else None


def conversation_place(conv):
    """The place of a conversation's account: its entry of chat_apps(), or None when team.json no longer has that
    account. It is the one read of the place for the header of a person's message, for reply and for a reminder
    (Teams design 4, S3). A conversation of the built-in account has the place that the Teams part person_links gives
    (its app, its agent, the place's name and the words that refuse a reply's files) while its person has an active
    link, and None with no part: a read of chat_apps() alone has no entry for that account."""
    links = teams_part("person_links") if conv["account"] == BUILT_IN_ACCOUNT else None
    return links.place(conv) if links else chat_apps().get(conv["account"])


def chat_enabled(acc):
    return acc.get("enabled", True) is not False


def chat_removed():
    """{account ID: when the hub last saw that account leave team.json} (forget_removed_chat_accounts). An ID that
    was added again keeps its time: the account that has it now is a new one since then."""
    return {r["k"][len(CHAT_REMOVED):]: float(r["v"])
            for r in read_rows("SELECT k, v FROM kv WHERE substr(k,1,?)=?", (len(CHAT_REMOVED), CHAT_REMOVED))}


def chat_version(conf=None):
    """The SHA-256 of the canonical chat_apps JSON (sorted keys, no spaces): the bridge reloads when it changes. Each
    removal's time counts too: an account that was removed and added again with the same fields is a new account, and
    the bridge must read the hub's word of every account that left. The version of a fleet that never removed an
    account stays what it was."""
    conf = chat_apps() if conf is None else conf
    marks = chat_removed()
    return hashlib.sha256(json.dumps([conf, marks] if marks else conf, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def chat_paused():
    return kv_get("chat_apps_paused") == "1"


def agent_display(name):
    """The agent in a short line of the hub about a person's conversation: what the person reads on a chat app ("Nova
    cannot chat now.", "Linked. You can write to Nova here now."), and what the owner and the agent read of it. Its
    label, as the owner's apps show it (shown_role; the owner, 22 November 2026: an agent shows by its name)."""
    return shown_role(name)


def agent_introduced(name):
    """The agent as the first line of a conversation's session names it to itself. Its label, and its role in brackets
    where the label is not the role ("Nova (Customer Support)"), so that it knows what it is for in this conversation
    (the owner's answer of 22 November 2026, of people on a chat app). The label alone for an agent with no role, and
    for a worker whose role holds its name ("Studio Ops" for studio). The first message to the person names the agent
    by its name alone (conversation_notice, B5 piece 0w)."""
    label = shown_role(name)
    role = " ".join(str((agents().get(name) or {}).get("title") or "").split())
    return f"{label} ({role})" if role and role != label else label


def chat_day(ts):
    """The day of a time in the goals' time zone: the daily counters start again at its midnight."""
    import datetime
    return datetime.datetime.fromtimestamp(ts, goal_settings()[2]).strftime("%Y-%m-%d")


def chat_count(account, what, t0, add=0):
    """Today's counter of one account ("*": all accounts) after adding `add`: inbound, ignored or parts. DB.execute only,
    so it can run inside a transaction; the caller holds the lock. A count with `add` writes, so it must be inside one."""
    day = chat_day(t0)
    if add:
        in_transaction("chat_count")
        DB.execute("INSERT INTO chat_counts(day,account,what,n) VALUES(?,?,?,?) ON CONFLICT(day,account,what) "
                   "DO UPDATE SET n=n+excluded.n", (day, account, what, add))
    row = DB.execute("SELECT n FROM chat_counts WHERE day=? AND account=? AND what=?", (day, account, what)).fetchone()
    return row["n"] if row else 0


def chat_queue(kind, account, t0, **fields):
    """Inside a transaction: one outbound item for the bridge (message, typing, read, link or unlink). A new message item
    on a WhatsApp account that sent its daily parts is failed at once."""
    in_transaction("chat_queue")
    app = (chat_apps().get(account) or {}).get("app")
    state, error = "queued", None
    if kind == "message" and app == "whatsapp" and chat_count(account, "parts", t0) >= WHATSAPP_PARTS_DAY:
        state, error = "failed", "daily WhatsApp limit"
    files = len(json.loads(fields.get("files") or "[]")) if kind == "message" else 0
    if files and app == "whatsapp" and state == "queued":       # CHAT-APPS.md 20: a number's files of the day
        if chat_count(account, "files", t0) + files > WHATSAPP_FILES_DAY:
            state, error = "failed", f"daily limit of {WHATSAPP_FILES_DAY} WhatsApp files"
        else:
            chat_count(account, "files", t0, files)
    cols = dict(kind=kind, app=app, account=account, state=state, error=error, created=t0, updated=t0, **fields)
    return DB.execute(f"INSERT INTO chat_out({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                      tuple(cols.values())).lastrowid


def chat_reply(account, chat, text, t0, person=None):
    """Inside a transaction: a fixed reply (no AI turn)."""
    return chat_queue("message", account, t0, chat=chat, text=text, reply_to=None,
                      **({"person": person} if person is not None else {}))


# Owner feature message_about (the owner, 21 November 2026: "Yes, build it" to the drawing of the feedback box on the
# card of a task): the owner writes a message on the page of a task or of a job, and the message says which, with
# `about` of POST /ui/messages: {"task": <id>}, or {"job": <id>} with one task of the job, as create_task's `job` names
# a job. It is one fact of the whole message, which the page that he wrote it on gives. The hub takes it only for an
# agent whose chat can read that task (the 409 about_unreadable), keeps it in ui_requests.about, gives it with its title
# in messages[].about of the state (message_view_about), writes the reader's line under the owner's words
# (message_about_words), and makes the task that start_task opens from such a message follow that task. A task that
# the hub has no more is left out, and the message goes: a reference never stops a message of the owner's.
MESSAGE_ABOUT_KINDS = ("task", "job")
MESSAGE_ABOUT_SHAPE = ('about is {"task": <id>} or {"job": <id>}, with the number of one task, for a chat message and '
                       'never for an answer to a Needs-you item')
MESSAGE_ABOUT_WALK = 100        # links that the name of a job walks at most: the board ends a walk whose links loop


def message_about_given(value):
    """`about` as the hub keeps it, {"task": n} or {"job": n}, or None for a wrong shape: an object with exactly one of
    the two keys, whose value is the whole number of a task, 1 or more (a bool is none)."""
    if not isinstance(value, dict) or len(value) != 1:
        return None
    (kind, number), = value.items()
    if kind not in MESSAGE_ABOUT_KINDS or isinstance(number, bool) or not isinstance(number, int) or \
            not 0 < number < 2 ** 63:
        return None
    return {kind: number}


def message_about_read(stored):
    """The `about` that a ui_requests row keeps, or None for NULL and for a value that is no such object."""
    try:
        return message_about_given(json.loads(stored)) if stored else None
    except ValueError:
        return None


def message_about_task(about):
    """The task that an `about` names: the task itself, or the task that names its job."""
    return next(iter(about.values()))


def message_about_held(about, recipient):
    """(about, None) for a chat message about this task or job, with about None when the hub has the task no more;
    (None, the 409) when the recipient's chat cannot read it. phone_submit asks it under LOCK, and before a gift too
    (message_gifts), so that no gift commits for a message that is then refused. read_row only.

    A task that the hub has no more is left out, and the message goes. A task that the recipient's chat cannot read
    refuses the whole message, and nothing is written: the reader's line would name work that its chat cannot read, so
    the message would reach an agent that cannot know what it is about. What read_history gives that chat
    (history_records with an owner chat's scope: no contact drives it, and no person's list narrows it) is the task's
    agent and its requester, of a task of no narrowed pair (history_task, history_result, history_check;
    history_scope_sql leaves out each task with scope_person). The check reads that from the task's own row, and not
    from the history's index, which takes a new task in later: work that the agent did a minute ago would read as work
    of another."""
    named = read_row("SELECT owner, requester, scope_person FROM tasks WHERE id=?", (message_about_task(about),))
    if not named:
        return None, None
    if recipient not in (named["owner"], named["requester"]) or named["scope_person"] is not None:
        return None, (409, refusal_words.answer("about_unreadable", agent=shown_role(recipient)))
    return about, None


def message_about_names(ids):
    """{task id: {"title", "state", "owner", "job", "hidden"}} for each of these tasks that the hub has: its title, its
    state and its agent, and the name of its job as the owner's Tasks board gives it (HubState.jobs of the apps). For a
    task with an ask, the name of that message of the owner's (its `asked`), else the task's title; else the title of
    the case of the task, or of the first task before it on its links that has a case; else the job_name of the task
    that the links `job`, then `follows`, reach last, else that task's title. hidden: a task that the walk passed
    after this one is a narrowed pair's (tasks.scope_person), whose words reach no session outside its pair, so the
    job's name can be such words: the owner reads it, an agent does not (message_about_words); and so is a walk that
    passes a run of a duty with a person, this task too, whose job's name names that person (W1 2.3). One statement
    for each
    ID_LIST of them and none for none: a read of the state reads it once for all of its messages, never once for each.
    read_rows only: owner_message_rows builds a message's words inside its transaction."""
    named = {}
    for chunk in id_lists(sorted(set(ids))):
        rows = read_rows(
            f"WITH RECURSIVE about_walk(start, id, n) AS (SELECT id, id, 0 FROM tasks WHERE id IN "
            f"({','.join('?' * len(chunk))}) UNION ALL SELECT w.start, COALESCE(NULLIF(t.job, t.id), "
            f"NULLIF(t.follows, t.id)), w.n + 1 FROM about_walk w JOIN tasks t ON t.id=w.id WHERE w.n < ? AND "
            f"t.duty_case IS NULL AND (w.n > 0 OR COALESCE(t.ask, '') = '') AND COALESCE(NULLIF(t.job, t.id), "
            f"NULLIF(t.follows, t.id)) IS NOT NULL) "
            f"SELECT w.start, w.n, t.title, t.state, t.owner, t.ask, t.job_name, t.duty_case, t.scope_person, u.asked, "
            f"c.title AS case_title, t.trigger_id IS NOT NULL AND t.source_conversation IS NOT NULL AS w1_run "
            f"FROM about_walk w JOIN tasks t ON t.id=w.id LEFT JOIN ui_requests u ON w.n=0 AND "
            f"u.request_id=t.ask LEFT JOIN duty_cases c ON c.id=t.duty_case", (*chunk, MESSAGE_ABOUT_WALK))
        ends = {}
        for r in rows:
            if r["n"] == 0:
                named[r["start"]] = {"title": r["title"], "state": r["state"], "owner": r["owner"],
                                     "job": (r["asked"] or r["title"]) if r["ask"] else None, "hidden": False,
                                     "w1": bool(r["w1_run"])}       # its title is the person's words (W1 4)
        for r in rows:
            # W1 2.3: the job's name of a run of a duty with a person (w1_run_task) is its person's words and name,
            # which no agent reads, on the walk's first task too
            if (r["n"] > 0 and r["scope_person"] is not None) or r["w1_run"]:
                named[r["start"]]["hidden"] = True
            if r["start"] not in ends or r["n"] > ends[r["start"]]["n"]:
                ends[r["start"]] = r        # where the links end: a task with a case, or the task that begins the job
        for start, end in ends.items():
            if named[start]["job"] is None:
                named[start]["job"] = (end["case_title"] if end["duty_case"] is not None else end["job_name"]) or \
                    end["title"]
    return named


def message_about_words(agent, about, task=False, closed=False):
    """The reader's line of a message of the owner's that is about a task or a job, for `agent`: the page that the owner
    wrote it on, with the task's state in words, and how work goes on from it, with the tools that its session has.
    In an owner chat (task False): a worker's or a lead's opens the work with start_task, whose task follows that task
    by itself; one whose Shell box is off has neither start_task nor read_history (SHELL_OFF_CHAT); the manager gives
    its new task follows. In the session of the task that start_task opened from such a message (task True,
    task_itself), only the page: that task is the work, and its start says what came before (warm_follows); closed,
    its Shell box is off, so no read_history. A job whose name the walk took past a narrowed pair's task is named by
    the named task's own title: the agent reads no words of that pair. "" for a task that the hub has no more.
    read_rows only, as message_about_names."""
    number = message_about_task(about)
    named = message_about_names([number]).get(number)
    if not named:
        return ""
    ref = tref(number)
    # W1 4: a run of a duty with a person has the person's words and name in its title, which no agent reads here
    title = W1_TITLE if named.get("w1") else named["title"]
    if "job" in about:
        job = title if named["hidden"] else named["job"]
        page = f"the page of the job of {ref} ({' '.join(str(job).split())})"
    else:
        doer = "you" if named["owner"] == agent else named["owner"]
        state = {"completed": f"which {doer} completed", "failed": f"which {doer} failed",
                 "rejected": f"which {doer} rejected", "canceled": "which was canceled"}.get(named["state"],
                                                                                           "which is open")
        page = f"the page of {ref} ({' '.join(str(title).split())}), {state}"
    off = closed if task else shell_off(agent)
    said = [f"The owner wrote this on {page}."] + ([] if off else [f"Read it with read_history {ref} if you need it."])
    if not task:
        said.append(f"If it needs work, give the task follows {ref}." if role_of(agent) == "manager" else
                    "If it needs work, tell the owner who can do it." if off else
                    f"If it needs work, open it with start_task: the new task follows {ref} by itself.")
    return "[" + " ".join(said) + "]"


def message_about_of_task(t):
    """The `about` of the owner's message that start_task opened this task from, or None: a message of the task's ask
    (the ask itself, or a correction under it) to the task's own agent, whose task is the one that this task follows.
    A task that the manager or a lead gave names a message of the owner's too, but its agent got no such message: the
    words of its task are its requester's. read_row and read_rows only, as task_itself."""
    if not (t["ask"] and t["follows"]):
        return None
    head = read_row("SELECT about FROM ui_requests WHERE request_id=? AND recipient=?", (t["ask"], t["owner"]))
    if head is None:
        return None
    about = message_about_read(head["about"])
    if about and message_about_task(about) == t["follows"]:
        return about
    # the message that start_task named was a correction of the ask, which carries an `about` of its own
    for r in read_rows("WITH RECURSIVE chain(r) AS (SELECT ? UNION SELECT u.request_id FROM ui_requests u JOIN chain "
                       "ON u.replaces_request_id=chain.r) SELECT u.about FROM ui_requests u JOIN chain ON "
                       "u.request_id=chain.r WHERE u.recipient=? AND u.about IS NOT NULL ORDER BY u.created DESC",
                       (t["ask"], t["owner"])):
        about = message_about_read(r["about"])
        if about and message_about_task(about) == t["follows"]:
            return about
    return None


def message_view_about(stored, named):
    """messages[].about of the state, from the row's `about` and message_about_names of the read: {"task": id, "title"}
    or {"job": id, "title"}, the task's title or the name of its job; the title is null for a task that the hub has no
    more. None for a message about nothing, whose view has no `about`."""
    about = message_about_read(stored)
    if not about:
        return None
    number = message_about_task(about)
    found = named.get(number)
    return dict(about, title=(found["job"] if "job" in about else found["title"]) if found else None)


def message_about_reads(rows):
    """message_about_names of the tasks that these message rows are about, read in the moment of the rows."""
    return message_about_names([message_about_task(a) for a in map(message_about_read, (r["about"] for r in rows))
                                if a])


# Owner feature voice_notes: the note in the header of the owner's words that his app says he spoke (`spoken` of POST
# /ui/messages and /ui/needs/<id>), by the value that ui_requests.voice keeps for them. The flag is the app's claim and
# gives no right: it only tells the reader that a word can be wrong, and for the words of a live talk (`talk` of POST
# /ui/messages, owner feature voice_talk) that the app reads the reply aloud.
VOICE_NOTES = {"spoken": "spoken: dictated, so a word can be wrong; ask when a name or a number does not fit",
               "talk": "spoken in a live talk: dictated, so a word can be wrong; ask when a name or a number does not "
                       "fit; your reply is read aloud: start with one to three short sentences that sound natural, "
                       "with no table or list, and put a link or code that they need after them"}


def owner_message_text(request_id, value, recipient, origin, replaces, files, device=False, connection=None,
                       about=None, mentions=(), unsure=(), hand=None, skills=(), ask=None, lead="", voice=None):
    """The words of one owner chat message, as its reader gets them: the owner's text under the header that says who
    wrote it, and for a worker or a lead the request id that its reply names. A correction says what it corrects; a
    message that the owner edited before anything read it says nothing, because it is the same message with other
    words. One builder for both, so a new message and an edited one cannot drift. device: the request came from an
    enrolled owner device (owner_device_at, after device_allowed checked its key), so the header says via=iPhone, or
    the class that device holds (owner_device_class: via=Windows for a PC); the owner's Mac gets no mark, and a chat
    app's origin wins. connection: the shown name of the connected app that sent
    it (capp_connections.name, which the hub chose: never the app's own claim to be Claude or ChatGPT), which comes
    before a device. Its mark has a form that no other channel has (capp_via): via=app:Claude, [owner via app:Claude],
    so that no app's name reads as a chat app or a device. about: the task or the job that the message is about (owner
    feature message_about), whose reader's line comes after the owner's words and before the correction line and the
    files, built at this moment (message_about_words). mentions, unsure: the tags of the message and the words that fit
    two agents (owner feature agent_tags), whose line comes after that one, built at this moment (tag_words). skills:
    the skill to use and the skills given (owner feature message_skills, as stored), whose lines come after the tags'
    line, built at this moment (skill_lines); files never name a gift's ZIP. hand: request_hand of the request; a
    "tool" (an AI session on the owner's Mac, through the owner tools) is marked via=ai-session, [owner via
    ai-session], so that its reader knows that a session wrote these words for the owner, and the owner did not type
    them. lead: the hub's line between the header and his words (a chat app's forward or reply, chat_context_line),
    so that no line of the words can stand above it. voice: ui_requests.voice of the words ("spoken", "talk", or
    None), whose note (VOICE_NOTES) ends the header: [owner via iPhone, spoken: ...], [owner, spoken: ...], and
    [owner chat request_id=<id> via=iPhone spoken: ...]."""
    via = CHAT_APP_NAMES[origin["app"]] if origin else capp_via(connection) if connection else \
        request_via(hand) if request_via(hand) else \
        (device if isinstance(device, str) else OWNER_DEVICE_VIA) if device else None
    words = f"{lead}\n{value}" if lead else value
    said = VOICE_NOTES.get(voice)
    if agents()[recipient].get("role") in ("worker", "lead"):
        text = f"[owner chat request_id={request_id}" + (f" via={via}" if via else "") + \
            (f" {said}" if said else "") + f"] {words}"
    else:
        text = "[owner" + (f" via {via}" if via else "") + (f", {said}" if said else "") + f"] {words}"
    line = message_about_words(recipient, about) if about else ""
    if line:
        text += "\n" + line
    card = read_row("SELECT event_id, asked FROM ui_requests WHERE request_id=?", (ask,)) if ask else None
    if card:            # owner feature asks: written on the card of an earlier ask, which it goes on with
        text += (("\nThe owner wrote this" if request_via(hand) is None else "\nThis was written")
                 + f" on the card of their ask M-{card['event_id']}"
                 + (f" (\"{card['asked']}\")" if card["asked"] else "") + ": it goes on with it.")
    tags = tag_words(recipient, mentions, unsure) if mentions or unsure else ""
    if tags:
        text += "\n" + tags
    used = skill_lines(recipient, skills) if skills else ""
    if used:
        text += "\n" + used
    if replaces:
        text += f"\n[Correction to request {replaces}. This is a new message, not cancellation or replay of earlier work.]"
    return text.rstrip() + attachment_words(files)


def message_edited(row):
    """When the owner last changed the words of this message where it stands, or None (edit_in_place). The app shows
    one bubble either way, so this is the only sign that its words are not the first ones."""
    said = json.loads(row["edits"] or "[]")
    return said[-1]["at"] if said else None


def message_unread(previous):
    """True when nothing has seen this owner message yet: its event has no read time and no agent answered it. Then
    the owner's edit is that message with other words, and not a correction under it. DB.execute only, so the write
    asks again inside its own transaction and a read_messages of the same moment wins."""
    row = DB.execute("SELECT read_at FROM events WHERE id=?", (previous["event_id"],)).fetchone()
    return bool(row) and row["read_at"] is None and DB.execute(
        "SELECT 1 FROM owner_reports WHERE in_reply_to=?", (previous["request_id"],)).fetchone() is None


def owner_message_replace(previous, value, request_id, t0, device=False, mentions=(), unsure=(), hand=None,
                          session=None, use=None, voice=None):
    """Inside a transaction: the owner edited a message that nothing had read, so the message itself changes. Its
    ui_requests row and its event keep their id and their time, which is why the bubble changes where it stands;
    their text becomes the new words with nothing appended, and the words they replace go into the log, so the
    record still holds what he first said. The files it carries stay with it: an edit brings none. device: as
    owner_message_text's, for the request of the edit (an edit comes only from the client that sent the message).
    A message that a connected app sent (ui_requests.connection) keeps the mark of that app, whatever client the
    edit names: the row says who sent it, and the header is built from the row. So is the reader's line of what the
    message is about (owner feature message_about): an edit keeps the row's `about`, and its line is built again. The
    tags of the new words are the message's tags now (owner feature agent_tags): the row takes them, and their line is
    built again; the edits log keeps the words alone. hand, session:
    request_hand of the edit and its X-Fleet-Session, which the row takes with the new words (an AI session's edit of
    a row of before the hand was kept is the session's words, not the owner's); None keeps the row's. use: the skill
    to use of the new words (owner feature message_skills, skill_use_kept), which takes the place of the row's; the
    row's gifts stay, because their commits are done, and their lines are built again. voice: ui_requests.voice of
    the new words (owner feature voice_notes, phone_submit's rule), which the row takes, with their note. Returns the
    row's skills now."""
    in_transaction("owner_message_replace")
    hand = hand or previous["hand"]
    session = session if hand != previous["hand"] or session else previous["session"]
    skills = ([use] if use else []) + [e for e in message_skills_read(previous["skills"]) if "give" in e]
    files = [f for f in DB.execute("SELECT * FROM attachments WHERE message=? ORDER BY id",
                                   (previous["request_id"],)).fetchall() if f["id"] not in skill_gives(skills)]
    origin = json.loads(previous["origin"]) if previous["origin"] else None
    via = None
    if previous["connection"] is not None:
        app = DB.execute("SELECT name FROM capp_connections WHERE id=?", (previous["connection"],)).fetchone()
        via = app["name"] if app else "App"     # a connection's row stays as the record; "App" as shown_name's last name
    text = owner_message_text(previous["request_id"], value, previous["recipient"], origin, None, files, device, via,
                              about=message_about_read(previous["about"]), mentions=mentions, unsure=unsure,
                              hand=hand, skills=skills, ask=previous["ask"],   # written on a card: it still says so
                              voice=voice)
    edits = json.loads(previous["edits"] or "[]") + [{"request_id": request_id, "text": value, "at": t0}]
    DB.execute("UPDATE events SET text=? WHERE id=?", (text, previous["event_id"]))
    DB.execute("UPDATE ui_requests SET text=?,edits=?,mentions=?,hand=?,session=?,skills=?,voice=? WHERE request_id=?",
               (value, json.dumps(edits), json.dumps(list(mentions)) if mentions else None, hand, session,
                json.dumps(skills) if skills else None, voice, previous["request_id"]))
    history_rewrite_message(previous["request_id"])     # AUTONOMY.md P6: the history reads it as it stands now
    DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, "owner", f"UI message {request_id} replaced the "
               f"words of {previous['request_id']} (M-{previous['event_id']} for {previous['recipient']}), which "
               f"nothing had read. It said: {previous['text']}"))
    return skills


def owner_message_rows(request_id, kind, need, value, client, recipient, replaces, t0, origin=None, files=(),
                       chosen=None, task=None, quiet=False, note="", device=False, connection=None, about=None,
                       pictured="", mentions=(), unsure=(), session=None, skills=(), place=NO_OWNER_PLACE,
                       ask=None, lead="", voice=None, step_chose=None, repo_ref=None):
    """Inside a transaction: one owner message or answer, from the app (POST /ui/messages, /ui/needs/<id>) or from a
    chat app (origin): the answer of the need, one event and one ui_requests row. The caller checked everything.
    Returns the event ID. task: the task whose session the answer of a secret request goes to (answer_secret), and
    quiet: its event wakes nobody and comes with that session's next read; note: hub words for that event only, never
    in his stored answer or message (for a message from a chat app: what came with it that the fleet does not pass on,
    chat_unopened_line). device: the message came from an enrolled owner device (owner_message_text); an answer to
    a Needs-you item keeps its words. voice: ui_requests.voice of words that the owner spoke (owner feature
    voice_notes), which the row keeps: its note goes into the header of a message (owner_message_text) and of an
    answer in words, and after the answer that the asker of its question reads. connection: {id, name} of the
    connected app that sent it: its name goes into the header of a message and of an answer (outside text, so its
    reader sees where it came from), and its id into ui_requests.connection; origin stays NULL, because origin is a
    chat app's (chat_takes, chat_source). about: the
    task or the job that a message is about (owner feature message_about), which phone_submit checked: it goes into
    ui_requests.about, and its reader's line into the event's words. pictured:
    which picture the option that the owner pressed has (need_picture_note, owner API 1.285), for the agent that raised
    the item and for the asker of its question, and never in the stored answer. mentions: the tags of a message (owner
    feature agent_tags), which go into ui_requests.mentions, with unsure their reader's line (tag_words). session: the
    X-Fleet-Session of the request; the row keeps it with the hand that sent it (request_hand), and a tool's message and
    answer say via ai-session in their header. skills: the skill to use and the gifts of a message (owner feature
    message_skills, as stored), which go into ui_requests.skills, with their lines (skill_lines); each gift's file is
    bound to the message as its other files are, and only the gift's line names it. place: the place of the request
    (owner_place), which ui_requests.device keeps, so that only a request from the same place corrects or edits it
    (phone_submit); a caller that names none gives a row that no request acts on (NO_OWNER_PLACE). A message that came
    through the hub itself (origin, connection) has the owner's computer's place, whatever the caller names. lead: the
    hub's line before his words of a message (owner_message_text), never in his stored message. step_chose: on a card
    with steps (owner API 1.404), the indexes that the owner pressed (need_step_answer), which the item keeps beside
    chosen, the index of his press of step 1."""
    in_transaction("owner_message_rows")
    if origin or connection:
        place = OWNER_COMPUTER_PLACE
    hand = request_hand(client, device, connection, origin, session)
    held = page_need_held(need, hand) if need is not None else None     # each route asks before; no later one forgets
    if held:
        raise Refusal(403, held)
    if need is not None and need["kind"] == JOIN_KIND:     # Teams design 4, S9 (C26): before any word goes to an agent
        return join_answer_rows(request_id, kind, need, value, chosen, client, recipient, t0, connection, hand,
                                session, place)
    worker_chat = need is None and agents()[recipient].get("role") in ("worker", "lead")
    # owner feature secret_requests: a worker or a lead asks in its owner chat, so his answer goes back there, read
    # once as an agent's message is: it is no message of his that waits for a reply. A request that tasks wait on
    # answers in those tasks instead (answer_secret). A removed agent, or one whose runtime has no chat now, gets the
    # answer as before, which nothing reads.
    asker = agents().get(recipient) or {}
    secret_chat = need is not None and need["kind"] == "secret" and not (need_secret(need) or {}).get("tasks") and \
        asker.get("role") in ("worker", "lead") and owner_chat(asker, recipient)
    via = connection["name"] if connection else None
    if need is None:
        text = owner_message_text(request_id, value, recipient, origin, replaces, files, device, via,
                                  about=about, mentions=mentions, unsure=unsure, hand=hand,
                                  skills=skills, ask=ask, lead=lead, voice=voice) + (note or "")
    else:
        mark = f" via {capp_via(via)}" if via else f" via {request_via(hand)}" if request_via(hand) else ""
        said = VOICE_NOTES.get(voice)       # owner feature voice_notes: as in the header of a message
        text = f"[owner{mark}" + (f", {said}" if said else "") + \
            f"] Answer to Needs-you N-{need['id']} ({need['title']}): {value}"
        DB.execute("UPDATE needs SET answer=?,answered=?,chosen=?,step_chose=? WHERE id=?",
                   (value, t0, chosen, json.dumps(step_chose) if step_chose else None, need["id"]))
        key_swap_answered_rows(need, chosen, t0)        # a press of an answer of a server's key swap item
        if need["conversation"] and DB.execute("SELECT 1 FROM conversations WHERE id=?",
                                               (need["conversation"],)).fetchone():
            # a question or a work request of a conversation: the answer goes back there, and nowhere else
            event_id = conversation_answer(need, value, t0)
            DB.execute("INSERT INTO ui_requests(request_id,kind,need_id,text,event_id,created,client,recipient,"
                       "connection,hand,session,device,voice) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (request_id, kind, need["id"], value, event_id, t0, client, recipient,
                        connection["id"] if connection else None, hand, session, place, voice))
            phone_press_rows(request_id)        # phone_answer_receipts: what the phone pressed, with its row
            DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, "owner", f"UI {kind} {request_id} "
                       f"accepted as the answer of N-{need['id']} in C-{need['conversation']}"
                       + request_hand_words(hand, session)))
            return event_id
        # (a note in a chat is the hub's words about his Needs clarification, which the agent acts on: SECRET_CLARIFIED)
        text = text.rstrip() + attachment_words(files) + (" It needs no reply." if secret_chat and not note else "") + \
            note + pictured
        given = need_question_rows(need, value, t0, files,      # a question the manager took to him
                                   more=pictured + (f" [{said}]" if said else ""),
                                   via=request_via(hand) or ("connected" if hand == "connected" else None))
        # and a card of a question with a default whose asker no longer reads an answer (need_kept_words)
        text += need_given_words(need, given, bool(files))
        text += need_door_task_rows(need, chosen, value, t0)       # and the task that a door's card is for
    # owner feature need_takeover: his answer to a step on an agent's screen goes to the session of the task that
    # asked and waits for it, and that wait ends with it (secret_wait_moved)
    takeover = need is not None and need["kind"] == "takeover" and need["takeover_task"] is not None
    if takeover and task is None:
        task = need["takeover_task"]
    # build plan 04, S6: on a Linux server the agent's helper stops the sharing of its screen first, and the session
    # gets this answer once its helper acknowledged that stop (takeover_held)
    closing = takeover_close_rows(recipient, need["id"], task, t0) if takeover else None
    marked = need is not None and need_marked(need)
    if marked:          # B5's way up: its line is filed under the answer task, so no read of the raiser's own is it
        task = need_answer_task(need)
    generation = DB.execute("SELECT v FROM kv WHERE k='db_id'").fetchone()
    generation = generation["v"] if generation else None
    extra = json.dumps({"generation": generation} if worker_chat else
                       {"generation": generation, "need": need["id"]} if secret_chat else
                       {"quiet": True} if quiet else {"takeover": need["id"]} if takeover else {})
    event_id = DB.execute("INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,?,?,?,?,?)",
                          (recipient, "chat" if worker_chat or secret_chat else "say", task, text, t0,
                           extra)).lastrowid
    if marked:
        # B5's way up: after his answer no notice goes to any session but the asking task, which answer_rows told: the
        # raiser's line is the record of his answer, read at once
        DB.execute("UPDATE events SET read_at=? WHERE id=?", (t0, event_id))
    if worker_chat:     # this message's own wait starts: the one before it is the late one no longer (chat_late_sweep)
        DB.execute("DELETE FROM kv WHERE k=?", ("chat_undelivered:" + recipient,))
    if takeover:        # its next owner wait holds the task, else it works again
        secret_wait_moved(task)
    DB.execute("INSERT INTO ui_requests(request_id,kind,need_id,text,event_id,created,client,recipient,"
               "replaces_request_id,origin,connection,about,mentions,hand,session,skills,device,ask,voice,repo_ref) "
               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (request_id, kind, need["id"] if need is not None else None, value, event_id, t0, client, recipient,
                replaces, json.dumps(origin) if origin else None, connection["id"] if connection else None,
                json.dumps(about) if about and need is None else None,
                json.dumps(list(mentions)) if mentions and need is None else None, hand, session,
                json.dumps(list(skills)) if skills and need is None else None, place,
                # owner feature asks: a correction names the head of its chain of corrections, and is on that message's
                # card wherever a join or a split moves it, also when he wrote it on a card (the readers of 25 November
                # 2026: the card showed the words that he corrected, and not the new ones)
                (correction_head(replaces) if replaces else ask) if need is None else None, voice,
                json.dumps(repo_ref) if repo_ref and need is None else None))
    if need is not None:
        phone_press_rows(request_id)            # phone_answer_receipts: what the phone pressed, with its row
    for f in [f["id"] for f in files] + (skill_gives(skills) if need is None else []):
        DB.execute("UPDATE attachments SET message=? WHERE id=?", (request_id, f))
    DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, "owner", f"UI {kind} {request_id} accepted as "
               f"M-{event_id} for {recipient}" + (f" from {origin['account']}" if origin else "") +
               request_hand_words(hand, session)))
    return event_id


def join_answer_rows(request_id, kind, need, value, chosen, client, recipient, t0, connection, hand, session,
                     place=NO_OWNER_PLACE):
    """Inside owner_message_rows' transaction: the owner's answer of a join item (Founderizer for Teams, design 4, S9).
    The Teams part changes the link and gives the words that the item keeps, never the code that the owner typed (C26:
    the answer reaches the state read, the history, the answered card and the iPhone); with no part, only a press of
    Refuse came here (phone_submit), and the item keeps that. The event is the owner's own and read at once, so no
    agent's session reads the answer, and the ui_requests row keeps the same words, and the place (owner_message_rows').
    The part gets the hand of the request (request_hand), so that its own commit holds an account device's Let in to
    the owner's own hand also for a caller that did not run phone_submit's checks. Returns the event ID."""
    in_transaction("join_answer_rows")
    links = teams_part("person_links")
    before = licence_before() if links else None
    words = links.join_rows(need, value, chosen, t0, hand) if links else value
    if links:
        try:
            licence_room(before)            # Gap 1 / D147: any let-in past licences rolls back whole
        except Refusal as e:
            extra = getattr(e, "extra", None) or {}
            if extra.get("code") != "licence_full":
                raise
            raise Refusal(409, "No licence is free.",
                          extra=dict(extra, code="join_no_licence")) from None
    DB.execute("UPDATE needs SET answer=?,answered=?,chosen=? WHERE id=?", (words, t0, chosen, need["id"]))
    event_id = DB.execute("INSERT INTO events(agent,kind,task,text,created,extra,read_at) VALUES(?,?,?,?,?,?,?)",
                          ("owner", "say", None, f"[owner] Answer to Needs-you N-{need['id']}: {words}", t0, "{}",
                           t0)).lastrowid      # no title: it names the person, whose removal keeps no name (D69)
    DB.execute("INSERT INTO ui_requests(request_id,kind,need_id,text,event_id,created,client,recipient,connection,hand,"
               "session,device) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
               (request_id, kind, need["id"], words, event_id, t0, client, recipient,
                connection["id"] if connection else None, hand, session, place))
    phone_press_rows(request_id)                # phone_answer_receipts: what the phone pressed, with its row
    DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, "owner", f"UI {kind} {request_id} accepted as the "
               f"answer of N-{need['id']}" + request_hand_words(hand, session)))
    return event_id


# ---------------------------------------------------------------- owner feature agent_tags: @ tags in a message
#
# The owner, 20 November 2026: "@<agent-name> or @<agent-role> allows tagging an agent", and to "What must a tag do?":
# "Name a helper" (~/dev/founderizer-plans/agent-tags-build-design-2026-11-21.md). A tag is a range of the owner's
# message that names one agent of the team. It moves nothing and copies nothing: the message and its work stay with
# its recipient, which reads one line of the hub's under the owner's words (tag_words) with the route of each tagged
# agent, and gives that agent its part. The Mac and the iPhone find the tags of the words that they send and give
# them as `mentions` of POST /ui/messages (mentions_kept checks them); the hub reads the words itself (tags_found) for
# a chat app and for each caller that sends no `mentions`. When the work of the message ends and a tagged agent got
# no task and no message in it, the hub tells the chat's agent (tags_unserved). A tag never stops a message: an entry
# that does not hold is left out, and the message goes.
MENTIONS_MAX = 10                   # tags of one message, from an app or from the hub's own reading
MENTION_LENGTH = (2, 80)            # the length of one tag in characters: "@" and its label
MENTIONS_SHAPE = "mentions is a list of at most 10 {agent, start, length}, for a chat message"
TAG_BEFORE = "([{\"'"                # a tag starts at the start of the text, after whitespace or after one of these,
TAG_AFTER = ".,;:!?)]}\"'"           # and ends at the end of the text, at whitespace or at one of these
TAG_WORD = re.compile(r"[\w-]+")     # the one word of rule 3: letters, digits, "-" and "_"
TAG_WORD_MIN = 3                     # its least length
TAGS_TOLD = "tags_told:"             # kv: the manager was told of the tagged agents that the work of a message left out


def mentions_given(value):
    """The `mentions` of POST /ui/messages as the hub takes them, or None for a wrong shape: a list of at most
    MENTIONS_MAX objects, each with exactly the keys agent (a string), start (0 or more) and length (2 to 80), whole
    numbers (a bool is none)."""
    if not isinstance(value, list) or len(value) > MENTIONS_MAX:
        return None
    out = []
    for m in value:
        if not isinstance(m, dict) or set(m) != {"agent", "start", "length"} or not isinstance(m["agent"], str):
            return None
        if any(isinstance(m[k], bool) or not isinstance(m[k], int) for k in ("start", "length")) or m["start"] < 0 or \
                not MENTION_LENGTH[0] <= m["length"] <= MENTION_LENGTH[1]:
            return None
        out.append({"agent": m["agent"], "start": m["start"], "length": m["length"]})
    return out


def mentions_read(stored):
    """The tags that a ui_requests row keeps (ui_requests.mentions, JSON), as a list: [] for NULL and for a value that
    is no such list."""
    try:
        said = json.loads(stored) if stored else []
    except ValueError:
        return []
    return [m for m in said if isinstance(m, dict) and isinstance(m.get("agent"), str)] if isinstance(said, list) else []


def tag_label(agent, team=None):
    """The words of an agent's tag (`@` + this): its role, on single spaces, when no other agent has the same role or
    that role as its name, without regard to case; else its name as the apps show it (agent_name). So each label names
    one agent, as CardNames does in the apps: a role that two agents hold names neither."""
    team = agents() if team is None else team
    role = " ".join(str((team.get(agent) or {}).get("title") or "").split())
    said = agent_words(role)
    if role and not any(other != agent and (agent_words(a.get("title")) == said or other.casefold() == said)
                        for other, a in team.items()):
        return role
    return agent_name(agent, team)


def tag_start(text, at):
    """True when the "@" at `at` can start a tag: it is the first character of the text, or after whitespace or one of
    TAG_BEFORE. An email (pat@marketing.example), a URL (https://example.com/@marketing) and a handle inside a word
    never start one."""
    return text[at:at + 1] == "@" and (at == 0 or text[at - 1].isspace() or text[at - 1] in TAG_BEFORE)


def tag_end(text, at):
    """True when a tag can end before `at`: at the end of the text, at whitespace or at one of TAG_AFTER, but a "."
    before a letter or a digit is no end (@marketing.example)."""
    if at >= len(text):
        return True
    c = text[at]
    return c.isspace() or c in TAG_AFTER and not (c == "." and text[at + 1:at + 2].isalnum())


def tag_code(text):
    """For each character of the text, True where it is code, which holds no tag: a fenced block, from a line that
    starts with three backticks to the next such line or to the end of the text, and what stands between two
    backticks on one line."""
    code, fenced, at = [False] * len(text), False, 0
    for line in text.split("\n"):
        if line.startswith("```") or fenced:
            code[at:at + len(line)] = [True] * len(line)
            fenced = fenced != line.startswith("```")
        else:
            ticks = [at + i for i, c in enumerate(line) if c == "`"]
            for a, b in zip(ticks[::2], ticks[1::2]):
                code[a:b + 1] = [True] * (b + 1 - a)
        at += len(line) + 1
    return code


def tag_roles(team):
    """[(the pattern of a role, [the agents that hold it])]: each space of the role is one run of spaces or tabs, and
    the case does not count. Two agents' roles that differ only in case and spaces are one."""
    roles, seen = {}, {}
    for n, a in team.items():
        role = " ".join(str((a or {}).get("title") or "").split())
        if role:
            roles.setdefault(seen.setdefault(agent_words(role), role), []).append(n)
    return [(re.compile(r"[ \t]+".join(map(re.escape, role.split())), re.IGNORECASE), holders)
            for role, holders in roles.items()]


def tag_at(text, at, recipient, team, roles):
    """What the words after the "@" at `at` name, by the three rules of the hub's reading, the first rule that finds an
    agent deciding: (end, [agent]) for a tag, (end, [two agents or more]) for words that fit more than one, or None.
    1: a whole role (tag_roles), the longest match first; a role that two agents hold fits both; **a role that is also
    an agent's name is read by rule 2**, as that agent's label is its name (tag_label). 2: a name, without regard to
    case. 3: one word of at least TAG_WORD_MIN letters, digits, "-" or "_" that starts a word of the role or the name of
    the other agents, counted together. After the words a tag ends (tag_end). The chat's own agent is no tag: words that
    name it by rule 1 or 2 name nobody, also a role that it shares with another agent, and it does not count in rule 3.
    So the hub reads a chat app's words as the Mac and the iPhone read the words that they send (FleetCore's
    `AgentTags.mentions`, whose test holds the same table as test_chat_apps'), and the bubble's badge is the tagged
    agent's."""
    longest = None
    for pattern, holders in roles:
        m = pattern.match(text, at + 1)
        if m and tag_end(text, m.end()) and (longest is None or m.end() > longest[0]):
            longest = (m.end(), holders)
    names = {n.casefold() for n in team}
    if longest and agent_words(text[at + 1:longest[0]]) not in names:
        return None if recipient in longest[1] else longest
    named = [n for n in team if text[at + 1:at + 1 + len(n)].lower() == n and tag_end(text, at + 1 + len(n))]
    if named:
        name = max(named, key=len)
        return (at + 1 + len(name), [name]) if name != recipient else None
    word = TAG_WORD.match(text, at + 1)
    if not word or len(word.group()) < TAG_WORD_MIN or not tag_end(text, word.end()):
        return None
    start = word.group().casefold()
    fits = [n for n in team if n != recipient and (n.casefold().startswith(start) or any(
        w.casefold().startswith(start) for w in str((team[n] or {}).get("title") or "").split()))]
    return (word.end(), fits) if fits else None


def tags_found(text, recipient):
    """The hub's own reading of the owner's words, for a chat app and for each caller of POST /ui/messages that sends
    no `mentions`: (found, unsure). found: the tags, [{agent, start, length}] in the order of the text, at most
    MENTIONS_MAX; unsure: [(the words, [the agents that they fit])] for words that fit two agents or more, which are no
    tag and which the reader's line names. Only at a tag start (tag_start) outside code (tag_code). Words that fit no
    agent stay plain words, and nothing is said of them."""
    team, found, unsure = agents(), [], []
    code, roles, at = tag_code(text), tag_roles(team), 0
    while len(found) < MENTIONS_MAX:
        at = text.find("@", at)
        if at < 0:
            break
        hit = tag_at(text, at, recipient, team, roles) if not code[at] and tag_start(text, at) else None
        if hit is None:
            at += 1
            continue
        end, fits = hit
        if len(fits) == 1:
            found.append({"agent": fits[0], "start": at, "length": end - at})
        elif len(unsure) < MENTIONS_MAX and agent_words(text[at:end]) not in (agent_words(w) for w, _ in unsure):
            unsure.append((" ".join(text[at:end].split()), fits))
        at = end
    return found, unsure


def mentions_kept(value, mentions, recipient, lead=0):
    """The app's tags of a message (mentions_given) that hold in its words, in the order of the text: under LOCK, after
    the recipient's check. lead: the characters that the hub stripped from the start of the words, which moves each
    start. An entry is left out, and the message goes, when its range goes past the end of the words or overlaps an
    earlier one, when no "@" stands at its start or that "@" can start no tag (tag_start), and when it names no agent
    of the team or the recipient itself. The words after the "@" are not compared with the agent's label: a rename
    or a new role between the pick and the send must not drop his tag."""
    team, kept, last = agents(), [], 0
    for m in sorted(({"agent": m["agent"], "start": m["start"] - lead, "length": m["length"]} for m in mentions),
                    key=lambda m: m["start"]):
        start, end = m["start"], m["start"] + m["length"]
        if start < last or end > len(value) or not tag_start(value, start) or m["agent"] not in team or \
                m["agent"] == recipient:
            continue
        kept.append(m)
        last = end
    return kept


def tag_named(mentions):
    """The agents of these tags, each once, in the order of the text."""
    return list(dict.fromkeys(m["agent"] for m in sorted(mentions, key=lambda m: m["start"])))


def tag_above(recipient, agent):
    """True when `agent` is the agent that gives the recipient its tasks (task_giver), or above it."""
    up, seen = task_giver(recipient), set()
    while up and up not in seen:
        if up == agent:
            return True
        seen.add(up)
        up = reports_to(up)
    return False


def tag_route(recipient, agent):
    """How the recipient of a message (a worker or a lead) gives a tagged agent its part, by the record of now and
    RULES.md "Who answers to whom": a peer gets a task directly, any other agent goes through the line. A recipient
    whose Shell box is off is no peer of anybody (peers), and its sessions have message_agent and neither
    ask_my_requester nor report_up (SHELL_OFF_CHAT, SHELL_OFF_TOOLS), so its words name that tool."""
    if agent not in agents():
        return "it is no longer in the team, so it gets no part."
    if not agent_active(agent):
        return "it is in setup and takes no work: tell the owner."
    if authority(recipient, agent, "task")[0]:
        return "it is on your team: give it its part as a subtask."
    if peers(recipient, agent)[0]:
        return "it is your peer: give it its part as a task, from your task's session."
    off = shell_off(recipient)
    if tag_above(recipient, agent):
        return "it is above you: ask it with message_agent." if off else \
            "it is above you: ask it with ask_my_requester or report_up."
    giver = task_giver(recipient)
    return (f"it is not on your line: ask {giver} for its part with message_agent. Say what it must do and when."
            if off else
            f"it is not on your line: ask {giver} for its part, with ask_my_requester when you are blocked, else "
            f"report_up. Say what it must do and when.")


def tag_listed(names):
    """'A (a); B (b)' for the line of tags."""
    return "; ".join(f"{tag_label(n)} ({n})" for n in names)


def tag_words(recipient, mentions, unsure=()):
    """The reader's line of a message with tags (owner feature agent_tags), for its recipient, at this moment: who the
    tags name, that a tag sends them nothing, and how each one gets its part. In the chat of a worker or a lead, and
    in the session of the task that it opened from the message (task_itself), each agent's route (tag_route); in the
    manager's chat, one job: the tasks that it gives them name the message as their ask. unsure: words of the hub's
    own reading that fit two agents or more (tags_found), each one sentence, or the whole line when the message has
    no tag. "" for neither. read_row only: owner_message_rows builds the line inside its transaction."""
    names, said = tag_named(mentions), []
    if names and role_of(recipient) == "manager":
        one = len(names) == 1
        setup = [f"{n} is in setup and takes no work: tell the owner." for n in names
                 if n in agents() and not agent_active(n)]
        said = [f"The owner tagged {tag_listed(names)} for this message." if one else
                f"The owner tagged {len(names)} agents for this message: {tag_listed(names)}.",
                "The tag says who gets a task of this one job." if one else
                "The tags say who gets a task of this one job.",
                "Give it its task with ask the M-number of this message, so that all of it shows on one job card."
                if one else "Give each of them its task with ask the M-number of this message, in the order that the "
                            "work needs, so that all of it shows on one job card.",
                "A tag sends it nothing." if one else "A tag sends them nothing.", *setup,
                "If it gets no task, tell the owner why." if one else "If one of them gets no task, tell the owner why."]
    elif len(names) == 1:
        n = names[0]
        said = [f"The owner tagged {tag_listed(names)} as a helper for this message.",
                f"A tag sends {n} nothing: the message and the work stay yours.",
                f"If the work needs {n}, give it its part at the correct time: {tag_route(recipient, n)}",
                f"If {n} gets no part, say why in your result."]
    elif names:
        said = [f"The owner tagged {len(names)} agents as helpers for this message: {tag_listed(names)}.",
                "A tag sends them nothing: the message and the work stay yours.",
                "If the work needs one of them, give it its part at the correct time.",
                *(f"{n}: {tag_route(recipient, n)}" for n in names),
                "If one of them gets no part, say why in your result."]
    for word, fits in unsure:
        listed = [f"{tag_label(n)} ({n})" for n in fits]
        said.append(f'The owner wrote "{word}", which fits {", ".join(listed[:-1])} and {listed[-1]}. The hub took '
                    f'{"neither" if len(fits) == 2 else "none of them"} as a tag: ask the owner which one, when it '
                    f'matters.')
    return "[" + " ".join(said) + "]" if said else ""


def task_mentions(t):
    """The tags of the owner's message that a task comes from, for the session of that task (task_itself): of its ask
    and each correction under it, when the task's agent is their recipient, as start_task opens it. A task that the
    manager or a lead gave a tagged agent gets none: its words are its requester's. A narrowed pair's task gets none
    too (tasks.scope_person): its session reads no words of another person or agent, and the line names colleagues.
    read_rows only, as task_itself."""
    if not t["ask"] or t["scope_person"] is not None:
        return []
    return [m for r in read_rows("WITH RECURSIVE chain(r) AS (SELECT ? UNION SELECT u.request_id FROM ui_requests u "
                                 "JOIN chain ON u.replaces_request_id=chain.r) SELECT u.mentions FROM ui_requests u "
                                 "JOIN chain ON u.request_id=chain.r WHERE u.recipient=? AND u.mentions IS NOT NULL "
                                 "ORDER BY u.created", (t["ask"], t["owner"]))
            for m in mentions_read(r["mentions"])]


def tags_message_named(request_id):
    """(the row of the owner's message `request_id`, the agents of the team that it and each correction under it
    tagged, in the order of the text), or (None, []) for no such message. A tagged agent that left the team is none:
    nothing can give it a part. read_rows only, and no scan of the tasks: the callers ask this first, so a message with
    no tags costs two reads by key. The chain of corrections goes to the same recipient after the message
    (phone_submit), so its read keeps to the index of the recipient's messages. The row's text is its first 200
    characters, for a line that names the message."""
    head = read_row("SELECT request_id, recipient, created, event_id, asked, substr(text, 1, 200) AS text FROM "
                    "ui_requests WHERE request_id=? AND kind='message'", (request_id,))
    if head is None:
        return None, []
    rows = read_rows("WITH RECURSIVE chain(r) AS (SELECT ? UNION SELECT u.request_id FROM ui_requests u JOIN chain ON "
                     "u.replaces_request_id=chain.r WHERE u.recipient=? AND u.created>=?) SELECT u.mentions FROM "
                     "ui_requests u JOIN chain ON u.request_id=chain.r WHERE u.mentions IS NOT NULL ORDER BY u.created",
                     (request_id, head["recipient"], head["created"]))
    return head, [n for n in tag_named([m for r in rows for m in mentions_read(r["mentions"])]) if n in agents()]


def tags_unserved(request_id):
    """The tagged agents of the owner's message `request_id` and of each correction under it (tags_message_named)
    that its work left out: those that, after the message's time, own no task whose ask is this message (in any
    state), and got no agent message from its recipient or from the agent of a task of this ask. In the order of the
    text. read_rows only."""
    head, names = tags_message_named(request_id)
    if not names:
        return []
    owners = {r["owner"] for r in read_rows("SELECT owner FROM tasks WHERE ask=?", (request_id,))}
    senders = sorted(owners | {head["recipient"]})
    told = {r["recipient"] for r in read_rows(
        f"SELECT DISTINCT recipient FROM agent_messages WHERE sender IN ({','.join('?' * len(senders))}) AND "
        f"created>=?", (*senders, head["created"]))}
    return [n for n in names if n not in owners and n not in told]


def tags_unserved_words(names):
    """(the labels, the names) of the tagged agents that the work left out, as one list each in words: "Marketing
    (atlas) and DevOps (iris)", "atlas and iris"."""
    labels = [f"{tag_label(n)} ({n})" for n in names]
    return (", ".join(labels[:-1]) + " and " + labels[-1] if len(labels) > 1 else labels[0],
            ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0])


def tags_check(task_id):
    """A task ended (end_waits, beside chat_result): when its ask is a message of the owner's to the manager whose tags
    named agents, no task of that ask is open any more, and a tagged agent got no task and no message in its work
    (tags_unserved), the manager gets one quiet line, once for each ask. A worker's or a lead's chat hears it in the
    result of the task that it opened (chat_result). Committing."""
    t = q1("SELECT ask FROM tasks WHERE id=?", (task_id,))
    head, named = tags_message_named(t["ask"]) if t and t["ask"] else (None, [])
    if not named or role_of(head["recipient"]) != "manager" or kv_get(TAGS_TOLD + head["request_id"]) or \
            q1(f"SELECT 1 FROM tasks WHERE ask=? AND {OPEN_TASK} LIMIT 1", (head["request_id"],)):
        return
    names = tags_unserved(head["request_id"])
    if not names:
        return
    labels, said = tags_unserved_words(names)
    emit(head["recipient"], "say", f'[hub] The owner tagged {labels} in M-{head["event_id"]} ("'
                                   f'{clip(head["asked"] or head["text"], 120)}"). All of its tasks ended, and {said} '
                                   f'got no task and no message in that work. Tell the owner why, or give '
                                   f'{said if len(names) == 1 else "each of them"} its task now.', extra=QUIET_SAY)
    kv_set(TAGS_TOLD + head["request_id"], now())


# ---------------------------------------------------------------- owner feature message_skills: a skill in a message
#
# The owner, 21 November 2026 ("Yes, as drawn" to the / list: "You pick one and write your words after it. In your
# message it shows as a badge with a bolt."), and 22 November 2026 ("Yes, as drawn" to the given skill: the Mac's box
# takes the folder of a skill, and its ZIP with the plus) (~/dev/founderizer-plans/slash-list-and-skills-build-design-
# 2026-11-22.md, piece A). `skills` of POST /ui/messages is one family of two entries: {"use": <name>}, a skill of the
# recipient that the owner picked for this message, and {"give": <attachment id>}, the ZIP of a skill that the owner
# gives it (skill_give). A use never stops a message: one that does not hold is left out, as a tag. A gift that does
# not hold refuses the message, with the gift's own words: the owner asked for a commit, and a message that went
# without it would tell him that it went. The agent reads one line of the hub's for each (skill_use_words,
# skill_gift_line), never the skill's own text. The hub reads a use in the words itself (skill_use_found) for a chat
# app and for each caller that sends no `skills`.
MESSAGE_SKILLS_SHAPE = "skills is a list of at most 4 {use} or {give}, for a chat message"     # 4: ATTACH_PER_MESSAGE
# words that are, or will be, the commands of a chat (CHAT-APPS.md 15.6, the design's pieces C and D): never a skill
SKILL_COMMAND_WORDS = ("stop", "new", "status", "usage", "skills", "help", "whoami", "start")
SKILL_USE_AT = re.compile(rf"/({SKILL_NAME})(?=\s|\Z)")    # "/" and a skill's name at the start of the words
SKILL_GIFT_CLIENT = "founderizer-swift/"    # the Mac app's label (OWNER_APP_LABELS holds the PC app's label too)
SKILL_GIFT_HAND = "A skill is given from the Founderizer app on the Mac."
SKILL_GIFT_ZIP = "A skill is given as the ZIP of its folder."
SKILL_GIFT_TWICE = "This message gives the skill {name} twice. Keep one."
SKILL_NAMES = {}            # {(hub checkout, revision, agent): the names of its skills} (skill_names)


def message_skills_given(value):
    """The `skills` of POST /ui/messages as the hub takes them, or None for a wrong shape (MESSAGE_SKILLS_SHAPE): a list
    of at most ATTACH_PER_MESSAGE objects, each with exactly one key, `use` (a string) or `give` (a whole number above
    0; a bool is none), with at most one use and no gift twice. The use comes first, then the gifts in their order.
    The caller checks the rest: no gift on a correction, and no gift that is also a file of `attachments`."""
    if not isinstance(value, list) or len(value) > ATTACH_PER_MESSAGE:
        return None
    uses, gives = [], []
    for entry in value:
        if not isinstance(entry, dict) or len(entry) != 1:
            return None
        (key, item), = entry.items()
        if key == "use" and isinstance(item, str):
            uses.append({"use": item})
        elif key == "give" and isinstance(item, int) and not isinstance(item, bool) and item > 0:
            gives.append({"give": item})
        else:
            return None
    if len(uses) > 1 or len({g["give"] for g in gives}) != len(gives):
        return None
    return uses + gives


def message_skills_read(stored):
    """The skills that a ui_requests row keeps (ui_requests.skills, JSON), as a list: [] for NULL and for a value that
    is no such list."""
    try:
        said = json.loads(stored) if stored else []
    except ValueError:
        return []
    if not isinstance(said, list):
        return []
    return [e for e in said if isinstance(e, dict) and (isinstance(e.get("use"), str) or isinstance(e.get("give"), int))]


def skill_gives(skills):
    """The attachment ids of the gifts among these entries (message_skills_given, or as stored), in their order."""
    return [e["give"] for e in skills if isinstance(e.get("give"), int) and not isinstance(e["give"], bool)]


def skill_names(agent):
    """The names of the skills of `agent` that a use can name, at the hub checkout's revision: the skills that its
    start lists (lifecycle.skill_rows), and none for an agent whose Shell box is off, which reads no file
    (skills_start_text). Kept for that revision, as skills_listed: only a commit changes them, and a commit reads the
    revision again (commit_kit_file). Reads git only, once for each revision, so chat_route may call it inside its
    transaction."""
    if shell_off(agent):
        return frozenset()
    rev = kit_revision()
    if not rev:
        return frozenset()
    key = (kit_dir(), rev, agent)
    names = SKILL_NAMES.get(key)        # one read: another reader's clear can come between a test of the key and it
    if names is None:
        if len(SKILL_NAMES) > 256:
            SKILL_NAMES.clear()
        names = SKILL_NAMES[key] = frozenset(r["name"] for r in kit_skill_rows(agent))
    return names


def skill_use_found(value, recipient):
    """The use of a skill that the words of a message hold, {"use": <name>}, or None: the words start with "/" and the
    name of a skill of the recipient now (skill_names), then whitespace or their end, and the name is no command word
    (SKILL_COMMAND_WORDS). Nothing else is read: a skill's name in the middle of the words is plain words. The app's
    pick holds only when this finds the same name (skill_use_kept); the hub reads it itself for a chat app and for each
    caller that sends no `skills`. A person's conversation reads none."""
    m = SKILL_USE_AT.match(value or "")
    if not m or m.group(1) in SKILL_COMMAND_WORDS or m.group(1) not in skill_names(recipient):
        return None
    return {"use": m.group(1)}


def skill_use_kept(value, skills, recipient, hand):
    """The use of a message as the hub keeps it: the app's pick (`skills`, message_skills_given) when the words hold it
    (skill_use_found finds the same name), None when it does not hold or when the app picked none ([] says that the app
    read the words), and the hub's own reading for no `skills` at all (None). A use that does not hold is left out, and
    the message goes: a pick that a rename, a retire or the owner's edit made stale must never say "Not sent". Only
    the owner's own hand asks for a use (owner_force: the Mac's screen, an enrolled device, a chat app): the line says
    "The owner asked you", and an AI session's, a program's or a connected app's words are no ask of the owner's, so
    such a message gets no use, from its own `skills` or from the hub's reading (the area's decision of 22 November
    2026)."""
    if not owner_force(hand):
        return None
    asked = next((e["use"] for e in skills if "use" in e), None) if skills is not None else None
    if skills is not None and asked is None:
        return None
    found = skill_use_found(value, recipient)
    return found if found and (asked is None or found["use"] == asked) else None


def skill_use_words(recipient, name):
    """The reader's line of a skill that the owner asked the recipient to use for a message, in its chat and in the
    task that start_task opens from that message (task_itself): the hub's words, never the skill's own text."""
    return (f"[The owner asked you to use your skill {name} for this message: read "
            f"{SKILLS}/{recipient}/{name}/SKILL.md and follow it. If it does not fit the work, say why in your reply.]")


def skill_lines(recipient, skills, task=False):
    """The reader's lines of a message's skills (as stored), in their order: skill_use_words for a use, and the hub's
    line of a gift (skill_gift_line, in brackets, as the hub's other lines under the owner's words), each built at this
    moment with the recipient's name of now. task: the lines of the start of the task that the chat opened from the
    message (task_itself). "" for none."""
    lines = []
    for e in skills:
        if "use" in e:
            lines.append(skill_use_words(recipient, e["use"]))
        elif isinstance(e.get("name"), str):
            beside = e.get("beside") if isinstance(e.get("beside"), int) else 0
            lines.append("[" + skill_gift_line({"agent": recipient, "name": e["name"], "files": range(beside)},
                                               task=task) + "]")
    return "\n".join(lines)


def task_skills(t):
    """The skills of the owner's message that a task comes from, for the session of that task (task_itself), as
    task_mentions reads the tags: of its ask and each correction under it, when the task's agent is their recipient,
    as start_task opens it. A task that the manager or a lead gave another agent gets none: the skill is the
    recipient's. A narrowed pair's task gets none either. read_rows only, as task_itself."""
    if not t["ask"] or t["scope_person"] is not None:
        return []
    return [e for r in read_rows("WITH RECURSIVE chain(r) AS (SELECT ? UNION SELECT u.request_id FROM ui_requests u "
                                 "JOIN chain ON u.replaces_request_id=chain.r) SELECT u.skills FROM ui_requests u "
                                 "JOIN chain ON u.request_id=chain.r WHERE u.recipient=? AND u.skills IS NOT NULL "
                                 "ORDER BY u.created", (t["ask"], t["owner"]))
            for e in message_skills_read(r["skills"])]


def chat_unavailable(recipient):
    """The refusal of a chat message to a worker or a lead whose runtime has no owner chat, or None (phone_submit).
    For an agent whose runtime has an owner chat but whose Shell box is off on a runtime whose owner chat is not locked
    (owner_chat), the cause is the Shell box, not the runtime: the phone gets the Mac's own words for it (FleetView's
    "Direct chat is unavailable for this agent. Send a task to Manager."), which name no runtime."""
    a = agents()[recipient]
    if a.get("role") in ("worker", "lead") and not owner_chat(a, recipient):
        if runtime_fact(a.get("runtime"), "owner_chat"):
            # a runtime with a chat that this agent cannot have now (its Shell box is off on a runtime whose chat is
            # not locked, or an ACP chat whose server's kernel cannot hold it): the app's own words, with no runtime's
            # name (the validator's read of Grok's round 4, SHOULD 4)
            return (409, {"error": CHAT_UNAVAILABLE_SHELL_OFF})
        label = runtime_label(a.get("runtime"))
        article = "an" if label[:1].lower() in "aeiou" else "a"     # "an OpenCode agent" (the chat and files read)
        return (409, {"error": f"direct chat with {article} {label} agent is not available yet"})
    return None


CHAT_UNAVAILABLE_SHELL_OFF = "Direct chat is unavailable for this agent. Send a task to Manager."


def message_gifts(request_id, client, hand, recipient, gives, db, files, about, device):
    """The gifts of one owner message, before its write and outside LOCK (skill_give takes the turn of the hub's writes
    itself, and its search for logins and its commits take seconds): ([the entries to store], None), or (None, (status,
    answer)) when one does not hold, and then the route writes nothing of the message. In order, each before any
    commit: a message that the hub holds already gives no gift again, and the route answers its replay under LOCK
    (([], None)); the hand is the owner's Mac app (request_hand "app" and its label, SKILL_GIFT_CLIENT), because a
    session's words are no rule of the owner's, and his yes named the Mac's box; then the route's own checks of the
    message that can refuse it under LOCK, so that no gift commits for a message that the route then refuses: the
    generation, the request id of a steer, the recipient's chat (chat_unavailable), the work that the message is about
    (message_about_held) and its other files; an agent whose Shell box is off takes none (skill_gift_taker); each gift
    is this client's upload of a ZIP that no message took yet (owner_upload_rows; device: the enrolled device that
    sends the message, None for the owner's computer), and with two gifts or more, each
    one's bytes, its name once, the folder of that name that is there and the room for all of them are checked before
    the first commit. Then skill_give, gift by gift. A
    refused gift answers with its own words, its code where it has one, and `refused_gift`: the attachment id of the
    gift, for the app's chip. A 409, 500, 502 or 503 of skill_give can follow a commit that landed, also of an earlier
    gift: the app sends the same request again, no row of it is there yet, and each gift then answers from its same
    bytes."""
    if read_row("SELECT 1 FROM ui_requests WHERE request_id=?", (request_id,)):    # no row of it is ever deleted
        return [], None
    if hand != "app" or not client.startswith(SKILL_GIFT_CLIENT):
        return None, (403, {"error": SKILL_GIFT_HAND})
    if db != kv_get("db_id"):
        return None, (409, refusal_words.answer("hub_changed_sending"))
    if read_row("SELECT 1 FROM steers WHERE request_id=?", (request_id,)):
        return None, (409, {"error": STEER_ID_WORDS})
    unavailable = chat_unavailable(recipient) or (message_about_held(about, recipient)[1] if about else None)
    if unavailable:
        return None, unavailable
    try:
        owner_upload_rows(files, client, device)
    except Refusal as e:
        return None, (e.status, refusal_body(e))
    # every gift's own checks before the first commit: its file, its type and its bytes (skill_gift_read and, for each
    # gift after the first, the search for logins, which skill_give makes for the first one before its commit), its
    # name once, the folder of that name that is there (skill_folder), and the room for all of them. A first gift that
    # committed and a second that its bytes then refused wrote no message, so the agent never read the first one's line
    # (the readers of 22 November 2026)
    taker = skill_gift_taker(recipient)         # an agent whose Shell box is off: no byte of a ZIP is read
    if taker:
        return None, (taker.status, dict(refusal_body(taker), refused_gift=gives[0]))
    rev = kit_revision(fresh=True) if len(gives) > 1 else None
    zips, names = [], []
    for at, give in enumerate(gives):
        try:
            row = owner_upload_rows([give], client, device)[0]
            if row["mime"] != "application/zip":
                raise Refusal(422, SKILL_GIFT_ZIP)
            data = attachment_bytes(row)
            if data is None:
                raise Refusal(404, "an attachment does not exist")
            if len(gives) > 1:
                name, _, gift_files = skill_gift_read(data)
                if name in names:
                    raise Refusal(422, SKILL_GIFT_TWICE.format(name=name))
                if at:
                    skill_gift_logins(gift_files)
                if rev:                 # where git cannot say now, each gift's own check decides (skill_give)
                    skill_folder(rev, recipient, name)
                names.append(name)
        except Refusal as e:
            return None, (e.status, dict(refusal_body(e), refused_gift=give))
        zips.append(data)
    full = skill_gifts_room(recipient, names, rev) if len(gives) > 1 else None
    if full:
        return None, (full.status, dict(refusal_body(full), refused_gift=gives[-1]))
    # Then the commits, gift by gift: a 409, 500, 502 or 503 of a later one can follow an earlier commit, and the same
    # request again answers each gift that landed from its same bytes
    entries = []
    for give, data in zip(gives, zips):
        try:
            gift = skill_give(recipient, data)
        except Refusal as e:
            return None, (e.status, dict(refusal_body(e), refused_gift=give))
        entries.append({"give": give, "name": gift["name"], "commit": gift["commit"], "beside": len(gift["files"])})
    # the manager's line carries each SKILL.md (skill_gift_text), read before LOCK, all at the commit of the last gift,
    # which is the one that the line reads: a read after each gift kept the first one's file at an older commit
    if role_of(recipient) == "manager" and entries:
        kit_reads_ahead([f"{SKILLS}/{recipient}/{e['name']}/SKILL.md" for e in entries])
    return entries, None


def skill_gifts_room(agent, names, rev):
    """The Refusal(409) of the gifts of one message whose new names do not fit beside the agent's skills (SKILLS_MAX,
    given and its own together, as skill_gift_room counts them) at revision rev, or None: a first gift that took the
    last room would else commit, and the second's refusal write no message. None where git cannot say: then each
    gift's own check of its room decides (skill_give). Outside LOCK."""
    code, out, _ = git_kit("ls-tree", "-r", "-z", "--name-only", rev, "--", f"{SKILLS}/{agent}/") if rev else (1, "", "")
    if code != 0:
        return None
    shape = re.compile(rf"{re.escape(SKILLS)}/{re.escape(agent)}/({SKILL_NAME})/SKILL\.md")
    have = {m.group(1) for m in map(shape.fullmatch, out.split("\0")) if m}
    new = set(names) - have
    if len(have) + len(new) <= SKILLS_MAX:
        return None
    return Refusal(409, f"{shown_role(agent)} has {len(have)} skill{'' if len(have) == 1 else 's'}, and this message "
                        f"gives {len(new)} new one{'' if len(new) == 1 else 's'}: an agent has at most {SKILLS_MAX}. "
                        f"Ask it to retire skills that no job needs, then give them again.")


def request_hand_words(hand, session):
    """The end of the hub's log line of an owner request: who sent it (request_hand) and the session that it named."""
    return f", sent by {hand}" + (f" session {session}" if session else "")


# who answered a question for the owner, as the owner reads it on the question's other card (answer_rows)
QUESTION_CLOSED_VIA = {OWNER_TOOL_VIA: "your AI session", OWNER_PROGRAM_VIA: "a program",
                       "connected": "a connected app"}
# who answered a question for the owner, as its asker reads it (answer_rows), by request_via
QUESTION_VIA = {OWNER_TOOL_VIA: "the owner's AI session (for the owner; not the owner's own words)",
                OWNER_PROGRAM_VIA: "a program that acts for the owner (not the owner's own words)",
                "connected": "the owner through a connected app (not the owner's own words)"}


def need_question_rows(need, value, t0, files=(), more="", via=None):
    """Inside the owner's answer (owner_message_rows, the legacy /needs route), with DB.execute and read_rows only:
    his answer to a Needs-you item that the manager raised for a question (raise_needs_you question_id) answers that
    question too, as his own, straight back to the agent that asked (the owner, 28 October 2026: "Agent -> Lead ->
    Manager -> Me"). Returns the asker, or None for an item of no question and for a question answered first.
    files: the rows of the files of his answer, which go with his words (the owner, 20 November 2026, to "a worker
    that asks for a file does not get it": "Yes, fix both"). Until then the asker read his words alone, and the
    files stayed with the manager, whom read_attachment let open them, and the asker not.
    more: which picture the owner's choice has (need_picture_note), which the asker reads after the answer.
    Not for a question whose task ended, whose card stays open only when it has a default (end_waits, owner API
    1.341): no session of the asker reads an answer any more, so the question keeps the owner's answer as its record,
    and the agent that raised the card reads it with the question and the default (need_kept_words).
    Returns [(asker, question id)] of each question that the answer went to: one card for several askers (P7 4.3,
    question_ids) gives the one answer to each question on it, and none for an item of no question."""
    in_transaction("need_question_rows")
    given = []
    more = (more or "") + need_proposal_answer_note(need)      # a draft email's card: what the hub did with it
    for qid in need_question_ids(need):
        qu = read_row("SELECT * FROM questions WHERE id=?", (qid,))
        t = read_row("SELECT * FROM tasks WHERE id=?", (qu["task"],)) if qu else None
        if not qu or not t or qu["answer"] is not None:
            continue
        if t["state"] in TERMINAL:
            DB.execute("UPDATE questions SET answer=?, answered=?, answered_by='owner' WHERE id=? AND answer IS NULL",
                       (value, t0, qid))
        elif answer_rows(qu, t, value, "owner", t0, files, more, via):
            given.append((qu["asker"], qid))
    return given


def need_given_words(need, given, files=False):
    """The words after the owner's answer of card `need` for its raiser (owner_message_rows, the legacy board): to whom
    the hub gave it (need_question_rows' list), and the words of each question with a default that no session of its
    asker reads (need_kept_words). read_row only."""
    if len(given) == 1:
        said = (f" The hub gave it to {given[0][0]}" + (", with its files," if files else "") +
                f" as the answer to Q-{given[0][1]}: do not pass it on again.")
    elif given:                 # P7 4.3: one answer for each asker of the card
        said = (" The hub gave it" + (", with its files," if files else "") + " to " +
                " and to ".join(f"{asker} as the answer to Q-{qid}" for asker, qid in given) +
                ": do not pass it on again.")
    else:
        said = ""
    return said + need_kept_words(need, {qid for _, qid in given})


def question_session_ended(qid):
    """Whether the task that asked question Q-<qid> ended, so that no session of it reads an answer. Only the card of a
    question with a default stays open then (end_waits, owner API 1.341; a restart keeps its question open for the new
    session, restart_continue), and only the owner's answer or withdraw_need closes it. False for a question that the
    record does not hold. read_row only."""
    return bool(read_row(f"SELECT 1 FROM questions q JOIN tasks t ON t.id=q.task WHERE q.id=? AND NOT t.{OPEN_TASK}",
                         (qid,)))


def default_hold(default, whose):
    """The words to an asker whose question with a default is on the owner's card (owner API 1.341): its default holds,
    which fits a session that waits on another question too (the validation of 25 November 2026, round 3, R3-S3), and
    rule 4 holds a default that leaves the building until the owner's answer comes."""
    return (f"Until then {whose} default holds: \"{default}\". Never a default for access, money or anything that "
            f"leaves the building: if it sends, posts, pays or acts outside the fleet, do none of it until the owner's "
            f"answer comes.")


def need_kept_words(need, given=()):
    """The words for the agent that raised a card of a question with a default, with the owner's answer that reached no
    session of the asker (owner API 1.341; the validation of 25 November 2026, M1): the task that asked ended, before
    the raise or after it, and the card stayed open for the owner's decision (end_waits; a restart keeps the question
    open, restart_continue). So the raiser gives the follow-up work: the question, the default that the asker went on
    with, and the answer above; to the asker while it is on the team, else to the agent that does that work now
    (R2-S3: an agent with no open task can be removed). "" for each other card. given: the ids of the questions that
    the answer reached (need_question_rows), which get none. read_row only."""
    said = ""
    for qid in need_question_ids(need):     # P7 4.3: each question of a card of several askers
        qu = read_row("SELECT * FROM questions WHERE id=?", (qid,)) if qid not in given else None
        if not qu or qu["assumed"] is None:
            continue
        who = qu["asker"]
        follow = (f"give {who} the follow-up work with it" if who in agents() else
                  f"give the follow-up work to the agent that does that work now: {who} is no longer on the team")
        said += (f" It was for Q-{qid} of {who}, and {tref(qu['task'])} ended before this answer, so no session of "
                 f"{who} reads it. {who} went on with its default: \"{qu['assumed']}\". The question: "
                 f"\"{clip(qu['text'], 300)}\". When this answer changes what {who} did, {follow}.")
    return said


def need_door_task_rows(need, chosen, value, t0):
    """Inside the owner's answer (owner_message_rows, and the legacy board's), with DB.execute and read_row only: his
    answer to the door's card of a refused call, told to the open task that the card is for (needs.door_task_id),
    when the card carries no question of that task, which need_question_rows answers. Until 20 November 2026 only the
    manager, which raised the card, heard it, and the task asked every two hours while it waited (T-1566, a review
    of the area Door and security). Its signed first answer (Run it once): the door lets that call through one time,
    so the task sends it again. Another answer: the call has no yes, unless another card of the same call has his
    signed yes, and then the manager reads why. His words: a question back or another way, which the agent that
    raised the card answers.
    Full access is the door's own news, when the door has it (door_mode_news). Returns the words for the manager's
    line of the answer: what the hub told whom, and the question of that task that still waits; "" for none."""
    keys = need.keys()
    call = need["door_call"] if "door_call" in keys else None
    tid = need["door_task_id"] if "door_task_id" in keys else None
    t = read_row(f"SELECT id, owner FROM tasks WHERE id=? AND {OPEN_TASK}", (tid,)) if call and tid else None
    if not t:
        return ""
    qid = need["question"] if "question" in keys else None
    asked = read_row("SELECT task FROM questions WHERE id=?", (qid,)) if qid else None
    if asked and asked["task"] == t["id"]:
        return ""                   # its own question has his answer (need_question_rows)
    host, raiser = (need["door_host"] if "door_host" in keys else None), need["by"]
    ref, title = tref(t["id"]), need_title(need)
    waits = read_row("SELECT id, requester FROM questions WHERE task=? AND answer IS NULL AND assumed IS NULL "
                     "ORDER BY id DESC", (t["id"],))
    still = ("" if not waits else
             f" Its question Q-{waits['id']} still waits: answer it too, because this answer closes no question of "
             f"{ref}." if waits["requester"] == raiser else
             f" Its question Q-{waits['id']} still waits with {waits['requester']}: tell {waits['requester']}.")
    if chosen == 1 and host:
        return f" The door tells {ref} when it has Full access on {host}: do not pass it on." + still
    if chosen == 0:
        said = (f"[hub] The owner pressed \"{value}\" on N-{need['id']} ({title}): the door lets that call through one "
                f"time. Send the same {'script' if host else 'call'} again, character for character, and go on with the "
                f"task; a call that already ran needs nothing more. If the door refuses it again, send it once more "
                f"after one minute, and if it still refuses it, send it no more and give your requester the door's own "
                f"words.")
    elif chosen is None:
        said = (f"[hub] The owner answered N-{need['id']} ({title}) in words, which give the door no yes: \"{value}\". "
                f"{raiser}, which raised the card, tells you what comes next: do not end the task for this, and do not "
                f"send that call again until it does.")
    else:
        other = read_row("SELECT id FROM needs WHERE door_call=? AND id<>? AND approval IS NOT NULL AND answered>? "
                         "ORDER BY answered DESC", (call, need["id"], t0 - DOOR_APPROVAL_DAYS * 86400))
        if other:       # another card of the same call has his yes: this answer takes nothing from it
            return f" The hub told {ref} nothing: the owner's signed answer to that call on N-{other['id']} stands." + still
        said = (f"[hub] The owner answered N-{need['id']} ({title}): \"{value}\". This answer gives that call no yes: do "
                f"not send it again, and do not do its work another way. Ask your requester what to do instead, unless "
                f"your question about it is still open.")
    filed, about = filed_about(t["owner"], "say", t["id"])
    DB.execute(*event_row(t["owner"], "say", filed, said, t0, "{}", about))
    return (f" The hub gave {ref}, the task that the card is for, these words and told it to wait for you: tell it "
            f"what comes next." if chosen is None else
            f" The hub gave {ref}, the task that the card is for, this answer and what the door does now: do not "
            f"pass it on again.") + still


def question_answer_request(qu):
    """The request id of the owner's answer (ui_requests) that answered question row `qu` through the Needs-you item
    that the manager raised for it (need_question_rows), or None: the question has no answer of the owner's, or its
    answer came another way (the legacy /needs board, which carries no file). The item and the question take the one
    time of that answer (owner_message_rows), and that time is the tie: an answer to an item that came after another
    level had answered the question gave the asker nothing. The one rule of what files the asker's task opens
    (owner_file_refused) and names (describe_task). read_row only."""
    if not qu or qu["answered_by"] != "owner" or qu["answered"] is None:
        return None
    row = read_row(f"SELECT u.request_id FROM needs n JOIN ui_requests u ON u.need_id=n.id WHERE (n.question=? OR "
                   f"EXISTS (SELECT 1 FROM json_each({need_qs('n')}) j WHERE j.value=?)) AND n.answered=? ORDER BY "
                   f"u.created, u.request_id LIMIT 1", (qu["id"], qu["id"], qu["answered"]))
    return row["request_id"] if row else None


def owner_since(o):
    """Since when the sender of the chat app message with this origin is the owner's, by the handles as they are now:
    the earliest `linked` of the owner handles of its app whose ID or alias is the ID that the message came under or
    its second one (`sender_alt`, which an origin keeps since 10 November 2026). It is the check of the message's
    arrival (chat_route, owner_handle), asked again. None when no handle has either ID: the owner removed that
    handle, or the record has one ID, from before that day, and the hub had taken the message by the other. An origin
    without its app or its sender is nobody's."""
    ids = [i for i in (o.get("sender"), o.get("sender_alt")) if i]
    if not o.get("app") or not ids:
        return None
    marks = ",".join("?" * len(ids))
    with LOCK:
        return DB.execute(f"SELECT MIN(linked) t FROM owner_handles WHERE app=? AND (id IN ({marks}) OR alias IN "
                          f"({marks}))", (o["app"], *ids, *ids)).fetchone()["t"]


def origin_owned(o):
    """True while the chat app message with this origin still comes from the owner (owner_since). The owner removes a
    handle on the People page when the number is no longer theirs or Founderizer must not write there: from then on
    nothing that answers a message of that handle goes to its chat. Before, a report still went there, as the answer
    to the old message."""
    return owner_since(o) is not None


def chat_takes(o):
    """True when the chat of the chat app message with this origin can take a report now: its account is in the fleet,
    and its sender is still an owner handle (origin_owned)."""
    return o.get("account") in chat_apps() and origin_owned(o)


def chat_source(agent, reply, about):
    """15.8: the owner message from a chat app that a tell_owner report answers, or None: by in_reply_to; for the
    manager without in_reply_to, by the first M-<event id> in about that the manager has read and whose chat can
    take the report (chat_takes). The result has the origin, the request and the account's label."""
    def source(row):
        origin = json.loads(row["origin"]) if row else None
        return {"origin": origin, "request_id": row["request_id"],
                "label": chat_apps()[origin["account"]]["label"]} if origin and chat_takes(origin) else None
    if reply:
        return source(q1("SELECT * FROM ui_requests WHERE request_id=? AND origin IS NOT NULL", (reply,)))
    if agents()[agent].get("role") == "manager":
        for m in ABOUT_EVENT.finditer(about):       # one that the agent has read: no report answers an unread message
            found = source(q1("SELECT u.* FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.event_id=? AND "
                              "u.recipient=? AND u.kind='message' AND u.origin IS NOT NULL AND e.read_at IS NOT NULL",
                              (int(m.group(1)), agent)))
            if found:                               # the first one whose chat can take the report
                return found
    return None


def chat_answer(agent, source, report_id, text, t0, files=None):
    """Inside a transaction: the report goes to the chat of the owner message as a message item, with the files that
    it carries (CHAT-APPS.md 20: the attachment ids as JSON, or None)."""
    o = source["origin"]
    return chat_queue("message", o["account"], t0, chat=o["chat"], text=text, reply_to=o["id"], report=report_id,
                      request_id=source["request_id"], files=files)


def chat_read_signals(event_ids, t0):
    """15.8: read_messages first set read_at on these events. For each owner message from a chat app whose chat can
    take it (chat_takes): one typing item, and on WhatsApp also one read item. Each item names the message's request,
    so that the bridge is not given it after the owner removed that handle (chat_give)."""
    for eid in event_ids:
        row = q1("SELECT request_id, origin FROM ui_requests WHERE event_id=? AND origin IS NOT NULL", (eid,))
        o = json.loads(row["origin"]) if row else None
        if not o or not chat_takes(o):
            continue
        with transaction():
            chat_queue("typing", o["account"], t0, chat=o["chat"], seconds=CHAT_TYPING, request_id=row["request_id"])
            if o["app"] == "whatsapp":
                chat_queue("read", o["account"], t0, chat=o["chat"], sender=o["sender"], ids=json.dumps([o["id"]]),
                           request_id=row["request_id"])


def owner_handle(app, *ids):
    """True when one of ids is an owner handle of that app, as its ID or as its alias. DB.execute only."""
    ids = [i for i in ids if i]
    if not ids:
        return False
    marks = ",".join("?" * len(ids))
    return DB.execute(f"SELECT 1 FROM owner_handles WHERE app=? AND (id IN ({marks}) OR alias IN ({marks}))",
                      (app, *ids, *ids)).fetchone() is not None


def chat_command(m, person=None):
    """The fixed reply to a command (15.6 and 17.5: /whoami and /help), or None for a normal message. Only the first
    word counts, without regard to case. The hub answers it, so no agent ever says who somebody is."""
    words = m["text"].split()
    word = words[0].lower() if m["kind"] == "text" and words else None
    if word == "/whoami":
        if person is not None:
            return f"You are {person['name']}. The owner added you to Founderizer as a {person['role']}."
        return "You are the owner."
    if word == "/help" or (word == "/start" and telegram_account(m["account"])):    # Telegram's Start button (19.3)
        # W1 piece 2 (W1-E3): a person's list has /stop too, where such work can be (own_work_on)
        return "Commands:\n/whoami: who you are in Founderizer\n/help: this list" + \
            (f"\n{OWN_WORK_HELP}" if person is not None and own_work_on() else "")
    return None


# The reply to a code that arrives through a bot whose token the owner's own hand did not save (UI-API.md 1.395)
BOT_UNCONFIRMED_REPLY = ("This bot takes no code yet, and that code is ended: make a new one. The owner confirms the bot "
                         "first: reset its token, update Founderizer, then its card, Change token, paste the new token, "
                         "Save.")


def chat_link_attempt(account, acc, m, code, t0):
    """Inside a transaction: a link message (15.7). The right code binds the sender (and sender_alt as its alias) to
    the owner. After 5 wrong codes from one sender in one hour, the hub ignores that sender's codes."""
    in_transaction("chat_link_attempt")
    app, sender = acc["app"], m["sender"]
    unconfirmed = not chat_account_confirmed(account, acc)
    if unconfirmed:
        # UI-API.md 1.395: a code that arrives through a bot whose token the owner did not save binds nobody, and it
        # ends here: the bot's holder reads it (Discord's history of the bot's messages, Telegram's webhook), and would
        # send it through another bot of the app
        DB.execute("DELETE FROM link_codes WHERE sha256=? AND used IS NULL",
                   (hashlib.sha256(code.upper().replace("-", "").encode()).hexdigest(),))
    DB.execute("DELETE FROM link_failures WHERE ts<=?", (t0 - 3600,))
    if DB.execute("SELECT COUNT(*) n FROM link_failures WHERE app=? AND sender=?", (app, sender)).fetchone()["n"] \
            >= LINK_TRIES:
        return "ignored"
    if unconfirmed:         # a try that counts, so that a sender cannot make the bot answer without end
        DB.execute("INSERT INTO link_failures(app,sender,ts) VALUES(?,?,?)", (app, sender, t0))
        person = None if owner_handle(app, sender, m["sender_alt"]) else person_at(app, sender, m["sender_alt"])
        chat_reply(account, m["chat"], BOT_UNCONFIRMED_REPLY, t0, person["id"] if person else None)
        return "stored"
    digest = hashlib.sha256(code.upper().replace("-", "").encode()).hexdigest()
    row = DB.execute("SELECT id FROM link_codes WHERE purpose='owner' AND app=? AND sha256=? AND used IS NULL AND expires>?",
                     (app, digest, t0)).fetchone()
    if not row:
        DB.execute("INSERT INTO link_failures(app,sender,ts) VALUES(?,?,?)", (app, sender, t0))
        person = None if owner_handle(app, sender, m["sender_alt"]) else person_at(app, sender, m["sender_alt"])
        chat_reply(account, m["chat"], "That code is not valid.", t0, person["id"] if person else None)
        return "stored"
    DB.execute("UPDATE link_codes SET used=? WHERE id=?", (t0, row["id"]))
    DB.execute("INSERT INTO owner_handles(app,id,alias,name,linked) VALUES(?,?,?,?,?) ON CONFLICT(app,id) DO UPDATE SET "
               "alias=excluded.alias, name=excluded.name, linked=excluded.linked",
               (app, sender, m["sender_alt"], m["sender_name"], t0))
    DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, "owner", f"linked a {CHAT_APP_NAMES[app]} handle "
                                                                            f"through {account}"))
    chat_reply(account, m["chat"], "Linked. You are the owner in Founderizer.", t0)
    return "stored"


def chat_unopened(kind):
    """What came with a message of this kind that the fleet does not pass on to an agent yet (CHAT-APPS.md 8.1), as
    the hub's lines name it, or None for words alone."""
    return CHAT_UNOPENED.get(kind)


def chat_unopened_line(kind, app, missed=(), got=0):
    """The hub's line under the owner's words from a chat app when the message carried more than words that did not
    come up: what came, why it is missing when the bridge said so (missed, CHAT_MISSED), and the route that takes it.
    Empty for words alone, and for a message whose files all came (got: how many its route took, which
    attachment_words names). Until 20 November 2026 such a message got the fixed reply "I can read text only for now.",
    and its words never reached the agent."""
    what = chat_unopened(kind)
    if what is None or (got and not missed):
        return ""
    ask = ("If you need it, ask the owner for it in words, or as a file in the Founderizer app, where read_attachment "
           "opens it.")
    if missed:
        lost = f"{len(missed)} more file{'s' if len(missed) > 1 else ''} of this message" if got else what
        return (f"\n[The owner sent {lost} on {CHAT_APP_NAMES[app]}, which did not reach the fleet: "
                f"{chat_missed_words(missed)}. {ask}]")
    return (f"\n[The owner sent {what} with this message on {CHAT_APP_NAMES[app]}, which the fleet does not pass on to "
            f"you yet. {ask}]")


# CHAT-APPS.md 8.1: why a file of a chat app's message did not come up, by the codes of POST /bridge/inbound's missed,
# in the hub's own words. The bridge gives a code and never words, so no text of a person's reaches a hub line here.
CHAT_MISSED = {"type": "its type is not one that can be passed on", "size": "it is larger than 25 MiB",
               "download": "it could not be fetched from the chat app", "refused": "it was not accepted",
               "many": "a message brings at most 10 files"}        # CHAT_FILES_IN
# The files of one chat app message that the hub takes: Discord's own most for one message (Telegram and WhatsApp
# carry one), so that no file that the app lets a person send in one message is lost (the owner, 20 November 2026:
# "does it accept multiple files, images etc? it should"). The owner's own messages from his apps keep
# ATTACH_PER_MESSAGE.
CHAT_FILES_IN = 10
MIME_TOKEN = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}")


def chat_missed_words(missed):
    """The reasons of these codes, each once, in the order of their first file."""
    return "; ".join(CHAT_MISSED[c] for c in dict.fromkeys(missed))


def bridge_file_key(account, msg_id, n):
    """The request_id of file n of a chat app's message (POST /bridge/files): the same upload again is the same row,
    and the route that stores the message takes its files by this key (bridge_file_rows), never by an id from the
    bridge: until 29 November 2026 an attachments id came back after a delete (ID_FLOOR_TABLES)."""
    return f"bridge:{account}:{hashlib.sha256(str(msg_id).encode()).hexdigest()[:32]}:{n}"


def chat_file_welcome(account, acc, sender, sender_alt, t0):
    """None when the hub would store a message of this sender on this account now, else why not: the checks of
    chat_route and person_route before they store a message, so that POST /bridge/files stores no byte of a stranger,
    of a blocked person, of a person of another agent, of an account that is off, or past a day's count or a person's
    daily limit. DB.execute and read-only calls only: the upload asks it under the lock before it stores a byte, and
    again in the transaction that writes its row. No new limit: a message that this refuses is refused there too. A
    group's message is not known here: the bridge sends up no file of one."""
    paused = DB.execute("SELECT v FROM kv WHERE k='chat_apps_paused'").fetchone()
    if (paused and paused["v"] == "1") or not chat_enabled(acc):
        return "the chat apps are paused, or this account is off"
    agent = acc["agents"][0]
    if owner_handle(acc["app"], sender, sender_alt):
        a = agents().get(agent) or {}
        if not a or not agent_active(agent) or not owner_chat(a, agent):
            return f"{agent} cannot chat now"
    else:
        person = person_at(acc["app"], sender, sender_alt)
        if person is None or person["blocked"] is not None or not person_may(person["id"], agent):
            return "the sender may not write to this account's agent"
        if conversation_refusal(agent, person) is not None:
            return f"{agent} cannot hold a conversation now"
        if person_licence_paused(person):
            return "the sender's access is paused: this company has no licence for them"
        daily = person_daily(person, agent)
        if daily is not None and person_today(person["id"], t0) >= daily:
            return "the sender sent the day's messages"
        if people_day_full("*", CHAT_INBOUND_DAY, t0):      # the owner's own are in no day's count (B9 0d)
            return "the day's inbound messages are all in"
    return None


OUTPUTS_PACKS = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"%PDF-", b"PK\x03\x04")    # the first bytes of what packs text
# One delivered file's check of what it packs at a time (packed_refusal): its memory is the hub's. A lock of its own,
# not CHAT_FILE_CHECKS, whose owner's upload gives up after OWNER_FILE_WAIT and a skill's gift after SKILL_GIFT_WAIT.
OUTPUTS_PACKED_CHECKS = threading.Lock()


def packed_refusal(data, delivery):
    """True when a delivered file that packs text is left out of its delivery (R14; the area Hub core's open item 0):
    a ZIP (a Word, Excel or PowerPoint file among them), a PDF, a PNG or a JPEG by its first bytes, or bytes with a ZIP
    after them (zip_tail). The search of a delivery reads the texts of a file's bytes (bytes_texts), and the text that
    such a file packs is not in them: an Office file's parts, a PDF's compressed streams and drawn words, a PNG's packed
    text chunks, each file of a ZIP. Their readers unpack it here (packed_pieces), and its search is the one of a chat
    app's file (inbound_texts_searched): each form of each text, and each stretch that a reader's cut splits whole
    (stretches_joined), at most what one such file costs. A registered login in any of it leaves the file out, as one in
    its bytes does, and so does a part that cannot be read whole, since its text is not searched: a file of a ZIP that is
    encrypted or packed with anything but stored or deflate (bzip2 and LZMA unpack whole at their first read, whatever
    their size), a ZIP in a ZIP of two files or more, an encrypted PDF, a reader's fault, and what passes the bounds. The
    result names both as a registered secret, as it names a text that a child did not search in its time
    (searched_by_child): no new words on the owner's screen.

    Each file has the bounds of one chat app's file, its own FileBudget and InboundSearch, so an honest file never stays
    out for what the files before it unpacked; delivery: {"unpack", "reads", "hashes"} of all the delivery's files
    together (OUTPUTS_UNPACK, OUTPUTS_READS, OUTPUTS_HASHES), so that a delivery of 24 MiB of ZIP bombs unpacks and
    searches at most twice what one chat app's file does. One delivered file's check at a time
    (OUTPUTS_PACKED_CHECKS): its memory is the hub's.

    data: the file's bytes, or since R15 a function that reads them from the hub's store (blob_bytes), called inside
    that lock, so that the hub holds one file of the deliveries whole at a time; a BlobFault of it comes through. The
    delivery's search reads a stored file a piece at a time (LoginSearch), and calls this only for one whose first and
    last bytes say that it may pack text (PackedEnds)."""
    with OUTPUTS_PACKED_CHECKS:
        data = data() if callable(data) else data
        if not (data.startswith(OUTPUTS_PACKS) or zip_tail(data)):
            return False
        budget = FileBudget(shared=delivery["unpack"], strict=True)
        try:
            inbound_texts_searched(packed_pieces(data, budget), shared=delivery)
        except Refusal:         # a login (login_as_file), or a part that the search cannot read (TooCostly)
            return True
        except Exception as e:  # noqa: BLE001 -- bytes that their reader cannot read: their text is not searched
            print(f"hub: a delivered file did not parse as its first bytes say ({type(e).__name__})", flush=True)
            return True
    return False


class PackedEnds:
    """The first and the last bytes of a delivered file that its search reads a piece at a time (LoginSearch.file),
    kept while its pieces pass (watch): whether packed_refusal must read the file whole (packs) needs no whole file. A
    file of the store is read whole only when it may pack text, and so the hub holds no other file of a delivery whole
    (R15)."""

    def __init__(self):
        self.head = self.tail = b""

    def watch(self, pieces):
        pieces, first, last = iter(pieces), max(len(one) for one in OUTPUTS_PACKS), ZIP_SEARCH + 22    # (zip_tail's)
        try:
            for piece in pieces:
                if len(self.head) < first:
                    self.head += bytes(piece[:first - len(self.head)])
                self.tail = bytes(piece[-last:]) if len(piece) >= last else (self.tail + bytes(piece))[-last:]
                yield piece
        finally:
            close = getattr(pieces, "close", None)
            if close:
                close()

    def packs(self):
        """True when the file may pack text: the first bytes of OUTPUTS_PACKS, or the signature of a ZIP's end record
        where zip_tail looks for one."""
        return self.head.startswith(OUTPUTS_PACKS) or b"PK\x05\x06" in self.tail


def packed_pieces(data, budget):
    """(text, zero) of the text that a delivered file packs (packed_refusal), never its own bytes, which the delivery
    searched already: a ZIP's files (zip_pieces, with no read of the ZIP's own bytes); a PNG's text chunks, a JPEG's
    segments and a PDF's streams, syntax and drawn words as an agent's file of their kind gives them (chat_file_texts),
    with no refusal of a PDF for what it runs; and the files of a ZIP after other bytes. Each part that cannot be read
    is costly (taken False, budget strict), never searched in part."""
    if data.startswith(ZIP_HEAD):
        yield from zip_pieces(data, False, budget, own=False)
        return
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        texts = png_texts(data, budget=budget)
    elif data.startswith(b"\xff\xd8\xff"):
        texts = jpeg_texts(data)
    elif data.startswith(b"%PDF-"):
        texts = pdf_texts(data, budget=budget, risks=False)
    else:
        texts = ()
    for text in texts:
        yield text, False
    if zip_tail(data):
        yield from zip_pieces(data, False, budget, own=False)


def chat_file_in_check(data, mime):
    """The checks of a file that a person or the owner sent through a chat app (POST /bridge/files): a type that the
    owner's own uploads take keeps their checks (attachment_check: its first bytes; a text type, UTF-8 with no NUL); any
    other type is data, which the hub keeps as it came and never opens or runs, under the same size; and every file,
    whatever its type, holds no registered login in any text that its bytes give, the rule of a message's words
    (inbound_bytes_checked): the texts of its reader, chosen by its first bytes whatever type its sender names (a PNG, a
    JPEG, a PDF: inbound_reader, which also reads the text that they pack; a ZIP, a Word, Excel or PowerPoint file among
    them, each of whose files is read as a file of its own bytes: zip_pieces), and the texts of its bytes as bytes_texts
    gives them, of all of them or of those that the reader did not read. Any type comes (the owner, 20 November 2026:
    "does it accept multiple files, images etc? it should"). The search for a login costs at most CHAT_FILE_HASHES and
    CHAT_FILE_READS (inbound_texts_searched), and the readers of one file unpack at most what its FileBudget holds: a
    person's file never holds the hub. A file whose search would cost more is refused, never searched in part, so some
    files that hold no login are refused: Adobe's own icons.pdf with 167 saved logins (its runs alone cost 34 million
    hashes, 21 November 2026), and a spreadsheet that packs more than CHAT_FILE_UNPACK of XML (413).

    A file of a ZIP that the hub cannot read, a ZIP in a ZIP of two files or more (a ZIP of one file counts as level
    zero) and a ZIP past its bounds are refused here (zip_pieces): only the owner's own upload from his apps, POST
    /ui/attachments, is taken then.

    Not found, besides what bytes_texts does not find: a login in another packed or coded form (a GIF's or a WebP's
    packed data, a tarball, base64); a login in a picture's pixels or a font's program; the words of an encrypted PDF,
    which only its password reads; and a login written as the hex digits of a PDF's hex string, in a place where the
    PDF's syntax can hide it from the search: a string that a page shows (an operand of Tj, TJ, ' or "), which the hub
    reads as the letters that it draws, not as hex digits (pdf_glyph_codes_out), or a crafted page whose syntax the hub
    reads otherwise than a PDF's reader does. A printed key is in a page's drawn text, which the hub reads
    (pdf_drawn_texts). A stretch with no space of more than CHAT_FILE_STRETCH characters of ASCII, or a quarter of that
    of any other text or of one with a JSON escape \\u, is refused, whatever the logins. The file name is searched too,
    by its route (POST /bridge/files)."""
    text_type = mime.startswith("text/") or mime == "application/json"
    if (mime in ATTACH_TYPES or mime in ATTACH_OFFICE) and not text_type:
        attachment_check(data, mime)
    else:
        if not data:            # a fault of the file, which the bridge says as refused
            raise Refusal(415, "The file is empty.")
        if len(data) > ATTACH_MAX:
            raise Refusal(413, f"Each attachment can be up to {ATTACH_MAX // (1024 * 1024)} MiB.")
        if mime in ATTACH_TYPES and not utf8_bytes(data):     # a text type of the owner's uploads keeps its checks
            raise Refusal(415, "Save the file as plain text before you attach it.")
        if mime in ATTACH_TYPES and b"\0" in data:
            raise Refusal(415, "The text file contains an unsupported character. Remove it before attaching the file.")
    # every file is searched, whatever its type says, and by its first bytes before its code: a .env or a key file
    # comes as application/octet-stream, a PDF in plain ASCII as text/plain, and a session with a shell would read its
    # login from the download line (until 21 November 2026 UTF-8 bytes were searched as text alone, and other bytes
    # not at all: the area Hub core's reviews)
    inbound_bytes_checked(data)


def shown_mime(mime):
    """A file's type in a line of the hub's: as it is for a type of the hub's own tables, else as one JSON string,
    because the sender of a chat app's file chose it (MIME_TOKEN lets up to 255 characters through)."""
    return mime if mime in ATTACH_TYPES or mime in ATTACH_OFFICE else json.dumps(mime)


OWNER_FILE_WAIT = 2        # seconds that the owner's upload waits for another file's check (owner_file_checked)


def owner_file_checked(data):
    """The owner's own file from the owner's apps (POST /ui/attachments): no registered login in any text that its
    bytes give, searched as a chat app's file is (inbound_texts_searched), the entries of a ZIP included: the owner's
    apps send a file whose bytes pass no check of its type, and are no UTF-8 text, in a ZIP of their own (zip_pieces,
    owner API 1.399). Unlike a person's file, a file whose search would cost more than its bounds, or whose reader
    meets one of its own (ReaderBound: what a PDF, an Office file, a PNG or a ZIP unpacks), is taken, searched up to
    them, and not refused (TooCostly): it is the owner's own work, and a refusal that the owner cannot act on (a large
    PDF on a hub with many saved logins, a spreadsheet of 10 MB with 100 MB of sheets) would stop it, while the bounds
    are there so that a stranger's file never holds the hub. For the same reason the owner's check waits at most
    OWNER_FILE_WAIT seconds for another file's check (CHAT_FILE_CHECKS) and is skipped after that: the owner's apps
    wait at least 30 seconds with no data for the answer after the last bytes of an upload
    (MessageAttachment.uploadIdle in FleetCore), and the owner's upload must not wait behind a stranger's file."""
    if not CHAT_FILE_CHECKS.acquire(timeout=OWNER_FILE_WAIT):
        return
    try:
        inbound_texts_searched(inbound_pieces(data, taken=True), take_costly=True)
    except TooCostly:
        return                      # searched up to the bounds, with no login found there
    finally:
        CHAT_FILE_CHECKS.release()


def inbound_bytes_checked(data):
    """The rule of a message's words for the bytes of a file that came from a chat app: no registered login in any text
    of it (inbound_pieces), found as secret_hit finds one (each form: the text, JSON's escapes undone, the
    hidden-character skeleton), at a cost of at most CHAT_FILE_HASHES and CHAT_FILE_READS in all
    (inbound_texts_searched), as an agent's own file for a chat (chat_file_check). A costlier file is refused, never
    searched in part: one person's file must not hold the hub, nor the bridge's messages behind it. The reading of the
    bytes is under CHAT_FILE_CHECKS: one file's check at a time."""
    with CHAT_FILE_CHECKS:
        inbound_texts_searched(inbound_pieces(data))


def inbound_reader(data, budget=None):
    """(texts, rest) of a chat app's file by its first bytes, never by the type that its sender named: the texts of its
    reader, as an agent's file of its kind gives them (chat_file_texts), with none of the refusals of an agent's file
    (inbound), and the bytes that the search also reads as bytes (bytes_pieces), for what the reader does not read.

    - A PNG and a JPEG: their text chunks (zTXt and iTXt unpacked) and the segments before the picture, and as bytes
      every byte outside them (the pixels, a private chunk, what follows the end), which their reader gives in order:
      rest is None. The segments are not read twice: as bytes, the thumbnail of a photo's XMP would cost twice.
    - A PDF: its text streams (inflated) and drawn words, and all its bytes, without the hex strings of its streams
      (pdf_inbound_bytes): its syntax, and a stream that the reader passes over (4 KB of binary, and a login).
    - Any other bytes: no texts, and all the bytes. A ZIP, a Word, Excel or PowerPoint file among them, is one of them
      here, and inbound_pieces reads its files (zip_pieces).

    budget: the file's FileBudget, which the readers of a PNG and a PDF take from.

    Each text is a text, or bytes that the search reads as it reads any bytes (bytes_pieces): a picture's EXIF and ICC
    profile and a PDF's streams hold binary data, whose every byte the text of an agent's file reads as a letter."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return png_texts(data, inbound=True, budget=budget), None
    if data.startswith(b"\xff\xd8\xff"):
        return jpeg_texts(data, inbound=True), None
    if data.startswith(b"%PDF-"):
        return pdf_texts(data, inbound=True, budget=budget), pdf_inbound_bytes(data)
    return None, data


def inbound_pieces(data, taken=False, budget=None):
    """(text, zero) for each text of a chat app's bytes that the search reads (inbound_texts_searched): the texts of
    its reader, each bytes of them read by bytes_pieces, then the rest of inbound_reader by bytes_pieces; and for a
    ZIP, a Word, Excel or PowerPoint file among them, its own bytes, then each of its files as a file of its own bytes
    (zip_pieces). A ZIP is told by its first bytes, or by its end record after any others (a self-extracting program,
    a picture with a ZIP after its end: zip_tail), which unzip, bsdtar and zipfile all read. Bytes that their reader
    cannot parse are the file's, never a fault of the hub nor a refusal: their reader's texts end there, and all the
    bytes are read as bytes. budget: one FileBudget for the file, which every reader in it takes from.

    taken: the owner's own upload from his apps, which is taken past the bounds (owner_file_checked, a skill that he
    gives): at a reader's bound (ReaderBound) or a part that the search cannot read, the rest of the file is still
    read, and the TooCostly comes at its end. A chat app's file, the owner's own from a chat app too, stops at the
    first one."""
    budget = budget or FileBudget()
    if data.startswith(ZIP_HEAD):
        yield from zip_pieces(data, taken, budget)
        return
    texts, rest = inbound_reader(data, budget)
    unread = None
    try:
        yield from reader_pieces(data, texts, rest, taken, budget.strict)
    except TooCostly as e:
        if not taken:
            raise
        unread = e
    if zip_tail(data):
        try:
            yield from zip_pieces(data, taken, budget, own=False)
        except TooCostly as e:
            if not taken:
                raise
            unread = unread or e
    if unread:
        raise unread


def reader_pieces(data, texts, rest, taken=False, strict=False):
    """inbound_pieces of bytes that are no ZIP, from what inbound_reader gave for them. strict: a delivered file's
    (FileBudget.strict), whose reader's fault is costly (TooCostly), never a reason to read the bytes as they stand."""
    unread = None
    if texts is not None:
        try:
            for text in texts:
                if isinstance(text, bytes):
                    yield from bytes_pieces(text)
                else:
                    yield text, False
        except TooCostly as e:      # a reader's bound: the owner's file is read on as bytes, and is costly at the end
            if not taken:
                raise
            unread, rest = e, data if rest is None else rest
        except Refusal:
            raise
        except Exception as e:      # noqa: BLE001 -- bytes that do not parse as their first bytes say
            print(f"hub: a chat app's file did not parse as its first bytes say ({type(e).__name__})", flush=True)
            if strict:
                raise TooCostly(422, ZIP_UNREAD) from None
            rest = data
    if rest is not None:
        yield from bytes_pieces(rest)
    if unread:
        raise unread


# A ZIP: a person's archive, a Word, Excel or PowerPoint file (a ZIP of its parts), and the ZIP of its own that each
# app of the owner's puts a file in when its bytes pass no check of the hub's for their type and are no UTF-8 text (a
# binary, a UTF-16 or Windows-1252 text, a mislabelled file, a .docx on the PC). Until owner API 1.399 the search read
# a ZIP that is no Office package only as its packed bytes, and an Office package only by its XML parts, so a login in
# any other file of either passed the check, and a session with a shell unzips it in one command (zip_pieces).
ZIP_HEAD = b"PK\x03\x04"
ZIP_ENTRIES_READ = 5000         # entries of a central directory that zipfile reads: some 500 bytes of memory each
ZIP_OFFICE_DEPTH = 3            # Office packages in Office packages that the search opens: a chart's workbook in a deck
ZIP_FLAGS_SAME = 0x69           # the flags that the two headers of a file must share: encrypted (bit 0), sizes after
#                                 the data (bit 3), patched (bit 5) and strong encryption (bit 6)
ZIP_UNREAD = "the hub's check for saved keys cannot read this ZIP"
ZIP_SEALED = "a file in the ZIP is encrypted, or packed in a way that the hub's check for saved keys does not read"
ZIP_IN_ZIP = "the ZIP holds another ZIP, which the hub's check for saved keys does not open"
ZIP_MANY = f"the ZIP holds more than {ZIP_ENTRIES_READ:,} files, more than the hub's check for saved keys reads"


class FileBudget:
    """What the readers of one file may unpack and do, all of them together, whatever the file holds (owner API 1.399):
    the files of its ZIPs to CHAT_FILE_UNPACK in all (entries), what its readers unpack beside them (a PNG's packed
    text, a PDF's streams and pages) to twice that (unpack), and the steps of the reader of a PDF's pages to
    CHAT_FILE_WORK (work). Each reader keeps its own bound too. Until then each file in a ZIP had a reader with a budget
    of its own: a ZIP of 25 MiB with 426 PNGs, each with 60 MiB of packed text, held CHAT_FILE_CHECKS some 190 s.

    A delivered file (packed_refusal, R14) has one of its own too, inside the delivery's: shared, [the bytes that every
    file of the delivery may still unpack, together] (OUTPUTS_UNPACK), which each byte unpacked counts against as well,
    so that an honest file never stays out for what the files before it unpacked, and the delivery as a whole stays
    bounded. strict: a part of the file that its reader cannot read (an encrypted PDF, a reader's fault) is costly, never
    read as its bytes: those were searched already (bytes_texts), and the text that it packs was not."""

    def __init__(self, shared=None, strict=False):
        self.entries, self.unpack, self.work = [CHAT_FILE_UNPACK], [2 * CHAT_FILE_UNPACK], [CHAT_FILE_WORK]
        self.shared, self.strict = shared, strict

    def room(self):
        """What every file of the delivery may still unpack, together (shared); a file of no delivery, its own bounds."""
        return max(0, self.shared[0]) if self.shared is not None else 2 * CHAT_FILE_UNPACK

    def spent(self, size):
        """Count `size` bytes that a reader unpacked against the delivery's bytes (shared), without a refusal: a reader
        that takes no more than room() leaves them at 0 or more."""
        if self.shared is not None:
            self.shared[0] -= size

    def take(self, size):
        """Count `size` bytes that a reader unpacked against the file's budget, and the delivery's."""
        self.unpack[0] -= size
        self.spent(size)
        if self.unpack[0] < 0 or self.shared is not None and self.shared[0] < 0:
            raise ReaderBound(413, (f"The file exceeds {2 * CHAT_FILE_UNPACK >> 20} MB when opened. Founderizer can’t "
                                    "check a file this large for saved keys."))


def zip_local_start(data, info):
    """Where the bytes of the file `info` start in the ZIP `data`, after its local header, or None when there is no
    local header there or when it says otherwise than the central directory: its method, the flags of ZIP_FLAGS_SAME,
    and, when its sizes are not after the data, its CRC-32 and its sizes (a Zip64 field's, where the header names
    one). unzip and bsdtar read a file by its local header and zipfile by the central directory, so two headers that
    differ give a login to one of them and other bytes to the other: central stored and local deflate was the packed
    bytes to the hub and the login to both tools (the attack reader of 28 November 2026)."""
    at = info.header_offset
    if not 0 <= at <= len(data) - 30 or data[at:at + 4] != ZIP_HEAD:
        return None
    flags, method = int.from_bytes(data[at + 6:at + 8], "little"), int.from_bytes(data[at + 8:at + 10], "little")
    crc, packed, size = (int.from_bytes(data[at + n:at + n + 4], "little") for n in (14, 18, 22))
    name, extra = int.from_bytes(data[at + 26:at + 28], "little"), int.from_bytes(data[at + 28:at + 30], "little")
    if method != info.compress_type or (flags ^ info.flag_bits) & ZIP_FLAGS_SAME:
        return None
    if not flags & 0x08:
        field, wide = data[at + 30 + name:at + 30 + name + extra], 0xFFFFFFFF
        while len(field) >= 4:
            kind, length = int.from_bytes(field[:2], "little"), int.from_bytes(field[2:4], "little")
            if kind == 1:               # Zip64: the sizes that the header gives as 0xFFFFFFFF, in this order
                values = field[4:4 + length]
                if size == wide and len(values) >= 8:
                    size, values = int.from_bytes(values[:8], "little"), values[8:]
                if packed == wide and len(values) >= 8:
                    packed = int.from_bytes(values[:8], "little")
            field = field[4 + length:]
        if (crc, packed, size) != (info.CRC, info.compress_size, info.file_size):
            return None
    return at + 30 + name + extra


def zip_tail(data):
    """True when the end of these bytes holds an end record of a ZIP that a reader of ZIPs would take, whatever their
    first bytes: an end record's signature in the last ZIP_SEARCH and 22 bytes whose central directory starts with its
    signature where the record says, counted from the file's start or back from the record (zipfile and unzip try
    both), or one with a Zip64 locator before it. A self-extracting program and a picture with a ZIP after its end are
    ZIPs to unzip, bsdtar and zipfile alike; random bytes that hold the record's four bytes (one picture in some
    65,000) are not, as no directory starts where such a record says. Any such record counts, not only the last: a
    fake one after the real one made the hub read none, while unzip read the real one (the attack reader, 28 November
    2026). Whether the ZIP may be read is zip_layout's."""
    window = max(0, len(data) - ZIP_SEARCH - 22)
    at = data.find(b"PK\x05\x06", window)
    while 0 <= at <= len(data) - 22:
        size, offset = int.from_bytes(data[at + 12:at + 16], "little"), int.from_bytes(data[at + 16:at + 20], "little")
        if (at >= 20 and data[at - 20:at - 16] == b"PK\x06\x07") or \
                b"PK\x01\x02" in (data[offset:offset + 4], data[max(0, at - size):max(0, at - size) + 4]):
            return True
        at = data.find(b"PK\x05\x06", at + 1)
    return False


def zip_layout(data):
    """(its files in the order of their bytes, its comment, the bytes before its first file, each file's name as the
    bytes of its directory record and of its Unicode path field, by the place of its local header) of the ZIP `data`
    when it is laid out canonically, so that every reader of ZIPs (zipfile, unzip, bsdtar from a file and from a pipe)
    reads the same files from the same bytes; else None, a ZIP that the hub cannot read (owner API 1.399). Canonical:

    (a) one end record: the last signature of one in the last ZIP_SEARCH and 22 bytes, whose comment ends at the
        file's last byte, and no other signature from its directory's start on (a fake record after it or in its
        comment sent zipfile to one directory and unzip to another). A signature inside a file's bytes, before the
        directory (a ZIP that zip stores, as it stores each .zip), misleads no reader: each takes the last;
    (b) a Zip64 locator and record whose record names what the end record's fields do, where they are not full
        (0xFFFF, 0xFFFFFFFF): else the end record names one directory and the Zip64 record another. zip from stdin
        writes one with no full field (the flows reader of 28 November 2026);
    (c) the directory, where the end record says, counted from the file's start, ends where the end record (or the
        Zip64 record) begins, with no bytes between: zipfile counts the offsets back from the record where they do not
        fit;
    (d) the files, each its local header (zip_local_start: the same as the directory's, its name too), its bytes
        and, when its flags name one, its data descriptor (zip_descriptor), follow each other with no gap and no overlap
        from the first file to the directory, but for one APK Signing Block right before the directory (zip_apk_block),
        which each APK signed with scheme v2 or later holds: a local header that no file of the directory holds is a
        file that bsdtar from a pipe unpacks and zipfile does not list, and two files of the same bytes are read twice;
    (e) each deflate stream ends exactly at its packed size (zip_entry_bytes): a stream that ended early, with a
        descriptor and a local header after it in the same bytes, gave bsdtar from a pipe a second file;
    (f) a stored file with its sizes after its data (bit 3) only when the descriptor at its packed size, with its
        signature, writes the directory's CRC-32 and sizes (zip_descriptor; a reader of local headers finds a stored
        file's end by the signature alone) and no descriptor inside it gives the CRC-32 of the bytes before it or its
        own place as the size (zip_fake_descriptor): a reader of local headers ends such a file at the first descriptor
        whose CRC-32 or size fits, a fake one inside it. Go's archive/zip with Store, Python's zipfile to a pipe and tar
        -a for an empty file write such files;
    (g) bytes before the first file only where the end record's offsets count them (a self-extracting program made
        so): the third value; a chat app's file with any is not read (zip_pieces), as no honest one has them."""
    import io
    import zipfile
    window = max(0, len(data) - ZIP_SEARCH - 22)
    end = data.rfind(b"PK\x05\x06", window)
    if end < 0 or end + 22 > len(data):
        return None                                                                         # (a)
    disk, first, here, total = (int.from_bytes(data[end + n:end + n + 2], "little") for n in (4, 6, 8, 10))
    size, at = int.from_bytes(data[end + 12:end + 16], "little"), int.from_bytes(data[end + 16:end + 20], "little")
    comment = data[end + 22:]
    if len(comment) != int.from_bytes(data[end + 20:end + 22], "little") or disk or first or here != total:
        return None                                                                         # (a), one disk
    stop, wide = end, total == 0xFFFF or 0xFFFFFFFF in (size, at)
    if end >= 20 and data[end - 20:end - 16] == b"PK\x06\x07":                             # (b)
        record = int.from_bytes(data[end - 12:end - 4], "little")
        if data[record:record + 4] != b"PK\x06\x06" or \
                record + 12 + int.from_bytes(data[record + 4:record + 12], "little") != end - 20:
            return None
        values = [int.from_bytes(data[record + n:record + n + 8], "little") for n in (24, 32, 40, 48)]
        for short, long, top in ((here, values[0], 0xFFFF), (total, values[1], 0xFFFF), (size, values[2], 0xFFFFFFFF),
                                 (at, values[3], 0xFFFFFFFF)):
            if short != top and short != long:
                return None
        total, size, at, stop = values[1], values[2], values[3], record
    elif wide:
        return None
    directory = stop - size             # where the directory is, back from the end record, as zipfile reads it
    if at != directory:
        return None                                                                         # (c)
    if directory < 0 or (total and data[directory:directory + 4] != b"PK\x01\x02") or \
            data.find(b"PK\x05\x06", directory, end) >= 0:
        return None                                                                         # (a)
    try:
        infos = zipfile.ZipFile(io.BytesIO(data)).infolist()        # in the directory's order
    except Exception:       # noqa: BLE001 -- bytes that start as a ZIP and do not read as one are the file's
        return None
    if len(infos) != total:
        return None
    names, record = [], directory       # each file's name as its directory record writes it, in the same order
    for _ in range(total):
        if data[record:record + 4] != b"PK\x01\x02":
            return None
        length, extra, note = (int.from_bytes(data[record + n:record + n + 2], "little") for n in (28, 30, 32))
        name = data[record + 46:record + 46 + length]
        field, shown = data[record + 46 + length:record + 46 + length + extra], name
        while len(field) >= 4:          # a Unicode path (0x7075, Info-ZIP's zip): its version, a CRC-32, then UTF-8
            kind, size = int.from_bytes(field[:2], "little"), int.from_bytes(field[2:4], "little")
            if kind == 0x7075 and size > 5:
                shown += b"\n" + field[9:4 + size]
            field = field[4 + size:]
        names.append((name, shown))
        record += 46 + length + extra + note
    files = sorted(zip(infos, names), key=lambda pair: pair[0].header_offset)
    place = files[0][0].header_offset if files else directory
    for info, (name, _) in files:                                                           # (d), (f)
        start, local = zip_local_start(data, info), info.header_offset
        length = int.from_bytes(data[local + 26:local + 28], "little")
        if local != place or start is None or data[local + 30:local + 30 + length] != name:
            return None
        place = start + info.compress_size
        if info.flag_bits & 0x08:
            told = zip_descriptor(data, place, info)
            # a stored one ends only at a signed descriptor: bsdtar from a pipe finds its end by the signature alone,
            # passes an unsigned one, and stops at a later signature whose CRC-32 fits, in another file's bytes
            if info.compress_type == zipfile.ZIP_STORED and (told not in (16, 24) or
                                                             zip_fake_descriptor(data, start, place)):
                return None                                                                 # (f)
            place += told or (16 if data[place:place + 4] == b"PK\x07\x08" else 12)
    if (place != directory and not zip_apk_block(data, place, directory)) or record != stop:
        return None
    return [info for info, _ in files], comment, files[0][0].header_offset if files else 0, \
        {info.header_offset: shown for info, (_, shown) in files}


def zip_descriptor(data, at, info):
    """The length of the data descriptor at `at`, after the bytes of the file `info` whose flags put its sizes after
    them, when it writes the directory's CRC-32 and sizes: 16 bytes with its signature, 24 with it and sizes of eight
    bytes (Zip64), 12 and 20 without it; else None."""
    sizes = (info.CRC, info.compress_size, info.file_size)
    for length, mark, wide in ((16, True, 4), (24, True, 8), (12, False, 4), (20, False, 8)):
        if mark and data[at:at + 4] != b"PK\x07\x08":
            continue
        at_crc = at + 4 * mark
        told = (int.from_bytes(data[at_crc:at_crc + 4], "little"),
                int.from_bytes(data[at_crc + 4:at_crc + 4 + wide], "little"),
                int.from_bytes(data[at_crc + 4 + wide:at_crc + 4 + 2 * wide], "little"))
        if at + length <= len(data) and told == sizes:
            return length
    return None


def zip_fake_descriptor(data, start, stop):
    """True when the stored bytes from `start` to `stop` hold a data descriptor's signature where a reader of local
    headers (bsdtar from a pipe) ends a stored file with its sizes after it, and reads what follows as more files (the
    attack reader of 28 November 2026): one whose CRC-32 is that of the bytes before it (bsdtar 3.7.7 takes that one,
    whatever sizes it writes), or whose packed size (of four bytes, or of eight) is its own place. The CRC runs on in
    one pass over the bytes. An inner ZIP's own descriptors write the CRC-32 of its own files, not of what comes before
    them in the outer file, so a stored ZIP with its sizes after its files still passes."""
    view, crc, done = memoryview(data), 0, start
    at = data.find(b"PK\x07\x08", start, stop)
    while at >= 0:
        crc, done = zlib.crc32(view[done:at], crc), at
        if int.from_bytes(data[at + 4:at + 8], "little") == crc or \
                (at - start) in (int.from_bytes(data[at + 8:at + 12], "little"),
                                 int.from_bytes(data[at + 8:at + 16], "little")):
            return True
        at = data.find(b"PK\x07\x08", at + 1, stop)
    return False


def zip_apk_block(data, start, stop):
    """True when the bytes from `start` to `stop`, between a ZIP's last file and its directory, are exactly one APK
    Signing Block, as each APK signed with scheme v2 or later holds: its size, its pairs (a length, then an id and a
    value of that length), its size again, then "APK Sig Block 42", and no local header's signature inside it."""
    size = stop - start
    if size < 32 or data[stop - 16:stop] != b"APK Sig Block 42" or data.find(ZIP_HEAD, start, stop) >= 0:
        return False
    told = int.from_bytes(data[start:start + 8], "little")
    if told != size - 8 or int.from_bytes(data[stop - 24:stop - 16], "little") != told:
        return False
    at = start + 8
    while at < stop - 24:
        length = int.from_bytes(data[at:at + 8], "little")
        if length < 4:
            return False
        at += 8 + length
    return at == stop - 24


def zip_pieces(data, taken=False, budget=None, levels=None, own=True):
    """(text, zero) of a ZIP, for the search (inbound_pieces): first the ZIP's own bytes (bytes_pieces), as before,
    which hold its names, its stored files and its comments and cost little for packed ones; then, from the smallest to
    the largest, each file of its central directory: its name (a text that an agent's unzip shows, of any path, ../
    too: nothing is written anywhere, and its bytes too where they are no ASCII, which zipfile reads as cp437 with no
    UTF-8 flag), its comment, and the texts of its bytes as a bare file of the same bytes gives them (inbound_reader by
    their own first bytes: UTF-8, UTF-16 or UTF-32 with its byte order mark and Windows-1252 text, a binary's runs of
    printable ASCII, a picture's text, a PDF). A Word, Excel or PowerPoint file is a ZIP too: its XML parts give the
    words between their tags (ooxml_texts), and each other file of it is read as any file of a ZIP is (an .env beside
    the parts that a name says are Word's was never unpacked before). No CRC-32 is checked: unzip writes a file with a
    wrong one.

    Levels (levels: what is left of them, None for the outermost ZIP of a file): a ZIP in a ZIP is read as its own
    packed bytes, and the file counts as costly (TooCostly, ZIP_IN_ZIP), since no level of ZIPs that the hub opens is
    the last one that an agent opens. But a ZIP of exactly one file (folders and Finder's __MACOSX/ left out) counts as
    level zero, once in a file: its file is read as a bare file of the same bytes is, so a ZIP in it has its own files
    read one level deep. That is the ZIP that each app of the owner's puts a file in, and an .odt, an .epub or a .jar in
    it would else be read as packed bytes only. A crafted ZIP of one file gains one more level and nothing more: the ZIP
    in it is read with the same caps and the same budget, and a ZIP in that one is costly. An Office package uses no
    level, up to ZIP_OFFICE_DEPTH of them, one in another. Costly too: a ZIP whose layout is not canonical (zip_layout:
    one that two readers of ZIPs would read otherwise, a chat app's file with bytes before its first file among them), a
    file that the hub cannot read (encrypted, packed in a way other than stored or deflate, a broken stream), and more
    than ZIP_ENTRIES_READ files. A chat app's file is refused at the first of them, never searched in part, as every
    chat app's file whose search costs more; the owner's own upload from his apps (taken) is read on to its end, and
    taken: past a bound, what is left of it is read only as the packed bytes of the ZIP, read first.

    The bounds, so that no ZIP bomb holds the hub (budget, FileBudget: one for the file, which every reader in it
    shares): at most ZIP_ENTRIES_READ files, counted before zipfile opens it; each file's packed bytes once (a canonical
    layout has no two files of the same bytes); each file unpacked to at most ATTACH_MAX, an Office package's XML part
    to CHAT_FILE_UNPACK, and all of them to CHAT_FILE_UNPACK, counted by the larger of the stated and the real size of
    each (ReaderBound, 413 past either). A person's file stops at a stated size past a bound before a byte of the file
    is unpacked; of the owner's, each file is searched up to the bound (his apps put a file in their ZIP only when it is
    at most ATTACH_MAX, so a larger one is a ZIP of his own). A file is unpacked from the ZIP's own bytes with a hard
    cap of the bytes that the stream gives (zip_entry_bytes), never to the size that its directory states, so one that
    states 1 KB and unpacks to 1 GB holds the hub ATTACH_MAX and one byte. The texts count against CHAT_FILE_READS and
    CHAT_FILE_HASHES as every text of the file (inbound_texts_searched). own: False for a ZIP after other bytes, which
    their reader read whole."""
    import zipfile
    budget = budget or FileBudget()
    large = f"a file in the ZIP is larger than {ATTACH_MAX >> 20} MiB unpacked"
    packs = f"the ZIP unpacks to more than {CHAT_FILE_UNPACK >> 20} MB, more than the hub's check for saved keys reads"
    unread, infos, comment, names = None, [], b"", {}

    def costly(e):
        """A person's file stops at its first part past the search; the owner's is read on, and costly at its end."""
        if not taken:
            raise e
        return unread or e
    if own:
        yield from bytes_pieces(data)
    if zip_entries(data) > ZIP_ENTRIES_READ:
        unread = costly(TooCostly(422, ZIP_MANY))
    else:
        layout = zip_layout(data)
        if layout is None or (layout[2] and not taken):     # (g): bytes before its first file, in a chat app's file
            unread = costly(TooCostly(422, ZIP_UNREAD))
        else:
            infos, comment, names = layout[0], layout[1], layout[3]
    listed = {i.filename for i in infos}
    office = "[Content_Types].xml" in listed and any(part in listed for part in OOXML_MAIN.values())
    files = [i for i in infos if not i.is_dir() and not i.filename.startswith("__MACOSX/")]
    deeper, offices = (1 if len(files) == 1 and not office else 0, ZIP_OFFICE_DEPTH) if levels is None else levels
    if levels is not None and not (offices if office else deeper):
        unread, infos = costly(TooCostly(422, ZIP_IN_ZIP)), []      # a level too deep: its packed bytes, read above
    if levels is not None:          # this ZIP is one level, or one Office package, of those that were left
        deeper, offices = (deeper, offices - 1) if office else (deeper - 1, offices)
    if comment and not comment.isascii():
        yield from bytes_pieces(comment)
    left = budget.entries
    for info in sorted(infos, key=lambda i: (i.file_size, i.header_offset)):
        yield info.filename, False
        # its name's own bytes, which zipfile reads as cp437 with no UTF-8 flag (unzip shows UTF-8), or takes from a
        # Unicode path field (0x7075) that Info-ZIP's zip writes: an encode of that name to cp437 raised, a 500
        for text in (names.get(info.header_offset, b""), info.comment):
            if text and not text.isascii():
                yield from bytes_pieces(text)
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or info.flag_bits & ZIP_FLAGS_UNREAD:
            unread = costly(TooCostly(422, ZIP_SEALED))
            continue
        xml = office and info.filename.lower().endswith((".xml", ".rels", ".vml"))
        cap = CHAT_FILE_UNPACK if xml else ATTACH_MAX
        most = min(cap, left[0], budget.room())
        if not most:
            unread = costly(ReaderBound(413, packs))
            break
        if info.file_size > most:
            unread = costly(ReaderBound(413, large if info.file_size > cap and not xml else packs))
        raw = zip_entry_bytes(data, info, most)
        if raw is None:
            unread = costly(TooCostly(422, ZIP_UNREAD))
            continue
        if len(raw) > most:
            unread = costly(ReaderBound(413, large if most == cap and not xml else packs))
            raw = raw[:most]
        left[0] -= max(len(raw), min(info.file_size, most))
        budget.spent(max(len(raw), min(info.file_size, most)))
        try:
            if xml:
                for piece in ooxml_words(raw):
                    yield piece, False
            if not xml or not raw.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):     # a part that is no XML
                yield from entry_pieces(raw, taken, budget, (deeper, offices))
        except TooCostly as e:          # a bound of the file's own reader, or of a ZIP in it: the owner's is read on
            unread = costly(e)
        del raw
    if unread:
        raise unread


def entry_pieces(raw, taken, budget, levels):
    """(text, zero) of the bytes of one file of a ZIP (zip_pieces), as a bare file of the same bytes gives them: a ZIP
    in it by zip_pieces with what is left of the levels; any other bytes by their reader (inbound_reader), and a ZIP
    after them as one."""
    if raw.startswith(ZIP_HEAD):
        yield from zip_pieces(raw, taken, budget, levels)
        return
    texts, rest = inbound_reader(raw, budget)
    yield from reader_pieces(raw, texts, rest, taken, budget.strict)
    if zip_tail(raw):
        yield from zip_pieces(raw, taken, budget, levels, own=False)


def zip_entry_bytes(data, info, most):
    """The bytes of one stored or deflate file of a ZIP (zip_pieces), unpacked from the ZIP's own bytes after its local
    header, as unzip writes them: at most `most` and one byte, whatever its directory states, so that more than `most`
    is told by the length. None for a file that another reader may read otherwise: no local header there or one that
    says otherwise (zip_local_start), a stored file whose packed and unpacked sizes differ, a broken deflate stream, or
    one that does not end exactly at its packed size (zip_layout (e)). The CRC-32 is not checked: unzip writes a file
    with a wrong one, and the search reads what it writes."""
    import zipfile
    start = zip_local_start(data, info)
    if start is None:
        return None
    packed = memoryview(data)[start:start + info.compress_size]
    if info.compress_type == zipfile.ZIP_STORED:
        return bytes(packed[:most + 1]) if len(packed) == info.compress_size == info.file_size else None
    if not info.compress_size and not info.file_size:
        return b""                  # a deflate file of no packed bytes that states none: empty, as zipfile reads it
    unpack = zlib.decompressobj(-15)
    try:
        raw = unpack.decompress(packed, most + 1)
    except zlib.error:
        return None
    return raw if (unpack.eof and not unpack.unused_data) or len(raw) > most else None


def utf8_bytes(data):
    """True when the bytes are UTF-8, read a BYTES_CHUNK at a time: no text of them is made whole."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        for at in range(0, len(data), BYTES_CHUNK):
            decoder.decode(data[at:at + BYTES_CHUNK], at + BYTES_CHUNK >= len(data))
    except UnicodeDecodeError:
        return False
    return True


def bytes_pieces(data):
    """The texts of bytes_texts(data), as (text, zero), each in pieces of about CHAT_FILE_CHUNK bytes that are made
    when the search takes them: no text of the bytes is in memory whole (a text of 25 MiB with one emoji is 100 MB in
    Python, and its forms more), UTF-8 bytes included. A piece ends after a space or a line break, or after a byte that
    ends every run of printable ASCII, so no stretch of a text (inbound_texts_searched) lies across two. zero is True
    for the text that ends a run at each zero byte, whose search is for the logins with no length only (bytes_texts
    says why)."""
    if utf8_bytes(data):
        for part in spaced_pieces(data):
            yield part.decode("utf-8"), False
        return
    bare = data.replace(b"\0", b"")
    most, bad, letters = max(len(bare) // BYTES_BAD_MOST, BYTES_BAD_FEW), 0, False
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    for at in range(0, len(bare), BYTES_CHUNK):     # utf8_text's count, with no text kept
        part = decoder.decode(bare[at:at + BYTES_CHUNK], at + BYTES_CHUNK >= len(bare))
        bad += part.count("\ufffd")
        if bad > most:
            break
        letters = letters or not part.replace("\ufffd", "").isascii()
    if bad > most:
        for part in printable_pieces(bare):
            yield ascii_runs(part), False
    else:
        for code in ("utf-8", "cp1252") if letters else ("cp1252",):
            for part in spaced_pieces(bare):
                yield part.decode(code, "replace"), False
    del bare
    if b"\0" in data:
        for part in printable_pieces(data):
            yield ascii_runs(part), True
    for mark, code in BYTES_BOMS:
        if data.startswith(mark):
            decoder, odd, size = codecs.getincrementaldecoder(code)("replace"), 0, 0
            for at in range(0, len(data), BYTES_CHUNK):
                part = decoder.decode(data[at:at + BYTES_CHUNK], at + BYTES_CHUNK >= len(data))
                odd, size = odd + part.count("\ufffd"), size + len(part)
            if odd * BYTES_WIDE_BAD_MOST <= size + BYTES_WIDE_BAD_MOST:
                decoder, tail = codecs.getincrementaldecoder(code)("replace"), ""
                for at in range(0, len(data), BYTES_CHUNK):
                    block = tail + decoder.decode(data[at:at + BYTES_CHUNK], at + BYTES_CHUNK >= len(data))
                    m = INBOUND_LAST_CUT.match(block)
                    block, tail = (block[:m.end()], block[m.end():]) if m else ("", block)
                    if block:
                        yield block, False
                if tail:
                    yield tail, False
            break


BYTES_SPACED = re.compile(rb"[ \n]")
BYTES_UNPRINTABLE = re.compile(rb"[^\x21-\x7e]")


def spaced_pieces(data):
    """Bytes in pieces of about CHAT_FILE_CHUNK, each ending after a space or a line break, or at the end: a cut there
    is a cut between two characters of UTF-8 and of Windows-1252, and between two stretches of a text
    (inbound_texts_searched). A stretch longer than a piece stays whole in its piece."""
    at = 0
    while at < len(data):
        end = at + CHAT_FILE_CHUNK
        if end < len(data):
            cut = max(data.rfind(b" ", at, end), data.rfind(b"\n", at, end))
            if cut < at:
                m = BYTES_SPACED.search(data, end)
                cut = m.start() if m else len(data) - 1
            end = cut + 1
        yield data[at:end]
        at = end


def printable_pieces(data):
    """Bytes in pieces of about CHAT_FILE_CHUNK, each ending after a byte that is not printable ASCII, or at the end:
    ascii_runs of each piece gives the runs of ascii_runs of all the bytes."""
    at = 0
    while at < len(data):
        m = BYTES_UNPRINTABLE.search(data, at + CHAT_FILE_CHUNK) if at + CHAT_FILE_CHUNK < len(data) else None
        end = m.end() if m else len(data)
        yield data[at:end]
        at = end


# The characters at which the search of a chat app's file cuts a text into stretches (inbound_texts_searched): the
# white space that ends a run (SECRET_RUN) and that the skeleton keeps (a space, a tab, a line break, a carriage return
# and the wide spaces of Unicode). JSON's escapes never hold one. A control character that is white space (\x0b, \x1c)
# is no cut: the skeleton takes it away and joins the runs on each side of it.
INBOUND_CUTS = "".join(c for c in map(chr, range(0x3001)) if c.isspace() and hidden.skeleton(f"a{c}a") == f"a{c}a")
INBOUND_LAST_CUT = re.compile("(?s).*[%s]" % re.escape(INBOUND_CUTS))
INBOUND_FIRST_CUT = re.compile("[%s]" % re.escape(INBOUND_CUTS))
# The characters of a joined stretch's window beyond what a login across a cut can reach (join_reach): where a cut
# splits a JSON escape, or starts a run of backslashes before one (join_edge), the text on one side of it reads as up
# to 6 characters where the stretch reads 1 at most
JOIN_SLACK = 12
# The characters that a token of a login with no length holds in some form of a text ([A-Za-z0-9]{8,}:
# secret_spans_here), or that such a form takes away or joins inside one: a letter or a digit, the backslash of
# \uXXXX, a raw surrogate (json_plain joins two into one character) and the class of characters that the skeleton
# takes away (hidden.skeleton), as one class, which a long run costs no memory for. A window of a joined stretch
# starts and ends beside none of them (join_edge)
JOIN_TOKENS = re.compile(r"[A-Za-z0-9\\\ud800-\udfff%s]*" % hidden._SKELETON.pattern[1:-1])
# What the skeleton takes away, a run at a time (join_count): one at a time, as hidden.skeleton takes them, 3 M
# zero-width spaces in runs of 3,000 cost 0.086 s, and as runs 0.005 s
JOIN_HIDDEN = re.compile(hidden._SKELETON.pattern + "+")
JOIN_BACKSLASHES = re.compile(r"\\*")


def join_reach(key):
    """The characters of each form that a window of a joined stretch holds on each side of a cut (join_windows): the
    longest login of key, and a run longer than a name can make (DOTS_RUN_MOST), in which no rest of a login is looked
    for, and JOIN_SLACK."""
    return max([n for _, _, n in key if n] + [DOTS_RUN_MOST + 1]) + JOIN_SLACK


def join_count(piece):
    """The characters of the smallest form of a piece of a joined stretch, than which no form that the search makes of
    it is shorter: JSON's escapes undone and two raw surrogates joined (json_plain), also in a piece with no backslash,
    and then what the skeleton takes away (login_skeleton) taken away, a run at a time (JOIN_HIDDEN), and vice versa."""
    plain = json_plain(piece) if "\\" in piece or not piece.isascii() else piece
    n = len(plain) if ascii_kept(plain) else len(JOIN_HIDDEN.sub("", plain))
    if "\\" in piece and not ascii_kept(piece):
        bare = login_skeleton(piece)
        if bare is not piece and "\\" in bare:
            bplain = json_plain(bare)
            bn = len(bplain) if ascii_kept(bplain) else len(JOIN_HIDDEN.sub("", bplain))
            n = min(n, bn)
    return n


def token_start(text, at):
    """Where the characters of JOIN_TOKENS that end at `at` start, read backwards a few at a time."""
    step = 256
    while True:
        start = max(0, at - step)
        tokens = JOIN_TOKENS.match(text[start:at][::-1]).end()
        if tokens < at - start or not start:
            return at - tokens
        at, step = start, 2 * step


def join_edge(text, cut, reach, before, work):
    """Where a window of text around the cut at `cut` ends, before the cut or after it: at the text's end, or where the
    window's smallest form (join_count) holds `reach` characters on that side, and then beside no character of
    JOIN_TOKENS. None once the edges of the stretch have read more characters than work[0] held: each step takes from
    it the characters between the cut and its edge (join_windows).

    After the cut, a run of backslashes that starts at it counts for none: the text after the cut pairs them from its
    own start, one backslash before the cut pairs them otherwise in the stretch, and the stretch then reads an escape
    after them that this text read as letters, however long the run (the review of round 6: a login after 506
    backslashes was outside the window). Each step starts `reach` characters past the edge of the step before it, so a
    run that an edge jumped is not read again for the same cut (until round 7 a run of 12 Mi zero-width spaces between
    two other characters was read again some log2 of its length times, 7.9 s for each cut)."""
    lead = cut if before else JOIN_BACKSLASHES.match(text, cut).end()
    size = reach
    while True:
        if before:
            edge = token_start(text, max(0, cut - size))
            piece = text[edge:cut]
        else:
            edge = JOIN_TOKENS.match(text, min(len(text), cut + size)).end()
            piece = text[lead:edge]
        work[0] -= abs(edge - cut)
        if work[0] < 0:
            return None
        if edge == (0 if before else len(text)) or join_count(piece) >= reach:
            return edge
        size = max(2 * size, abs(edge - cut) + reach)


def join_windows(parts, reach):
    """The windows of the stretch that these parts of texts make together (stretches_joined), in order: around each cut
    between two parts, from where it holds `reach` characters of each form before the cut to where it holds as many
    after it (join_edge), two windows that meet as one. A login across a cut, in any form of the stretch, lies inside a
    window: one of a length holds fewer characters than its length on each side, and the run of one whose last dots a
    name dropped DOTS_RUN_MOST at most, so that run is in the window whole, or more than DOTS_RUN_MOST characters of it
    are (join_reach). A window starts and ends beside no character of JOIN_TOKENS: so no form of it cuts a token of a
    login with no length, which is in it whole, and each form of it reads as that form of the stretch reads there, a
    \\uXXXX, the backslashes before it and two raw surrogates included. Two things differ, and neither hides a login:
    a \\" or a \\/ that the window's end splits, `reach` characters or more after the cut; and JSON's form of a window
    with no backslash, which the search does not make (InboundSearch.forms), and which differs from the window only
    where it joins two raw surrogates, as the search of no text without a backslash does. What lies inside one part
    away from the cuts, and away from a run of backslashes that starts a part (join_edge), the part's own text gave
    the search.

    The whole stretch, once, where a window holds it all, or where the edges would read more characters than the
    stretch holds, less one for each part: its search then reads it within its own bounds (InboundSearch), as round 5
    did. Until round 7 the edges of each cut were found on their own: the 5,000 texts of 2,400 letters that a ZIP from
    a chat contact gives held the hub 266 s, and a ZIP of 142 KB more than 275 s, where round 5's join of the whole
    stretch took 0.03 s (the review of round 6). A bound of 4 times the stretch held that ZIP's 1,000 files of escaped
    zero-width spaces 0.37 s: four edges each read JSON's form of its 3 M characters."""
    text, windows, at = "".join(parts), [], 0
    work = [len(text) - len(parts)]
    for part in parts[:-1]:
        at += len(part)
        start = join_edge(text, at, reach, True, work)
        end = None if start is None else join_edge(text, at, reach, False, work)
        if end is None:
            return [text]
        while windows and start <= windows[-1][1]:
            first, last = windows.pop()
            start, end = min(start, first), max(end, last)
        if (start, end) == (0, len(text)):
            return [text]
        windows.append((start, end))
    return [text[start:end] for start, end in windows]


def stretches_joined(texts, key=None):
    """(text, zero) of these texts of one file, as they come, and after each text that ends a stretch that began in a
    text before it (no character of INBOUND_CUTS between them), the windows of that whole stretch around the cuts
    between its texts (join_windows), each a text of its own, of the same zero. A reader cuts a long text into pieces
    after a space or a line break, but also after a character that the skeleton takes away (a vertical tab, a form
    feed, a zero byte) and, in a stream of no space, after its last byte that is no printable ASCII or at
    CHAT_FILE_STRETCH; and a file of a ZIP ends where the next text begins: a login across such a cut was in neither
    piece, so a delivered PNG, PDF or ZIP could carry it (the validator of R14, 1 December 2026). No form makes, takes
    away or joins across a character of INBOUND_CUTS, so each login of a form of the texts together lies inside one
    stretch, which one text holds, or across a cut of one of these, in a window of it. The windows are what each text's
    own search did not read: until 2 December 2026 the whole stretch was searched again, and a photo with the base64
    thumbnail of its XMP right after the zero byte that ends its segment's name cost its thumbnail twice, past the bound
    that one copy is within (test_people). The windows hold the logins of key, the registered logins if None
    (join_reach). A stretch is joined across as many texts as it lies in, up to CHAT_FILE_STRETCH bytes of Python's
    memory, a character of a text that is not ASCII four: a longer one is too costly (TooCostly), as it is in one text
    (inbound_texts_searched), and is refused before it is joined (until round 2 of R14's review, 12 Mi characters of any
    text, 48 MB and as much for the join). Where the windows would cost more than the stretch, it is searched whole
    once (join_windows)."""
    reach = join_reach(secret_key() if key is None else key)
    tails = {False: None, True: None}       # [the parts of the stretch that the texts so far end in, its length, wide]
    for text, zero in texts:
        yield text, zero
        tail = tails[zero]
        cut = INBOUND_FIRST_CUT.search(text)
        if tail is not None:
            part = text if cut is None else text[:cut.start()]
            tail[1] += len(part)
            tail[2] = tail[2] or not part.isascii()
            if tail[1] * (4 if tail[2] else 1) > CHAT_FILE_STRETCH and (cut is None or len(tail[0]) > 1 or part):
                raise TooCostly(422, CHAT_FILE_TOO_MUCH)
            if cut is None:
                tail[0].append(text)
                continue
            if part or len(tail[0]) > 1:
                tail[0].append(part)
                for window in join_windows(tail[0], reach):
                    yield window, zero
        last = INBOUND_LAST_CUT.match(text) if cut is not None else None
        rest = text[last.end():] if last else text
        tails[zero] = [[rest], len(rest), not rest.isascii()] if rest else None
    for zero, tail in tails.items():
        if tail is not None and len(tail[0]) > 1:
            for window in join_windows(tail[0], reach):
                yield window, zero


def inbound_texts_searched(texts, take_costly=False, shared=None):
    """No registered login in these texts of one file, (text, zero) each, in each form that secret_hit searches, at a
    cost of at most CHAT_FILE_HASHES and CHAT_FILE_READS in all, or a Refusal. Called with CHAT_FILE_CHECKS held.

    A form of a text is made of the whole text, and only its runs are searched (find_secret_spans finds a login inside
    one run). JSON's escapes and the skeleton never make, take away or join across a character of INBOUND_CUTS: so
    each run of each form lies inside one stretch of the text between two of them, and a stretch shorter than the
    shortest run that the search reads (run_least) holds none. So the forms are made of the long stretches alone,
    CHAT_FILE_CHUNK of them at a time (InboundSearch): a file of short words costs one scan of its text and no form.
    Until 21 November 2026 each form was made of a whole text: 25 MiB of short words, each with a backslash and a
    control character, cost no hash, 13 s and 694 MiB (the area Hub core's review).

    A stretch longer than stretch_most is refused, measured before it or a form of it is made: one run of that
    length costs more than CHAT_FILE_HASHES, and the skeleton of a stretch is one run where the skeleton takes
    away its white space. 25 MiB of words that \x0b joins, with one emoji, held 525 MiB for 6.9 s before the bound
    refused their skeleton (round 2 of that review). So is a stretch longer than CHAT_FILE_STRETCH bytes of Python's
    memory, whatever the logins: a character of a text of ASCII is one byte, of any other text, or of a stretch with
    a JSON escape \\u, whose form undoes it, four at most.

    A stretch that two texts or more share (a reader's cut inside it, or a file of a ZIP that ends where the next text
    begins) is searched across each cut too (stretches_joined). shared: the counts of a delivery's files together
    (InboundSearch), for a delivered file (packed_refusal)."""
    key = secret_key()
    if not key:
        return
    search = InboundSearch(key, shared)
    texts = stretches_joined(texts, key)
    stretches = re.compile("[^%s]{%d,}" % (re.escape(INBOUND_CUTS), search.least))
    batch, zero = [], False
    try:
        for text, zero in texts:
            if zero and not search.whole:
                continue
            search.count(len(text))
            longest = min(search.longest, CHAT_FILE_STRETCH // (1 if text.isascii() else 4))
            wide = min(search.longest, CHAT_FILE_STRETCH // 4)
            batch, size = [], 0
            for m in stretches.finditer(text):
                # a stretch of ASCII with a JSON escape \u makes a form that may hold any letter: four bytes a character
                if m.end() - m.start() > longest or (m.end() - m.start() > wide and text.find("\\u", *m.span()) >= 0):
                    if take_costly:         # the stretches before it are searched yet (below)
                        with contextlib.suppress(TooCostly):
                            search.take(batch, zero)
                    raise TooCostly(422, CHAT_FILE_TOO_MUCH)
                batch.append(m.group())
                size += m.end() - m.start()
                if size >= CHAT_FILE_CHUNK:
                    search.take(batch, zero)
                    batch, size = [], 0
            if batch:
                search.take(batch, zero)
    except TooCostly:
        if not take_costly:
            raise
        # The owner's own file is taken past the bounds (owner_file_checked), and what was read up to them is
        # searched first: the runs that wait in the search were within the bounds, and dropped, a login on a PDF's
        # first page before a costly page passed (the review of 21 November 2026)
        search.flush()
        raise
    search.flush()


CHAT_FILE_READS = 128 * 1024 * 1024     # characters of a chat app's file that its search reads, its texts and the
#                                         forms that it makes of them: a file that needs more is refused, as one that
#                                         needs more than CHAT_FILE_HASHES. At most four texts are copies of the bytes.
CHAT_FILE_KEPT = 32 * 1024 * 1024       # bytes of the runs that the search of one file keeps as searched, at some 80
#                                         bytes for each run besides its letters: past them, a run that comes again is
#                                         searched again and counted again
CHAT_FILE_TOO_MUCH = "the file holds too much text without spaces for the hub's check for saved keys"
# The memory of the longest stretch that the search makes forms of, whatever the logins, in bytes: Python keeps a text
# of ASCII at one byte a character, and one with an emoji at four, which its forms and the skeleton's work hold
# several times. With one login of no length stretch_most is 120 million characters, and 25 MiB of words that \x0b
# joins, with one emoji, held 588 MiB for 12.2 s (round 4 of the area Hub core's review); a bound of 4 Mi characters
# for every text refused a minified JSON and a one-line base64 mail of 6.4 and 6.7 MiB at one login (round 5). JSON's
# escapes and the skeleton hold some 11 bytes for each character of a stretch while they make its form (re.sub): 16 Mi
# characters of ASCII held 220 MiB, 12 Mi hold less than 200.
CHAT_FILE_STRETCH = 12 * 1024 * 1024


def stretch_most(key):
    """The longest stretch that the search of a chat app's file makes forms of (inbound_texts_searched): the longest
    run whose cost by secret_cost's own count is at most CHAT_FILE_HASHES, a window for each login of a length and a
    token of LOGIN_LEAST letters for each login with none. Until 21 November 2026 a login with no length counted a
    window for each letter, as one with a length does: with 30 logins and 30 with no length, a JSON file with one base64
    line of 300,000 letters, at 10.1 million hashes, was refused (round 3 of the area Hub core's review)."""
    sized = collections.Counter(n for _, _, n in key if n)
    plain = sum(1 for _, _, n in key if not n)

    def cost(size):
        windows = sum(count * (size - n + 1) for n, count in sized.items() if size >= n)
        return windows + plain * (size // LOGIN_LEAST + 1)
    low, high = 0, (CHAT_FILE_HASHES + 1) * LOGIN_LEAST + max(sized, default=0)
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if cost(middle) <= CHAT_FILE_HASHES else (low, middle - 1)
    return low


class InboundSearch:
    """The search of one file of a chat app (inbound_texts_searched): what it has counted, the runs that it has
    searched, and the runs that wait for their search. Each distinct run is searched once for the whole file, as in
    runs_hold_login: the texts of one file are in part copies of each other (the Windows-1252 text of bytes and the
    text of their byte order mark; the runs of bytes without their zero bytes and with them; a form and its
    skeleton), and until 21 November 2026 each copy counted: Adobe's own icons.pdf cost 15.2 million hashes for 30
    logins, and a photo with the base64 thumbnail that Lightroom writes into its XMP 21.3 million for 167, where
    CHAT_FILE_HASHES is 15 million (now 10.9 and 10.7 million). A run of the text that ends a run at each zero byte is
    searched for the logins with no length only (bytes_pieces), and so a run kept from it is not one that the search
    for the other logins has read. Each login reads each run, at about the cost of a hash, so each new run counts one
    for each login too: 25 MiB of distinct runs, each too short for any login, took 53 s before the refusal.

    The logins that their tags find (R14) read each run in one pass for all of them: one login's cost for each run, and
    each hash that their search makes at the places where their marks are found (scan_hashes) counts as one more. A
    delivered file's search (packed_refusal) counts its reads and hashes against the delivery's too (shared:
    {"reads", "hashes"} of all its files, OUTPUTS_READS and OUTPUTS_HASHES at most), so that each file has the bounds of
    one chat app's file and the delivery a bound of its own."""

    def __init__(self, key, shared=None):
        self.key, self.whole, self.shared = key, tuple(row for row in key if not row[2]), shared
        self.logins = {False: scan_logins(set(key)), True: len(set(self.whole))}
        self.least = max(1, min(run_least(n) for _, _, n in key))
        self.longest = stretch_most(scan_parts(key)[1])
        self.runs = long_runs(self.least)
        self.hashes = self.reads = self.kept = 0
        self.seen = {False: set(), True: set()}
        self.waiting = {False: [], True: []}
        self.size = {False: 0, True: 0}

    def count(self, chars):
        self.reads += chars
        if self.shared is not None:
            self.shared["reads"] += chars
        if self.reads > CHAT_FILE_READS or self.shared is not None and self.shared["reads"] > OUTPUTS_READS:
            raise TooCostly(422, CHAT_FILE_TOO_MUCH)

    def spend(self, hashes):
        """Count hashes that the search makes, or will make, for this file, and the delivery's (shared)."""
        self.hashes += hashes
        if self.shared is not None:
            self.shared["hashes"] += hashes
        if self.hashes > CHAT_FILE_HASHES or self.shared is not None and self.shared["hashes"] > OUTPUTS_HASHES:
            raise TooCostly(422, CHAT_FILE_TOO_MUCH)

    def forms(self, text):
        """The forms of a text that secret_hit reads (matching hit_forms), in its order, each made when the last one is
        searched: text, skeleton, JSON-decoded text and its skeleton, and JSON-decoded skeleton and its skeleton."""
        yield text
        made = [text]
        bare = login_skeleton(text)
        if bare is not text and bare not in made:
            made.append(bare)
            yield bare
        if "\\" in text:
            plain = json_plain(text)
            if plain not in made:
                made.append(plain)
                yield plain
            pbare = login_skeleton(plain)
            if pbare is not plain and pbare not in made:
                made.append(pbare)
                yield pbare
            if bare is not text and "\\" in bare:
                bplain = json_plain(bare)
                if bplain not in made:
                    made.append(bplain)
                    yield bplain
                    bpbare = login_skeleton(bplain)
                    if bpbare is not bplain and bpbare not in made:
                        made.append(bpbare)
                        yield bpbare

    def take(self, stretches, zero):
        """Cost the new runs of each form of these stretches of one text, and keep them for their search: a costly
        text is refused before its next form is made."""
        rows = self.whole if zero else self.key
        for form in self.forms("\n".join(stretches)):
            self.count(len(form))
            new = []
            for run in self.runs.findall(form):
                if run in self.seen[False] or (zero and run in self.seen[True]):
                    continue
                if self.kept < CHAT_FILE_KEPT:
                    self.seen[zero].add(run)
                    self.kept += len(run) + 80
                new.append(run)
            if not new:
                continue
            self.spend(len(new) * self.logins[zero])        # each login reads each run
            text = "\n".join(new)
            self.spend(secret_cost(text, rows, CHAT_FILE_HASHES - self.hashes))
            self.waiting[zero].append(text)
            self.size[zero] += len(text)
            if self.size[zero] >= CHAT_FILE_CHUNK:
                self.flush(zero)

    def flush(self, *which):
        """Search the runs that wait, in one text for each kind: few searches, and few children for long ones. Each kind
        is searched before a bound makes the file too costly (TooCostly): the owner's own file is taken past its bounds
        after the search of what waits (inbound_texts_searched), and a login in the second kind's text is found there
        too, as before R14."""
        costly = None
        for zero in which or (False, True):
            if self.waiting[zero]:
                text = "\n".join(self.waiting[zero])
                self.waiting[zero], self.size[zero] = [], 0
                hashed, most = scan_hashes(), CHAT_FILE_HASHES - self.hashes
                if self.shared is not None:
                    most = min(most, OUTPUTS_HASHES - self.shared["hashes"])
                try:
                    with scan_bound(most):  # a row that its tag's checks miss is searched by its hash, within them
                        found = find_secret_spans(text, self.whole if zero else self.key)
                    if found:
                        raise Refusal(422, code="login_as_file")
                    self.spend(scan_hashes() - hashed)
                except TooCostly as e:
                    costly = costly or e
        if costly:
            raise costly


# The raster pictures of ATTACH_TYPES, whose first bytes say their type: a chat app's own type of a picture can be wrong
# (Discord names a screenshot image.png as image/webp and serves PNG bytes, 14 December 2026).
INBOUND_RASTERS = ("image/png", "image/jpeg", "image/gif", "image/webp")


def inbound_picture_type(data, mime):
    """POST /bridge/files: the type of a picture's bytes, when its sender names a picture of another type and its bytes
    are one of INBOUND_RASTERS; else the type that the sender names. Never into or out of SVG, XML or any type that is
    not a picture's: those keep their sender's type and its checks."""
    if not mime.startswith("image/") or "svg" in mime or "xml" in mime:
        return mime
    for kind in INBOUND_RASTERS:
        if any(attachment_marked(data, m) for m in ATTACH_TYPES[kind][1]) and \
                (kind != "image/webp" or data[8:12] == b"WEBP"):
            return kind
    return mime


def inbound_file_name(name, mime):
    """A file's name as attachment_name makes it for a type that the owner's uploads take, and for any other type the
    same letters with the name's own extension: never a path, at most 80 characters. Then attachment_safe_name of it
    (owner API 1.361), as for an agent's file: a sender's "invoice.bat" or "invoice.html" is kept as invoice.bat.txt or
    invoice.html.txt, and a voice note's "voice.ogg" as voice.ogg."""
    if mime in ATTACH_TYPES or mime in ATTACH_OFFICE:
        return attachment_safe_name(attachment_name(name, mime), mime)
    return attachment_safe_name(attachment_cut(re.sub(r"^[.-]+", "_", re.sub(r"[^A-Za-z0-9._ -]", "_",
                                                                             str(name or "")).strip())) or "file", mime)


def bridge_file_rows(account, msg_id):
    """Inside the transaction of chat_route (DB.execute only): the files that the bridge sent up for this message of a
    chat app (POST /bridge/files) and that nothing took yet, in their order, with their bytes still on the hub: what
    the route that stores the message gives it. A message that the hub refuses or ignores takes none, and the sweep
    removes them after ATTACH_WAIT."""
    keys = [bridge_file_key(account, msg_id, n) for n in range(1, CHAT_FILES_IN + 1)]
    rows = DB.execute(f"SELECT * FROM attachments WHERE request_id IN ({','.join('?' * len(keys))}) AND message IS NULL "
                      f"AND cm IS NULL AND report IS NULL AND agent IS NULL AND client=?",
                      (*keys, f"fleet-channels/1/{account}")).fetchall()
    # in the message's own order: by the number that ends the key, so that 10 comes after 9 and not after 1
    return sorted((r for r in rows if attachment_on_disk(r)), key=lambda r: int(r["request_id"].rsplit(":", 1)[1]))


def people_day_most(least):
    """The most messages in one day's count of people (B9 0d, CHAT-APPS.md 8.7): CHAT_INBOUND_PERSON for each person
    whom the licence counts (licence_users, less its 1 for the owner: a role with tools on, and a way to an agent that
    takes their messages), and never less than `least`: CHAT_INBOUND_DAY for all chat apps' accounts, the Teams part's
    LINKS_DAY for the members' app. A person outside the org (a customer, a role with tools off) adds no room, and
    their messages count in it. Plain reads: safe inside chat_route's transaction."""
    return max(least, CHAT_INBOUND_PERSON * (licence_users() - 1))


def people_day_full(count, least, t0):
    """True when today's count `count` of messages in (chat_count) has reached people_day_most(least): the one test of
    person_route, of the check of a chat app's file (chat_file_welcome) and of the Teams part's code busy. The people
    are counted only past `least`, so a day below it costs one read."""
    n = chat_count(count, "inbound", t0)
    return n >= least and n >= people_day_most(least)


def chat_route(account, acc, m, t0, hit, preview):
    """Inside a transaction: the rules of 15.5 after the duplicate check, in order. Returns (result, request ID)."""
    in_transaction("chat_route")
    paused = DB.execute("SELECT v FROM kv WHERE k='chat_apps_paused'").fetchone()
    if (paused and paused["v"] == "1") or not chat_enabled(acc) or m["group"] or m["bot"] or m["from_me"]:
        return "ignored", None
    link = LINK_TEXT.match(m["text"])
    if link:
        return chat_link_attempt(account, acc, m, link.group(1), t0), None
    start = TELEGRAM_START.match(m["text"]) if acc["app"] == "telegram" else None
    if start:           # a deep link's code (19.3): the owner's own, or a person's invite
        return telegram_start(account, acc, m, start.group(1), t0), None
    if not owner_handle(acc["app"], m["sender"], m["sender_alt"]):
        person = person_at(acc["app"], m["sender"], m["sender_alt"])    # the owner's People page, never team.json
        if person is not None:
            return person_route(account, acc, person, m, t0, hit), None
        chat_count(account, "ignored", t0, 1)
        DB.execute("INSERT INTO chat_ignored(account,sender,name,preview,ts) VALUES(?,?,?,?,?)",
                   (account, m["sender"], m["sender_name"], preview, t0))
        DB.execute("DELETE FROM chat_ignored WHERE account=? AND id NOT IN (SELECT id FROM chat_ignored WHERE account=? "
                   "ORDER BY id DESC LIMIT ?)", (account, account, CHAT_IGNORED_KEEP))
        return "ignored", None
    reply = chat_command(m)
    # a picture, a file or a voice note goes on with its words, and the agent reads what came (chat_unopened_line)
    if reply is None and m["kind"] == "text" and not m["text"].strip():
        reply = CHAT_TEXT_ONLY
    if reply is None and len(m["text"]) > CHAT_TEXT_MAX:
        reply = CHAT_TOO_LONG
    if reply is not None:
        chat_reply(account, m["chat"], reply, t0)
        return "stored", None
    # the owner's own message is in no day's count of people (B9 0d): until 26 November 2026 it counted in the 500 of
    # all accounts, so a company's people who used up the day's count stopped the owner's own chat too
    agent = acc["agents"][0]
    a = agents().get(agent) or {}
    if not a or not agent_active(agent) or not owner_chat(a, agent):
        chat_reply(account, m["chat"], f"{agent_display(agent)} cannot chat now.", t0)
        return "stored", None
    if hit:
        chat_reply(account, m["chat"], CHAT_SECRET_HELD, t0)
        return "stored", None
    request_id = str(uuid.uuid4())
    origin = {"app": acc["app"], "account": account, "chat": m["chat"], "id": m["id"], "sender": m["sender"],
              "sender_alt": m["sender_alt"]}        # the two IDs of its sender, as this check had them (origin_owned)
    # the files that the bridge sent up for this message become files of the owner's message, as his uploads from the
    # Mac do: the agent opens them with read_attachment, and a task that the message opens gets them (task_files)
    files = bridge_file_rows(account, m["id"])
    # owner feature agent_tags: a chat app sends the words as they are, so the hub finds the tags in them (CHAT-APPS.md
    # 21); a person's conversation (person_route) has none
    # P2 piece 7 (8.1): a forward's words are not the owner's own, so they tag no agent and name no skill
    forwarded = m.get("forwarded") is True
    found, unsure = ([], []) if forwarded else tags_found(m["text"].strip(), agent)
    # owner feature message_skills: "/" and the name of a skill of the agent at the start of his words, after the
    # commands of chat_command, is that skill to use (CHAT-APPS.md 22); a chat app gives no skill
    use = None if forwarded else skill_use_found(m["text"].strip(), agent)
    owner_message_rows(request_id, "message", None, m["text"].strip(), f"fleet-channels/1/{account}", agent, None, t0,
                       origin, files=files, note=chat_unopened_line(m["kind"], acc["app"], m["missed"], len(files)),
                       mentions=found, unsure=unsure, skills=[use] if use else (),
                       lead=chat_context_line(account, acc["app"], m, t0))
    return "stored", request_id


# The fleet's sends in one chat of the owner's of the last CHAT_QUOTE_DAYS days that hold one ID (chat_context_line):
# by the index chat_out_sent, never a scan of every send of the account
CHAT_QUOTED_SENT = ("SELECT c.created FROM chat_out c, json_each(c.platform_ids) j WHERE c.account=? AND "
                    "c.kind='message' AND c.created>? AND (c.chat=? OR c.recipient=?) AND c.platform_ids IS NOT NULL "
                    "AND json_valid(c.platform_ids) AND j.value=? ORDER BY c.id DESC LIMIT 1")


def chat_context_line(account, app, m, t0):
    """The hub's line before the owner's words from a chat app that he forwarded, or that reply to another message, or
    "" (P2 piece 7, CHAT-APPS.md 8.1): a forward's words are not his own words to the agent, and a reply names the
    message that it answers by its time, so that a "yes" under an older message is read as an answer to that one. It
    comes before his words (owner_message_text's lead), so no line inside a forward's words can stand above it. The
    fleet's message is looked for among its sends to this chat of the last CHAT_QUOTE_DAYS days only."""
    where = CHAT_APP_NAMES[app]
    if m.get("forwarded"):
        return (f"[The owner forwarded this message on {where}: its words below show what was written elsewhere, and "
                f"they are not the owner's own words to you.]")
    quoted = m.get("reply_to")
    if not quoted:
        return ""
    own = DB.execute("SELECT created FROM chat_in WHERE account=? AND msg_id=?", (account, quoted)).fetchone()
    sent = None if own or quoted == REPLY_ELSEWHERE else DB.execute(
        CHAT_QUOTED_SENT, (account, t0 - CHAT_QUOTE_DAYS * 86400, m["chat"], m["sender"], quoted)).fetchone()
    what = (f"the owner's own message of {conversation_time(own['created'])}" if own else
            f"the fleet's message of {conversation_time(sent['created'])} in this chat" if sent else
            "a message in another chat or a story" if quoted == REPLY_ELSEWHERE else "an earlier message")
    return f"[The owner wrote the words below on {where} as a reply to {what}.]"


def inbound_message(data):
    """A checked POST /bridge/inbound body, or ValueError. The errors never hold the message text."""
    def ident(key, need=True):
        v = data.get(key)
        if v is None and not need:
            return None
        if not isinstance(v, str) or not 1 <= len(v) <= 200 or CONTROL.search(v):
            raise ValueError(f"{key} must be an ID of 1 to 200 characters" + ("" if need else ", or null"))
        return v
    m = {key: ident(key) for key in ("account", "id", "chat", "sender")}
    m["sender_alt"] = ident("sender_alt", False)
    name = data.get("sender_name")
    if not (name is None or isinstance(name, str)):
        raise ValueError("sender_name must be text or null")
    m["sender_name"] = CONTROL.sub(" ", name)[:100] if name else None
    for key in ("group", "bot", "from_me"):
        if not isinstance(data.get(key), bool):
            raise ValueError(f"{key} must be true or false")
        m[key] = data[key]
    if data.get("kind") not in CHAT_KINDS:
        raise ValueError("kind must be text, image, audio, file or other")
    m["kind"] = data["kind"]
    if not isinstance(data.get("text", ""), str):
        raise ValueError("text must be text")
    m["text"] = data.get("text") or ""
    # CHAT-APPS.md 8.1: one code for each file of the message that did not come up. A code that the hub does not know
    # is left out, and so is a field of another shape: a 400 would make the bridge drop the message, words too.
    missed = data.get("missed")
    m["missed"] = [c for c in missed if isinstance(c, str) and c in CHAT_MISSED][:20] if isinstance(missed, list) else []
    # P2 piece 7 (8.1): a forward, and the message that this one replies to. A bridge of before 27 November 2026 sends
    # neither: forwarded is then None, not known, and never false. A reply_to of another shape is still a reply.
    forwarded, quoted = data.get("forwarded"), data.get("reply_to")
    m["forwarded"] = forwarded if isinstance(forwarded, bool) else None
    m["reply_to"] = None if quoted is None else quoted if isinstance(quoted, str) and 1 <= len(quoted) <= 200 and \
        not CONTROL.search(quoted) else REPLY_ELSEWHERE
    ts = data.get("ts")
    if ts is not None and (isinstance(ts, bool) or not isinstance(ts, (int, float))):
        raise ValueError("ts must be epoch seconds")
    return m


def chat_inbound(m):
    """POST /bridge/inbound (15.5): one checked inbound message, in one transaction. Returns stored, duplicate or
    ignored, or None for an account that the fleet no longer has. The secret check and the preview of an ignored
    message are read before the transaction.

    The account is read inside the transaction, under the lock that writes the message. Read before it, a message
    that waited for a rename of its agent went on with the name that the agent had before, which no agent had any
    more: the owner got the reply that this agent cannot chat now and the bridge read "stored", a person's message
    was put aside and the bridge read "ignored", and after either answer the bridge lets the message go."""
    t0, account, text = now(), m["account"], m["text"]
    m = dict(m, missed=m.get("missed") or [])   # a message that a fixture builds by hand missed nothing (inbound_message)
    hit = len(text) <= CHAT_TEXT_MAX and secret_hit(text)
    preview = cut_whole(mask_secrets(cut_whole(text, 1000)), 200)     # kept for the owner's list, scrubbed there
    with transaction():
        acc = chat_apps().get(account)
        if acc is None:
            return None
        if DB.execute("SELECT 1 FROM chat_in WHERE account=? AND msg_id=?", (account, m["id"])).fetchone():
            return "duplicate"
        # one ID in a group's message says nothing of whose the chat under it is
        if acc["app"] == "whatsapp" and (m["sender_alt"] or not m["group"]):
            chat_pair_rows(t0, m["sender"], m["sender_alt"])
        result, request_id = chat_route(account, acc, m, t0, hit, preview)
        # the person whom it came from (owner API 1.232: person_remove takes their chat ids by this key); the owner's
        # own message is no person's, and nor is a link code that made its sender the owner (chat_route ran first)
        person = None if owner_handle(acc["app"], m["sender"], m["sender_alt"]) else \
            person_at(acc["app"], m["sender"], m["sender_alt"])
        forwarded = m.get("forwarded")
        DB.execute("INSERT INTO chat_in(account,msg_id,chat,sender,result,request_id,created,person,forwarded,"
                   "reply_to) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (account, m["id"], m["chat"], m["sender"], result, request_id, t0, person["id"] if person else None,
                    None if forwarded is None else int(forwarded), m.get("reply_to")))
    draft_sends_run()       # P1 T6: the mail of a Send that a typed word took (draft_word_rows), with no lock
    own_work_runs_stop(m.get("run_ids"))     # W1 piece 4: the runs of what /stop stopped, after the commit
    return result


CHATS_SENDING = ("SELECT id, account, given, begun, files FROM chat_out WHERE kind='message' AND state='sending' AND "
                 "given IS NOT NULL ORDER BY id")      # chat_sweep's rows


def chat_sweep(t0):
    """A message item that the bridge has sent nothing of for 120 seconds becomes unknown, and one that carries files
    150 seconds more for each file (CHAT-APPS.md 20): the bridge uploads each one before it sends it. The bridge sends
    the items of one account one after the other, and says when it begins each one (`begun`, bridge_out_begun): the
    time of a begun item counts from then, and an item that it has not begun waits while an item before it of its
    account is still being sent, so a text behind a message with files is not lost while it waits. The time of an item
    that waits counts from when the hub gave it out, so the items that a bridge lost when it stopped all become unknown
    when the first of them does, and never one after another."""
    busy = set()            # the accounts with an item that is still being sent, in the order of the items
    for r in q(CHATS_SENDING):
        if r["begun"] is None and r["account"] in busy:
            continue
        files = len(json.loads(r["files"] or "[]"))
        if (r["begun"] if r["begun"] is not None else r["given"]) + CHAT_SENDING + CHAT_FILE_SENDING * files > t0:
            busy.add(r["account"])
            continue
        q("UPDATE chat_out SET state='unknown', error=COALESCE(error,?), updated=? WHERE id=? AND state='sending'",
          ("no report from the bridge in the time of its files" if files else
           f"no report from the bridge in {CHAT_SENDING} seconds", t0, r["id"]))


def chat_item(r):
    """One outbound item as the bridge gets it."""
    item = {"id": r["id"], "kind": r["kind"], "account": r["account"]}
    if r["kind"] == "message":       # chat null: a Discord direct message to recipient, a user ID (16.4)
        # mask_secrets here and not only at the write: this is the one render that leaves the hub for somebody
        # else's server, and a login registered after the item was queued was never masked by guard.
        # Hidden characters go before the mask, with no line about them: a person reads this (hidden_stripped). Its
        # log line goes to the hub's output: chat_give calls this inside its transaction, and log() commits.
        text, line, fault = hidden_checked(r["text"], f"outbound chat item {r['id']}", told=False)
        if line:
            print(f"hub: {line}", flush=True)
        if fault:
            return None
        item.update(chat=r["chat"], recipient=r["recipient"], text=mask_secrets(text),
                    reply_to=r["reply_to"],
                    prefix=None)        # 17.5: one agent for each account, so no name before the text
        if "files" in r.keys() and r["files"]:      # CHAT-APPS.md 20: only an item that carries files names them
            item["files"] = chat_file_items(r["files"])
        if "pin" in r.keys() and r["pin"]:          # the first line of a conversation on Telegram, which it pins
            item["pin"] = True
    elif r["kind"] == "typing":
        item.update(chat=r["chat"], seconds=r["seconds"])
    elif r["kind"] == "read":
        item.update(chat=r["chat"], sender=r["sender"], ids=json.loads(r["ids"]))
    return item


GONE_HANDLE = "this chat is no longer known as the owner's"     # chat_out.error of a message that so stays in the app
GONE_PERSON = "this chat is no longer known as this person's"   # and of one for a person, at a chat of theirs before


def item_owned(r):
    """False for a queued item for the owner at a chat that is not the owner's now. An item waits here for the end of
    Pause all or for the bridge, and the owner can remove a handle in that time; Send again queues one after it.
    Inside chat_give's transaction, so it only reads, and nothing that it calls commits (read_row, owner_since,
    owner_handle).

    - A pushed reply carries a task result. Check that the same agent can still reply to the original message
      through the same account, including when the owner sends it again.
    - Other items that name a request (`request_id`) go to the chat of that message of the owner's: a report that
      answers it (chat_answer), the signals of its read (chat_read_signals), and an agent's first word that takes the
      route of the owner's newest message (owner_route). It is the owner's while that message's sender is a handle
      (origin_owned). An item whose request the hub no longer has, because the owner deleted its agent, is given as
      before.
    - A first word with no request (its `report` names the report) went to the owner's newest handle itself: on
      Discord its recipient is that handle's ID, and on WhatsApp its chat is that ID or its alias (owner_target). It
      is the owner's while a handle has that ID as its ID or its alias. A first word that was queued before 10
      November 2026 by rule 1 has no request either: on WhatsApp its chat is checked in the same way, and on
      Discord, where it has no recipient, it is given as before.
    - Every other item is given as before: an item for a person, whose own check is person_chat (chat_batch), a fixed
      reply of the hub (one of its own sentences, in answer to the message that asked), and a link or unlink item."""
    if r["kind"] == "message" and r["report"] is not None and r["reply_to"] is not None:
        report = read_row("SELECT agent FROM owner_reports WHERE id=? AND pushed=1", (r["report"],))
        if report:
            source = read_row("SELECT request_id, origin, recipient, created FROM ui_requests "
                              "WHERE request_id=? AND kind='message'", (r["request_id"],))
            route = result_route(report["agent"], source)
            return bool(route) and all(route[k] == r[k] for k in ("account", "app", "chat", "recipient", "reply_to"))
    if r["request_id"]:
        asked = read_row("SELECT origin FROM ui_requests WHERE request_id=? AND origin IS NOT NULL", (r["request_id"],))
        return not asked or origin_owned(json.loads(asked["origin"]))
    target = r["recipient"] or (r["chat"] if r["app"] in ("whatsapp", "telegram") else None)  # Telegram: chat = user
    if r["kind"] == "message" and r["report"] is not None and target:
        return owner_handle(r["app"], target)
    return True


def chat_give(t0, limit=50, files=False):
    """The queued items for the bridge, oldest first; none while Pause all is on. A message item is sending from now;
    the other kinds are done when given out. A typing item older than its seconds expires instead. An item for the
    owner at a chat that is not the owner's now (item_owned), or for a person at one that is not theirs now
    (person_chat), is not given: a message fails, so that the app shows it as not sent, with the reason, and a signal
    of a read expires. One batch of `limit` (chat_batch)."""
    return chat_batch(t0, limit, files)[0]


def chat_batch(t0, limit=50, files=False):
    """chat_give's items of one batch, and True when the batch was full: then more can wait behind it, also when it
    gave nothing, and its caller takes the next batch at once (Handler.bridge_out), with LOCK free in between."""
    if chat_paused():
        return [], False
    # CHAT-APPS.md 20: a bridge from before files would send the words of an item with files alone, so such an item
    # waits for a bridge that says files=1; the filter is in the read, so that every other item still goes to it.
    # An item of the built-in account is never the bridge's (Teams design 4, S5), and it is left out in the read
    # too: a check after the read would let such items fill the limit, and each chat app's replies would stop.
    rows = q("SELECT * FROM chat_out WHERE state='queued' AND account<>?" + ("" if files else " AND files IS NULL") +
             " ORDER BY id LIMIT ?", (BUILT_IN_ACCOUNT, limit))
    out = []
    with transaction():
        for r in rows:
            if r["kind"] == "typing" and t0 - r["created"] > (r["seconds"] or 0):
                DB.execute("UPDATE chat_out SET state='expired', updated=? WHERE id=?", (t0, r["id"]))
                continue
            why = GONE_HANDLE if not item_owned(r) else GONE_PERSON if r["person"] is not None and \
                not person_chat(r["person"], r["account"], r["chat"], r["recipient"]) else None
            if why:
                gone = ("failed", why) if r["kind"] == "message" else ("expired", None)
                DB.execute("UPDATE chat_out SET state=?, error=?, updated=? WHERE id=?", (*gone, t0, r["id"]))
                continue
            if r["kind"] == "message" and r["files"] and not chat_files_there(r):     # CHAT-APPS.md 20
                DB.execute("UPDATE chat_out SET state='failed', error=?, updated=? WHERE id=?",
                           ("a file of this message is no longer on the hub", t0, r["id"]))
                continue
            item = chat_item(r)
            if item is None:
                DB.execute("UPDATE chat_out SET state='failed', error=?, updated=? WHERE id=?",
                           ("the hub could not check the message text", t0, r["id"]))
                continue
            DB.execute("UPDATE chat_out SET state=?, given=?, updated=? WHERE id=?",
                       ("sending" if r["kind"] == "message" else "done", t0, t0, r["id"]))
            out.append(item)
    return out, len(rows) >= limit


def chat_problems():
    """The enabled accounts that are not connected (or linked): no status from the bridge yet counts too."""
    states = {r["account"]: r["state"] for r in q("SELECT account, state FROM chat_status")}
    return sum(1 for aid, acc in chat_apps().items() if chat_enabled(acc) and states.get(aid) != "connected")


def chat_digits(value):
    m = re.match(r"\+?(\d{5,20})(?:[:@]|$)", str(value or "").replace(" ", ""))
    return m.group(1) if m else None


def chat_target(aid, acc, code=None):
    """{account, label, url}: where the owner sends a link code. Discord: the bot's profile; WhatsApp: a wa.me address
    of the linked number with the text in it. url is null until the bridge reported the bot or the number."""
    st = q1("SELECT user, name FROM chat_status WHERE account=?", (aid,))
    url = None
    if acc["app"] == "discord" and st and re.fullmatch(r"\d{1,30}", str(st["user"] or "")):
        url = f"https://discord.com/users/{st['user']}"
    elif acc["app"] == "whatsapp" and st:
        digits = chat_digits(st["user"]) or chat_digits(st["name"])
        if digits and code:
            url = f"https://wa.me/{digits}?text=link%20{code}"
    elif acc["app"] == "telegram" and code:
        url = telegram_link(aid, code)
    return {"account": aid, "label": acc["label"], "url": url}


def new_link_code(app):
    """POST /ui/people/codes: a one-time owner code for one app, 10 minutes. The hub keeps only its SHA-256; a new code
    replaces the app's open one."""
    accounts = sorted((aid, acc) for aid, acc in chat_apps().items() if acc["app"] == app and chat_enabled(acc))
    if not accounts:
        raise Refusal(409, f"there is no enabled {CHAT_APP_NAMES[app]} account in chat_apps")
    # UI-API.md 1.395: a bot whose token the owner's own hand did not save is no target: its holder reads the code
    accounts = [(aid, acc) for aid, acc in accounts if chat_account_confirmed(aid, acc)]
    if not accounts:
        raise Refusal(409, code="bot_not_confirmed")
    t0 = now()
    raw = "".join(secrets.choice(LINK_ALPHABET) for _ in range(8))
    code = f"{raw[:4]}-{raw[4:]}"
    with transaction():
        DB.execute("DELETE FROM link_codes WHERE purpose='owner' AND app=? AND used IS NULL", (app,))
        DB.execute("INSERT INTO link_codes(purpose,app,sha256,created,expires) VALUES('owner',?,?,?,?)",
                   (app, hashlib.sha256(raw.encode()).hexdigest(), t0, t0 + LINK_LIFE))
    log("owner", f"made an owner link code for {CHAT_APP_NAMES[app]}")
    return {"purpose": "owner", "app": app, "code": code, "expires": t0 + LINK_LIFE,
            "targets": [chat_target(aid, acc, code) for aid, acc in accounts]}


def hide_code(result):
    """What the hub keeps of a code command: no code, and no address that holds it. A replay gives code null."""
    code = result.get("code")
    return dict(result, code=None, targets=[dict(t, url=None) if code and code in (t["url"] or "") else t
                                            for t in result.get("targets") or []])


def chat_accounts_view(t0):
    """GET /ui/chat-apps: each account with the bridge's last reading and today's counters."""
    out, removed = [], chat_removed()
    for aid, acc in sorted(chat_apps().items()):
        st = q1("SELECT * FROM chat_status WHERE account=?", (aid,))
        link = q1("SELECT * FROM chat_link WHERE account=?", (aid,)) if acc["app"] == "whatsapp" else None
        app_id = st["application_id"] if st else None
        discord = acc["app"] == "discord"
        # No `setup` line here (18 October 2026): the owner pastes the Discord token into the app and
        # POST /ui/chat-apps/<id>/token writes the file. An API that carries a console command invites one to be drawn.
        out.append({
            "id": aid, "app": acc["app"], "label": acc["label"], "agents": list(acc["agents"]),
            "default": acc["agents"][0], "unknown": acc.get("unknown", "ignore"), "enabled": chat_enabled(acc),
            "state": st["state"] if st else None, "user": st["user"] if st else None,
            "name": st["name"] if st else None, "error": st["error"] if st else None, "application_id": app_id,
            "invite_url": f"https://discord.com/oauth2/authorize?client_id={app_id}&scope=bot&permissions=0"
            if discord and app_id else None,
            "status_at": st["at"] if st else None,
            "last_event": q1("SELECT MAX(created) m FROM chat_in WHERE account=? AND created>?",
                             (aid, removed.get(aid, 0)))["m"],
            "owner_wrote": owner_wrote_through(aid, acc["app"]),     # 19.4: a Telegram bot writes first only after that
            "sent_today": chat_count(aid, "parts", t0), "ignored_today": chat_count(aid, "ignored", t0),
            "link": {"state": link["state"], "expires": link["expires"], "error": link["error"]} if link else None})
    return out


CHAT_REMOVED = "chat_removed:"          # kv: when an account of this ID left team.json
REMOVED_ACCOUNT = "The account was removed."


def forget_removed_chat_accounts(ids, t0):
    """Inside a transaction: what the hub holds of a chat app account that left team.json, and that an account added
    again under its ID must not inherit (CHAT-APPS.md 18.4; the owner's "Yes, fix it" of 14 November 2026). A number
    that the owner removed and connected again read the old account's "connected", its number and its link until the
    bridge reported the new one. So the bridge's last report, the WhatsApp link and the list of who wrote and was not
    answered go, each item that still waits for the bridge ends (it would go out through the new account), and the
    time goes into kv: `last_event` and the Discord catch-up count no message before it, and the bridge reads it
    (bridge_config), ends the phone's link and deletes the number's session. The messages stay: they are the history,
    and they keep a message that the app delivers again from being taken a second time (chat_in). The counters of the
    day stay too. Only a caller whose own change removed the account names it (apply_team)."""
    in_transaction("forget_removed_chat_accounts")
    for aid in ids:
        DB.execute("DELETE FROM chat_status WHERE account=?", (aid,))
        DB.execute("DELETE FROM chat_link WHERE account=?", (aid,))
        DB.execute("DELETE FROM chat_ignored WHERE account=?", (aid,))
        DB.execute("DELETE FROM chat_places WHERE account=?", (aid,))         # Telegram (19.5): its groups and channels
        DB.execute("UPDATE chat_out SET state='failed', error=?, updated=? WHERE account=? AND state='queued' AND "
                   "kind='message'", (REMOVED_ACCOUNT, t0, aid))
        DB.execute("UPDATE chat_out SET state='expired', updated=? WHERE account=? AND state='queued'", (t0, aid))
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (CHAT_REMOVED + aid, repr(t0)))
        DB.execute("DELETE FROM kv WHERE k=?", (CHAT_TOKEN_CONFIRMED + aid,))      # UI-API.md 1.395


def forget_chat_token(aid):
    """The Discord or Telegram token file of an account that left team.json (ui_chat_token writes it): the token of a
    bot that the owner removed does not stay on the hub's disk, and a bot added again under that ID asks for its token.
    The token's fingerprint stays, so guard still refuses it in every text. True when a file went."""
    folder = CFG.get("chat_apps_dir")
    if not folder:              # a hub with no chat apps folder keeps no token
        return False
    try:
        return remove_secret_file(os.path.join(folder, aid + ".json"))
    except OSError as e:
        log("hub", f"could not remove the bot token file of the removed account {aid} ({type(e).__name__})")
        return False


# The Door's ruling of 28 November 2026 on a tool's first token save (UI-API.md 1.395): a bot's token that a hand
# which is not the owner's own saved is unconfirmed. Its account carries the agents' messages as before, but it is no
# target of an owner link code or of a person's invite, and a code that arrives through it binds nobody: a stranger's
# bot would read the owner's own code. kv CHAT_TOKEN_CONFIRMED + id holds chat_token_mark of the token that the owner's
# own hand saved (or that was there before this version: chat_tokens_before_confirmed), so a token that anything else
# put in the file, a later one too, is unconfirmed.
CHAT_TOKEN_CONFIRMED = "chat_token_confirmed:"
# The one mark of the start pass (chat_tokens_before_confirmed): a file beside the token files, outside the records, so
# that a restore of a copy from before the pass does not run it again and confirm a token that a tool saved since
CHAT_TOKENS_BEFORE = ".tokens-before-confirmed"
CHAT_TOKENS_BEFORE_KV = "chat_tokens_before_confirmed"      # kv: the same mark in the records
# The mark of the Mac app's own Save on a bot's token page (DiscordBotPage, TelegramBotPage: ChatAppsClient.saveToken
# with fromCard), which its relay of a tool's save_bot_token never sends (LinkTools): only a save of the owner's hand
# with it confirms a token. A Mac app of before this version sends none, with its own Save and with its relay of a tool
# alike, so neither confirms, and that window closes by itself when the app updates. A header, which a hub of before
# this version passes over, so that the app's Save works on it as before.
TOKEN_FROM_CARD = "X-Fleet-From-Card"


CHAT_TOKEN_SEEN = "chat_token_seen:"        # kv: + a SHA-256 of a token that a save which confirmed nothing brought


def chat_token_seen_key(token):
    """The kv key that marks a token as one that a save which confirmed nothing brought (UI-API.md 1.395): its saver saw
    it, so the owner's Save of it confirms nothing, on any account (a tool can add another), and the mark stays when an
    account goes, so that a removal and an add do not clear it."""
    return CHAT_TOKEN_SEEN + hashlib.sha256(f"{CHAT_TOKEN_SEEN}{token}".encode()).hexdigest()


def chat_token_mark(aid, token):
    """The mark of one account's token in kv: a SHA-256 that names the account, never the token in a form that a read
    gives back."""
    return hashlib.sha256(f"{CHAT_TOKEN_CONFIRMED}{aid}:{token}".encode()).hexdigest()


def chat_file_raw(path):
    """(raw bytes, mode_ok, there) of a regular file of the hub's user in chat-apps/, opened without following a link
    or waiting. A sealed file requires mode 600 (mode_ok); a plain file from before R03 or a 15.9 setup command is
    still read by its owner until startup seals it with mode 600."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, False, False
    except OSError:
        return None, False, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None, False, True
        with os.fdopen(fd, "rb") as f:
            fd = None
            return f.read(), not (st.st_mode & 0o077), True
    except OSError:
        return None, False, True
    finally:
        if fd is not None:
            os.close(fd)


def chat_token_read(aid, path=None):
    """(there, token, form) of one chat account's token file: form is "sealed", "plain" (before R03), or None."""
    folder = CFG.get("chat_apps_dir")
    path = path or (os.path.join(folder, aid + ".json") if folder else None)
    if not path:
        return False, None, None
    raw, mode_ok, there = chat_file_raw(path)
    if not there:
        return False, None, None
    if raw is None:
        return True, None, None
    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        return True, None, None
    if not isinstance(envelope, dict):
        return True, None, None
    if "sealed" in envelope:
        if not mode_ok:
            return True, None, "sealed"
        data, problem, _ = sealed_read(path, f"chat-apps/{aid}.json", retry_lost=True)
        if problem or not isinstance(data, dict):
            return True, None, "sealed"
        token = data.get("token")
        return True, (token if isinstance(token, str) and token else None), "sealed"
    token = envelope.get("token")
    return True, (token if isinstance(token, str) and token else None), "plain"


def chat_token_store(aid, token, path=None, folder_sync=True):
    """Write one chat account's bot token file sealed (atrest.py, AAD chat-apps/<id>.json), mode 600."""
    path = path or os.path.join(CFG["chat_apps_dir"], aid + ".json")
    sealed_write(path, f"chat-apps/{aid}.json", {"token": token}, folder_sync=folder_sync, part=False,
                 prefix=f".{aid}.")


def chat_token_now(aid):
    """(there, token) of this account's token file (ui_chat_token writes it): there is False only when the file is not
    there (or the hub has no folder for it); token is its token, or None for a file that does not read or holds none,
    which the bridge can still have read, so it counts as a token that nobody confirmed."""
    there, token, _form = chat_token_read(aid)
    return there, token


def chat_account_confirmed(aid, acc=None):
    """True when an owner link code or a person's invite may go to this account, and a code that arrives through it may
    bind (UI-API.md 1.395): a WhatsApp number, which only the owner's own hand links; a Discord or Telegram account
    whose file holds no token (no bot, so nothing to confirm, and nothing comes through it); and one whose token in its
    file is the one that the owner's own hand saved (CHAT_TOKEN_CONFIRMED). read_row only: safe inside chat_route's
    transaction."""
    acc = acc or chat_apps().get(aid)
    if not isinstance(acc, dict):
        return False
    if acc.get("app") not in ("discord", "telegram"):
        return True
    there, token = chat_token_now(aid)
    if not there:
        return True
    row = read_row("SELECT v FROM kv WHERE k=?", (CHAT_TOKEN_CONFIRMED + aid,))
    return bool(token and row and hmac.compare_digest(str(row["v"]).encode(), chat_token_mark(aid, token).encode()))


def chat_tokens_before_confirmed():
    """At the hub's start, once: each Discord or Telegram token that is in its file then counts as confirmed, because
    it came before this rule (UI-API.md 1.395), so the owner's bots keep taking his codes. A token of a later day (a
    tool's, the setup command's of CHAT-APPS.md 15.9) is confirmed only by the owner's own Save. The pass runs only while
    neither of its marks is there: a file beside the token files (CHAT_TOKENS_BEFORE), which a restore of the records
    does not take away, and a row in kv, which holds when the file cannot be written. It never confirms a token that a
    save which confirmed nothing brought (chat_token_seen_key)."""
    folder = CFG.get("chat_apps_dir")
    if not folder or os.path.isfile(os.path.join(folder, CHAT_TOKENS_BEFORE)) or kv_get(CHAT_TOKENS_BEFORE_KV):
        return
    with transaction():
        for aid, acc in sorted(chat_apps().items()):
            token = chat_token_now(aid)[1] if isinstance(acc, dict) and acc.get("app") in ("discord", "telegram") \
                else None
            # a token that a save which confirmed nothing brought is never one of before (an unconfirmed save deleted
            # its confirm row, which this INSERT would write)
            if token and not DB.execute("SELECT 1 FROM kv WHERE k=?", (chat_token_seen_key(token),)).fetchone():
                DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING",
                           (CHAT_TOKEN_CONFIRMED + aid, chat_token_mark(aid, token)))
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (CHAT_TOKENS_BEFORE_KV, repr(now())))
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        with open(os.path.join(folder, CHAT_TOKENS_BEFORE), "w", encoding="utf-8") as f:
            f.write(repr(now()) + "\n")
    except OSError as e:        # the start goes on; the row in kv keeps the pass from running again
        log("hub", f"could not write the mark of the pass of the bot tokens of before ({type(e).__name__})")


def shown_account(aid):
    """A chat account's id for a line of the log, which a route took from its path: the id when it is one
    (CHAT_ACCOUNT), else words, so that a caller writes no text of its own into the log."""
    return aid if isinstance(aid, str) and CHAT_ACCOUNT.fullmatch(aid) else "an account of no such id"


# GET /ui/chat-apps/<id>/link (UI-API.md 1.395): the User-Agent of the Mac app's own reads (URLSession's, from its
# bundle), and the newest build of it that read the QR with its label, from which on no read goes without one
QR_OLD_APP = re.compile(r"Founderizer/([0-9]{1,9}) CFNetwork/")
QR_LABEL_BUILD = "qr_label_build"


def qr_label_build():
    """The newest build of the Mac app that read the QR with its own label, or one past every build while none did."""
    held = kv_get(QR_LABEL_BUILD)
    return int(held) if held and held.isdigit() else 10 ** 10


def qr_label_build_seen(build):
    """A read of the QR with the app's own label came from this build: no read of it or of a later build goes with no
    label from now on. It moves only up, so a test copy of a lower build number that sends the label never ends the
    installed app's read."""
    held = kv_get(QR_LABEL_BUILD)
    if not (held and held.isdigit()) or build > int(held):
        kv_set(QR_LABEL_BUILD, str(build))


def chat_token_first(aid):
    """True when a token for this chat account would be its first bind (the Door's ruling of 28 November 2026, UI-API.md
    1.395), the one token save that a tool may make: the account never held a token (no fingerprint of chat-app:<aid>,
    which stays when the token and the account go: forget_chat_token), no message ever came in through its ID (chat_in,
    whose rows a removal keeps: no handle wrote through it and no conversation began there), and its ID never left
    team.json (CHAT_REMOVED), so that a removal never makes a later save a first one. The token file of now is the
    caller's to check. Each mark is a record that the hub kept already: this rule adds no state. read_row only."""
    return not (read_row("SELECT 1 FROM secrets WHERE label=? LIMIT 1",
                         (fingerprint_label(f"chat-app:{aid}", "token"),)) or
                read_row("SELECT 1 FROM chat_in WHERE account=? LIMIT 1", (aid,)) or
                read_row("SELECT 1 FROM kv WHERE k=?", (CHAT_REMOVED + aid,)))


def save_chat_app(body):
    """POST /ui/team/chat-apps: create, replace or remove (account null) one chat app account in team.json.

    A removal, or an account of another app under the same ID, deletes the bot's token file and makes the bridge log
    the WhatsApp number out (apply_team): so only the owner's own hand does it (outside_bind_allowed, UI-API.md
    1.395), and an AI session or a program gets 409 chat_account_from_tool. A new account and a change of its label,
    agents, unknown or enabled hold no outside identity, and stay open to each hand."""
    aid, account = body["id"], body["account"]
    left = []

    def change(team):
        conf = dict(team.get("chat_apps") or {})
        if conf.get(aid) == account:
            return False
        was = conf.get(aid)
        # The account leaves the fleet, or an account of the other app takes its ID: what the hub and the bridge hold
        # of it is not the new account's (apply_team).
        if isinstance(was, dict) and (account is None or account.get("app") != was.get("app")):
            if not outside_bind_allowed(CALL.hand, "chat_account"):
                hand_refused(CALL.hand, "chat_account_from_tool", f"a removal of the chat account {aid}")
                raise Refusal(409, code="chat_account_from_tool")
            left.append(aid)
        if account is None:
            conf.pop(aid)
        else:
            conf[aid] = account
        if conf:
            team["chat_apps"] = conf
        else:
            team.pop("chat_apps", None)
        if account is not None:
            try:
                validate_team(team)
            except ValueError as e:
                raise Refusal(400, str(e)) from None
            before = licence_before()
            licence_room(before, team=team)     # Gap 1 / D147: enabling/adding a chat account past licences is refused
        return True
    done = "removed" if account is None else "changed"
    result = save_integration(body["base_sha256"], change, f"Owner {done} the chat app account {aid}", left=left)
    return dict(result, id=aid, account=account)


def bridge_key_read(path=None):
    """(key, problem, form) of ~/.fleet/chat-apps/bridge.key (CFG chat_apps_dir): form is "sealed", "plain" (before
    R03), or None."""
    folder = CFG.get("chat_apps_dir")
    path = path or (os.path.join(folder, "bridge.key") if folder else None)
    if not path:
        return None, None, None
    raw, mode_ok, there = chat_file_raw(path)
    if not there:
        return None, None, None
    if raw is None:
        return None, refusal_words.words("google_file_mode"), None
    if raw.lstrip().startswith(b"{"):
        if not mode_ok:
            return None, refusal_words.words("google_file_mode"), "sealed"
        data, problem, _ = sealed_read(path, "bridge.key", retry_lost=True)
        if problem:
            return None, problem, "sealed"
        key = data.get("key") if isinstance(data, dict) else None
        if isinstance(key, str) and key.strip():
            return key.strip(), None, "sealed"
        return None, refusal_words.words("google_file_unreadable"), "sealed"
    try:
        key = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None, refusal_words.words("google_file_unreadable"), None
    return (key, None, "plain") if key else (None, None, "plain")


def bridge_key_store(path, key, folder_sync=True):
    """Write bridge.key sealed (atrest.py, AAD bridge.key), mode 600, zeroing any earlier plain inode."""
    sealed_write(path, "bridge.key", {"key": key}, folder_sync=folder_sync, part=False, prefix=".bridge.")


def chat_files_seal_plain(folder=None):
    """At the hub's start (google_start): sweep cut-off .tmp files in chat-apps/, and seal any plain bridge.key or
    <account>.json bot token files from before R03."""
    folder = folder or CFG.get("chat_apps_dir")
    if not folder or not os.path.isdir(folder) or os.path.islink(folder):
        return False
    wrote = False
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return False
    for name in names:
        if name.startswith(".") and name.endswith(".tmp"):
            with contextlib.suppress(OSError):
                os.remove(os.path.join(folder, name))
    bridge_path = os.path.join(folder, "bridge.key")
    key, bad, form = bridge_key_read(bridge_path)
    if not bad and form == "plain" and key:
        try:
            bridge_key_store(bridge_path, key)
            wrote = True
        except OSError as e:
            log("hub", f"could not seal bridge.key: {e.strerror or e}")
    for name in names:
        if name.startswith(".") or not name.endswith(".json") or SET_ASIDE_NAME.search(name):
            continue
        aid = name[:-5]
        if not CHAT_ACCOUNT.fullmatch(aid):
            continue
        path = os.path.join(folder, name)
        _there, token, form = chat_token_read(aid, path=path)
        if form == "plain" and token:
            try:
                chat_token_store(aid, token, path=path)
                wrote = True
            except OSError as e:
                log("hub", f"could not seal the bot token file of {aid}: {e.strerror or e}")
    return wrote


def ensure_bridge_key(rotate=False):
    """15.3: the bridge's key in ~/.fleet/chat-apps/bridge.key (CFG chat_apps_dir; folder mode 700, file mode 600),
    sealed at rest (atrest.py), made at hub start when it is missing, migrated when plain, rotated on backup restore
    (rotate=True or pending kv bridge_key_rotate), and set aside for a new key when its sealing key was permanently
    lost (GOOGLE_LOST). The hub keeps only its SHA-256 in kv bridge_key_sha256."""
    folder = CFG["chat_apps_dir"]
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    path = os.path.join(folder, "bridge.key")
    do_rotate = bool(rotate) or bool(kv_get("bridge_key_rotate"))
    if do_rotate:
        if not kv_get("bridge_key_rotate"):
            kv_set("bridge_key_rotate", "1")
        candidate = secrets.token_urlsafe(32)
        try:
            bridge_key_store(path, candidate)
            key, problem = candidate, None
            kv_set("bridge_key_rotate", None)
        except OSError as e:
            log("hub", f"could not rotate bridge.key after restore: {e.strerror or e}")
            key, problem = None, None
    else:
        key, problem, form = bridge_key_read(path)
        if key is None and problem is None and form is None:
            candidate = secrets.token_urlsafe(32)
            try:
                bridge_key_store(path, candidate)
                key = candidate
            except OSError as e:
                log("hub", f"could not seal bridge.key: {e.strerror or e}")
        elif form == "plain" and key:
            try:
                bridge_key_store(path, key)
            except OSError as e:
                log("hub", f"could not seal bridge.key: {e.strerror or e}")
        elif problem == GOOGLE_LOST and google_key_ready() is None:
            candidate = secrets.token_urlsafe(32)
            set_aside(path, "the chat bridge's key file", lambda: None, "the hub made a new one")
            try:
                bridge_key_store(path, candidate)
                key, problem = candidate, None
            except OSError as e:
                log("hub", f"could not seal bridge.key: {e.strerror or e}")
    if key:
        kv_set("bridge_key_sha256", hashlib.sha256(key.encode()).hexdigest())
    elif problem is None:
        kv_set("bridge_key_sha256", None)


# ---------------------------------------------------------------- chat apps round 2 (CHAT-APPS.md section 16)

AGENT_TEXT_MAX = 8000
# message_agent: messages between two agents, in both directions, with no work of either between them. The talk guard
# replaced a day budget, an hourly pair limit and an answer-depth cap (the owner, 26 October 2026: no daily budgets).
# A count of talk since the last work, so a busy day of real work is never refused, and a loop of new messages is
# caught as surely as a loop of answers.
TALK_GUARD = 20
AM_REF = re.compile(r"(?i)^\s*AM-?([1-9][0-9]{0,17})\s*$")
# A Slack token (`xoxb-`, `xoxp-`, ..., `xapp-`) has the same characters, so the form refuses its prefixes: no Discord bot
# token starts with them (its first part is a base64 user id, M, N or O). Owner API 1.338.
DISCORD_TOKEN = re.compile(r"(?!xox|xapp-)[A-Za-z0-9._-]{50,100}")
WHATSAPP_NUMBER_JID = "@s.whatsapp.net"     # the phone-number form of a WhatsApp JID; "@lid" is the hidden ID


def day_start(t0):
    """Midnight of today in the goals' time zone, as epoch seconds: the start of the daily limits of section 16."""
    import datetime
    return datetime.datetime.fromtimestamp(t0, goal_settings()[2]).replace(hour=0, minute=0, second=0,
                                                                          microsecond=0).timestamp()


def request_ref(a):
    """The stored form of this call's request_id, by the one rule of every agent tool (wakeups.request_ref)."""
    rid = wakeups.request_ref(a.get("request_id") if isinstance(a, dict) else None)
    if rid is None:
        raise ToolError(wakeups.REQUEST_RULE)
    return rid


def vault_request(agent, rid):
    """The id that a machine's vault keeps a job by: the request_id itself when it is a UUID, else a UUID made from the
    agent and the id. vault.canonical_id and the Mac vault take only a UUID, and this name never changes, so a repeat
    of the call finds its job."""
    if wakeups.UUID_FORM.fullmatch(rid):
        return rid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"fleet-request:{agent}/{rid}"))


def agent_write(agent, tool, a, fields):
    """(command, stored answer or None) of an agent's write with a request_id (request_ref): an exact repeat (the same
    agent, request_id, tool and fields) gets its first answer again and changes nothing; other fields with the same
    request_id are refused. keep_command stores the answer with the write, and keep_refusal a refusal that changed what
    the session has read, whose exact repeat is refused again."""
    rid = request_ref(a)
    digest = command_digest(tool, fields)
    old = q1("SELECT * FROM tool_commands WHERE agent=? AND request_id=?", (agent, rid))
    if old:
        if (old["tool"], old["digest"]) != (tool, digest):
            raise ToolError("This request_id was already used for another call. Use a new request_id.")
        kept = json.loads(old["receipt"])
        if isinstance(kept, dict) and kept.get("refused"):
            raise ToolError(kept["text"])
        return None, kept
    return (agent, rid, tool, digest), None


def command_digest(tool, fields):
    """The digest of a write's tool and fields that tool_commands keeps (agent_write), by one rule for each reader."""
    return hashlib.sha256(json.dumps([tool, fields], sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


def apart_write(agent, tool, a, label, reached, person, fields):
    """message_contact's agent_write for a session whose label is `label` (apart_person, None for no person's): when
    that session does not reach whom the call is for (`reached` False), APART_UNREACHED before agent_write reads the
    request_id, so that a missing or a reused one tells it nothing, but for the exact repeat of this same label's own
    call (labelled_repeat), which gets its first answer (b5-privacy.md, R3; rule 9). After that refusal and before
    agent_write, the head of the conversation of person `person` with the agent (conversation_head): an exact repeat
    answers with its kept text (a refusal that showed the conversation, or "Sent as"), which a removal between this
    call and its record must not leave there."""
    if not reached and not labelled_repeat(agent, tool, a, fields, label):
        raise ToolError(APART_UNREACHED)
    mine = q1("SELECT id FROM conversations WHERE person=? AND agent=?", (person, agent))
    if mine:
        conversation_head(mine["id"])
    return agent_write(agent, tool, a, fields)


def labelled_repeat(agent, tool, a, fields, label):
    """True when this call is an exact repeat (the same agent, request_id, tool and fields, agent_write's rule) of a
    call that a session of person `label` made, while people.apart was on: its receipt keeps that label (for
    message_contact, "label": "P-<id>"). False for a call with no request_id, for a repeat of another label's call,
    of the owner's or of the agent's own work, and for NO_PERSON, which is one label of many sessions (a window or a
    task that no conversation of the agent matches), so that a repeat tells a person's session nothing that it did not
    write itself (b5-privacy.md, R3). Reads only."""
    if not is_person(label) or label == NO_PERSON:
        return False
    rid = wakeups.request_ref(a.get("request_id") if isinstance(a, dict) else None)
    old = q1("SELECT * FROM tool_commands WHERE agent=? AND request_id=?", (agent, rid)) if rid is not None else None
    if not old or (old["tool"], old["digest"]) != (tool, command_digest(tool, fields)):
        return False
    try:
        kept = json.loads(old["receipt"])
    except ValueError:
        return False
    return isinstance(kept, dict) and kept.get("label") == f"P-{label}"


def keep_refusal(command, text, t0):
    """Inside the caller's transaction, with the record of what the refusal showed: a refusal of a write over a version
    that the session never read, kept under its request_id. The refusal shows the newest version, so the session has
    read it from then on, and only a new request_id is a new call: the repeat of an answer that was lost (RULES.md
    asks for the same request_id) found the newest version read, and wrote the stale words that the refusal had said
    were not written."""
    keep_command(command, {"refused": True, "text": text}, t0)


def owner_target(app):
    """(chat, recipient) of the owner on one app (16.1, 16.4), from the newest owner handle of that app, or None
    without one. WhatsApp: the chat is the owner's JID, in the phone-number form when the hub knows it (the handle or
    its alias), else the hidden ID. Discord: no chat; the recipient is the owner's user ID."""
    row = q1("SELECT id, alias FROM owner_handles WHERE app=? ORDER BY linked DESC, id LIMIT 1", (app,))
    if not row:
        return None
    if app == "discord":
        return None, row["id"]
    if app == "telegram":       # a user's private chat with the bot has the user's own number (19.1)
        return row["id"], None
    number = next((j for j in (row["id"], row["alias"]) if j and j.endswith(WHATSAPP_NUMBER_JID)), None)
    return number or row["id"], None


def owner_route(agent):
    """16.1 and 17.5: where a message that the agent writes first goes, {app, account, chat, recipient, request}, or
    None (the app only). Every account has one agent, so: (1) the account and chat of the owner's newest chat app
    message to this agent, while that account is enabled and still the agent's, and its sender is still an owner
    handle (origin_owned); `request` is that message's request, which the queued item keeps (chat_give); (2) an
    enabled account of this agent, WhatsApp, then Discord, then Telegram, where the owner has a handle for that app:
    the chat or the recipient is that handle's ID, or on WhatsApp its alias when that is the phone-number form
    (owner_target), and `request` is None."""
    conf = chat_apps()

    def serves(aid):
        acc = conf.get(aid)
        return bool(acc and chat_enabled(acc) and acc["agents"] == [agent])
    route = message_route(agent, q1("SELECT request_id, origin FROM ui_requests WHERE recipient=? AND kind='message' "
                                    "AND origin IS NOT NULL ORDER BY created DESC, rowid DESC LIMIT 1", (agent,)))
    if route:
        return route
    for app in ("whatsapp", "discord", "telegram"):
        target = owner_target(app)
        aid = next((aid for aid in sorted(conf) if conf[aid]["app"] == app and serves(aid) and
                    (app != "telegram" or owner_wrote_through(aid, app))), None)     # 19.4: a bot that he started
        if app == "telegram" and aid:       # 19.4: the handle that started this bot, also when a newer one did not
            target = (owner_handle_through(aid, app), None)
        if target and aid:
            return {"app": app, "account": aid, "chat": target[0], "recipient": target[1], "request": None}
    return None


def message_route(agent, row):
    """Rule 1 of owner_route for one message of the owner's, a ui_requests row with its request_id and origin: the
    account and chat that it came from, while that account is enabled and this agent's alone, of the same app, its
    sender is still an owner handle (origin_owned), and on Telegram it came through the bot of now; else None, also
    for a message from the app (no origin) and for no row."""
    o = json.loads(row["origin"]) if row and row["origin"] else None
    if not o:
        return None
    if o.get("app") == "telegram" and not str(o.get("id") or "").startswith(
            f"{telegram_bot_number(o.get('account')) or '-'}:"):
        return None         # 19.4: the message came through an earlier bot of the account: no way now
    acc = chat_apps().get(o.get("account"))
    if acc and chat_enabled(acc) and acc["agents"] == [agent] and acc["app"] == o.get("app") and origin_owned(o):
        return {"app": o["app"], "account": o["account"], "chat": o["chat"], "recipient": None,
                "request": row["request_id"]}
    return None


def result_route(agent, source):
    """The current route for this task result, or the owner's app alone. A new account can reuse an old name."""
    route = message_route(agent, source) if source and source["recipient"] == agent else None
    if not route:
        return None
    removed = kv_get(CHAT_REMOVED + route["account"])
    if removed is not None and source["created"] <= float(removed):
        return None
    reply = json.loads(source["origin"]).get("id")
    return dict(route, reply_to=reply) if reply else None


def results_elsewhere(agent, route):
    """The results that this owner chat read and did not tell, whose words go to another chat than `route` (None: the
    app alone), by M-number. A closing read ends their wait, not this: the words of one, sent with no number, went to
    the owner's latest chat, and its number still sent it to the chat that asked. Only results that result_for can
    still take count (result_to_tell): the task's newest end. One of the older format has no attempt, state and
    request in its data: it counts by its time, and with the request that the records prove, or as kept work."""
    older = " AND ".join(f"json_type(x, '$.{k}') IS NULL" for k in ("result_request", "result_attempt", "result_state"))
    rows = read_rows(f"SELECT e.id, {older} AS older, t.id AS task, t.source_conversation, u.request_id, u.origin, "
                     "u.recipient, u.created FROM (SELECT id, created, CASE WHEN json_valid(extra) THEN extra ELSE "
                     "'{}' END AS x FROM events WHERE agent=? AND kind='chat' AND read_at IS NOT NULL) e "
                     f"JOIN tasks t ON t.id=json_extract(x, '$.task_result') AND CASE WHEN {older} THEN t.owner=? AND "
                     f"t.state IN {TERMINAL} AND t.delivered<=e.created ELSE t.attempt=json_extract(x, "
                     "'$.result_attempt') AND t.state=json_extract(x, '$.result_state') END "
                     "LEFT JOIN ui_requests u ON u.request_id=json_extract(x, '$.result_request') "
                     "WHERE json_extract(x, '$.told')=0 AND json_extract(x, '$.generation')=? ORDER BY e.id",
                     (agent, agent, kv_get("db_id")))
    def where(way):
        return way and (way["account"], way["chat"])
    away = []
    for r in rows:
        source = verified_task_request(agent, r["task"]) if r["older"] else r
        if not source and (r["source_conversation"] is None or
                           read_row("SELECT 1 FROM conversations WHERE id=?", (r["source_conversation"],))):
            continue
        if where(result_route(agent, source)) != where(route):
            away.append(f"M-{r['id']}")
    return away


def owner_wrote_last_in_app(agent):
    """True when the owner's newest chat message to this agent came from the app (it has no origin): message_owner
    then stays in the app, where the owner talks to the agent now, as its description says ("where the owner last
    wrote to you"). owner_route skips such a message, so the words went to the chat app of an older message from one:
    the result of work that the owner had asked for in the app reached a Discord chat where they had asked for nothing,
    and the agent, which sees one chat, told them that they had asked there. A rule that sends to the owner keeps
    owner_route (send_way): the owner asked for that text in a chat app."""
    row = q1("SELECT origin FROM ui_requests WHERE recipient=? AND kind='message' AND need_id IS NULL "
             "ORDER BY created DESC, rowid DESC LIMIT 1", (agent,))
    return bool(row) and not row["origin"]


OWNER_NEWS = ("update", "alert", "answer")


def update_thread(ref):
    """Task for a thread note, or None for owner delivery. Only the hub's records decide."""
    task = q1("SELECT id, owner, state, ask, requester FROM tasks WHERE id=?", (int(ref[2:]),)) \
        if isinstance(ref, str) and re.fullmatch(r"T-[1-9][0-9]{0,17}", ref) else None
    if not task:
        raise ToolError("For news update give task as an existing task id, for example T-7.")
    tid = task["id"]
    if task["ask"] or task["requester"] == "owner" or task["state"] in ("failed", "rejected", "canceled"):
        return None
    if q1(START_TASK_RECEIPT, (task["owner"], tid)):
        return None
    # Urgency is what the hub delivered, even when it differed from what the reporter requested.
    if q1("SELECT 1 FROM reports WHERE from_task=? AND decided IS NULL AND "
          "(kind IN ('risk','capacity','proposal') OR delivered='now') LIMIT 1", (tid,)):
        return None
    return tid


def keep_thread_update(agent, tid, text, command, t0):
    owner = owner_name_now() or "the owner"
    answer = {"ok": True, "message": f"Kept on the task's thread; {owner} was not told. "
              f"If {owner} must know or act, send it again as `alert`."}
    with transaction():
        last = DB.execute("SELECT text FROM notes WHERE task=? AND agent=? ORDER BY id DESC LIMIT 1",
                          (tid, agent)).fetchone()
        if not last or last["text"] != text:
            DB.execute("INSERT INTO notes(task,agent,ts,text) VALUES(?,?,?,?)", (tid, agent, t0, text))
        keep_command(command, answer, t0)
    return json.dumps(answer)


def t_message_owner(agent, a):
    """16.1: the agent writes to the owner first: one owner report (pushed), and one message item when a route
    exists."""
    text = a.get("text")
    if not isinstance(text, str) or not text.strip() or len(text.strip()) > CHAT_TEXT_MAX:
        raise ToolError("text must be 1 to 4,000 characters.")
    text = text.strip()
    guard(agent, text)
    ids, page_ids = chat_files_and_pages(a.get("files"))        # CHAT-APPS.md 20 + artifacts H2: A-<id> and PG-<id>
    chat_files_check_session(agent, ids or page_ids)
    fields = {"text": text}
    if ids:
        fields["files"] = list(ids)
    if page_ids:
        fields["pages"] = list(page_ids)
    if role_of(agent) == "manager":
        if a.get("news") not in OWNER_NEWS:
            raise ToolError("Give news as update, alert or answer.")
        fields["news"] = a["news"]
        if a["news"] == "update":
            fields["task"] = a.get("task")
        elif "task" in a:
            raise ToolError("Give task only with news update. Leave it out for alert or answer.")
    if "result_for" in a:
        ref = a["result_for"]
        if not chat_context(agent) or not isinstance(ref, str) or (ref != "new" and not (
                re.fullmatch(r"M-[1-9][0-9]{0,18}( again( [0-9a-f]{6})?)?", ref) and
                int(ref.split()[0][2:]) < 2 ** 63)):
            raise ToolError("Give result_for as the result message's M-number, or new for a separate message.")
        fields["result_for"] = ref
    command, old = agent_write(agent, "message_owner", a, fields)
    if old:
        return json.dumps(old)
    if fields.get("news") == "answer":
        # A manager's requested answer has no request id. An urgent alert still goes through independently.
        check_reply_changes(agent, None, unnamed=True)
    if chat_paused():
        raise ToolError("Refused: the owner turned on Pause all for chat apps. Nothing was sent.")
    t0 = now()
    if fields.get("news") == "update":
        tid = update_thread(fields["task"])
        if tid is not None:
            if ids or page_ids:
                raise ToolError("A task thread cannot hold files. Send the update without files.")
            return keep_thread_update(agent, tid, text, command, t0)
    told = result_to_tell(agent, fields.get("result_for")) if chat_context(agent) else None
    if told:        # it tells a task's result: it answers the owner's message that opened that task, where it came from
        route = result_route(agent, told[1])
    else:
        route = None if owner_wrote_last_in_app(agent) else owner_route(agent)
        away = results_elsewhere(agent, route) if chat_context(agent) and "result_for" not in fields else ()
        if away:
            raise ToolError("Read, with no number sent for it, for another chat than the owner's latest: "
                            f"{', '.join(away[-5:])}. {LOOK_AT_SENT} Else give result_for as the result message's "
                            "M-number. For a separate message give new. Nothing was sent.")
    reply_to = route["reply_to"] if told and route else None
    rows = chat_files_rows(agent, ids, route["app"] if route else None, t0)
    page_rows = page_link_rows(agent, page_ids) if page_ids else []
    with transaction():
        rid = DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to,pushed) "
                         "VALUES(?,'',?,?,NULL,1)", (text, t0, agent)).lastrowid
        files = chat_files_carry(rows, t0, report=rid)
        page_links_carry(page_rows, rid, t0)
        # a linked artifact adds no line and no file to the copy in a chat app: the owner said yes to none
        item = chat_queue("message", route["account"], t0, chat=route["chat"], recipient=route["recipient"],
                          text=text, reply_to=reply_to, report=rid,
                          request_id=route["request"], files=files) \
            if route else None
        if told:
            DB.execute("UPDATE events SET extra=json_set(extra, '$.told', ?, '$.told_ref', 1) WHERE id=?",
                       (rid, told[0]))
        answer = {"ok": True, "report": rid,
                  "via": {"app": route["app"], "account": route["account"]} if route else None}
        if queued_failure(item):            # in the app, and not sent: the agent is told why
            answer["not_sent"] = queued_failure(item)
        if ids or page_ids:
            answer["files"] = [f"A-{i}" for i in ids] + [f"PG-{p}" for p in page_ids]
        keep_command(command, answer, t0)
    return json.dumps(answer)


def am_ref(n):
    return f"AM-{n}" if n else None


def agent_message_view(m):
    return {"id": am_ref(m["id"]), "sender": m["sender"], "recipient": m["recipient"], "text": m["text"],
            "in_reply_to": am_ref(m["in_reply_to"]), "created": m["created"], "read_at": m["read_at"]}


# What a task that a narrowed person's words drive hears of an answer to what it asked before the owner narrowed them:
# that it came, and no word of it (conversation_waiting_rows, agent_delivery).
NARROWED_ANSWER = ("[hub] The answer to {ref} came, and it does not come into this task: this task carries a narrowed "
                   "person's list now, and reads no words of another person or another agent. Your wait for it is "
                   "over.")


def narrowed_task(task_id):
    """task_scope of the task with this id: its narrowed person's list, or None. read_row only: safe anywhere, also
    inside a transaction, whose writes never change these columns."""
    return task_scope(read_row("SELECT id, owner, scope_person, source_conversation FROM tasks WHERE id=?",
                               (task_id,)))


# b5-way-up-design.md, section 4, rule 4: what the chat window reads before a message that was for a person's task, and
# what that task hears when it waited for that message since before people.apart went on
APART_MESSAGE = "[hub] A message of {sender} came for {task}, which a person's words drive, so it came here.\n"
APART_ANSWERED = ("[hub] The answer to {ref} came, and it does not come into this task, which a person's words drive. "
                  "Your wait for it is over.")


def apart_from_colleagues(task_id):
    """True for a task that reads no colleague's words and that no colleague names: one that a narrowed person's
    words drive (person access plan, section 5), and a browser step (R7b), which reads strangers' pages and holds its
    own person's work only. Its messages go to the agent's chat window. read_row only."""
    return narrowed_task(task_id) is not None or browser_step(task_id)


def takes_no_message(task_id):
    """True for a task that no agent's message goes into: one apart from its colleagues, and, while people.apart is on,
    each task that a person's words drive (apart_task_person), because the words of a session that knows all can carry
    what other people said. Not a part of apart_from_colleagues, whose tasks no colleague may name at all: a message
    that names a person's task is sent, and the agent's chat window gets it. read_row only."""
    return apart_from_colleagues(task_id) or apart_task_person(task_id) is not None


PAGE_MOST = 200         # the rows of one page of GET /ui/agent-messages and GET /ui/conversations/<id>
PAGE_REFUSED = (f"after must be 0 or more, before 1 or more and limit 1 to {PAGE_MOST}, and after and before do not "
                "go together")


def page_words(query, most=PAGE_MOST):
    """The cursors of a read that pages by number (owner API 1.292): `after` (0 or more), `before` (1 or more) and
    `limit` (1 to `most`), each None when it is not given; a word with no value is not given, as `after=` always
    meant 0. ValueError for a word that is not a whole number in its range, and for `after` with `before`, which ask
    for two directions at once. A limit outside the range is refused and never taken as SQL's LIMIT -1 (every row),
    and a number above SQLite's largest integer is refused and never a 500."""
    def number(word, least, highest=2 ** 63 - 1):
        text = query.get(word)
        if text is None or text == "":
            return None
        n = int(text)
        if not least <= n <= highest:
            raise ValueError(word)
        return n
    after, before, limit = number("after", 0), number("before", 1), number("limit", 1, most)
    if after is not None and before is not None:
        raise ValueError("after and before")
    return after, before, limit


def page_rows(select, args, words, most=PAGE_MOST):
    """One page of the rows of `select` (a SELECT with a WHERE, whose table's `id` is the cursor), oldest first, and
    whether more rows lie in the direction of the read (owner API 1.292). With `after` (0 too), or with no word at all
    as before 1.292: the first `limit` (default `most`) above it, and `more` when newer ones follow. With `before`, or
    with `limit` alone: the newest `limit` below `before` (or of all of them), and `more` when older ones are left."""
    after, before, limit = words
    size = limit or most
    if before is None and (after is not None or limit is None):
        rows = q(f"{select} AND id>? ORDER BY id LIMIT ?", (*args, after or 0, size + 1))
        return rows[:size], len(rows) > size
    below = () if before is None else (before,)
    rows = q(f"{select}{' AND id<?' if below else ''} ORDER BY id DESC LIMIT ?", (*args, *below, size + 1))
    return rows[:size][::-1], len(rows) > size


def agent_delivery(m, parent, t0, linked=None, as_data=None):
    """Inside a transaction: the event of one agent message (16.2). The manager gets a say event. A worker or a lead
    gets it in the task session that sent the message that this one answers, while that task is open; else in its chat
    window, as a chat event (the helper starts the window as for an owner chat). Returns the event ID.

    The header names the sender's own task when the message came from a task session (1.36). The hub stored it from
    the start and said it to nobody, so a peer with two tasks open could not tell which one was being asked about.
    A message from a chat window belongs to no task and names none. It is the sender's task and never the reader's
    authority: the header says who is asking about what, and nothing more.

    as_data: the label of the words of a session whose Shell box is off, which message_agent stored (SHELL_LINE_FORM):
    SHELL_LINE_LABEL for a task session, SHELL_CHAT_LABEL for its owner chat. The header ends with it, and the words
    stand in quotation marks. An answer to a report's reader is the hub's own
    text, with the answering session's words already in quotation marks after their own label (report_answer_text),
    so it is not data twice."""
    in_transaction("agent_delivery")
    on = f" on {tref(m['sender_task'])}" if m["sender_task"] else ""
    waits = ", waits for your answer" if m["waits"] else ""         # plan C8
    data = f", {as_data}" if as_data else ""
    said = f'"{m["text"]}"' if as_data else m["text"]
    text = f"[message from {m['sender']}{on} id=AM-{m['id']}{waits}{data}] {said}"
    to = m["recipient"]
    was_for = None      # the task that a message in the chat window was for: a removal clears it (removed_words_rows)

    def came_here(tid):     # the chat window's line before a message that was for person's task `tid`
        return "" if apart_from_colleagues(tid) else \
            APART_MESSAGE.format(sender=agent_name(m["sender"]), task=tref(tid))
    if linked and takes_no_message(linked[0]):
        # no colleague's words go into a task that a narrowed person's words drive, a step, or, while people.apart is
        # on, any person's task: the chat window
        text, was_for, linked = came_here(linked[0]) + text, linked[0], None
    if linked:          # plan C11: into the recipient's task that the hub links to the sender's, with what it may do
        task, relation, limit = linked
        about = f", {relation}," if relation else ""
        on = f" on {tref(m['sender_task'])}" if relation and m["sender_task"] else f" on {tref(task)}"
        text = f"[message from {m['sender']}{about}{on} id=AM-{m['id']}: {limit}{waits}{data}] {said}"
        return DB.execute(EVENT, (to, "say", task, text, t0, "{}")).lastrowid
    if role_of(to) == "manager":
        return DB.execute(EVENT, (to, "say", None, text, t0, "{}")).lastrowid
    task = parent["sender_task"] if parent and parent["sender"] == to else None
    if task and DB.execute(f"SELECT 1 FROM tasks WHERE id=? AND owner=? AND {OPEN_TASK}", (task, to)).fetchone():
        if not takes_no_message(task):
            return DB.execute(EVENT, (to, "say", task, text, t0, "{}")).lastrowid
        # a task that a narrowed person's words drive now reads no colleague's words (person access plan, section 5):
        # the answer goes to the agent's chat window, as an answer with no task does, and a wait of the task's hears
        # once that it is over, with no word of the answer; a person's task the same, while people.apart is on
        text, was_for = came_here(task) + text, task
        if parent["waits"] and not parent["wait_end"]:
            over = NARROWED_ANSWER if apart_from_colleagues(task) else APART_ANSWERED
            DB.execute(EVENT, (to, "say", task, over.format(ref=f"AM-{parent['id']}"), t0, "{}"))
    generation = DB.execute("SELECT v FROM kv WHERE k='db_id'").fetchone()
    return DB.execute(*event_row(to, "chat", None, text, t0, json.dumps({
        "generation": generation["v"] if generation else None, "agent_message": m["id"]}), was_for)).lastrowid


COLLEAGUE_LIMIT = "a colleague's words, which never widen your task or undo a no from your requester"
REQUESTER_LIMIT = "from your requester; it does not change your done-when"


def linked_tasks(agent, tid, to):
    """The open tasks of `to` that the hub links to the sender's side (plan C11): {task id: (relation, limit)}. tid
    is the sender's task, or None for the manager or a chat window. Linked are: the task of `to` that requested the
    sender's task (a lead's session of the parent), the tasks of `to` that the sender requested, and the open parts of
    the same step or subtasks of the same parent."""
    out = {}
    if role_of(to) not in ("worker", "lead"):
        return out
    mine = q1("SELECT * FROM tasks WHERE id=?", (tid,)) if tid else None
    if mine and mine["requester"] == to and mine["parent"]:
        lead = q1(f"SELECT id FROM tasks WHERE id=? AND owner=? AND {OPEN_TASK}", (mine["parent"], to))
        if lead:
            out[lead["id"]] = (f"whose task {tref(tid)} you requested", COLLEAGUE_LIMIT)
    scope = "AND parent=?" if mine and gives_subtasks(agent) else ""
    for r in q(f"SELECT id FROM tasks WHERE owner=? AND requester=? AND {OPEN_TASK} {scope}",
               (to, agent) + ((tid,) if scope else ())):
        out[r["id"]] = (None, REQUESTER_LIMIT)
    if mine and (mine["step"] or mine["parent"]):
        for r in q(f"SELECT id, step, parent FROM tasks WHERE owner=? AND id<>? AND {OPEN_TASK} AND "
                   f"((step IS NOT NULL AND step=?) OR (parent IS NOT NULL AND parent=?))",
                   (to, tid, mine["step"], mine["parent"])):
            if r["id"] not in out:
                step = q1("SELECT n FROM goal_steps WHERE id=?", (r["step"],)) if r["step"] and r["step"] == mine["step"] \
                    else None
                out[r["id"]] = (f"part of step {step['n']}" if step else f"beside you under {tref(r['parent'])}",
                                COLLEAGUE_LIMIT)
    # a narrowed pair's task is linked to no session but its own (named_task): no message lands in it, and no refusal
    # lists it
    return {k: v for k, v in out.items() if named_task(agent, k)}


def delivery_route(sender_task, landing, linked=None, kind=None):
    """agent_messages.route, inside the transaction that delivers the message: how the hub chose `landing`, the task
    that the message went into (its event's task). 'above' when `landing` is the sender's task's parent at any depth
    (the session that gave it, a lead's batch task), whatever the route; else `kind` when it went into the linked task
    that the hub chose or the sender named (linked); else 'answer', into the task that asked. None for no task.
    repeat_hand reads it: only 'above' gives no work."""
    in_transaction("delivery_route")
    if landing is None:
        return None
    seen, at = set(), sender_task
    while at and at not in seen:
        seen.add(at)
        row = DB.execute("SELECT parent FROM tasks WHERE id=?", (at,)).fetchone()
        at = row["parent"] if row else None
        if at == landing:
            return "above"
    if linked and linked[0] == landing:
        return kind
    return "answer"


MESSAGE_TASK_FILLED = "message_task_filled"     # kv: migrate's message_task_fill ran over this database's messages


MESSAGE_CALL_SQL = ("SELECT args FROM calls WHERE agent=? AND ts BETWEEN ? AND ? AND name='message_agent' AND ok=1 "
                    "AND args LIKE ?")
MESSAGE_CALL_SECONDS = 60      # message_task_fill: a message_agent call is recorded within this after its message


def message_task_fill():
    """In migrate's transaction, once: agent_messages.task of each message delivered before that column (rounds 25 and
    26 of the repeat check). Its event says the task while it is the message's own (own_message_event). An
    agent's removal deleted the events of a recipient that left before the upgrade and kept the newest one of all with
    no words (remove_rows), and a later delete of the newest events can give a deleted id again. Such a message reads
    its task from the record that its way of delivery keeps, as delivery chose it:
    - a question about a report: report_questions.task, written at its delivery and kept through a removal;
    - an answer, into the task that asked (in_reply_to, a kept row; an answer to a report's question is one too): that
      task while it was open, else the chat window, no task;
    - a message whose sender named the task: calls.args "to_task" of the sender's message_agent call, found by the
      sender, the request_id and a time from the message to MESSAGE_CALL_SECONDS after it (call_agent), so one
      message reads a bounded number of calls;
    - a message into a task above the sender's: no hand.
    A found task keeps route NULL only when it is the sender task's direct parent at the upgrade, which is final
    (tasks.parent is written only from NULL); any other one says the arm's kind ('own', 'report', 'answer', 'named'),
    never 'above', so no later open_case that gives the sender task a parent drops it (round 27's probes S1, S2).
    With its own event lost, a message to whoever is the manager today goes through the arms too: today's role is not
    the role at the send (probe S3). Any other one, such as a task that the hub linked, or the chat window when no
    record tells it, says route 'unknown', task NULL: repeat_hand then gives every agent but the manager a hand, the
    safe side. A message whose own event has no task stays NULL. A database with no message yet is filled at the
    first migrate that finds one; after that the kv mark ends it, so no later start reads an event id given again."""
    in_transaction("message_task_fill")
    if DB.execute("SELECT 1 FROM kv WHERE k=?", (MESSAGE_TASK_FILLED,)).fetchone() or \
            not DB.execute("SELECT 1 FROM agent_messages LIMIT 1").fetchone():
        return
    rows = DB.execute("SELECT m.id, m.sender, m.sender_task, m.recipient, m.request_id, m.created, m.route, "
                      "e.id AS event, e.agent AS event_agent, e.created AS event_created, e.task AS event_task, "
                      "e.text AS event_text, rq.message AS question, rq.task AS question_task, p.sender AS asker, "
                      "p.sender_task AS asked_in, a.owner AS asked_owner, a.delivered AS asked_delivered, "
                      "st.parent AS sender_parent FROM agent_messages m LEFT JOIN events e ON e.id=m.event_id "
                      "LEFT JOIN tasks st ON st.id=m.sender_task "
                      "LEFT JOIN report_questions rq ON rq.message=m.id LEFT JOIN agent_messages p ON p.id=m.in_reply_to "
                      "LEFT JOIN tasks a ON a.id=p.sender_task WHERE m.task IS NULL AND m.event_id IS NOT NULL").fetchall()
    for r in rows:
        route, kind = r["route"], None
        if own_message_event(r):
            task, kind = r["event_task"], "own"
            if task is None:
                continue    # its own event went into no task: no hand, nothing to fill
        elif r["question"] is not None:
            task, kind = r["question_task"], "report"
        elif route == "above":
            continue        # a task above the sender's gives no hand
        elif r["asker"] == r["recipient"] and r["asked_in"] is not None:
            if r["asked_owner"] != r["recipient"] or \
                    (r["asked_delivered"] is not None and r["asked_delivered"] < r["created"]):
                continue    # the task that asked had ended: the answer went to the chat window
            task, kind = r["asked_in"], "answer"
        else:
            task, kind = named_in_call(r), "named"
            if task is not None and not DB.execute("SELECT 1 FROM tasks WHERE id=? AND owner=?",
                                                   (task, r["recipient"])).fetchone():
                task = None
        if task is None:
            route = "unknown"
        elif r["sender_parent"] is not None and task == r["sender_parent"]:
            route = None    # the sender task's direct parent, final: tasks.parent is written only from NULL
        else:
            route = kind    # never 'above', so no later open_case that gives the sender task a parent drops it
        if task is not None or route != r["route"]:
            DB.execute("UPDATE agent_messages SET task=?, route=? WHERE id=?", (task, route, r["id"]))
    DB.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (MESSAGE_TASK_FILLED, str(now())))


def own_message_event(r):
    """True when the event that message_task_fill read for message `r` is its own delivery: the recipient's, made at
    or after the message (a question about a report waits for a place in the pool), and its header's: from the
    message's sender ("[message from <sender>", agent_delivery) and, where the header names a message, this one
    (id=AM-<id>). A removal's kept line has no words, and an id given again to another event fails one of them."""
    if r["event"] is None or r["event_agent"] != r["recipient"] or r["event_created"] < r["created"]:
        return False
    text = r["event_text"] or ""
    named = re.match(r"\[[^\]]*?\bid=AM-(\d+)", text)
    return text.startswith(f"[message from {r['sender']}") and (named is None or int(named.group(1)) == r["id"])


def named_in_call(m):
    """The task that the sender of agent message `m` named in its message_agent call (calls.args "to_task"), found by
    the sender, the request_id of the message and a time from the message to MESSAGE_CALL_SECONDS after it (call_record
    writes the row when the call ends; call_agent reads the window); None when no call that went through names one."""
    for c in DB.execute(MESSAGE_CALL_SQL, (m["sender"], m["created"], m["created"] + MESSAGE_CALL_SECONDS,
                                           f"%{m['request_id']}%")).fetchall():
        try:
            a = json.loads(c["args"])
        except (TypeError, ValueError):
            continue
        if isinstance(a, dict) and wakeups.request_ref(a.get("request_id")) == m["request_id"] and \
                str(a.get("agent")).strip() == m["recipient"] and a.get("to_task") not in (None, ""):
            found = re.search(r"\d+", str(a["to_task"]))
            return int(found.group(0)) if found else None
    return None


def given_task(agent, to, task_id):
    """True for an open task of the worker or lead `to` that `agent` gave it."""
    return role_of(to) in ("worker", "lead") and bool(
        q1(f"SELECT 1 FROM tasks WHERE id=? AND owner=? AND requester=? AND {OPEN_TASK}", (task_id, to, agent)))


def given_reach(agent, to, task_id, context=None):
    """True when the words of this session of `agent` reach the open task `task_id` of `to` by its id: `agent` gave
    that task (given_task), from any session of its own. Not from a session whose Shell box is off, which reads
    strangers' text, and not from one that a person's conversation drives: their words are no order for another
    agent's task (peer_task_refusal). Never to a task that a narrowed person's words drive now, which reads no
    colleague's words (agent_delivery). linked_choice opens the road with it, and same_work_note names the road only
    where it is open. context: another session than the one that calls (own_task_message)."""
    return not shell_off(agent) and not contact_session(agent, context) and given_task(agent, to, task_id) and \
        not apart_from_colleagues(task_id)


# The ids that a task's words name: a task (T-7), a report (D-3), a case (C-12, also after its duty: R-5/C-12).
SAME_WORK_REF = re.compile(r"(?<![A-Za-z0-9])([TDC])-([0-9]{1,9})(?![A-Za-z0-9])")
SAME_WORK_MOST = 3          # the running tasks that one note names


def same_work(owner, tid, words, case_id=None):
    """The open tasks of `owner`, other than the new task `tid`, that the new task names: in its words by its own id,
    by a report whose task it is or by a case that it works in, and by the case that the new task is work of
    (create_task case_id). The oldest first, at most SAME_WORK_MOST."""
    found, cases = set(), {case_id} if case_id else set()
    for kind, number in SAME_WORK_REF.findall(words or ""):
        n = int(number)
        if kind == "T":
            found.add(n)
        elif kind == "D":
            rep = q1("SELECT task FROM duty_reports WHERE id=?", (n,))
            if rep and rep["task"]:
                found.add(rep["task"])
        else:
            cases.add(n)
    for n in sorted(cases):
        found.update(r["id"] for r in q(f"SELECT id FROM tasks WHERE duty_case=? AND owner=? AND {OPEN_TASK}",
                                        (n, owner)))
    found.discard(tid)
    if not found:
        return []
    rows = q(f"SELECT id, title FROM tasks WHERE owner=? AND {OPEN_TASK} AND id IN ({','.join('?' * len(found))}) "
             f"ORDER BY id", (owner, *sorted(found)))
    # never a task that a narrowed person's words drive, or a step: its title names that person, and no colleague's
    # words reach it, as none reaches a person's task while people.apart is on
    return [r for r in rows if not takes_no_message(r["id"])][:SAME_WORK_MOST]


def same_work_note(agent, owner, tid, a, f):
    """A note for create_task's answer when the new task names work that `owner` already runs: in the giver's own
    words (the fields of the call, not what the hub adds to the details) or by its case_id. A second task is a second
    session of the same agent, and two sessions of one agent do not see each other's work. On 19 November 2026 a
    lead's new task for a fault named the report and the task of that same fault, which its worker already ran: both
    sessions found the cause, each opened a case, and their lists of orders differed. The note names the other road,
    which linked_choice opens: the giver's words into a running task that it gave. It refuses nothing, because parts
    of one piece of work name each other too, an id of another system can look like one of the hub's, and the giver
    knows which this is."""
    rows = same_work(owner, tid, " ".join(str(a.get(k) or "") for k in ("title", "details", "done_when", "why")),
                     f.get("duty_case"))
    if not rows:
        return ""
    names = ", ".join(f"{tref(r['id'])} ({cut_whole(r['title'], 60)})" for r in rows)
    mine = next((r["id"] for r in rows if given_reach(agent, owner, r["id"])), None)
    own = next((r["id"] for r in rows if given_task(agent, owner, r["id"])), None)
    if mine:
        say = (f"cancel {tref(tid)} with cancel_task and send your words into the running task with message_agent, "
               f"agent {owner} and to_task {tref(mine)}")
    elif own:       # the giver's own task, from a session whose words do not reach it (given_reach): cancel nothing
        say = (f"your words reach {tref(own)} only from a session of your own that no person's conversation drives "
               f"and whose Shell box is on")
    else:
        say = f"cancel {tref(tid)} with cancel_task and ask whoever gave {tref(rows[0]['id'])} to send your words into it"
    return (f" Note: this task names work that {owner} runs now: {names}. {tref(tid)} starts a second session of "
            f"{owner} beside it, and two sessions of one agent do not see each other's work. If this is the same "
            f"work, {say}.")


def linked_words(titled):
    """The linked tasks that a refusal of message_agent lists: [(ref, title)] of each, with the words of its hold
    (held_word) as a third for one that stands still, and as a fourth where the words for one that takes no message go
    (no_message_word)."""
    return "; ".join(f"{ref} ({title})" + "".join(f", {words}" for words in more if words)
                     for ref, title, *more in titled)


def held_note(titled):
    """The last sentence of such a refusal when a task that it lists stands still, or nothing."""
    return " One that is paused or stopped reads them when it goes on, and answers nothing before that." \
        if any(t[2] for t in titled if len(t) > 2) else ""


def chat_window_reads(to):
    """True when a message to the worker or lead `to` that no task of it takes reaches its chat window; message_agent
    refuses the others (chat_unreadable, and a Shell box that is off on a runtime with no chat for it)."""
    return bool(owner_chat(agents().get(to) or {}, to))


def no_message_word(to):
    """What a refusal's list says of a linked task of `to` that takes no message (takes_no_message): naming it is
    allowed, and its words do not go into it (agent_delivery)."""
    return f"whose messages {to}'s chat reads" if chat_window_reads(to) else "which takes no message now"


def name_one(to, titled, instead):
    """The next call of a refusal that lists several linked tasks (`titled`, linked_words): the same words with one of
    them in to_task. A listed task that takes no message (no_message_word) is one of them only for words that may go to
    the chat that reads them, and none when no chat does: words that are for a task alone must not land in a chat."""
    marked = [t[0] for t in titled if len(t) > 3 and t[3]]
    refs, one = " or ".join(marked), len(marked) == 1
    if marked and not chat_window_reads(to):
        if len(marked) == len(titled):
            return f"None of them takes a message now, and no chat of {to} does: {instead}."
        note = f" Do not name {refs}: {'it takes' if one else 'they take'} no message now."
    else:
        note = f" Naming {refs} sends them to {to}'s chat, not into the task: do that only if they may go to that " \
               f"chat." if marked else ""
    return (f"Call message_agent again with the same words and, in to_task, the task that they are for.{note} Leaving "
            f"to_task out does not reach {to}'s chat: if the words are for none of these tasks, {instead}." +
            held_note(titled))


def go_on_without(agent, tid):
    """What a refusal of message_agent names for words that are for none of the linked tasks. No call of such a session
    takes them to the colleague's chat, so it names none: the session goes on without them, or a task's session asks
    (wait_next) and the manager, which has no requester, gives them a task of their own. A task whose requester limits
    where its words may go says so in its own words alone, which the hub does not read, and each other tool of its
    session carries words too: after a refusal, sessions put the same words into a question or a report (26 December
    2026). So a task's session that has those tools reads the last sentence."""
    if not tid:
        return "go on without them" + (", or give them a task of their own" if role_of(agent) == "manager" else "")
    return f"go on without them, or {wait_next(agent)}" + ("" if shell_off(agent) else ONE_PLACE_ONLY)


ONE_PLACE_ONLY = (". If your words may go to one place only, repeat them nowhere else: in no message, question, "
                  "report, note, task or result")


def unlinked_task_text(want, to, titled=(), instead="go on without them", place="chat"):
    """message_agent's refusal of a to_task, `want`, that is no task of `to` linked to the sender's: the tasks that
    are (`titled`, linked_words), and the call that sends the words to one of them. `place` is where a message to `to`
    lands when no linked task takes it, or None for nowhere. The text says that as a fact and never as the next call:
    with one linked task a message without to_task goes into it, and with several it is refused (linked_choice). Until
    26 December 2026 the text offered that call always, as the way to the chat, and words went into a task that they
    were not for. instead: go_on_without."""
    said = f"{want} is no open task of {to} that the hub links to yours, so nothing was sent"
    if not titled and not place:
        return f"{said}. No chat of {to} takes messages now either: {instead}."
    if not titled:
        return (f"{said}. A message without to_task lands in {to}'s {place}, in no task. If your words are not for that "
                f"place, {instead}.")
    if len(titled) == 1:
        return (f"{said}. The one that it links is {linked_words(titled)}. A message without to_task goes into that "
                f"task too, not to {to}'s chat. Only if your words are for {titled[0][0]}, call message_agent again "
                f"with to_task {titled[0][0]}; if not, {instead}." + held_note(titled))
    return f"{said}. It links {len(titled)}: {linked_words(titled)}. {name_one(to, titled, instead)}"


def several_links_text(to, titled, instead="go on without them"):
    """message_agent's refusal when the words could go to several linked tasks of `to` (`titled`, linked_words) and
    name none. It names no task as the example of the next call: a sender copies the example, also for words that are
    for none of them. instead: go_on_without."""
    return (f"Your message could go to {len(titled)} tasks of {to}: {linked_words(titled)}. Nothing was sent. "
            f"{name_one(to, titled, instead)}")


def still_last(links):
    """[(task id, its lasting_hold or None)] of the linked tasks `links`: first the ones that go on, each in its old
    order, because a sender takes the first one that a refusal lists. From 22 to 25 December 2026 one refusal in
    three named a task there that stood still. A task whose messages the chat window reads (takes_no_message) stands
    still for no message."""
    return sorted(((x, None if takes_no_message(x) else lasting_hold(x)) for x in links),
                  key=lambda r: r[1] is not None)


def linked_titles(to, links):
    """The linked tasks `links` of `to` as the refusals list them (linked_words): the ones that go on first
    (still_last)."""
    return [(tref(x), cut_whole(q1("SELECT title FROM tasks WHERE id=?", (x,))["title"], 60),
             held_word(h) if h else "", no_message_word(to) if takes_no_message(x) else "")
            for x, h in still_last(links)]


def word_due(task, agent):
    """(what, how) when the open task `task` waits for a word that `agent` itself gives with a tool: its answer to a
    question, or its decision of a permission request. Else None. A message ends no such wait, and to the session its
    words would look like that answer: the task would go on, and its question would stay open. The answer is its own
    also after it passed the question up (question_passers), because it may still give it (may_answer): until 25
    December 2026 only the agent that holds the question now was looked at, so the words of a lead that had passed it
    up went into the task as its requester's."""
    asked = next((r for r in q("SELECT * FROM questions WHERE task=? AND answer IS NULL AND assumed IS NULL AND "
                               "answer_task IS NULL ORDER BY id", (task,))  # B5's way up: its answer session does that
                  if agent == r["requester"] or agent in question_passers(r)), None)
    if asked:
        return f"answer to Q-{asked['id']}", "answer it with answer, which ends its wait"
    prompt = q1("SELECT p.id FROM prompts p JOIN tasks t ON t.id=p.task WHERE p.task=? AND t.requester=? AND "
                "p.decision IS NULL", (task, agent))
    return (f"decision of P-{prompt['id']}", "decide it with decide_permission") if prompt else None


def linked_choice(agent, tid, to, to_task):
    """(task id, relation, limit) of the recipient's task that a new message goes to (plan C11), or None for its chat
    window as before. Refused: a to_task that is not linked, several links with none named, and a task that waits on
    the sender's own answer or decision."""
    # no colleague's words go into a task that a narrowed person's words drive, or a step (agent_delivery): no link
    links = {k: v for k, v in linked_tasks(agent, tid, to).items() if not apart_from_colleagues(k)}
    if to_task not in (None, ""):
        want = parse_task(to_task)
        if want not in links and given_reach(agent, to, want) and named_task(agent, want):
            # A task that the sender gave itself, named by its id, from any session of the sender: a lead's session
            # sees only the subtasks of its own task (linked_tasks), so until 19 November 2026 its words for work
            # that already ran under another task of its own could only start a second session of the same agent.
            links[want] = (None, REQUESTER_LIMIT)
        if want not in links:
            # one linked task whose messages the chat window reads (takes_no_message) leaves the way to the chat open
            open_way = len(links) == 1 and takes_no_message(next(iter(links)))
            raise ToolError(unlinked_task_text(tref(want), to, () if open_way else linked_titles(to, links),
                                               go_on_without(agent, tid),
                                               "standing session" if role_of(to) == "manager" else
                                               "chat" if chat_window_reads(to) else None))
        links = {want: links[want]}
    if len(links) > 1:
        raise ToolError(several_links_text(to, linked_titles(to, links), go_on_without(agent, tid)))
    if not links:
        return None
    (task, (relation, limit)), = links.items()
    due = word_due(task, agent)
    if due:
        raise ToolError(f"{tref(task)} waits for your {due[0]}: {due[1]}.")
    return task, relation, limit


def chat_unreadable(agent):
    """True for an agent of an ACP runtime whose chat, which reads the messages that no task of it takes, does not run
    on its server now (owner_chat with helper_landlock): such a message would wait unread (the validator's read of
    Grok's round 4, SHOULD 3)."""
    conf = agents().get(agent) or {}
    return conf.get("role") != "manager" and runtime_fact(conf.get("runtime"), "driver") == "acp" and \
        runtime_fact(conf.get("runtime"), "owner_chat") and not owner_chat(conf, agent)


def is_reviewer(name):
    """True for an agent that the owner marked as a reviewer of the team's work (save_reviewer): it takes agent
    messages (agent_message_refusal) and tasks (check_task) from the manager alone, holds no question of another agent
    (question_line), and gives no task to a peer (peers). validate_team keeps it a worker under the manager."""
    return (agents().get(name) or {}).get("reviewer") is True


def agent_message_refusal(agent, to, parent_id, t0):
    """(the message that this one answers or None, the refusal of 16.2 or None) for a new message. Inside the lock."""
    conf = agents().get(to)
    if to == agent:
        return None, "Refused: a message to yourself."
    if not conf or not agent_active(to):
        here = ", ".join(n for n in agents() if n != agent and agent_active(n)) or "nobody else"
        named = cut_whole(to, 40)
        return None, (f"Refused: there is no active agent {'named ' + named if named else 'of that name'}. The "
                      f"agents are: {here}.")
    if is_reviewer(to) and agent != manager_name():
        # gate step 7 (the owner's D1): an agent that reviews the team's work takes no steering from the agents whose
        # work it reviews: no message, no answer and no question about a report (t_ask_reporter) of theirs reaches it
        return None, f"Refused: {to} reviews the work of the team, so it takes messages only from {manager_name()}."
    for name in (agent, to):
        if not runtime_fact(agents()[name].get("runtime"), "agent_messages"):
            label = runtime_label(agents()[name].get("runtime"))
            return None, f"Refused: {name} runs on {label}, and a {label} agent has no agent messages yet."
    parent = q1("SELECT * FROM agent_messages WHERE id=?", (parent_id,)) if parent_id else None
    if parent_id and (not parent or parent["sender"] != to or parent["recipient"] != agent):
        return None, f"in_reply_to must name a message that {to} sent to you."
    if parent and parent["waits"] and not parent["wait_end"]:
        return parent, None     # plan C8: the answer to a message that waits for it is never refused by the guard
    return parent, agent_limit(agent, to, parent, t0)


def last_work(one, two):
    """When either of two agents last did work: a progress note, a question, a result, a task it asked for, or a
    step of a duty's case. The talk guard counts their messages from there. 0 for two agents that never worked."""
    row = q1("SELECT MAX(t) t FROM (SELECT MAX(ts) t FROM notes WHERE agent IN (?,?) UNION ALL "
             "SELECT MAX(asked) FROM questions WHERE asker IN (?,?) UNION ALL "
             "SELECT MAX(delivered) FROM tasks WHERE owner IN (?,?) UNION ALL "
             "SELECT MAX(created) FROM tasks WHERE requester IN (?,?) UNION ALL "
             "SELECT MAX(ts) FROM duty_steps WHERE by IN (?,?))", (one, two) * 5)
    return row["t"] or 0


def agent_limit(agent, to, parent, t0):
    """The talk guard of 16.2: two agents that sent each other TALK_GUARD messages with no work of either between
    them send no more until one of them works. The manager hears of each such stop once, quietly, unless it is the
    sender that was refused and so read it already."""
    since = last_work(agent, to)
    n = q1("SELECT COUNT(*) n FROM agent_messages WHERE ((sender=? AND recipient=?) OR (sender=? AND recipient=?)) "
           "AND created>?", (agent, to, to, agent, since))["n"]
    if n < TALK_GUARD:
        return None
    one, two = sorted((agent, to))
    key = f"talk_guard:{one}:{two}"
    talk = f"{one} and {two} sent each other {n} messages with no work between them" if one != two else \
        f"{one}'s chat sent its own tasks {n} messages with no work of {one} between them"      # own_task_message
    if agent != manager_name() and kv_get(key) != repr(since):
        kv_set(key, repr(since))
        emit(manager_name(), "say", f"[hub] {talk}, and the hub refused the next one: talking is not the work. Give "
                                    f"it a task, or leave it.", extra=QUIET_SAY)
    if one == two:
        return (f"Refused: this chat sent your own tasks {n} messages with no work of yours between them. Talking is "
                f"not the work: the talk goes on once you work, with a progress note, a question or a result of a "
                f"task.")
    if shell_off(agent):        # its sessions open no task and ask no requester (SHELL_OFF_TOOLS, SHELL_OFF_CHAT)
        return (f"Refused: you and {to} sent each other {n} messages with no work of either of you between them. "
                f"Talking is not the work: the talk goes on once either of you works, with a step of a case or a "
                f"result.")
    return (f"Refused: you and {to} sent each other {n} messages with no work of either of you between them. Talking "
            f"is not the work: open a task for it, or ask your requester with ask_my_requester. The talk goes on "
            f"once either of you works: a progress note, a question, a result, a task or a step of a case.")


def message_task(to, parent, linked):
    """The open task of `to` into which agent_delivery would put a new message, or None: the linked one, else the one
    that sent the message that this one answers. None for the manager's standing session and for a chat window. A task
    that takes no agent's message (takes_no_message) takes none there as here."""
    if role_of(to) == "manager":
        return None
    if linked and not takes_no_message(linked[0]):
        return linked[0]
    task = parent["sender_task"] if parent and parent["sender"] == to else None
    return task if task and not takes_no_message(task) and \
        q1(f"SELECT 1 FROM tasks WHERE id=? AND owner=? AND {OPEN_TASK}", (task, to)) else None


def delivers_to_chat(to, parent, linked):
    """True when agent_delivery would put a new message to `to` into its chat window: no task of `to` takes it
    (message_task), and `to` is no manager."""
    return role_of(to) != "manager" and message_task(to, parent, linked) is None


def message_landing(am):
    """What message_agent answers: the message's id, the session it went to, and whether that session runs now (its
    window is in its helper's newest list and the helper is online). Read from the stored event, so a repeat of the
    same request_id answers the same place. A task that stands still (lasting_hold) says so, as long as it does: the
    hub keeps the message and types nothing into its session, whose window can stand all the same. Until 25 December
    2026 the sender did not hear of it, and most of such messages were never read. "Not before" is for a hold that its
    helper confirmed: until then the session can still read, and the window of a person's conversation reads through
    each hold, when the person writes again."""
    to = am["recipient"]
    e = q1("SELECT e.task, e.read_at FROM agent_messages m JOIN events e ON e.id=m.event_id WHERE m.id=?", (am["id"],))
    row = q1("SELECT alive FROM agents WHERE name=?", (to,))
    windows = set(filter(None, ((row["alive"] if row else None) or "").split(",")))
    if role_of(to) == "manager":
        where, window = f"{to}'s standing session", "manager"
    elif e and e["task"]:
        where, window = f"{to}'s session of {tref(e['task'])}", tref(e["task"])
        t = q1(f"SELECT * FROM tasks WHERE id=? AND {OPEN_TASK}", (e["task"],))
        h = lasting_hold(e["task"]) if t else None          # a canceled task whose stop still runs goes on no more
        if h:
            where, window = f"{where}, which is {held_word(h)}", None
            if not e["read_at"]:
                sure = h["state"] == "stopped" and not is_conversation_task(t)
                where += f": it reads your message when it goes on, {'not before' if sure else 'if not before'}"
    elif shell_off(to):         # its chat writes only to its reporting line (SHELL_OFF_CHAT, shell_line)
        where, window = (f"{to}'s chat window, which can answer you: its Shell box is off, and you are of its "
                         f"reporting line" if am["sender"] in shell_line(to) else
                         f"{to}'s chat window, which cannot answer you: its Shell box is off, and you are not of its "
                         f"reporting line"), "owner-chat"
    else:
        where, window = f"{to}'s chat window, which reads and answers messages and cannot act on its tasks", "owner-chat"
    return {"ok": True, "id": am_ref(am["id"]), "landed": where,
            "runs_now": window in windows and helper_online(to, now())}


# ---- an agent's own chat, into a task of its own. A message for a task of an agent often comes to its chat, which
# reads it and cannot act on that task. Until December 2026 such a chat asked the manager to pass it on, 25 times on 23
# December and 36 times on the next day. The chat names the message by its id, and the hub itself puts in its words
# and its sender, so the chat changes nothing of them. Words of the chat's own stand in a message of their own.
OWN_CHAT_LIMIT = ("your chat window's own words, never the owner's, which never widen your task or undo a no from your "
                  "requester")
OWN_TASKS_SHOWN = 10        # the tasks that one refusal names: the ones that worked last


def own_task_closed(tid):
    """Why the agent's own chat puts no words into its open task `tid`, as the end of a sentence, or None when it does.
    A task that a person's words drive (also while people.apart is off) or that takes no agent's message
    (takes_no_message) takes none from here either. So does one that is paused or stopped, whose session reads nothing
    before it goes on (lasting_hold)."""
    if takes_no_message(tid) or is_person(task_person(tid)):
        return "works for one person and takes no words of another session"
    h = lasting_hold(tid)
    return f"is {held_word(h)} and reads nothing before it goes on" if h else None


def own_tasks(agent):
    """The open tasks of `agent` that its chat may know of, the ones that worked last first. Not among them is a task
    that no other session may know of: apart_from_colleagues, and the answer task of a question of a person's task."""
    return [r for r in q(f"SELECT id, title FROM tasks WHERE owner=? AND {OPEN_TASK} ORDER BY "
                         f"COALESCE(last_activity, created) DESC, id DESC", (agent,))
            if not apart_from_colleagues(r["id"]) and answer_question_of(r["id"]) is None]


def own_tasks_take(mine):
    """The sentence that names the tasks among `mine` (own_tasks) that take words from the agent's own chat now, or None
    when none does. For each refusal that sends the chat to one, because a chat has no list of its tasks."""
    takes = [r for r in mine if not own_task_closed(r["id"])][:OWN_TASKS_SHOWN]
    return ("Your open tasks that take words from this chat: " +
            "; ".join(f"{tref(r['id'])} ({cut_whole(r['title'], 60)})" for r in takes) + ".") if takes else None


def own_task_choice(agent, to_task):
    """The open task of `agent` that its chat names in to_task. A refusal names the ones that take words from there
    (own_tasks_take). When the task that it named is there and takes none, the refusal names no other: the words would
    be wrong in it. A task that no other session may know of (own_tasks) gets the refusal of an id that is no task of
    the agent."""
    want = None if to_task in (None, "") else parse_task(to_task)
    mine = own_tasks(agent)
    tell = f"say so to the one who wrote them, or to {manager_name()}."
    if want in [r["id"] for r in mine]:
        why = own_task_closed(want)
        if why:
            raise ToolError(f"{tref(want)} {why}: nothing was sent. If the words are for that task, put them into no "
                            f"other one: {tell}")
        return want
    takes = own_tasks_take(mine)
    raise ToolError(("Name one open task of your own in to_task" if want is None else f"{tref(want)} is no open task of "
                     f"yours (for a colleague's task, name that colleague in agent)") + ": nothing was sent. " +
                    (f"{takes} Call message_agent again with the same words and to_task set to the one that they are "
                     f"for." if takes else f"No open task of yours takes words from this chat now, and a message "
                                           f"starts no work: {tell}"))


def passed_message(agent, n, task):
    """(the row of AM-<n>, the label of its words or None) for the message that the chat of `agent` passes on into its
    own task `task`. It goes on as the chat got it: another agent sent it to this chat, the chat read it, and what it
    read are the words that the hub keeps. A label says that they are data (SHELL_LINE_FORM), and it stays with them;
    the words of an agent whose Shell box is off now get it too, as in a read of its history (history_message). Refused
    are a message that was for a task which takes no words of another session (events.about), one that still waits for
    an answer, because its sender's task stands still until then, one of the agent whose own answer or decision the
    task waits for (word_due), and the same one into the same task again. The words of the first refusal name no task:
    the chat may not know of it (agent_delivery's came_here)."""
    m = q1("SELECT * FROM agent_messages WHERE id=? AND recipient=? AND sender<>?", (n, agent, agent))
    e = q1("SELECT text, about FROM events WHERE id=? AND agent=? AND kind='chat' AND read_at IS NOT NULL",
           (m["event_id"], agent)) if m else None
    label = next((x for x in (SHELL_LINE_LABEL, SHELL_CHAT_LABEL) if e["text"].endswith(f', {x}] "{m["text"]}"')),
                 None) if e else None
    due = word_due(task, m["sender"]) if e else None
    again = q1("SELECT id FROM agent_messages WHERE in_reply_to=? AND sender=? AND recipient=? AND task=?",
               (n, agent, agent, task))
    alone = "to send words of your own alone, leave in_reply_to out"     # said where they are no way around the refusal
    # the way back: the chat's answer to the sender, or a word to the manager for a sender that takes none from it
    takes = m and m["sender"] in agents() and agent_active(m["sender"]) and not is_reviewer(m["sender"])
    back = f"say so to {manager_name()}" if not takes else \
        f"{'answer' if m['waits'] and not m['wait_end'] else 'say so to'} {m['sender']}, with in_reply_to AM-{n}"
    if e is None:
        why = f"it is no message of another agent that you read in this chat: {alone}"
    elif e["about"] is not None:
        why = f"its words stay in this chat: {back}"
    elif label is None and not e["text"].endswith(f"] {m['text']}"):
        why = "you did not read it here in the words that the hub keeps of it"
    elif is_reviewer(agent) and m["sender"] != manager_name():
        why = f"you review the work of the team, so only {manager_name()}'s messages go into a task of yours: {back}"
    elif m["waits"] and not m["wait_end"]:
        why = (f"a task of {m['sender']} stands still until you answer it: answer it first, with agent {m['sender']} "
               f"and in_reply_to AM-{n}, and pass it on after that")
    elif due:
        why = f"{tref(task)} waits for {m['sender']}'s {due[0]}, which a message does not give: {back}"
    elif again:
        why = f"{tref(task)} has it already, with AM-{again['id']}: {alone}"
    elif label is None and shell_off(m["sender"]):
        return m, SHELL_LINE_LABEL if m["sender_task"] else SHELL_CHAT_LABEL
    else:
        return m, label
    raise ToolError(f"AM-{n} is not passed on, because {why}. Nothing was sent.")


def own_task_message(agent, text, passed, to_task, command):
    """message_agent from the owner chat of `agent` to itself, inside the lock: `text`, the chat's own words, goes into
    one open task of its own, marked as this chat's. With `passed`, the message AM-<passed> goes in before it: its
    words unchanged, its first sender's name and its time, all from the row that the hub kept. It keeps the limits of
    the session that wrote it: REQUESTER_LIMIT only when the words of that session reach this task by its id
    (given_reach), so never for one that a person's conversation drives, else COLLEAGUE_LIMIT. Neither is ever the
    owner's. Returns the new row, which names the passed message in in_reply_to; that message's own row stays as
    delivery wrote it. Both events name the first sender's task in events.about, so that the removal of the person
    whose task it was clears them (removed_words_rows)."""
    task = own_task_choice(agent, to_task)
    m, label = passed_message(agent, passed, task) if passed else (None, None)
    t0 = now()
    why = agent_limit(agent, agent, None, t0)
    if why:
        raise ToolError(why)
    first, about = m["sender_task"] if m else None, f", about AM-{m['id']}" if m else ""
    if m:       # before the transaction, as its reads commit
        wrote = (kv_get("db_id"), tref(first), "1") if first else ()    # (): its owner chat, or the manager's session
        # words that are data are no order, also when their sender's Shell box is on again (a closed one gives no task)
        gave = not label and m["sender"] in agents() and given_reach(m["sender"], agent, task, wrote)
        head = (f"[message from {m['sender']}{f' on {tref(first)}' if first else ''}, sent "
                f"{conversation_time(m['created'])}, passed on by your chat window, id=AM-{m['id']}: "
                f"{REQUESTER_LIMIT if gave else COLLEAGUE_LIMIT}{f', {label}' if label else ''}] ")

    def said(words):        # the event of one of the two messages in that task
        return DB.execute(*event_row(agent, "say", task, words, t0, "{}", first)).lastrowid
    with transaction():
        n = DB.execute("INSERT INTO agent_messages(sender,recipient,text,in_reply_to,created,request_id,depth) "
                       "VALUES(?,?,?,?,?,?,?)", (agent, agent, text, m["id"] if m else None, t0, command[1],
                                                 m["depth"] + 1 if m else 0)).lastrowid
        if m:
            said(head + (f'"{m["text"]}"' if label else m["text"]))
        event = said(f"[message from {agent}, your own chat window, id=AM-{n}{about}: {OWN_CHAT_LIMIT}] {text}")
        DB.execute("UPDATE agent_messages SET event_id=?, route=?, task=? WHERE id=?",
                   (event, delivery_route(first, task, (task,), "chat"), task, n))
        DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)",
                   (t0, agent, f"sent AM-{n} from its chat to {tref(task)}" + (f", with AM-{m['id']}" if m else "")))
        keep_command(command, {"message": n}, t0)
    return q1("SELECT * FROM agent_messages WHERE id=?", (n,))


def t_message_agent(agent, a):
    """16.2: a message from one agent to another, with the sender's authority, never the owner's: no ui_requests row,
    goal, Needs-you answer or permission decision comes from it. The call returns at once: an answer comes later as a
    message, and no call waits for an agent. An agent's owner chat also sends one to its own agent, into a task of its
    own (own_task_message); no other session writes to itself."""
    to, text, reply = a.get("agent"), a.get("text"), a.get("in_reply_to")
    if not isinstance(to, str) or not to.strip():
        raise ToolError("agent must be the name of the agent that gets the message.")
    to = to.strip()
    line = shell_line(agent) if shell_off(agent) else None      # the owner, 18 November 2026: its reporting line
    if not isinstance(text, str) or not text.strip() or (line is None and len(text.strip()) > AGENT_TEXT_MAX):
        raise ToolError(f"text must be 1 to {SHELL_LINE_WORDS if line is not None else AGENT_TEXT_MAX:,} characters.")
    text = text.strip()
    if line is not None:            # its words as data (H7): made plain before the receipt, which compares them
        text = report_words(text, "text", SHELL_LINE_WORDS, SHELL_LINE_SAY)
        if not text:
            raise ToolError(f"text must be 1 to {SHELL_LINE_WORDS:,} characters that can be seen.")
    parent_id = None
    if reply not in (None, ""):
        m = AM_REF.match(reply) if isinstance(reply, str) else None
        if not m:
            raise ToolError("in_reply_to must be the id of the message that you answer, for example AM-12, or null.")
        parent_id = int(m.group(1))
    guard(agent, text)
    waits = a.get("waits") is True
    chat = chat_context(agent)
    tid = parse_task(a.get("task_id")) if role_of(agent) in ("worker", "lead") and not chat else None
    to_task = a.get("to_task")
    with LOCK:
        if chat:
            chat_fence(agent)
        elif tid:
            fence(agent, tid)
            gate(agent, tid, "message_agent", a)
        if waits and not tid:
            raise ToolError("waits=true is for a task session whose task cannot go on without the answer. Send the "
                            "message without waits.")
        if waits and line is not None and (case_line_task(q1("SELECT trigger_id, duty_case FROM tasks WHERE id=?",
                                                            (tid,))) or question_record(tid)):
            # Two kinds of task of an agent whose Shell box is off wait for no answer. A session that its duty's line
            # watch started: the answer would come to a later attempt of its task, and the service of its record
            # makes a token for an event of the record, for a covering case or for a time, never for an answer; its
            # wait is the time of its case (set_reminder, case_reminder). And a task that reads one record through a
            # token, which ends in an hour. Every other task of such an agent waits as the task of an agent with a
            # shell does (the owner, 19 November 2026: "if something needs to wait, it needs to wait!"; until then
            # only a colleague's question waited).
            raise ToolError("waits=true is not for a session that your duty's watch started for one line of its "
                            "check, nor for a task that reads one record: the answer would come to a session that "
                            "has no access to the record any more. Go on inside the task's words, " +
                            ("come back at a time with set_reminder, " if session_holds(agent, tid, "set_reminder")
                             else "") + "or deliver failed with a typed reason.")
        # A session whose Shell box is off and that has message_agent has no ask_my_requester, so it waits for its
        # requester's answer here.
        gave = waits and q1("SELECT parent FROM tasks WHERE id=? AND requester=?", (tid, to))
        if gave and line is None:
            raise ToolError(f"{to} gave you {tref(tid)}: to wait for its answer, use ask_my_requester, which pauses "
                            f"the task until the answer comes.")
        command, old = agent_write(agent, "message_agent", a, dict({"agent": to, "text": text, "in_reply_to": parent_id},
                                                                    **({"waits": True} if waits else {}),
                                                                    **({"to_task": to_task} if to_task else {})))
        if old:
            am = q1("SELECT * FROM agent_messages WHERE id=?", (old["message"],))
        elif chat and to == agent and line is None:
            am = own_task_message(agent, text, parent_id, to_task, command)
        else:
            if waits and is_reviewer(agent) and to != manager_name():
                # the answer could not reach it (agent_message_refusal), so its task would wait for ever
                raise ToolError(f"Refused: you review the work of the team, so only {manager_name()} can send you "
                                f"messages, and {to}'s answer cannot reach you: send the message without waits, and "
                                f"go on.")
            if waits and shell_off(to) and agent not in shell_line(to):
                # 12 November 2026: four tasks waited on such a message, which its reader had no tool to answer. Since
                # 18 November its chat answers the agents of its reporting line, so one of those waits for it (the
                # owner, 20 November 2026: "Yes, remove them", of the rules that protect nothing)
                raise ToolError(f"Refused: {to}'s Shell box is off and you are not of its reporting line, so it "
                                f"cannot answer you: send the message without waits, and go on. " +
                                ("About a report of it, ask with ask_reporter, which starts a session of it that can "
                                 "answer." if report_reader(agent) else
                                 f"What it knows of a report is in the report: go on with that, or "
                                 f"{wait_next(agent)}."))
            if line is not None and to not in line:     # a new message only: a repeat gets its receipt
                raise ToolError(f"Refused: your Shell box is off, so you write only to the agents of your reporting "
                                f"line: {', '.join(line) or 'none now'}. What "
                                f"{'a task of your own' if to == agent else 'another agent'} must know goes to one of "
                                f"them.")
            t0 = now()
            if parent_id is None:
                # plan C8: a message to an agent whose waited message you read and did not answer yet is its
                # answer, also without in_reply_to, for its route and its depth. A question about a report is none
                # of them: answer_report alone answers it, with its typed facts (the review of 18 November 2026,
                # when the session that answers one came to write to its peers, the asker among them)
                asked = q1("SELECT id FROM agent_messages WHERE sender=? AND recipient=? AND waits=1 AND "
                           "wait_end IS NULL AND read_at IS NOT NULL" +
                           (" AND id NOT IN (SELECT message FROM report_questions)" if line is not None else "") +
                           " ORDER BY id LIMIT 1", (to, agent))
                parent_id = asked["id"] if asked else None
            elif line is not None and q1("SELECT 1 FROM report_questions r JOIN agent_messages m ON m.id=r.message "
                                         "WHERE r.message=? AND m.recipient=?", (parent_id, agent)):
                raise ToolError(f"AM-{parent_id} is a question about a report: answer it with answer_report, which "
                                f"keeps its typed facts.")
            parent, why = agent_message_refusal(agent, to, parent_id, t0)
            if why:
                raise ToolError(why)
            # plan C11: a new message goes into the recipient's task that the hub links to the sender's side; an
            # answer keeps its own route (agent_delivery). Read before the transaction, as its reads commit.
            linked = None if parent and parent["sender"] == to and parent["sender_task"] else \
                linked_choice(agent, tid, to, to_task)
            h = lasting_hold(message_task(to, parent, linked)) if waits else None
            # A wait for the task that gave this one stays, also while that task stands still, as a question of
            # ask_my_requester does: only a session whose Shell box is off comes here with it, and it has no other way
            # to ask. Another task of the same agent gave it nothing.
            if h and not (gave and gave["parent"] == h["task"]):
                # a session that stands still answers nothing, so the wait would last as long as the hold: six messages
                # waited so on 17 and 18 December 2026. Without waits the message goes, and message_landing says that
                # it is read later. An answer goes to the task that asked, whatever to_task says.
                whose = f"the task of {to} that this message is for" if linked else \
                    f"whose AM-{parent['id']} this message answers"
                raise ToolError(f"Refused: {tref(h['task'])}, {whose}, is {held_word(h)} and answers nothing until it "
                                f"goes on, so your task would wait as long: send the message without waits, and go on, "
                                f"or {wait_next(agent)}.")
            if delivers_to_chat(to, parent, linked) and not owner_chat(agents().get(to) or {}, to):
                label = runtime_label(agents()[to].get("runtime"))
                if chat_unreadable(to) and not shell_off(to):
                    # an ACP chat that its server's kernel cannot hold now (owner_chat, helper_landlock): the message
                    # would wait unread (the validator's read of Grok's round 4, SHOULD 3)
                    raise ToolError(f"Refused: {to} cannot read messages now, because its chat does not run on its "
                                    f"server. Give it a task, or ask again later.")
                # its chat would have its runtime's shell, so it has none (owner_chat): this message would wait for ever
                raise ToolError(f"Refused: {to} has no session that takes this message now: its Shell box is off on "
                                f"{label}, whose chat cannot be held to a fixed list of tools, so it runs no chat. "
                                f"Write to it about a task of its that your task is linked to, or go on without it.")
            with transaction():
                n = DB.execute("INSERT INTO agent_messages(sender,sender_task,recipient,text,in_reply_to,created,"
                               "request_id,depth,waits) VALUES(?,?,?,?,?,?,?,?,?)",
                               (agent, tid, to, text, parent_id, t0, command[1], parent["depth"] + 1 if parent else 0,
                                1 if waits else None)).lastrowid
                am = DB.execute("SELECT * FROM agent_messages WHERE id=?", (n,)).fetchone()
                event = agent_delivery(am, parent, t0, linked, as_data=None if line is None else
                                       SHELL_CHAT_LABEL if chat else SHELL_LINE_LABEL)
                landing = DB.execute("SELECT task FROM events WHERE id=?", (event,)).fetchone()["task"]
                DB.execute("UPDATE agent_messages SET event_id=?, route=?, task=? WHERE id=?",
                           (event, delivery_route(tid, landing, linked,
                                                     "named" if to_task not in (None, "") else "linked"), landing, n))
                if parent and parent["waits"] and not parent["wait_end"]:
                    DB.execute("UPDATE agent_messages SET wait_end=? WHERE id=?", (f"answered by AM-{n}", parent["id"]))
                DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, agent, f"sent AM-{n} to {to}"))
                keep_command(command, {"message": n}, t0)
        return json.dumps(message_landing(am))


# ---- plan C8: a named wait. A task that cannot go on without a colleague's answer says so (message_agent waits=true),
# and the wait ends only on events the hub records: the answer, the end of the task that holds the message, the end
# of the recipient's turn after it read the message, or a recipient that is no longer active. It is a live reason
# for the task, and it never writes the task's state or waiting_on, which the app draws.

def waits_on_message(task_id):
    """The open waited message that this task sent, or None: the newest one."""
    return q1("SELECT * FROM agent_messages WHERE sender_task=? AND waits=1 AND wait_end IS NULL ORDER BY id DESC "
              "LIMIT 1", (task_id,))


def wait_over(m, end, said):
    """End the wait of one waited message and tell its asking task once, while that task is open. Committing."""
    with write_tx():
        ended = DB.execute("UPDATE agent_messages SET wait_end=? WHERE id=? AND wait_end IS NULL",
                           (end, m["id"])).rowcount
    if not ended:
        return
    if q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (m["sender_task"],)):
        emit(m["sender"], "say", f"[hub] {said}", task=m["sender_task"])
    log("hub", f"the wait of AM-{m['id']} ended: {end}")


def unanswered(agent, t0, task_id=None):
    """The end of a turn of the agent's session that read waited messages and did not answer them: its owner chat's
    or the manager's closing empty read (task_id None), or a turn end of a task session (task_id). Each asker is told
    once that its message was read and not answered."""
    where = "e.task=?" if task_id else "e.task IS NULL"
    for m in q(f"SELECT m.* FROM agent_messages m JOIN events e ON e.id=m.event_id WHERE m.recipient=? AND m.waits=1 "
               f"AND m.wait_end IS NULL AND m.read_at IS NOT NULL AND m.read_at < ? AND {where}",
               (agent, t0, *((task_id,) if task_id else ()))):
        wait_over(m, "read and not answered", f"{agent} read AM-{m['id']} and did not answer it. Go on without it, "
                                              f"ask {agent} again, or {wait_next(m['sender'])}.")


def wait_next(asker):
    """The last choice that the hub names to an asker whose wait ended: its requester; or, for a session of an agent
    whose Shell box is off, which has no ask_my_requester, a failed result with its typed reason."""
    return "deliver failed with a typed reason" if shell_off(asker) else "ask your requester"


def end_waits(task_id, *, chat_recorded=False):
    """A task that ended: a waited message that its session held will get no answer, and each asker is told once;
    the waits of its own messages end with it, and a message of a person that it never read goes back into its
    conversation. chat_recorded: the terminal write already handled the result for the owner's chat."""
    for m in q("SELECT m.* FROM agent_messages m JOIN events e ON e.id=m.event_id WHERE e.task=? AND m.waits=1 AND "
               "m.wait_end IS NULL", (task_id,)):
        wait_over(m, f"{tref(task_id)} ended", f"AM-{m['id']} will get no answer: {tref(task_id)} ended first. Go on "
                                               f"without it, or {wait_next(m['sender'])}.")
    q("UPDATE agent_messages SET wait_end=? WHERE sender_task=? AND waits=1 AND wait_end IS NULL",
      (f"{tref(task_id)} ended", task_id))
    review_task_ended(task_id)          # a withdrawn review task's agree counts no more: its trial row follows
    # P1 T1 (p1-today.md section 4, rule 9): each open act that this task waits on ends with it, so that no answer and
    # no press reaches a task that is over. An `undo` act names its finished task, and stays (T3). So does each draft
    # of a run of a duty with a person (W1 4): the run never waits, and the person's Send comes after it
    kept = ("undo", "draft") if w1_run_task(q1("SELECT trigger_id, source_conversation FROM tasks WHERE id=?",
                                               (task_id,))) else ("undo",)
    q(f"UPDATE acts SET state='ended', at=? WHERE task=? AND state='open' AND kind NOT IN "
      f"({','.join('?' * len(kept))})", (now(), task_id, *kept))
    # plan C11: a linked message that the task's session never read, told once to its sender
    for m in q("SELECT m.* FROM agent_messages m JOIN events e ON e.id=m.event_id WHERE e.task=? AND e.read_at IS NULL "
               "AND m.waits IS NULL", (task_id,)):
        open_ = q1(f"SELECT 1 FROM tasks WHERE id=? AND {OPEN_TASK}", (m["sender_task"],)) if m["sender_task"] else None
        if open_ or role_of(m["sender"]) == "manager":
            emit(m["sender"], "say", f"[hub] AM-{m['id']} reached {tref(task_id)}, which ended before it read it.",
                 task=m["sender_task"] if open_ else None)
    # a Needs-you item raised for one of its questions asks the owner nothing now, but the card of a question with a
    # default (owner API 1.341): its decision still waits, and the owner's answer goes to the agent that raised it
    # (need_kept_words). Its task did not wait, so it often ends first (the validation of 25 November 2026, M1)
    with transaction():
        question_needs_close("task=? AND answer IS NULL AND assumed IS NULL", (task_id,), "Closed: the work that asked "
                             "it ended before an answer came, so nothing waits for it.", now())
    answer_ended(task_id)               # B5's way up: an answer task's end declines; an asker's end cancels its own
    with transaction():                 # a person's message that it got and never read, before the result's line
        conversation_back_rows(task_id, now())
    conversation_result(task_id)        # AUTONOMY.md P2: a task that a conversation opened tells it its result
    secret_waits_end(task_id)           # owner feature secret_requests: its waits on the owner's secrets end with it
    if not chat_recorded:
        chat_result(task_id)            # and one that an owner chat opened (start_task) tells that chat
    tags_check(task_id)                 # owner feature agent_tags: the manager hears of a tagged agent left out


WAITS_OPEN = "SELECT * FROM agent_messages WHERE waits=1 AND wait_end IS NULL"      # wait_sweep's rows


def wait_sweep(t0):
    """A waited message to an agent that is no longer active will get no answer: its asker is told once. Nor will one
    to an agent whose Shell box is off from an agent outside its reporting line, which its chat cannot answer, unless
    it is a question about a report (ask_reporter), which a session of its own answers: four such waits stood for a
    day and more on 12 November 2026, from before message_agent refused them."""
    for m in q(WAITS_OPEN):
        if not agent_active(m["recipient"]):
            wait_over(m, f"{m['recipient']} is not active", f"AM-{m['id']} will get no answer: {m['recipient']} is "
                                                          f"not active any more. Go on without it, or "
                                                          f"{wait_next(m['sender'])}.")
        elif shell_off(m["recipient"]) and m["sender"] not in shell_line(m["recipient"]) and \
                not q1("SELECT 1 FROM report_questions WHERE message=?", (m["id"],)):
            wait_over(m, f"{m['recipient']}'s Shell box is off",
                      f"AM-{m['id']} will get no answer that a task waits for: {m['recipient']}'s Shell box is "
                      f"off. " + ("About a report of it, ask with ask_reporter, or go on without it."
                                      if report_reader(m["sender"]) else
                                      "Go on without it, or ask your requester."))


